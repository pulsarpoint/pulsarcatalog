package api_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

type iconCounts struct {
	Names    int64 `json:"names"`
	Products int64 `json:"products"`
	Vendors  int64 `json:"vendors"`
	Files    int64 `json:"files"`
}

// iconVersion imports two products whose icons are one file and a vendor whose logo is the same
// bytes, and makes a version: three names (two product icons, one vendor logo) in one file.
func (e *env) iconVersion(t *testing.T) (sha string, svg []byte) {
	t.Helper()
	svg = []byte(`<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>`)
	w := source.Batch{Source: source.Wappalyzer, Version: "a", Records: []source.Record{
		{Kind: "technology", Key: "A", Document: json.RawMessage(`{"icon":"A.svg"}`)},
		{Kind: "technology", Key: "C", Document: json.RawMessage(`{"icon":"C.svg"}`)}},
		Icons: []source.Icon{{Kind: "product", Name: "A.svg", Data: svg}, {Kind: "product", Name: "C.svg", Data: svg}}}
	c := source.Batch{Source: source.Custom, Version: "c", Records: []source.Record{
		{Kind: "vendor", Key: "acme", Document: json.RawMessage(`{"vendor":"acme","name":"Acme","icon":"acme.svg"}`)}},
		Icons: []source.Icon{{Kind: "vendor", Name: "acme.svg", Data: svg}}}
	for _, b := range []source.Batch{w, c} {
		if _, _, _, err := e.cat.Import(t.Context(), b, nil, "test"); err != nil {
			t.Fatal(err)
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256(svg)), svg
}

// A version's icons are counted by kind (product icons, vendor logos), with its distinct files,
// on the published versions and on the Publishing page's newest version; a version without
// icons counts zero.
func TestAVersionsIconsAreCountedByKindAndFiles(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	if v, err := e.cat.Make(t.Context()); err != nil || v != 1 {
		t.Fatalf("the first version: %d %v", v, err)
	}
	e.iconVersion(t)
	var l struct {
		Items []struct {
			Version int64       `json:"version"`
			Icons   *iconCounts `json:"icons"`
		} `json:"items"`
	}
	get(t, e, c, "/api/published-versions", &l)
	if len(l.Items) < 2 {
		t.Fatalf("%+v", l)
	}
	newest, first := l.Items[0], l.Items[len(l.Items)-1]
	if newest.Icons == nil || *newest.Icons != (iconCounts{Names: 3, Products: 2, Vendors: 1, Files: 1}) {
		t.Errorf("newest %+v", newest.Icons)
	}
	if first.Version != 1 || first.Icons == nil || *first.Icons != (iconCounts{}) {
		t.Errorf("first %+v", first.Icons)
	}
	var p struct {
		Newest *struct {
			Icons *iconCounts `json:"icons"`
		} `json:"newest"`
	}
	get(t, e, c, "/api/publish-targets", &p)
	if p.Newest == nil || p.Newest.Icons == nil || *p.Newest.Icons != (iconCounts{Names: 3, Products: 2, Vendors: 1, Files: 1}) {
		t.Errorf("publishing page %+v", p.Newest)
	}
}

// The admin shows a stored icon file by its sha256, signed in only, with its stored type and
// headers that let an SVG run nothing; the bytes of a sha never change, so it is cached privately.
func TestTheIconRoute(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	sha, svg := e.iconVersion(t)
	w := e.do("GET", "/api/icons/"+sha, "", "", c)
	if w.Code != http.StatusOK || w.Body.String() != string(svg) {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	h := w.Header()
	for k, want := range map[string]string{
		"Content-Type":            "image/svg+xml",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
		"Cache-Control":           "private, max-age=31536000, immutable",
	} {
		if h.Get(k) != want {
			t.Errorf("%s: %q, want %q", k, h.Get(k), want)
		}
	}
	errCode(t, e.do("GET", "/api/icons/"+strings.Repeat("0", 64), "", "", c), http.StatusNotFound, "not_found")
	errCode(t, e.do("GET", "/api/icons/"+sha, "", "", nil), http.StatusUnauthorized, "unauthorized")
	for _, bad := range []string{"abc", strings.ToUpper(sha), sha[:63], sha + "0", strings.Repeat("g", 64)} {
		errCode(t, e.do("GET", "/api/icons/"+bad, "", "", c), http.StatusBadRequest, "bad_request")
	}
}

// The entries and vendors answers carry the file of each row's icon or logo, and take the
// icon filter.
func TestTheListsCarryTheIconFileAndTheFilter(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	sha, _ := e.iconVersion(t)
	var l struct {
		Items []struct {
			Key        string `json:"key"`
			Icon       string `json:"icon"`
			IconSHA256 string `json:"icon_sha256"`
		} `json:"items"`
		Total int `json:"total"`
	}
	get(t, e, c, "/api/entries?icon=yes", &l)
	if l.Total != 2 || l.Items[0].IconSHA256 != sha || l.Items[0].Icon != "A.svg" {
		t.Errorf("entries %+v", l)
	}
	get(t, e, c, "/api/entries?icon=no", &l)
	if l.Total != 0 {
		t.Errorf("entries without %+v", l)
	}
	get(t, e, c, "/api/vendors?icon=yes", &l)
	if l.Total != 1 || l.Items[0].Key != "acme" || l.Items[0].IconSHA256 != sha {
		t.Errorf("vendors %+v", l)
	}
	errCode(t, e.do("GET", "/api/vendors?icon=maybe", "", "", c), http.StatusBadRequest, "bad_request")
}
