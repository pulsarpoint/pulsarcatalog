package publish_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func iconLines(s publish.Snapshot) []string {
	var out []string
	for _, ic := range s.Icons {
		out = append(out, fmt.Sprintf("%s %s %s %d %s", ic.Kind, ic.Name, ic.SHA256, ic.Bytes, ic.ContentType))
	}
	return out
}

// The snapshot lists every icon a product or a vendor of it names that a source brought, once
// per kind and name, sorted by kind and then name, with its content's sha256, size and type.
func TestTheSnapshotListsTheIconsSortedAndComplete(t *testing.T) {
	e := newEnv(t)
	e.load(t, fixtures(t)...)
	s, _ := e.build(t)
	var want []string
	for _, f := range []struct{ kind, path, ct string }{
		{"product", testdata.Path("fork-mini", "src", "images", "icons", "Acme.svg"), "image/svg+xml"},
		{"product", testdata.Path("fork-mini", "src", "images", "icons", "Beta.png"), "image/png"},
		{"product", testdata.Path("fork-mini", "src", "images", "icons", "Cobalt.svg"), "image/svg+xml"},
		{"vendor", testdata.Path("companycollect", companycollect.LogosDir, "microsoft.svg"), "image/svg+xml"},
	} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			t.Fatal(err)
		}
		name := f.path[strings.LastIndex(f.path, "/")+1:]
		want = append(want, fmt.Sprintf("%s %s %s %d %s", f.kind, name, hexSum(b), len(b), f.ct))
	}
	if got := iconLines(s); !slices.Equal(got, want) {
		t.Fatalf("icons\n%q\nwant\n%q", got, want)
	}
	// complete: every product and vendor that names one of these finds it by kind and name
	listed := map[string]bool{}
	for _, ic := range s.Icons {
		listed[ic.Kind+"/"+ic.Name] = true
	}
	for _, p := range s.Products {
		if p.Icon != "" && !listed["product/"+p.Icon] {
			t.Errorf("product %s names %q, which is not listed", p.Key, p.Icon)
		}
	}
	for _, v := range s.Vendors {
		if v.Icon != "" && !listed["vendor/"+v.Icon] {
			t.Errorf("vendor %s names %q, which is not listed", v.Key, v.Icon)
		}
	}
}

// The list is the last field of the snapshot, an empty list when there is no icon; every other
// field keeps its place.
func TestTheIconListIsTheLastFieldAndNeverNull(t *testing.T) {
	e := newEnv(t)
	e.load(t, batch(source.Local, localProduct("apache-http-server", `{"name":"Apache HTTP Server"}`)))
	s, _ := e.build(t)
	js, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	dec := json.NewDecoder(strings.NewReader(string(js)))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, k.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"format", "version", "created_at", "content_sha256", "sources", "vendors", "categories", "products", "services",
		"network_services", "rules", "page_rules", "icons"}
	if !slices.Equal(order, want) || !strings.HasSuffix(string(js), `,"icons":[]}`) {
		t.Fatalf("%v\n%s", order, js[max(0, len(js)-60):])
	}
}

// When two sources bring the same kind and name, companycollect's wins (the order of the
// fields); an icon no product or vendor names is not listed.
func TestCompanyCollectsIconWinsAClashAndAnUnnamedIconIsNotListed(t *testing.T) {
	e := newEnv(t)
	cc, _, err := companycollect.Read(os.DirFS(testdata.Path("companycollect")))
	if err != nil {
		t.Fatal(err)
	}
	theirs := []byte(`<svg id="wappalyzer"/>`)
	w := batch(source.Wappalyzer, tech("Acme", `{"cats":[1],"icon":"Acme.svg"}`))
	w.Icons = []source.Icon{{Kind: source.IconVendor, Name: "microsoft.svg", Data: theirs},
		{Kind: source.IconProduct, Name: "Acme.svg", Data: []byte(`<svg/>`)}, {Kind: source.IconProduct, Name: "Nobody.svg", Data: []byte(`<svg/>`)}}
	e.load(t, w, cc)
	s, _ := e.build(t)
	ours := cc.Icons[0].Data
	want := []string{
		fmt.Sprintf("product Acme.svg %s 6 image/svg+xml", hexSum([]byte(`<svg/>`))),
		fmt.Sprintf("vendor microsoft.svg %s %d image/svg+xml", hexSum(ours), len(ours)),
	}
	if got := iconLines(s); !slices.Equal(got, want) {
		t.Fatalf("icons\n%q\nwant\n%q", got, want)
	}
	if e.count(t, `SELECT count(*) FROM icon_refs WHERE name = 'microsoft.svg'`) != 2 {
		t.Fatal("both sources' refs are kept")
	}
}

// The list is part of the content hash: one icon's changed bytes make a new hash.
func TestOneIconsChangedBytesChangeTheHash(t *testing.T) {
	e := newEnv(t)
	w := batch(source.Wappalyzer, tech("Acme", `{"cats":[1],"icon":"Acme.svg"}`))
	w.Icons = []source.Icon{{Kind: source.IconProduct, Name: "Acme.svg", Data: []byte(`<svg/>`)}}
	e.load(t, w)
	before, _ := e.build(t)
	w.Icons = []source.Icon{{Kind: source.IconProduct, Name: "Acme.svg", Data: []byte(`<svg id="new"/>`)}}
	e.load(t, w)
	after, _ := e.build(t)
	if before.ContentHash() == after.ContentHash() || before.Icons[0].SHA256 == after.Icons[0].SHA256 {
		t.Fatalf("a changed icon kept the hash: %+v %+v", before.Icons, after.Icons)
	}
}

// An icon's object is named by its content: v1/icons/<sha256>.svg or .png.
func TestAnIconsObjectIsNamedByItsContent(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	if k := publish.IconKey(sha, "image/svg+xml"); k != "v1/icons/"+sha+".svg" {
		t.Fatal(k)
	}
	if k := publish.IconKey(sha, "image/png"); k != "v1/icons/"+sha+".png" {
		t.Fatal(k)
	}
}
