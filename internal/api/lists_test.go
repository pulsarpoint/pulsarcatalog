package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// the marker values of the registry's bucket settings; no answer may hold one.
var s3Markers = map[string]string{
	"PC_REGISTRY_S3_ENDPOINT":   "https://marker-endpoint.invalid",
	"PC_REGISTRY_S3_REGION":     "marker-region-zz",
	"PC_REGISTRY_S3_BUCKET":     "marker-bucket-zz",
	"PC_REGISTRY_S3_ACCESS_KEY": "MARKERACCESSKEY",
	"PC_REGISTRY_S3_SECRET_KEY": "markersecretkeyzz",
}

// richSignedIn signs in over a catalogue with the registry's test snapshot (imported from the
// file, the S3 settings set to markers), one Wappalyzer technology and a merge.
func (e *env) richSignedIn() *http.Cookie {
	e.t.Helper()
	for k, v := range s3Markers {
		e.t.Setenv(k, v)
	}
	ctx := e.t.Context()
	b, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Import(ctx, b, nil, "cli", e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	recs := []source.Record{{Kind: "technology", Key: "Nginx", Document: json.RawMessage(`{"headers":{"Server":"nginx"},"dns":{"TXT":"nginx-verify"}}`)}}
	if _, err := e.st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "v", Records: recs}, nil, "cli", e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, e.clk.now().Add(time.Second)); err != nil {
		e.t.Fatal(err)
	}
	return sessionCookie(e.t, e.login("owner", goodPassword, ""))
}

func get(t *testing.T, e *env, c *http.Cookie, path string, into any) {
	t.Helper()
	w := e.do("GET", path, "", "", c)
	if w.Code != 200 {
		t.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	if into != nil {
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

func TestVendorDetectionImportEndpointsNeedASession(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/api/vendors", "/api/vendors/acme", "/api/detections", "/api/imports", "/api/imports/1"} {
		errCode(t, e.do("GET", p, "", "", nil), 401, "unauthorized")
	}
}

func TestVendorsListAndPage(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn()
	var l struct {
		Items    []map[string]any `json:"items"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
		HasMore  bool             `json:"has_more"`
		Total    int              `json:"total"`
	}
	get(t, e, c, "/api/vendors", &l)
	if l.Page != 1 || l.PageSize != 50 || l.HasMore || l.Total != len(l.Items) || l.Total == 0 {
		t.Fatalf("%+v", l)
	}
	for _, k := range []string{"key", "name", "website", "country", "sources", "product_count", "retired"} {
		if _, ok := l.Items[0][k]; !ok {
			t.Errorf("item has no %q: %v", k, l.Items[0])
		}
	}
	get(t, e, c, "/api/vendors?q=zzzz-none&sort=products", &l)
	if l.Total != 0 || l.Items == nil {
		t.Errorf("%+v", l)
	}
	if w := e.do("GET", "/api/vendors?q=zzzz-none", "", "", c); !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%s", w.Body)
	}
	for _, q := range []string{"sort=nope", "source=nope"} {
		errCode(t, e.do("GET", "/api/vendors?"+q, "", "", c), 400, "bad_request")
	}

	key := ""
	get(t, e, c, "/api/vendors", &l)
	key, _ = l.Items[0]["key"].(string)
	var v map[string]any
	get(t, e, c, "/api/vendors/"+key, &v)
	for _, k := range []string{"key", "name", "description", "website", "country", "icon", "cpe_vendors", "provider_keys", "aliases",
		"sources", "retired", "retired_at", "fields", "products"} {
		if _, ok := v[k]; !ok {
			t.Errorf("vendor has no %q: %v", k, v)
		}
	}
	for _, k := range []string{"cpe_vendors", "provider_keys", "aliases", "sources", "fields", "products"} {
		if l, ok := v[k].([]any); !ok || l == nil {
			t.Errorf("%s is not a list: %v", k, v[k])
		}
	}
	errCode(t, e.do("GET", "/api/vendors/nope", "", "", c), 404, "not_found")
}

func TestDetectionsEndpoint(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn()
	var l struct {
		Items        []map[string]any `json:"items"`
		Page         int              `json:"page"`
		Total        int              `json:"total"`
		NotEvaluated *int             `json:"not_evaluated"`
		Filters      struct {
			Methods []string `json:"methods"`
			Sources []string `json:"sources"`
		} `json:"filters"`
	}
	get(t, e, c, "/api/detections?q=SERVER", &l)
	if l.Page != 1 || l.Total != 1 || len(l.Items) != 1 || strings.Join(l.Filters.Sources, ",") != "wappalyzer,registry,internal" || len(l.Filters.Methods) == 0 {
		t.Fatalf("%+v", l)
	}
	it := l.Items[0]
	for _, k := range []string{"fingerprint", "product", "service_key", "source", "method", "subject", "matcher_type", "pattern",
		"constraints", "attributes", "confidence", "version_capture", "evaluated"} {
		if _, ok := it[k]; !ok {
			t.Errorf("item has no %q: %v", k, it)
		}
	}
	if p := it["product"].(map[string]any); p["key"] != "nginx" || p["name"] != "Nginx" {
		t.Errorf("%v", it["product"])
	}
	get(t, e, c, "/api/detections?evaluated=0", &l)
	zero := l.Total
	if l.NotEvaluated == nil || *l.NotEvaluated != zero || zero == 0 {
		t.Errorf("evaluated=0: total %d, not_evaluated %v", zero, l.NotEvaluated)
	}
	l.NotEvaluated = nil
	get(t, e, c, "/api/detections?evaluated=1", &l)
	one := l.Total
	if l.NotEvaluated == nil || *l.NotEvaluated != 0 {
		t.Errorf("evaluated=1: not_evaluated %v", l.NotEvaluated)
	}
	l.NotEvaluated = nil
	get(t, e, c, "/api/detections", &l)
	if l.Total != zero+one || one == 0 {
		t.Errorf("both %d, 0: %d, 1: %d", l.Total, zero, one)
	}
	if l.NotEvaluated == nil || *l.NotEvaluated != zero {
		t.Errorf("both: not_evaluated %v, want %d", l.NotEvaluated, zero)
	}
	if w := e.do("GET", "/api/detections?q=zzzz-none", "", "", c); !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%s", w.Body)
	}
	for _, q := range []string{"evaluated=2", "evaluated=true", "source=nope", "method=a%20b", "method=x%27", "method=a-b"} {
		errCode(t, e.do("GET", "/api/detections?"+q, "", "", c), 400, "bad_request")
	}
}

func TestImportsEndpoints(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn()
	var l struct {
		Sources []struct {
			Source string         `json:"source"`
			Import map[string]any `json:"import"`
		} `json:"sources"`
		Items    []map[string]any `json:"items"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
		HasMore  bool             `json:"has_more"`
		Total    int              `json:"total"`
	}
	get(t, e, c, "/api/imports", &l)
	if len(l.Sources) != 4 || l.Page != 1 || l.PageSize != 50 || l.HasMore || l.Total != 3 || len(l.Items) != 3 {
		t.Fatalf("%+v", l)
	}
	want := []string{"wappalyzer", "registry", "nmap", "merge"} // the internal definitions are no import
	for i, s := range l.Sources {
		if s.Source != want[i] {
			t.Errorf("source %d is %s", i, s.Source)
		}
		if (s.Import == nil) != (s.Source == "nmap") {
			t.Errorf("%s: import %v", s.Source, s.Import)
		}
	}
	for _, k := range []string{"id", "source", "version", "status", "started_at", "finished_at", "imported_by", "counts"} {
		if _, ok := l.Items[0][k]; !ok {
			t.Errorf("item has no %q: %v", k, l.Items[0])
		}
	}
	if l.Items[0]["source"] != "merge" || l.Items[0]["started_at"] == "" || !strings.HasSuffix(l.Items[0]["started_at"].(string), "Z") {
		t.Errorf("%v", l.Items[0])
	}
	var reg map[string]any
	for _, s := range l.Sources {
		if s.Source == "registry" {
			reg = s.Import
			if _, ok := reg["source"]; ok {
				t.Errorf("a source's import repeats the source: %v", reg)
			}
			if reg["version"] != "run-7 2026-12-01T03:00:00Z" {
				t.Errorf("version %v", reg["version"])
			}
		}
	}
	// the merge's row with its report
	id := l.Items[0]["id"].(float64)
	var d map[string]any
	get(t, e, c, "/api/imports/"+jsonNum(id), &d)
	if _, ok := d["report"].(map[string]any); !ok || d["error"] != "" || d["source"] != "merge" {
		t.Errorf("%v", d)
	}
	for _, p := range []string{"/api/imports/abc", "/api/imports/999999", "/api/imports/-1"} {
		errCode(t, e.do("GET", p, "", "", c), 404, "not_found")
	}
}

func TestImportsAnswerTheReadersWarnings(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn() // its imports have no warnings
	recs := []source.Record{{Kind: "technology", Key: "Apache", Document: json.RawMessage(`{}`)}}
	warned, err := e.st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "v2", Records: recs},
		[]string{`technology "Bad" in technologies/b.json is not a JSON object; it is dropped`}, "cli", e.clk.now())
	if err != nil {
		t.Fatal(err)
	}
	var l struct {
		Items []map[string]any `json:"items"`
	}
	get(t, e, c, "/api/imports", &l)
	counts := map[string]any{}
	for _, it := range l.Items {
		counts[jsonNum(it["id"].(float64))] = it["warning_count"]
	}
	if counts[fmt.Sprint(warned.ID)] != 1.0 || len(counts) != 4 {
		t.Errorf("warning counts %v", counts)
	}
	for id, n := range counts {
		var d map[string]any
		get(t, e, c, "/api/imports/"+id, &d)
		ws, ok := d["warnings"].([]any)
		if !ok || len(ws) != int(n.(float64)) {
			t.Errorf("import %s: warnings %#v (count %v)", id, d["warnings"], n)
		}
		if id != fmt.Sprint(warned.ID) && !strings.Contains(e.do("GET", "/api/imports/"+id, "", "", c).Body.String(), `"warnings":[]`) {
			t.Errorf("import %s: an import with no warnings must answer []", id)
		}
	}
}

func jsonNum(f float64) string { b, _ := json.Marshal(int64(f)); return string(b) }

func TestNoAnswerOfTheListsHasABucketOrAKey(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn()
	paths := []string{"/api/vendors", "/api/vendors/acme", "/api/vendors/nope", "/api/detections", "/api/detections?evaluated=0",
		"/api/imports", "/api/imports/1", "/api/imports/2", "/api/imports/3", "/api/imports/99", "/api/imports?page=2"}
	for _, p := range paths {
		body := e.do("GET", p, "", "", c).Body.String()
		for k, v := range s3Markers {
			if strings.Contains(body, v) {
				t.Errorf("%s has the value of %s", p, k)
			}
		}
		for _, f := range []string{"password_hash", "token_hash", "import_id"} {
			if strings.Contains(body, f) {
				t.Errorf("%s has %q", p, f)
			}
		}
	}
}

// The vendors list offers the sources a vendor comes from: the registry and the internal
// definitions (one option for local and custom); a raw key is no filter.
func TestVendorsOfferTheirSources(t *testing.T) {
	e := newEnv(t)
	c := e.richSignedIn()
	var l struct {
		Filters struct {
			Sources []string `json:"sources"`
		} `json:"filters"`
	}
	get(t, e, c, "/api/vendors", &l)
	if strings.Join(l.Filters.Sources, ",") != "registry,internal" {
		t.Errorf("sources %v", l.Filters.Sources)
	}
	get(t, e, c, "/api/vendors?source=internal", &l)
	for _, raw := range []string{"local", "custom"} {
		errCode(t, e.do("GET", "/api/vendors?source="+raw, "", "", c), http.StatusBadRequest, "bad_request")
	}
}
