package api_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// signedIn returns the cookie of a signed-in owner and a catalogue of a few entries.
func (e *env) signedIn() *http.Cookie {
	e.t.Helper()
	ctx := e.t.Context()
	recs := []source.Record{
		{Kind: "category", Key: "1", Document: json.RawMessage(`{"groups":[1],"name":"Web servers","priority":2}`)},
		{Kind: "technology", Key: "Nginx", Document: json.RawMessage(`{"cats":[1],"headers":{"Server":"nginx"}}`)},
		{Kind: "technology", Key: "Apache", Document: json.RawMessage(`{}`)},
	}
	if _, err := e.st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "v", Records: recs}, nil, "cli", e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, e.clk.now().Add(time.Second)); err != nil {
		e.t.Fatal(err)
	}
	return sessionCookie(e.t, e.login("owner", goodPassword, ""))
}

func TestEntriesNeedASession(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/api/entries", "/api/entries/nginx"} {
		errCode(t, e.do("GET", p, "", "", nil), 401, "unauthorized")
	}
}

func TestEntriesListShape(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	w := e.do("GET", "/api/entries?q=NGI", "", "", c)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var b struct {
		Items    []map[string]any `json:"items"`
		Page     int              `json:"page"`
		PageSize int              `json:"page_size"`
		HasMore  bool             `json:"has_more"`
		Total    int              `json:"total"`
		Filters  struct {
			Sources    []string         `json:"sources"`
			Methods    []string         `json:"methods"`
			Categories []map[string]any `json:"categories"`
		} `json:"filters"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Page != 1 || b.PageSize != 50 || b.HasMore || b.Total != 1 || len(b.Items) != 1 ||
		strings.Join(b.Filters.Sources, ",") != "wappalyzer,registry,internal,nmap" || len(b.Filters.Methods) != 1 || b.Filters.Methods[0] != "headers" ||
		len(b.Filters.Categories) != 1 || b.Filters.Categories[0]["name"] != "Web servers" {
		t.Fatalf("%s", w.Body)
	}
	it := b.Items[0]
	for _, k := range []string{"key", "name", "name_from", "vendor", "categories", "saas", "oss", "protocol", "sources", "methods",
		"detection_count", "service_count", "disagreement_count", "first_seen", "retired", "retired_at"} {
		if _, ok := it[k]; !ok {
			t.Errorf("item has no %q: %v", k, it)
		}
	}
	if it["key"] != "nginx" || it["vendor"] != nil || it["saas"] != nil || it["retired"] != false || it["retired_at"] != nil {
		t.Errorf("%v", it)
	}
	// an empty list is [], not null
	w = e.do("GET", "/api/entries?q=zzzz", "", "", c)
	if !strings.Contains(w.Body.String(), `"items":[]`) || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("%s", w.Body)
	}
}

func TestEntriesBadQueries(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	for _, q := range []string{"sort=nope", "source=nope", "cpe_part=z", "category=abc", "method=a%20b", "method=x%27"} {
		errCode(t, e.do("GET", "/api/entries?"+q, "", "", c), 400, "bad_request")
	}
	for _, q := range []string{"page=abc", "page=0", "page=-3", "page=99999999999999999999", "has_service=true", "retired=0"} {
		w := e.do("GET", "/api/entries?"+q, "", "", c)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"page":1,`) {
			t.Errorf("%s: %d %s", q, w.Code, w.Body)
		}
	}
	if w := e.do("GET", "/api/entries?has_service=true", "", "", c); !strings.Contains(w.Body.String(), `"total":2`) {
		t.Errorf("a flag other than 1 is off: %s", w.Body)
	}
	if w := e.do("GET", "/api/entries?has_service=1", "", "", c); !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("has_service=1: %s", w.Body)
	}
}

func TestEntriesCPEFilterAndOptions(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	recs := []source.Record{
		{Kind: "technology", Key: "Apache HTTP Server", Document: json.RawMessage(`{"cpe":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}`)},
		{Kind: "technology", Key: "Apache Tomcat", Document: json.RawMessage(`{"cpe":"cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"}`)},
		{Kind: "technology", Key: "PostgreSQL", Document: json.RawMessage(`{"cpe":"cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*"}`)},
	}
	if _, err := e.st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "v-cpe", Records: recs}, nil, "cli", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(t.Context(), 0, e.clk.now()); err != nil {
		t.Fatal(err)
	}

	// Cascading options: without vendor, products is empty; vendor_q filters vendors on the backend;
	// vendor=apache + product_q filters software strictly for apache on the backend.
	var noVendorOpts store.CPEOptions
	get(t, e, c, "/api/entries/cpe-options?part=a&vendor_q=post", &noVendorOpts)
	if len(noVendorOpts.Vendors) != 1 || noVendorOpts.Vendors[0].Value != "postgresql" || len(noVendorOpts.Products) != 0 {
		t.Fatalf("vendor_q=post opts = %+v", noVendorOpts)
	}

	var opts store.CPEOptions
	get(t, e, c, "/api/entries/cpe-options?part=a&vendor=apache", &opts)
	if len(opts.Parts) != 3 || opts.Parts[0].Value != "a" || opts.Parts[0].Count != 3 {
		t.Fatalf("parts = %+v", opts.Parts)
	}
	if len(opts.Vendors) != 2 || opts.Vendors[0].Value != "apache" || opts.Vendors[0].Count != 2 || opts.Vendors[1].Value != "postgresql" {
		t.Fatalf("vendors = %+v", opts.Vendors)
	}
	if len(opts.Products) != 2 || opts.Products[0].Value != "http_server" || opts.Products[1].Value != "tomcat" {
		t.Fatalf("products for apache = %+v", opts.Products)
	}
	var prodSearchOpts store.CPEOptions
	get(t, e, c, "/api/entries/cpe-options?part=a&vendor=apache&product_q=tom", &prodSearchOpts)
	if len(prodSearchOpts.Products) != 1 || prodSearchOpts.Products[0].Value != "tomcat" {
		t.Fatalf("product_q=tom opts = %+v", prodSearchOpts)
	}

	// part=h / part=o return empty vendors/products cleanly.
	var hwOpts store.CPEOptions
	get(t, e, c, "/api/entries/cpe-options?part=h", &hwOpts)
	if len(hwOpts.Vendors) != 0 || len(hwOpts.Products) != 0 {
		t.Fatalf("part=h opts = %+v", hwOpts)
	}
	errCode(t, e.do("GET", "/api/entries/cpe-options?part=bad", "", "", c), 400, "bad_request")

	// Filter entries by part + vendor, part + vendor + product, part=o, and free-text CPE search.
	var list struct {
		Items []struct{ Key string } `json:"items"`
		Total int                    `json:"total"`
	}
	get(t, e, c, "/api/entries?cpe_part=a&cpe_vendor=apache", &list)
	if list.Total != 2 || len(list.Items) != 2 {
		t.Fatalf("apache filter = %+v", list)
	}
	get(t, e, c, "/api/entries?cpe_part=a&cpe_vendor=apache&cpe_product=tomcat", &list)
	if list.Total != 1 || list.Items[0].Key != "apache-tomcat" {
		t.Fatalf("apache:tomcat filter = %+v", list)
	}
	get(t, e, c, "/api/entries?cpe_part=o", &list)
	if list.Total != 0 {
		t.Fatalf("part=o filter = %+v", list)
	}
	get(t, e, c, "/api/entries?q=cpe:2.3:a:postgresql:postgresql", &list)
	if list.Total != 1 || list.Items[0].Key != "postgresql" {
		t.Fatalf("free-text CPE search = %+v", list)
	}
}

func TestEntryDetailAnswer(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	w := e.do("GET", "/api/entries/nginx", "", "", c)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var b map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"key", "name", "vendor", "names", "aliases", "categories", "fields", "services", "relations", "detections", "records"} {
		if _, ok := b[k]; !ok {
			t.Errorf("no %q in %s", k, w.Body)
		}
	}
	for _, k := range []string{"aliases", "services", "relations", "records"} {
		if l, ok := b[k].([]any); !ok || l == nil {
			t.Errorf("%s is not a list: %v", k, b[k])
		}
	}
	d := b["detections"].(map[string]any)
	if len(d["evaluated"].([]any)) != 1 || len(d["not_evaluated"].([]any)) != 0 || len(b["records"].([]any)) != 1 {
		t.Errorf("%s", w.Body)
	}
	if n, ok := b["category_names"].(map[string]any); !ok || len(n) != 1 || n["1"] != "Web servers" {
		t.Errorf("category_names: %v", b["category_names"])
	}
	// an entry without categories answers an empty object, not null
	if w := e.do("GET", "/api/entries/apache", "", "", c); !strings.Contains(w.Body.String(), `"category_names":{}`) {
		t.Errorf("%s", w.Body)
	}
	errCode(t, e.do("GET", "/api/entries/nope", "", "", c), 404, "not_found")
}

func TestEntryRelationsAnswerTheirTargetKeyAndName(t *testing.T) {
	e := newEnv(t)
	recs := []source.Record{
		{Kind: "category", Key: "6", Document: json.RawMessage(`{"groups":[],"name":"Blogs","priority":1}`)},
		{Kind: "technology", Key: "WordPress", Document: json.RawMessage(`{"implies":["PHP","Ghost"],"requiresCategory":6}`)},
		{Kind: "technology", Key: "PHP", Document: json.RawMessage(`{}`)},
	}
	if _, err := e.st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "v", Records: recs}, nil, "cli", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(t.Context(), 0, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	w := e.do("GET", "/api/entries/wordpress", "", "", c)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var b struct {
		Relations []map[string]any `json:"relations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range b.Relations {
		k, ok := r["target_key"]
		if !ok {
			t.Fatalf("no target_key in %v", r)
		}
		got = append(got, fmt.Sprintf("%v|%v|%v", r["target"], k, r["target_name"]))
	}
	if want := []string{"Ghost|<nil>|Ghost", "PHP|php|PHP", "6|<nil>|Blogs"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestNoAnswerHasASecret(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	for _, p := range []string{"/api/entries", "/api/entries/nginx", "/api/entries/nope", "/api/entries?sort=x"} {
		body := e.do("GET", p, "", "", c).Body.String()
		for _, f := range []string{"password_hash", "token_hash", "import_id"} {
			if strings.Contains(body, f) {
				t.Errorf("%s has %q", p, f)
			}
		}
	}
}

// retireApache retires "apache" by a merge that does not name it.
func (e *env) retireApache() {
	e.t.Helper()
	recs := []source.Record{
		{Kind: "category", Key: "1", Document: json.RawMessage(`{"groups":[1],"name":"Web servers","priority":2}`)},
		{Kind: "technology", Key: "Nginx", Document: json.RawMessage(`{"cats":[1],"headers":{"Server":"nginx"}}`)},
	}
	if _, err := e.st.Import(e.t.Context(), source.Batch{Source: source.Wappalyzer, Version: "w", Records: recs}, nil, "cli", e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(e.t.Context(), 0, e.clk.now().Add(2*time.Second)); err != nil {
		e.t.Fatal(err)
	}
}

func TestReplacedByRoute(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.retireApache()
	put := func(key, body string, cookie *http.Cookie, hdr ...string) *httptest.ResponseRecorder {
		return e.do("PUT", "/api/entries/"+key+"/replaced-by", body, "", cookie, hdr...)
	}
	errCode(t, put("apache", `{"target":"nginx"}`, nil), 401, "unauthorized")
	errCode(t, put("apache", `{"target":"nginx"}`, c, "Origin", "http://evil.example"), 403, "forbidden")
	errCode(t, put("apache", `not json`, c), 400, "bad_request")
	errCode(t, put("apache", `{}`, c), 400, "bad_request")
	errCode(t, put("nginx", `{"target":"apache"}`, c), 400, "bad_request")  // the living product is not retired
	errCode(t, put("apache", `{"target":"apache"}`, c), 400, "bad_request") // itself
	errCode(t, put("apache", `{"target":"nope"}`, c), 400, "bad_request")
	errCode(t, put("nope", `{"target":"nginx"}`, c), 404, "not_found")

	if w := put("apache", `{"target":"nginx"}`, c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var d struct {
		ReplacedBy *struct{ Key, Name string } `json:"replaced_by"`
		Log        []struct {
			By     string `json:"by"`
			Target *struct{ Key string }
		} `json:"replaced_by_log"`
	}
	get(t, e, c, "/api/entries/apache", &d)
	if d.ReplacedBy == nil || d.ReplacedBy.Key != "nginx" || d.ReplacedBy.Name != "Nginx" || len(d.Log) != 1 || d.Log[0].By != "owner" {
		t.Fatalf("%+v", d)
	}
	if w := put("apache", `{"target":""}`, c); w.Code != 200 {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	if w := e.do("GET", "/api/entries/apache", "", "", c); !strings.Contains(w.Body.String(), `"replaced_by":null`) {
		t.Fatalf("%s", w.Body)
	}
}

func TestReplacedByRouteRefusesAChain(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.retireApache()
	// a state the table can hold: the living target has a replacement of its own
	if _, err := e.d.ExecContext(t.Context(), `UPDATE products SET replaced_by = 'apache' WHERE key = 'nginx'`); err != nil {
		t.Fatal(err)
	}
	w := e.do("PUT", "/api/entries/apache/replaced-by", `{"target":"nginx"}`, "", c)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "itself replaced") {
		t.Fatalf("%s", w.Body)
	}
}

func TestReplacedByIsPublishedAtOnce(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.retireApache()
	before, err := e.cat.Make(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("made %d: %v", before, err)
	}
	w := e.do("PUT", "/api/entries/apache/replaced-by", `{"target":"nginx"}`, "", c)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var b struct {
		OK        bool  `json:"ok"`
		Published int64 `json:"published"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || !b.OK || b.Published <= before {
		t.Fatalf("%s", w.Body)
	}
	f, ok, err := e.st.PublishedFile(t.Context())
	if err != nil || !ok || f.Version != b.Published {
		t.Fatalf("the kept file is version %d (%v)", f.Version, err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(f.File))
	if err != nil {
		t.Fatal(err)
	}
	var s publish.Snapshot
	if err := json.NewDecoder(zr).Decode(&s); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Products, func(p publish.Product) bool { return p.Key == "apache" })
	if i < 0 || !s.Products[i].Retired || s.Products[i].ReplacedBy != "nginx" {
		t.Fatalf("apache in the snapshot: %+v", s.Products)
	}
	var pending bool
	if err := e.d.QueryRowContext(t.Context(), `SELECT pending FROM publish_state`).Scan(&pending); err != nil || pending {
		t.Fatalf("pending %v: %v", pending, err)
	}
}

func TestReplacedByDoesNotWaitForThePublishLock(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.retireApache()
	before, err := e.cat.Make(t.Context())
	if err != nil || before == 0 {
		t.Fatalf("made %d: %v", before, err)
	}
	lock, err := e.st.LockPublish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	// the deadline is the test's: a handler that waits for the lock ends with a context error
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r := httptest.NewRequest("PUT", "/api/entries/apache/replaced-by", strings.NewReader(`{"target":"nginx"}`)).WithContext(ctx)
	r.AddCookie(c)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"published":0`) || !strings.Contains(w.Body.String(), `"busy":true`) ||
		!strings.Contains(w.Body.String(), "saved; another publish is running and includes it") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var pending bool
	if err := e.d.QueryRowContext(t.Context(), `SELECT pending FROM publish_state`).Scan(&pending); err != nil || !pending {
		t.Fatalf("pending %v: %v", pending, err)
	}
}
