package publish_test

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

var at = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

// env is a fresh database with the store that imports and merges into it.
type env struct {
	st *store.Store
	q  *dbq.Queries
	db *sql.DB
}

func newEnv(t *testing.T) env {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return env{st: store.New(d), q: dbq.New(d), db: d}
}

// load imports every batch (each replaces its source's records) and merges once.
func (e env) load(t *testing.T, batches ...source.Batch) merge.Report {
	t.Helper()
	for _, b := range batches {
		if _, err := e.st.Import(t.Context(), b, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := e.st.Merge(t.Context(), 0, at)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func (e env) build(t *testing.T) (publish.Snapshot, publish.Report) {
	t.Helper()
	s, rep, err := publish.Build(t.Context(), e.q, map[string]string{source.Wappalyzer: strings.Repeat("a", 40)}, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s, rep
}

func (e env) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func (e env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// fixtures are the four stage 1 fixtures, one batch each.
func fixtures(t *testing.T) []source.Batch {
	t.Helper()
	w, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	r, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := custom.Read(os.DirFS(testdata.Path("custom")))
	if err != nil {
		t.Fatal(err)
	}
	l, err := local.Read(os.DirFS(testdata.Path("local")))
	if err != nil {
		t.Fatal(err)
	}
	return []source.Batch{w, r, c, l}
}

func batch(src string, recs ...source.Record) source.Batch {
	b := source.Batch{Source: src, Version: "v", Records: recs}
	if src == source.Registry {
		b.Ranges = map[string][]source.Range{} // a registry batch carries its ranges; these have none
	}
	return b
}

// tech is a Wappalyzer technology record with its document as JSON.
func tech(name, doc string) source.Record {
	return source.Record{Kind: "technology", Key: name, Document: json.RawMessage(doc)}
}

// localProduct is a local product record with its document as JSON.
func localProduct(key, doc string) source.Record {
	return source.Record{Kind: local.KindProduct, Key: key, Document: json.RawMessage(doc)}
}

// provider is a registry provider record with its provider keys and services.
func provider(t *testing.T, slug string, keys []string, services ...registry.Service) source.Record {
	t.Helper()
	doc, err := json.Marshal(registry.Provider{
		Document: registry.Document{Slug: slug, DisplayName: slug, ProviderKeys: keys, Services: services},
		Ranges:   map[string]registry.RangeSummary{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return source.Record{Kind: "provider", Key: slug, Document: doc}
}

var active = registry.Lifecycle{Status: "active", FirstSeen: "2026-01-01", LastSeen: "2026-12-01"}

func productOf(s publish.Snapshot, name string) (publish.Product, bool) {
	for _, p := range s.Products {
		if p.Name == name {
			return p, true
		}
	}
	return publish.Product{}, false
}

func TestTheSnapshotHoldsEveryProductWithItsNamesAndAliases(t *testing.T) {
	e := newEnv(t)
	e.load(t, batch(source.Wappalyzer, tech("Sendgrid", `{"cats":[22]}`), tech("Gone", `{"cats":[22]}`)),
		batch(source.Local, localProduct("sendgrid", `{"name":"SendGrid","aliases":["SG"]}`)))
	e.load(t, batch(source.Wappalyzer, tech("Sendgrid", `{"cats":[22]}`))) // Gone retires

	s, _ := e.build(t)
	if s.Format != "pulsarcatalog/v1" {
		t.Fatalf("format %q", s.Format)
	}
	if !slices.IsSortedFunc(s.Products, func(a, b publish.Product) int { return strings.Compare(a.Key, b.Key) }) {
		t.Fatal("products are not sorted by key")
	}
	ap, ok := productOf(s, "SendGrid")
	if !ok {
		t.Fatalf("no SendGrid in %+v", s.Products)
	}
	if !slices.Equal(ap.Names, e.texts(t, `SELECT name FROM product_names WHERE product_key = $1 GROUP BY name ORDER BY name COLLATE "C"`, ap.Key)) ||
		!slices.Equal(ap.Aliases, e.texts(t, `SELECT alias FROM product_aliases WHERE product_key = $1 GROUP BY alias ORDER BY alias COLLATE "C"`, ap.Key)) ||
		!slices.Equal(ap.Names, []string{"SendGrid", "Sendgrid"}) || !slices.Contains(ap.Aliases, "SG") ||
		!slices.Equal(ap.Categories, []int{22}) || ap.Retired {
		t.Fatalf("SendGrid: %+v", ap)
	}
	gone, ok := productOf(s, "Gone")
	if !ok || !gone.Retired || !slices.Equal(gone.Names, []string{"Gone"}) || gone.Aliases == nil || gone.Categories == nil {
		t.Fatalf("the retired product: %+v (in the snapshot: %v)", gone, ok)
	}
	// every list is a list in JSON, never null; only saas, oss and confidence may be null
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if n := nulls(doc, ""); len(n) != 0 {
		t.Fatalf("null at %v", n)
	}
}

// nulls gives the paths of the null values of a decoded JSON document, but for the fields
// that may be null.
func nulls(v any, path string) []string {
	var out []string
	switch x := v.(type) {
	case nil:
		for _, ok := range []string{".saas", ".oss", ".confidence"} {
			if strings.HasSuffix(path, ok) {
				return nil
			}
		}
		return []string{path}
	case map[string]any:
		for k, y := range x {
			out = append(out, nulls(y, path+"."+k)...)
		}
	case []any:
		for _, y := range x {
			out = append(out, nulls(y, path+"[]")...)
		}
	}
	return out
}

func (e env) texts(t *testing.T, q string, args ...any) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTheSnapshotHoldsNoNotEvaluatedRuleAndNoPageRuleInRules(t *testing.T) {
	e := newEnv(t)
	e.load(t, fixtures(t)...)
	s, _ := e.build(t)
	if len(s.Rules) == 0 {
		t.Fatal("no rules")
	}
	for _, r := range s.Rules {
		if !slices.Contains(publish.GoMethods, r.Method) {
			t.Errorf("a rule of method %q: %+v", r.Method, r)
		}
		if r.Source == source.Wappalyzer { // Beta's probe is a not evaluated Wappalyzer rule of a Go method's name
			t.Errorf("a Wappalyzer rule: %+v", r)
		}
	}
	want := e.count(t, `SELECT count(*) FROM detections WHERE evaluated AND method IN ('server_regex', 'powered_by_regex',
		'generator_regex', 'mail_banner', 'dns_record', 'ptr', 'asn', 'certificate', 'envelope_from', 'http', 'probe', 'dns_label')`)
	if len(s.Rules) != want {
		t.Fatalf("%d rules, %d evaluated Go rows", len(s.Rules), want)
	}
	if e.count(t, `SELECT count(*) FROM detections WHERE NOT evaluated AND method = 'probe'`) == 0 {
		t.Fatal("the fixture has no not evaluated probe row")
	}
}

func TestVendorsCarryTheirProviderKeys(t *testing.T) {
	e := newEnv(t)
	e.load(t, batch(source.Registry, provider(t, "acme", []string{"acme.example", "*.acme-cdn.example"},
		registry.Service{Key: "acme.cdn", DisplayName: "Acme CDN", ServiceTypes: []string{"cdn"}, Traits: []string{}})))
	s, _ := e.build(t)
	for _, v := range s.Vendors {
		if v.Key == "acme" {
			if !slices.Equal(v.ProviderKeys, []string{"*.acme-cdn.example", "acme.example"}) || v.Aliases == nil {
				t.Fatalf("vendor %+v", v)
			}
			return
		}
	}
	t.Fatalf("no vendor acme in %+v", s.Vendors)
}

func TestTheContentHashIgnoresVersionAndTime(t *testing.T) {
	e := newEnv(t)
	e.load(t, fixtures(t)...)
	s, _ := e.build(t)
	h := s.ContentHash()
	if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
		t.Fatalf("hash %q", h)
	}
	s.Version, s.CreatedAt, s.ContentSHA256 = 12, "2026-12-07T10:00:00.000Z", h
	if got := s.ContentHash(); got != h {
		t.Fatalf("version and time changed the hash: %s, %s", h, got)
	}
	s.Sources = map[string]string{source.Wappalyzer: strings.Repeat("b", 40)}
	if s.ContentHash() == h {
		t.Fatal("a source's version did not change the hash")
	}
}

func TestTheSameTablesGiveTheSameHash(t *testing.T) {
	a, b := newEnv(t), newEnv(t)
	a.load(t, fixtures(t)...)
	b.load(t, fixtures(t)...)
	sa, _ := a.build(t)
	sb, _ := b.build(t)
	if sa.ContentHash() != sb.ContentHash() {
		ja, _ := json.Marshal(sa)
		jb, _ := json.Marshal(sb)
		t.Fatalf("two databases with the same tables:\n%s\n%s", ja, jb)
	}
	if _, err := a.st.Merge(t.Context(), 0, at.Add(time.Hour)); err != nil { // a merge that changes nothing
		t.Fatal(err)
	}
	if again, _ := a.build(t); again.ContentHash() != sa.ContentHash() {
		t.Fatal("a merge that changed nothing changed the hash")
	}
}

func TestAChangedAliasChangesTheHash(t *testing.T) {
	e := newEnv(t)
	e.load(t, batch(source.Local, localProduct("apache-http-server", `{"name":"Apache HTTP Server","aliases":["httpd"]}`)))
	before, _ := e.build(t)
	e.load(t, batch(source.Local, localProduct("apache-http-server", `{"name":"Apache HTTP Server","aliases":["apache2"]}`)))
	after, _ := e.build(t)
	if before.ContentHash() == after.ContentHash() {
		t.Fatal("a changed alias kept the hash")
	}
}

func TestARuleGoCannotCompileIsLeftOutAndReported(t *testing.T) {
	e := newEnv(t)
	rule := func(pattern string) registry.DNSRule {
		return registry.DNSRule{RecordType: "TXT", MatchField: "value", MatcherType: "regex", Pattern: pattern,
			Confidence: 0.9, Lifecycle: active}
	}
	e.load(t, batch(source.Wappalyzer, tech("Acme", `{"cats":[22]}`)),
		batch(source.Registry, provider(t, "acme", nil, registry.Service{Key: "acme.mail", DisplayName: "Acme Mail",
			ServiceTypes: []string{"email"}, Traits: []string{}, Technology: "Acme",
			Evidence: registry.Evidence{DNSRules: []registry.DNSRule{rule(`(?<=a)b`), rule(`^v=acme`)}}})))
	s, rep := e.build(t)
	var patterns []string
	for _, r := range s.Rules {
		patterns = append(patterns, r.Pattern)
	}
	if !slices.Equal(patterns, []string{`^v=acme`}) {
		t.Fatalf("rules %v", patterns)
	}
	if len(rep.LeftOut) != 1 {
		t.Fatalf("left out %+v", rep.LeftOut)
	}
	l := rep.LeftOut[0]
	if l.Product != "acme" || l.Source != source.Registry || l.Method != "dns_record" || l.Pattern != `(?<=a)b` ||
		!strings.HasPrefix(l.Error, "error parsing regexp: ") {
		t.Fatalf("left out %+v", l)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var names map[string]any
	if err := json.Unmarshal(b, &names); err != nil || names["left_out"] == nil || names["relations_left_out"] == nil {
		t.Fatalf("report JSON %s", b)
	}
}

func TestLocalServiceAndDeliveryReachPublishedSnapshot(t *testing.T) {
	e := newEnv(t)
	e.load(t,
		batch(source.Wappalyzer,
			tech("Amazon ELB", `{"cats":[]}`),
			tech("AWS Certificate Manager", `{"cpe":"cpe:2.3:a:awstats:awstats:*:*:*:*:*:*:*:*","cats":[70],"saas":true}`),
		),
		batch(source.Custom,
			source.Record{Kind: custom.KindVendor, Key: "aws", Document: json.RawMessage(`{"name":"Amazon Web Services"}`)},
			source.Record{Kind: custom.KindTechnologyVendor, Key: "Amazon ELB", Document: json.RawMessage(`{"vendor":"aws"}`)},
			source.Record{Kind: custom.KindTechnologyVendor, Key: "AWS Certificate Manager", Document: json.RawMessage(`{"vendor":"aws"}`)},
		),
		batch(source.Local,
			localProduct("amazon-elb", `{
				"name": "Amazon ELB",
				"delivery": "managed_service",
				"nmap_aliases": ["AWS Elastic Load Balancing"],
				"server_patterns": ["(?i)^awselb(?:/(?P<version>\\d+(?:\\.\\d+)*))?\\b"],
				"services": [{
					"key": "aws.elb",
					"display_name": "AWS Elastic Load Balancing",
					"types": ["load_balancer"],
					"dns_rules": [
						{"record_type": "CNAME", "match_field": "target", "matcher_type": "suffix", "pattern": "elb.amazonaws.com", "confidence": 0.95},
						{"record_type": "CNAME", "match_field": "target", "matcher_type": "regex", "pattern": "\\.elb\\.[a-z0-9-]+\\.amazonaws\\.com$", "confidence": 0.95}
					]
				}]
			}`),
			localProduct("aws-certificate-manager", `{
				"name": "AWS Certificate Manager",
				"delivery": "managed_service",
				"cpe_vendor": "",
				"cpe_product": ""
			}`),
		),
	)

	s, rep := e.build(t)
	if len(rep.LeftOut) != 0 {
		t.Fatalf("unexpected left-out rules: %+v", rep.LeftOut)
	}

	elb, ok := productOf(s, "Amazon ELB")
	if !ok {
		t.Fatal("Amazon ELB missing from snapshot")
	}
	if elb.Vendor != "aws" || elb.Delivery != local.DeliveryManagedService {
		t.Errorf("Amazon ELB = vendor:%q delivery:%q, want aws/managed_service", elb.Vendor, elb.Delivery)
	}
	if elb.NmapAliases == nil || !slices.Equal(*elb.NmapAliases, []string{"AWS Elastic Load Balancing"}) {
		t.Errorf("Amazon ELB nmap_aliases = %v", elb.NmapAliases)
	}

	acm, ok := productOf(s, "AWS Certificate Manager")
	if !ok {
		t.Fatal("AWS Certificate Manager missing from snapshot")
	}
	if acm.Delivery != local.DeliveryManagedService || acm.CPEs == nil || len(*acm.CPEs) != 0 {
		t.Errorf("ACM = delivery:%q cpes:%v, want managed_service and empty CPEs", acm.Delivery, acm.CPEs)
	}

	var sawSvc bool
	for _, sv := range s.Services {
		if sv.Key == "aws.elb" && sv.Product == "amazon-elb" && slices.Equal(sv.Types, []string{"load_balancer"}) {
			sawSvc = true
		}
	}
	if !sawSvc {
		t.Fatalf("aws.elb service missing from snapshot services: %+v", s.Services)
	}

	var sawSuffix, sawRegex, sawServer bool
	for _, r := range s.Rules {
		if r.Product == "amazon-elb" && r.Service == "aws.elb" && r.Method == "dns_record" && r.MatcherType == "suffix" && r.Pattern == "elb.amazonaws.com" {
			sawSuffix = true
		}
		if r.Product == "amazon-elb" && r.Service == "aws.elb" && r.Method == "dns_record" && r.MatcherType == "regex" && r.Pattern == `\.elb\.[a-z0-9-]+\.amazonaws\.com$` {
			sawRegex = true
		}
		if r.Product == "amazon-elb" && r.Method == "server_regex" {
			sawServer = true
		}
	}
	if !sawSuffix || !sawRegex || !sawServer {
		t.Errorf("missing rules in snapshot: suffix=%v regex=%v server=%v (rules=%+v)", sawSuffix, sawRegex, sawServer, s.Rules)
	}
}
