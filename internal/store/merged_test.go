package store

// These tests are in package store (not store_test) to set the unexported test hook
// beforeDetections and to call writeResult with a hand-made merge.Result.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

var at = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *Store {
	t.Helper()
	return storeOn(t, dbtest.New(t))
}

func storeOn(t *testing.T, dsn string) *Store {
	t.Helper()
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return New(d)
}

// rec is one raw record with the source it comes from.
type rec struct {
	src string
	r   source.Record
}

// wap gives one Wappalyzer technology record per name.
func wap(names ...string) []rec {
	var out []rec
	for _, n := range names {
		out = append(out, wapDoc(n, `{}`)...)
	}
	return out
}

// wapDoc gives a Wappalyzer technology record with the document given as JSON.
func wapDoc(name, doc string) []rec {
	return []rec{{source.Wappalyzer, source.Record{Kind: "technology", Key: name, Document: json.RawMessage(doc)}}}
}

// ccTech gives a companycollect technology record with the document given as JSON.
func ccTech(name, doc string) []rec {
	return []rec{{source.CompanyCollect, source.Record{Kind: "technology", Key: name, Document: json.RawMessage(doc)}}}
}

// reg gives a registry provider record with one service; technology "" = the service names no product.
func reg(provider, service, technology, display string) []rec {
	doc, err := json.Marshal(registry.Provider{
		Document: registry.Document{Slug: provider, DisplayName: provider,
			Services: []registry.Service{{Key: service, DisplayName: display, Technology: technology}}},
		Ranges: map[string]registry.RangeSummary{},
	})
	if err != nil {
		panic(err)
	}
	return []rec{{source.Registry, source.Record{Kind: "provider", Key: provider, Document: doc}}}
}

// importAll imports, for every source among the records, one batch with exactly its records.
func importAll(t *testing.T, st *Store, groups ...[]rec) {
	t.Helper()
	by := map[string][]source.Record{}
	for _, g := range groups {
		for _, r := range g {
			by[r.src] = append(by[r.src], r.r)
		}
	}
	for _, src := range slices.Sorted(maps.Keys(by)) {
		if _, err := st.Import(t.Context(), source.Batch{Source: src, Version: "v", Records: by[src], Ranges: rangesOf(src)}, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
}

func count(t *testing.T, st *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := st.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func text(t *testing.T, st *Store, query string, args ...any) string {
	t.Helper()
	var s string
	if err := st.db.QueryRowContext(t.Context(), query, args...).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// retired gives a product's retired_at, zero while it is living.
func retired(t *testing.T, st *Store, key string) time.Time {
	t.Helper()
	var r *time.Time
	if err := st.db.QueryRowContext(t.Context(), `SELECT retired_at FROM products WHERE key = $1`, key).Scan(&r); err != nil {
		t.Fatalf("product %s: %v", key, err)
	}
	if r == nil {
		return time.Time{}
	}
	return *r
}

// names gives a product's names in product_names, sorted.
func names(t *testing.T, st *Store, key string) []string {
	t.Helper()
	rows, err := st.db.QueryContext(t.Context(), `SELECT name FROM product_names WHERE product_key = $1 ORDER BY name`, key)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// joinedTables are every table the merge writes.
var joinedTables = []string{"vendors", "products", "product_names", "product_aliases", "product_source_records",
	"product_services", "categories", "product_categories", "product_relations", "field_values", "detections"}

// snapshot gives every joined table's rows as one sorted JSON text per table.
func snapshot(t *testing.T, st *Store) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tbl := range joinedTables {
		out[tbl] = text(t, st, `SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text), '[]')::text FROM `+tbl+` x`)
	}
	return out
}

func TestMergeKeepsKeysAndRetires(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, wap("Nginx", "Gone"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx", "Arrives"))
	rep, err := st.Merge(ctx, 0, at.Add(time.Hour))
	if err != nil || len(rep.Retired) != 1 || rep.Retired[0].Key != "gone" {
		t.Fatalf("%+v %v", rep, err)
	}
	if retired(t, st, "gone").IsZero() || !retired(t, st, "nginx").IsZero() || names(t, st, "gone")[0] != "Gone" {
		t.Fatal("gone is not retired with its name kept")
	}
	importAll(t, st, wap("Nginx", "Arrives", "Gone"))
	if _, err := st.Merge(ctx, 0, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !retired(t, st, "gone").IsZero() || count(t, st, `SELECT count(*) FROM products`) != 3 {
		t.Fatal("a name that returned did not get its row back")
	}
	if fs := text(t, st, `SELECT first_seen::text FROM products WHERE key = 'gone'`); !strings.HasPrefix(fs, "2026-12-06 10:00:00") {
		t.Fatalf("the returned row's first_seen is %s, want the first merge's", fs)
	}
}

func TestKnownGivesEveryRowWithItsNames(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, wap("Nginx", "Gone"), ccTech("NGINX", `{}`))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	k, err := st.Known(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []merge.KnownProduct{
		{Key: "gone", IdentityKey: "norm:gone", Name: "Gone", Names: []string{"Gone"}, Retired: true},
		{Key: "nginx", IdentityKey: "norm:nginx", Name: "NGINX", Names: []string{"NGINX", "Nginx"}},
	}
	if len(k.Products) != 2 || !equalKnown(k.Products[0], want[0]) || !equalKnown(k.Products[1], want[1]) {
		t.Fatalf("%+v", k.Products)
	}
}

func equalKnown(a, b merge.KnownProduct) bool {
	return a.Key == b.Key && a.IdentityKey == b.IdentityKey && a.Name == b.Name && slices.Equal(a.Names, b.Names) && a.Retired == b.Retired
}

func TestAServiceMovesOffARetiringServiceNamedRow(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, wap("Titan"), reg("titan", "titan.sending", "", "Titan"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if got := text(t, st, `SELECT product_key FROM product_services WHERE key = 'titan.sending'`); got != "titan-sending" {
		t.Fatalf("the service is on %s", got)
	}
	importAll(t, st, reg("titan", "titan.sending", "Titan", "Titan"))
	rep, err := st.Merge(ctx, 0, at.Add(time.Hour))
	if err != nil || len(rep.Retired) != 1 || rep.Retired[0].Key != "titan-sending" {
		t.Fatalf("%+v %v", rep.Retired, err)
	}
	if got := text(t, st, `SELECT product_key FROM product_services WHERE key = 'titan.sending'`); got != "titan" {
		t.Fatalf("the service is on %s", got)
	}
	if retired(t, st, "titan-sending").IsZero() || !retired(t, st, "titan").IsZero() ||
		count(t, st, `SELECT service_count FROM products WHERE key = 'titan'`) != 1 ||
		count(t, st, `SELECT service_count FROM products WHERE key = 'titan-sending'`) != 0 {
		t.Fatal("the service-named row did not retire or the counts are wrong")
	}
}

func TestACollisionThatGoesAndComesBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	identity := func(key string) string {
		return text(t, st, `SELECT identity_key FROM products WHERE key = $1`, key)
	}
	importAll(t, st, wap("Nginx", "FastSpring", "Fastspring"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if identity("fastspring") != "exact:FastSpring" || identity("fastspring-2") != "exact:Fastspring" {
		t.Fatalf("collision: %s %s", identity("fastspring"), identity("fastspring-2"))
	}
	importAll(t, st, wap("Nginx"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if retired(t, st, "fastspring").IsZero() || retired(t, st, "fastspring-2").IsZero() {
		t.Fatal("the two names did not retire")
	}
	importAll(t, st, wap("Nginx", "Fastspring"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if identity("fastspring-2") != "norm:fastspring" || !retired(t, st, "fastspring-2").IsZero() || retired(t, st, "fastspring").IsZero() {
		t.Fatalf("one name back: %s", identity("fastspring-2"))
	}
	importAll(t, st, wap("Nginx", "FastSpring", "Fastspring"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if identity("fastspring") != "exact:FastSpring" || identity("fastspring-2") != "exact:Fastspring" ||
		!retired(t, st, "fastspring").IsZero() || !retired(t, st, "fastspring-2").IsZero() {
		t.Fatalf("both back: %s %s", identity("fastspring"), identity("fastspring-2"))
	}
}

func TestMergeWritesTheDenormalisedColumns(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st,
		wapDoc("Nginx", `{"description":"Web server","headers":{"Server":"nginx","X-Nginx":"yes"},"html":"<nginx","dns":{"TXT":"nginx"}}`),
		ccTech("Nginx", `{"description":"A web server","website":"https://nginx.org"}`))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if got := text(t, st, `SELECT methods::text FROM products WHERE key = 'nginx'`); got != `{"html": 1, "headers": 2}` {
		t.Fatalf("methods %s", got)
	}
	if n := count(t, st, `SELECT detection_count FROM products WHERE key = 'nginx'`); n != 3 {
		t.Fatalf("detection_count %d", n)
	}
	if n := count(t, st, `SELECT count(*) FROM detections WHERE product_key = 'nginx' AND NOT evaluated`); n != 1 {
		t.Fatalf("not evaluated rows %d", n)
	}
	if n := count(t, st, `SELECT disagreement_count FROM products WHERE key = 'nginx'`); n != 1 { // description only
		t.Fatalf("disagreement_count %d", n)
	}
	if got := text(t, st, `SELECT sources::text FROM products WHERE key = 'nginx'`); got != "{companycollect,wappalyzer}" {
		t.Fatalf("sources %s", got)
	}
	if got := text(t, st, `SELECT description FROM products WHERE key = 'nginx'`); got != "A web server" {
		t.Fatalf("description %s", got)
	}

	importAll(t, st, wap("Other"), ccTech("Other", `{}`))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	if retired(t, st, "nginx").IsZero() {
		t.Fatal("nginx did not retire")
	}
	if got := text(t, st, `SELECT methods::text || detection_count || service_count || disagreement_count FROM products WHERE key = 'nginx'`); got != "{}000" {
		t.Fatalf("a retired product keeps counts: %s", got)
	}
}

func TestADetectionKeepsItsRow(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fingerprints := func() []string {
		rows, err := st.db.QueryContext(ctx, `SELECT fingerprint || ' ' || method FROM detections ORDER BY method`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			rows.Scan(&s)
			out = append(out, s)
		}
		return out
	}
	importAll(t, st, wapDoc("Nginx", `{"headers":{"Server":"nginx"},"html":"<nginx"}`))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	first := fingerprints()
	importAll(t, st, wapDoc("Nginx", `{"headers":{"Server":"nginx"}}`))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	second := fingerprints()
	if len(first) != 2 || len(second) != 1 || second[0] != first[0] || !strings.HasSuffix(second[0], " headers") {
		t.Fatalf("first %v, second %v", first, second)
	}
}

func TestMergeRowsInImports(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	res, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{wap("Nginx")[0].r}}, nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, res.ID, at); err != nil {
		t.Fatal(err)
	}
	row, _ := st.ImportByID(ctx, res.ID)
	var counts map[string]int
	json.Unmarshal(row.Counts, &counts)
	if row.Status != "merged" || counts["added"] != 1 || counts["products"] != 1 || !strings.Contains(string(row.Report), `"retired": []`) {
		t.Fatalf("%+v counts=%s report=%s", row, row.Counts, row.Report)
	}
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := st.Imports(ctx, 1)
	if r := rows[0]; r.Source != "merge" || r.Version != "" || r.ImportedBy != "cli" || r.Status != "merged" || !r.FinishedAt.Equal(at) {
		t.Fatalf("%+v", r)
	}
	if _, err := st.Merge(ctx, 999999, at); err == nil || !strings.Contains(err.Error(), "import 999999") {
		t.Fatalf("an unknown import: %v", err)
	}
}

func TestAFailedMergeChangesNothing(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, wapDoc("Nginx", `{"headers":{"Server":"nginx"}}`), wap("Gone"))
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, st)
	res, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{wap("Nginx")[0].r, wap("New")[0].r}}, nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	st.beforeDetections = func() error { return errors.New("the test fails the write") }
	if _, err := st.Merge(ctx, res.ID, at.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "the test fails the write") {
		t.Fatalf("err = %v", err)
	}
	if after := snapshot(t, st); !maps.Equal(before, after) {
		t.Fatalf("the failed merge changed the tables:\nbefore %v\nafter  %v", before, after)
	}
	row, _ := st.ImportByID(ctx, res.ID)
	var counts map[string]int
	json.Unmarshal(row.Counts, &counts)
	if row.Status != "merge_failed" || !strings.Contains(row.Error, "the test fails the write") ||
		counts["added"] != 1 || counts["changed"] != 1 || counts["removed"] != 1 || counts["unchanged"] != 0 || counts["icons"] != 0 || len(counts) != 6 {
		t.Fatalf("%+v counts=%s", row, row.Counts)
	}
	if _, err := st.Merge(ctx, 0, at); err == nil {
		t.Fatal("no error")
	}
	rows, _, _ := st.Imports(ctx, 1)
	if r := rows[0]; r.Source != "merge" || r.Status != "merge_failed" || !strings.Contains(r.Error, "the test fails the write") {
		t.Fatalf("%+v", r)
	}
	st.beforeDetections = nil
	if _, err := st.Merge(ctx, res.ID, at); err != nil {
		t.Fatal(err)
	}
	if row, _ := st.ImportByID(ctx, res.ID); row.Status != "merged" || row.Error != "" {
		t.Fatalf("%+v", row)
	}
}

func TestAMergeSkipsARecordItCannotReadAndReportsIt(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, ccTech("Nginx", `{"cats":"web"}`), wapDoc("Priced", `{"pricing":"low"}`), wap("Apache"))
	rep, err := st.Merge(ctx, 0, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.RecordsNotRead) != 2 || rep.RecordsNotRead[0].Key != "Nginx" || rep.RecordsNotRead[1].Key != "Priced" {
		t.Fatalf("%+v", rep.RecordsNotRead)
	}
	rows, _, _ := st.Imports(ctx, 1)
	var stored struct {
		RecordsNotRead []merge.RecordNote `json:"records_not_read"`
	}
	if r := rows[0]; r.Source != "merge" || r.Status != "merged" || json.Unmarshal(r.Report, &stored) != nil ||
		!slices.Equal(stored.RecordsNotRead, rep.RecordsNotRead) {
		t.Fatalf("%+v %s", r, r.Report)
	}
	if n := count(t, st, `SELECT count(*) FROM products WHERE retired_at IS NULL`); n != 1 {
		t.Fatalf("%d products", n)
	}
}

func TestRelationTargetsAreStoredAndRead(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	importAll(t, st, wapDoc("WordPress", `{"implies":["PHP","Ghost"],"requiresCategory":6}`), wap("PHP"),
		[]rec{{source.Wappalyzer, source.Record{Kind: "category", Key: "6", Document: json.RawMessage(`{"name":"Blogs","groups":[],"priority":1}`)}}})
	rep, err := st.Merge(ctx, 0, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.RelationsWithoutTarget) != 1 || rep.RelationsWithoutTarget[0].Target != "Ghost" {
		t.Fatalf("%+v", rep.RelationsWithoutTarget)
	}
	d, err := st.Entry(ctx, "wordpress")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range d.Relations {
		k := "<nil>"
		if r.TargetKey != nil {
			k = *r.TargetKey
		}
		got = append(got, r.Kind+"|"+r.Target+"|"+k+"|"+r.TargetName)
	}
	if want := []string{"implies|Ghost|<nil>|Ghost", "implies|PHP|php|PHP", "requiresCategory|6|<nil>|Blogs"}; !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
	if _, err := st.Merge(ctx, 0, at); err != nil { // a second merge replaces the rows with the same
		t.Fatal(err)
	}
	if n := count(t, st, `SELECT count(*) FROM product_relations WHERE target_key = 'php' AND target_name = 'PHP'`); n != 1 {
		t.Fatalf("%d rows", n)
	}
}

// writeOnce writes a hand-made result as one merge would, in its own transaction.
func writeOnce(t *testing.T, st *Store, res merge.Result) error {
	t.Helper()
	tx, err := st.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := st.writeResult(t.Context(), st.q.WithTx(tx), res, at); err != nil {
		return err
	}
	return tx.Commit()
}

func product(key, identity string) merge.Product {
	return merge.Product{Key: key, IdentityKey: identity, Name: key, NameFrom: "product",
		Names: []merge.DeclaredName{{Name: key, Source: source.Wappalyzer}}, Sources: []string{source.Wappalyzer}}
}

// The swap is built with a hand-made merge.Result written by writeResult (the merge's
// own rules give no natural swap): two living rows trade their identity keys.
func TestTwoLivingRowsSwapTheirIdentityKeys(t *testing.T) {
	st := newStore(t)
	if err := writeOnce(t, st, merge.Result{Products: []merge.Product{product("a", "norm:x"), product("b", "exact:Y")}}); err != nil {
		t.Fatal(err)
	}
	if err := writeOnce(t, st, merge.Result{Products: []merge.Product{product("a", "exact:Y"), product("b", "norm:x")}}); err != nil {
		t.Fatal(err)
	}
	if got := text(t, st, `SELECT string_agg(key || '=' || identity_key, ' ' ORDER BY key) FROM products`); got != "a=exact:Y b=norm:x" {
		t.Fatalf("%s", got)
	}
}

func TestAProductWithAnUnknownVendorFailsTheWrite(t *testing.T) {
	st := newStore(t)
	p := product("a", "norm:a")
	p.VendorKey = "nobody"
	err := writeOnce(t, st, merge.Result{Products: []merge.Product{p}})
	if err == nil || !strings.Contains(err.Error(), `product "a"`) || !strings.Contains(err.Error(), `"nobody"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestADetectionOfNoProductFailsTheWrite(t *testing.T) {
	st := newStore(t)
	d := merge.Detection{ProductKey: "ghost", Source: source.Wappalyzer, Method: "html", Pattern: "<x", RecordKind: "technology", RecordKey: "Ghost"}
	err := writeOnce(t, st, merge.Result{Products: []merge.Product{product("a", "norm:a")}, Detections: []merge.Detection{d}})
	if err == nil || !strings.Contains(err.Error(), `product "ghost"`) || !strings.Contains(err.Error(), d.Fingerprint()) {
		t.Fatalf("err = %v", err)
	}
	if n := count(t, st, `SELECT count(*) FROM products`); n != 0 {
		t.Fatalf("%d products written", n)
	}
}

// Review Focus 3: an import and a merge started together on two Stores both end without
// error, and the joined tables equal those of running them one after the other in one of
// the two orders (the merge saw all or none of the import).
func TestAnImportAndAMergeAtOnce(t *testing.T) {
	setUp := func(t *testing.T) (*Store, *Store) {
		dsn := dbtest.New(t)
		a, b := storeOn(t, dsn), storeOn(t, dsn)
		importAll(t, a, wap("Nginx", "Gone"))
		if _, err := a.Merge(t.Context(), 0, at); err != nil {
			t.Fatal(err)
		}
		return a, b
	}
	batch := source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{wap("Nginx")[0].r, wap("Arrives")[0].r}}
	doImport := func(st *Store) error { _, err := st.Import(context.Background(), batch, nil, "cli", at); return err }
	doMerge := func(st *Store) error { _, err := st.Merge(context.Background(), 0, at); return err }

	importFirst, mergeFirst := func() map[string]string {
		a, _ := setUp(t)
		if err := doImport(a); err != nil {
			t.Fatal(err)
		}
		if err := doMerge(a); err != nil {
			t.Fatal(err)
		}
		return snapshot(t, a)
	}(), func() map[string]string {
		a, _ := setUp(t)
		if err := doMerge(a); err != nil {
			t.Fatal(err)
		}
		if err := doImport(a); err != nil {
			t.Fatal(err)
		}
		return snapshot(t, a)
	}()
	if maps.Equal(importFirst, mergeFirst) {
		t.Fatal("the two orders give the same tables; the test proves nothing")
	}

	for i := range 3 {
		a, b := setUp(t)
		var wg sync.WaitGroup
		var errImport, errMerge error
		start := make(chan struct{})
		wg.Go(func() { <-start; errImport = doImport(a) })
		wg.Go(func() { <-start; errMerge = doMerge(b) })
		close(start)
		wg.Wait()
		if errImport != nil || errMerge != nil {
			t.Fatalf("run %d: import %v, merge %v", i, errImport, errMerge)
		}
		got := snapshot(t, a)
		if !maps.Equal(got, importFirst) && !maps.Equal(got, mergeFirst) {
			t.Fatalf("run %d: the tables match neither order:\n%v", i, got)
		}
	}
}

// The four fixtures merged twice: the second merge keeps every key and changes no row.
func TestTheFixturesMergeTwiceTheSame(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	w, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	r, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := companycollect.Read(os.DirFS(testdata.Path("companycollect")))
	if err != nil {
		t.Fatal(err)
	}
	p, err := local.Read(os.DirFS(testdata.Path("local")))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []source.Batch{w, r, c, p} {
		if _, err := st.Import(ctx, b, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	first, err := st.Merge(ctx, 0, at)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first merge: %v, counts %v", time.Since(start), first.Counts)
	before := snapshot(t, st)
	second, err := st.Merge(ctx, 0, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(second.New) != 0 || len(second.Retired) != 0 || len(second.Returned) != 0 || !maps.Equal(first.Counts, second.Counts) {
		t.Fatalf("second merge: %+v", second)
	}
	if after := snapshot(t, st); !maps.Equal(before, after) {
		t.Fatal("the second merge changed rows")
	}
	if first.Counts["products"] == 0 || first.Counts["detections"] == 0 ||
		count(t, st, `SELECT count(*) FROM products`) != first.Counts["products"] ||
		count(t, st, `SELECT count(*) FROM detections`) != first.Counts["detections"]+first.Counts["not_evaluated"] ||
		count(t, st, `SELECT count(*) FROM product_services`) != first.Counts["services"] {
		t.Fatalf("counts %v", first.Counts)
	}
}

// Migration 0005 renames the source pulsarprotect to local and folds the html_pattern
// records into the product records: a database in the old state, merged after the
// migration, has every product key it had.
func TestTheLocalSourceKeepsEveryKey(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "db", "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	l, err := local.Read(os.DirFS(testdata.Path("local")))
	if err != nil {
		t.Fatal(err)
	}
	w, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []source.Batch{w, l} {
		if _, err := st.Import(ctx, b, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	keys := func() string {
		return text(t, st, `SELECT coalesce(string_agg(key, ',' ORDER BY key), '') FROM products`)
	}
	want := keys()
	if !strings.Contains(want, "apache-tomcat") || count(t, st, `SELECT count(*) FROM detections WHERE method = 'html' AND source = 'local'`) == 0 {
		t.Fatalf("fixture state: %s", want)
	}

	// back to stage 1's state: the old source name, the Tomcat patterns in an html_pattern record
	exec(read("0005_local_source.down.sql"))
	exec(`UPDATE source_records SET document = document - 'html_patterns' WHERE source = 'pulsarprotect' AND key = 'apache-tomcat'`)
	exec(`INSERT INTO source_records (source, kind, key, document, content_hash, import_id)
	      SELECT 'pulsarprotect', 'html_pattern', 'Apache Tomcat', jsonb_build_object('patterns', jsonb_build_array('<title>Tomcat\;version:\1')), 'x', import_id
	      FROM source_records WHERE source = 'pulsarprotect' AND key = 'apache-tomcat'`)
	exec(`DELETE FROM source_records WHERE source = 'pulsarprotect' AND key = 'apache-tomcat'`)
	if count(t, st, `SELECT count(*) FROM imports WHERE source = 'local'`) != 0 || count(t, st, `SELECT count(*) FROM products WHERE 'pulsarprotect' = ANY (sources)`) == 0 {
		t.Fatal("the down migration left the new name")
	}

	exec(read("0005_local_source.up.sql"))
	fingerprints := func() string {
		return text(t, st, `SELECT coalesce(string_agg(fingerprint, ',' ORDER BY fingerprint), '') FROM detections WHERE source = 'local' AND product_key <> 'apache-tomcat'`)
	}
	migrated := fingerprints()
	if migrated == "" {
		t.Fatal("fixture state: no local rules")
	}
	for _, q := range []string{
		`SELECT count(*) FROM imports WHERE source = 'pulsarprotect'`,
		`SELECT count(*) FROM source_records WHERE source = 'pulsarprotect' OR kind = 'html_pattern'`,
		`SELECT count(*) FROM product_names WHERE source = 'pulsarprotect'`,
		`SELECT count(*) FROM product_aliases WHERE source = 'pulsarprotect'`,
		`SELECT count(*) FROM product_source_records WHERE source = 'pulsarprotect' OR record_kind = 'html_pattern'`,
		`SELECT count(*) FROM field_values WHERE source = 'pulsarprotect'`,
		`SELECT count(*) FROM detections WHERE source = 'pulsarprotect' OR record_kind = 'html_pattern'`,
		`SELECT count(*) FROM products WHERE 'pulsarprotect' = ANY (sources)`,
		`SELECT count(*) FROM vendors WHERE 'pulsarprotect' = ANY (sources)`,
	} {
		if n := count(t, st, q); n != 0 {
			t.Errorf("%d rows left: %s", n, q)
		}
	}
	if count(t, st, `SELECT count(*) FROM source_records WHERE source = 'local' AND kind = 'product' AND key = 'apache-tomcat' AND document ? 'html_patterns'`) != 1 {
		t.Fatal("the Tomcat patterns were not folded into its product record")
	}

	if _, err := st.Merge(ctx, 0, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := keys(); got != want {
		t.Fatalf("keys changed:\n%s\n%s", want, got)
	}
	// the migration's fingerprints are the code's (the Tomcat rule is rewritten by this test's own edit, so it is left out): the merge (Go) leaves them as they are
	if got := fingerprints(); got != migrated {
		t.Fatalf("the migration and the merge compute different fingerprints:\n%s\n%s", migrated, got)
	}
	if count(t, st, `SELECT count(*) FROM detections d JOIN products p ON p.key = d.product_key WHERE p.name = 'Apache Tomcat' AND d.method = 'html' AND d.source = 'local'`) != 1 {
		t.Fatal("Apache Tomcat lost its html rule")
	}
}

// rangesOf is the address ranges of a batch of src: a registry batch carries them (here none).
func rangesOf(src string) map[string][]source.Range {
	if src == source.Registry {
		return map[string][]source.Range{}
	}
	return nil
}
