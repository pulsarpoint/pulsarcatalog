package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

func newStoreDB(t *testing.T) (*store.Store, *sql.DB) {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d), d
}

// storedRanges reads a provider's stored ranges back in the document's order, as a document
// writes them.
func storedRanges(t *testing.T, d *sql.DB, provider string) []source.Range {
	t.Helper()
	rows, err := d.QueryContext(t.Context(), `SELECT service_key, cidr::text, region, feed_tag, confidence, note, source, collector,
		source_url, source_version, status, COALESCE(first_seen::text, ''), COALESCE(last_seen::text, ''),
		COALESCE(missing_since::text, ''), COALESCE(removed_at::text, ''), removal_action, COALESCE(restored_at::text, '')
		FROM provider_ranges WHERE provider = $1 ORDER BY ord`, provider)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []source.Range{}
	for rows.Next() {
		var r source.Range
		if err := rows.Scan(&r.Service, &r.CIDR, &r.Region, &r.FeedTag, &r.Confidence, &r.Note, &r.Source, &r.Collector, &r.SourceURL,
			&r.SourceVersion, &r.Status, &r.FirstSeen, &r.LastSeen, &r.MissingSince, &r.RemovedAt, &r.RemovalAction, &r.RestoredAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func countOf(t *testing.T, d *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// registryFixture is the real snapshot (185 providers) with the small fixture (acme, whose
// service has four ranges, and beta).
func registryFixture(t *testing.T) source.Batch {
	t.Helper()
	snap, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	small, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := source.Batch{Source: source.Registry, Version: snap.Version, Records: append(snap.Records, small.Records...), Ranges: snap.Ranges}
	for k, v := range small.Ranges {
		b.Ranges[k] = v
	}
	slices.SortFunc(b.Records, func(x, y source.Record) int { return strings.Compare(x.Key, y.Key) })
	return b
}

// genProvider is a registry provider record with one service per entry of perService, and
// that many ranges each: IPv4 /24 blocks counted up from base, every seventh an IPv6 /48, every
// fifth removed and every eleventh missing.
func genProvider(t *testing.T, slug string, base int, lastSeen string, perService ...int) (source.Record, []source.Range) {
	t.Helper()
	var services []registry.Service
	var ranges []source.Range
	n := base
	for i, count := range perService {
		key := fmt.Sprintf("%s.s%d", slug, i)
		services = append(services, registry.Service{Key: key, DisplayName: key, ServiceTypes: []string{"iaas"}, Traits: []string{}})
		for j := 0; j < count; j++ {
			r := source.Range{Service: key, Confidence: 1, Source: "official_feed", Collector: slug, Status: "active",
				Region: fmt.Sprintf("region-%d", j%13), FeedTag: fmt.Sprintf("Tag%d", j%5), FirstSeen: "2026-01-01", LastSeen: lastSeen}
			if n%7 == 0 {
				a := [16]byte{0x20, 0x01, 0x10, byte(n >> 16), byte(n >> 8), byte(n)}
				r.CIDR = netip.PrefixFrom(netip.AddrFrom16(a), 48).String()
			} else {
				r.CIDR = fmt.Sprintf("%d.%d.%d.0/24", 20+n/65536, (n/256)%256, n%256)
			}
			switch {
			case n%5 == 0:
				r.Status, r.RemovedAt, r.RemovalAction = "removed", "2026-06-01", "grace_expired"
			case n%11 == 0:
				r.Status, r.MissingSince = "missing", "2026-11-30"
			}
			ranges = append(ranges, r)
			n++
		}
	}
	active := map[string]registry.RangeSummary{}
	for _, r := range ranges {
		s := active[r.Service]
		if r.Status != registry.Removed {
			s.Active++
		}
		s.Feeds = []string{slug}
		active[r.Service] = s
	}
	doc, err := json.Marshal(registry.Provider{Document: registry.Document{Version: registry.ContractVersion, Slug: slug, DisplayName: strings.ToUpper(slug),
		Category: "cloud", Aliases: []string{}, ProviderKeys: []string{}, Services: services}, Ranges: active})
	if err != nil {
		t.Fatal(err)
	}
	return source.Record{Kind: "provider", Key: slug, Document: doc}, ranges
}

func regBatch(version string, provs map[string][]source.Range, recs ...source.Record) source.Batch {
	return source.Batch{Source: source.Registry, Version: version, Records: recs, Ranges: provs}
}

func importCounts(t *testing.T, st *store.Store, id int64) map[string]int {
	t.Helper()
	row, err := st.ImportByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]int
	if err := json.Unmarshal(row.Counts, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// The import keeps exactly the document's ranges, every field, per service; every provider
// has its set, the ones without ranges an empty one.
func TestImportKeepsTheDocumentsRanges(t *testing.T) {
	st, d := newStoreDB(t)
	b := registryFixture(t)
	res, err := st.Import(t.Context(), b, nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	if got := storedRanges(t, d, "acme"); !reflect.DeepEqual(got, b.Ranges["acme"]) {
		t.Fatalf("acme's stored ranges\n%+v\nwant\n%+v", got, b.Ranges["acme"])
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges`); n != 4 {
		t.Errorf("%d ranges stored, want 4", n)
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_range_sets`); n != len(b.Records) {
		t.Errorf("%d sets for %d providers", n, len(b.Records))
	}
	c := importCounts(t, st, res.ID)
	if c["ranges"] != 4 || c["ranges_providers"] != len(b.Records) || c["ranges_skipped"] != 0 {
		t.Errorf("counts %v", c)
	}
}

// A provider whose record and ranges did not change keeps its rows (the same row versions); one
// whose ranges changed (even only last_seen, which the record does not show) or whose record
// changed is written again; one that left loses its ranges with its record.
func TestAnUnchangedProviderKeepsItsRowsAndTheOthersAreReplaced(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	same, sameR := genProvider(t, "same", 0, "2026-12-01", 30, 20)
	seen, seenR := genProvider(t, "seen", 1000, "2026-12-01", 40)
	grown, grownR := genProvider(t, "grown", 2000, "2026-12-01", 10)
	gone, goneR := genProvider(t, "gone", 3000, "2026-12-01", 25)
	if _, err := st.Import(ctx, regBatch("v1", map[string][]source.Range{"same": sameR, "seen": seenR, "grown": grownR, "gone": goneR},
		same, seen, grown, gone), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	versions := func(p string) string {
		var v string
		if err := d.QueryRowContext(ctx, `SELECT string_agg(xmin::text, ',' ORDER BY ord) FROM provider_ranges WHERE provider = $1`, p).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := versions("same")

	_, seenR2 := genProvider(t, "seen", 1000, "2026-12-02", 40)
	grown2, grownR2 := genProvider(t, "grown", 2000, "2026-12-01", 10, 5)
	res, err := st.Import(ctx, regBatch("v2", map[string][]source.Range{"same": sameR, "seen": seenR2, "grown": grownR2},
		same, seen, grown2), nil, "cli", at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if res.Unchanged != 2 || res.Changed != 1 || res.Removed != 1 {
		t.Fatalf("records %+v", res)
	}
	if after := versions("same"); after != before {
		t.Error("the unchanged provider's rows were written again")
	}
	if got := storedRanges(t, d, "seen"); !reflect.DeepEqual(got, seenR2) {
		t.Error("the provider whose last_seen moved keeps the old ranges")
	}
	if got := storedRanges(t, d, "grown"); !reflect.DeepEqual(got, grownR2) || len(got) != 15 {
		t.Errorf("the changed provider has %d ranges, want 15", len(got))
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges WHERE provider = 'gone'`) +
		countOf(t, d, `SELECT count(*) FROM provider_range_sets WHERE provider = 'gone'`); n != 0 {
		t.Errorf("the provider that left keeps %d rows", n)
	}
	if c := importCounts(t, st, res.ID); c["ranges_providers"] != 2 || c["ranges"] != 55 {
		t.Errorf("counts %v, want 2 providers and 55 ranges written", c)
	}
	_ = goneR
}

// An import that fails part way leaves every range (and every record) as it was.
func TestAFailedImportLeavesTheRangesAsTheyWere(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	a, aR := genProvider(t, "a", 0, "2026-12-01", 10)
	z, zR := genProvider(t, "z", 100, "2026-12-01", 10)
	if _, err := st.Import(ctx, regBatch("v1", map[string][]source.Range{"a": aR, "z": zR}, a, z), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	// the second provider's ranges fail in the database, after the first one's are written
	for _, q := range []string{
		`CREATE FUNCTION refuse_z() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`,
		`CREATE TRIGGER refuse_z BEFORE INSERT ON provider_ranges FOR EACH ROW WHEN (NEW.provider = 'z') EXECUTE FUNCTION refuse_z()`,
	} {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	a2, aR2 := genProvider(t, "a", 500, "2026-12-02", 12)
	_, zR2 := genProvider(t, "z", 600, "2026-12-02", 10)
	if _, err := st.Import(ctx, regBatch("v2", map[string][]source.Range{"a": aR2, "z": zR2}, a2, z), nil, "cli", at.Add(time.Hour)); err == nil {
		t.Fatal("the import did not fail")
	}
	if got := storedRanges(t, d, "a"); !reflect.DeepEqual(got, aR) {
		t.Error("the failed import changed a's ranges")
	}
	if got := storedRanges(t, d, "z"); !reflect.DeepEqual(got, zR) {
		t.Error("the failed import changed z's ranges")
	}
	recs, err := st.Records(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(recs[source.Registry][0].Document) == string(a2.Document) {
		t.Error("the failed import changed a's record")
	}
}

// Only an entry whose CIDR does not parse is skipped. A CIDR with host bits set is kept as its
// block, and a date that does not parse is stored empty: losing a range is worse than losing a
// date. Each is counted on the import and the provider's set and named in a warning; the import
// itself succeeds.
func TestOnlyARangeWithoutACIDRIsSkipped(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	rec, good := genProvider(t, "acme", 0, "2026-12-01", 3)
	bad := []source.Range{
		{Service: "acme.s0", CIDR: "not-a-cidr", Status: "active"},
		{Service: "acme.s0", CIDR: "10.0.0.0/33", Status: "active"},
		{Service: "acme.s0", CIDR: "", Status: "active"},
		{Service: "acme.s0", CIDR: "10.0.0.1/24", Status: "active", FirstSeen: "2026-01-01"},                 // host bits set
		{Service: "acme.s0", CIDR: "10.9.0.0/16", Status: "active", FirstSeen: "2026-13-01"},                 // a date that is no day
		{Service: "acme.s0", CIDR: "10.8.0.0/16", Status: "removed", RemovedAt: "1 Dec 2026", LastSeen: "x"}, // two
	}
	all := append(append([]source.Range{}, good[:1]...), bad...)
	all = append(all, good[1:]...)
	res, err := st.Import(ctx, regBatch("v1", map[string][]source.Range{"acme": all}, rec), []string{"from the reader"}, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]source.Range{}, good[:1]...),
		source.Range{Service: "acme.s0", CIDR: "10.0.0.0/24", Status: "active", FirstSeen: "2026-01-01"},
		source.Range{Service: "acme.s0", CIDR: "10.9.0.0/16", Status: "active"},
		source.Range{Service: "acme.s0", CIDR: "10.8.0.0/16", Status: "removed"})
	want = append(want, good[1:]...)
	if got := storedRanges(t, d, "acme"); !reflect.DeepEqual(got, want) {
		t.Errorf("stored\n%+v\nwant\n%+v", got, want)
	}
	if c := importCounts(t, st, res.ID); c["ranges_skipped"] != 3 || c["ranges"] != 6 || c["ranges_dates_unreadable"] != 3 || c["ranges_masked"] != 1 {
		t.Errorf("counts %v", c)
	}
	var skipped, dates, masked int
	if err := d.QueryRowContext(ctx, `SELECT skipped, dates_unreadable, masked FROM provider_range_sets WHERE provider = 'acme'`).Scan(&skipped, &dates, &masked); err != nil {
		t.Fatal(err)
	}
	if skipped != 3 || dates != 3 || masked != 1 {
		t.Errorf("the set says %d skipped, %d dates, %d masked", skipped, dates, masked)
	}
	row, err := st.ImportByID(ctx, res.ID)
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(row.Warnings, "\n")
	if len(row.Warnings) != 4 || row.Warnings[0] != "from the reader" || !strings.Contains(w, `provider "acme": 3 address ranges skipped`) ||
		!strings.Contains(w, "not-a-cidr") || !strings.Contains(w, `provider "acme": 3 dates unreadable`) || !strings.Contains(w, "2026-13-01") ||
		!strings.Contains(w, `provider "acme": 1 CIDR with host bits set`) || !strings.Contains(w, "10.0.0.1/24") {
		t.Errorf("warnings %q", row.Warnings)
	}
}

// bucketBatch reads provider documents of testdata/registry/providers through a bucket, as the
// registry poll does.
func bucketBatch(t *testing.T, files ...string) source.Batch {
	t.Helper()
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	var slugs []string
	for _, f := range files {
		raw, err := os.ReadFile(testdata.Path("registry", "providers", f))
		if err != nil {
			t.Fatal(err)
		}
		slug := strings.TrimSuffix(f, ".json")
		slugs = append(slugs, `"`+slug+`"`)
		if err := bk.WriteAll(t.Context(), "providers/"+slug+"/latest.json", raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	index := `{"runs":[{"run_id":"r1","published_at":"2026-12-08T03:00:00Z"}],"providers":[` + strings.Join(slugs, ",") + `]}`
	if err := bk.WriteAll(t.Context(), "changes/index.json", []byte(index), nil); err != nil {
		t.Fatal(err)
	}
	b, err := registry.ReadBucket(t.Context(), bk)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// docRanges reads a document's ranges straight from its JSON, apart from the registry's types:
// every field the document has, in the document's order.
func docRanges(t *testing.T, file string) []source.Range {
	t.Helper()
	raw, err := os.ReadFile(testdata.Path("registry", "providers", file))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services []struct {
			Key      string `json:"service_key"`
			Evidence struct {
				IPRanges []map[string]any `json:"ip_ranges"`
			} `json:"evidence"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{"cidr": true, "region": true, "feed_tag": true, "confidence": true, "note": true, "source": true,
		"collector": true, "source_url": true, "source_version": true, "status": true, "first_seen": true, "last_seen": true,
		"missing_since": true, "removed_at": true, "removal_action": true, "restored_at": true}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	out := []source.Range{}
	for _, s := range doc.Services {
		for _, m := range s.Evidence.IPRanges {
			for k := range m {
				if !known[k] {
					t.Fatalf("%s: a range has the field %q, which the import does not keep", file, k)
				}
			}
			c, _ := m["confidence"].(float64)
			out = append(out, source.Range{Service: s.Key, CIDR: str(m, "cidr"), Region: str(m, "region"), FeedTag: str(m, "feed_tag"),
				Confidence: c, Note: str(m, "note"), Source: str(m, "source"), Collector: str(m, "collector"), SourceURL: str(m, "source_url"),
				SourceVersion: str(m, "source_version"), Status: str(m, "status"), FirstSeen: str(m, "first_seen"), LastSeen: str(m, "last_seen"),
				MissingSince: str(m, "missing_since"), RemovedAt: str(m, "removed_at"), RemovalAction: str(m, "removal_action"),
				RestoredAt: str(m, "restored_at")})
		}
	}
	return out
}

// A real document (Cloudflare's, 22 active ranges, IPv4 and IPv6) is kept whole: every range
// with every field, none skipped, no date lost.
func TestTheRealCloudflareDocumentKeepsEveryRange(t *testing.T) {
	st, d := newStoreDB(t)
	res, err := st.Import(t.Context(), bucketBatch(t, "cloudflare.json"), nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	want := docRanges(t, "cloudflare.json")
	if len(want) != 22 {
		t.Fatalf("the document has %d ranges", len(want))
	}
	if got := storedRanges(t, d, "cloudflare"); !reflect.DeepEqual(got, want) {
		t.Fatalf("stored\n%+v\nwant\n%+v", got, want)
	}
	if c := importCounts(t, st, res.ID); c["ranges"] != 22 || c["ranges_skipped"] != 0 || c["ranges_dates_unreadable"] != 0 || c["ranges_masked"] != 0 {
		t.Errorf("counts %v", c)
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges WHERE family(cidr) = 6`); n == 0 {
		t.Error("no IPv6 range")
	}
}

// Every life a range has in provider-recon (active, missing, removed by grace or by the
// definition, restored, and a BGP range) is kept as the document writes it.
func TestEveryLifeOfARangeIsKept(t *testing.T) {
	st, d := newStoreDB(t)
	res, err := st.Import(t.Context(), bucketBatch(t, "cloudflare.json", "examplecloud.json"), nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := storedRanges(t, d, "examplecloud"), docRanges(t, "examplecloud.json"); !reflect.DeepEqual(got, want) {
		t.Fatalf("stored\n%+v\nwant\n%+v", got, want)
	}
	if c := importCounts(t, st, res.ID); c["ranges"] != 28 || c["ranges_skipped"] != 0 || c["ranges_dates_unreadable"] != 0 {
		t.Errorf("counts %v", c)
	}
	for q, want := range map[string]int{
		`status = 'missing' AND missing_since = '2026-12-06'`:                                                   1,
		`status = 'removed' AND removal_action = 'grace_expired' AND missing_since IS NOT NULL`:                 1,
		`status = 'removed' AND removal_action = 'definition_removed' AND service_key = 'examplecloud.storage'`: 1,
		`status = 'active' AND restored_at = '2026-11-20' AND removed_at IS NULL`:                               1,
		`source = 'bgp' AND collector = 'ripestat_announced' AND confidence = 0.8 AND family(cidr) = 6`:         1,
	} {
		if n := countOf(t, d, `SELECT count(*) FROM provider_ranges WHERE provider = 'examplecloud' AND `+q); n != want {
			t.Errorf("%s: %d", q, n)
		}
	}
}

// A registry batch without its ranges (Ranges nil) is refused: taken as "no provider has a
// range" it would delete every stored range.
func TestARegistryBatchWithoutRangesIsRefused(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	a, aR := genProvider(t, "a", 0, "2026-12-01", 10)
	if _, err := st.Import(ctx, regBatch("v1", map[string][]source.Range{"a": aR}, a), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	_, err := st.Import(ctx, source.Batch{Source: source.Registry, Version: "v2", Records: []source.Record{a}}, nil, "cli", at)
	if err == nil || !strings.Contains(err.Error(), "address ranges") {
		t.Fatalf("err %v", err)
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges WHERE provider = 'a'`); n != 10 {
		t.Errorf("%d ranges left", n)
	}
}

// genericPlanner is a dbq.DBTX on one connection that, before running a query, prepares it and
// explains its generic plan (the plan a cached statement falls to), with sequential scans off so
// that a plan that can use an index does.
type genericPlanner struct {
	c     *sql.Conn
	t     *testing.T
	n     int
	plans []string
}

func (p *genericPlanner) explain(ctx context.Context, q string, a ...any) {
	p.n++
	name := fmt.Sprintf("generic_%d", p.n)
	if _, err := p.c.ExecContext(ctx, "PREPARE "+name+" AS "+q); err != nil {
		p.t.Fatalf("prepare: %v", err)
	}
	lits := make([]string, len(a))
	for i, v := range a {
		switch x := v.(type) {
		case string:
			lits[i] = "'" + strings.ReplaceAll(x, "'", "''") + "'"
		case int32, int64, int:
			lits[i] = fmt.Sprint(x)
		default:
			p.t.Fatalf("an argument of type %T", v)
		}
	}
	rows, err := p.c.QueryContext(ctx, "EXPLAIN EXECUTE "+name+"("+strings.Join(lits, ", ")+")")
	if err != nil {
		p.t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			p.t.Fatal(err)
		}
		lines = append(lines, l)
	}
	p.plans = append(p.plans, strings.Join(lines, "\n"))
}
func (p *genericPlanner) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return p.c.ExecContext(ctx, q, a...)
}
func (p *genericPlanner) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.c.PrepareContext(ctx, q)
}
func (p *genericPlanner) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	p.explain(ctx, q, a...)
	return p.c.QueryContext(ctx, q, a...)
}
func (p *genericPlanner) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	p.explain(ctx, q, a...)
	return p.c.QueryRowContext(ctx, q, a...)
}

// Every statement that searches a block is answered through the GiST index even in the generic
// plan a statement the driver keeps prepared falls to (sequential scans off, so a plan that can
// use the index does): the search across providers, a provider's list, and their counts.
func TestABlockIsAnsweredThroughTheIndexInAGenericPlan(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	rec, rs := genProvider(t, "big", 0, "2026-12-01", 2000)
	if _, err := st.Import(ctx, regBatch("v", map[string][]source.Range{"big": rs}, rec), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	c, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{`SET plan_cache_mode = force_generic_plan`, `SET enable_seqscan = off`, `ANALYZE provider_ranges`} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	p := &genericPlanner{c: c, t: t}
	q := dbq.New(p)
	net := store.ReadRangeQuery("20.0.8.1").Net
	rows, err := q.SearchRangesInBlock(ctx, dbq.SearchRangesInBlockParams{Net: net, PageLimit: 51})
	if err != nil || len(rows) != 1 || rows[0].Cidr != "20.0.8.0/24" {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := q.CountSearchRangesInBlock(ctx, dbq.CountSearchRangesInBlockParams{Net: net}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ListProviderRangesInBlock(ctx, dbq.ListProviderRangesInBlockParams{Net: net, Provider: "big", PageLimit: 51}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CountProviderRangesInBlock(ctx, dbq.CountProviderRangesInBlockParams{Net: net, Provider: "big"}); err != nil {
		t.Fatal(err)
	}
	if len(p.plans) != 4 {
		t.Fatalf("%d plans", len(p.plans))
	}
	for i, plan := range p.plans {
		if !strings.Contains(plan, "provider_ranges_cidr") {
			t.Errorf("generic plan %d does not use the GiST index:\n%s", i, plan)
		}
	}
}
