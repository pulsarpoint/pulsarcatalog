package store_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestSecFeedIsSavedAndReadBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if _, ok, err := st.SecFeed(ctx, "kev"); err != nil || ok {
		t.Fatalf("before a save: ok=%v err=%v", ok, err)
	}
	t0 := time.Date(2026, 12, 10, 8, 30, 15, 123_000_000, time.UTC)
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "kev", Version: "2026.12.10", ImportedAt: t0, Counts: json.RawMessage(`{"entries":1824}`)}); err != nil {
		t.Fatal(err)
	}
	f, ok, err := st.SecFeed(ctx, "kev")
	if err != nil || !ok {
		t.Fatalf("after a save: ok=%v err=%v", ok, err)
	}
	if f.Version != "2026.12.10" || !f.ImportedAt.Equal(t0) || f.ImportedAt.Location() != time.UTC {
		t.Fatalf("read back %+v", f)
	}
	var counts map[string]int
	if err := json.Unmarshal(f.Counts, &counts); err != nil || counts["entries"] != 1824 {
		t.Fatalf("counts %s (%v)", f.Counts, err)
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "kev", Version: "2026.12.11", ImportedAt: t0}); err != nil {
		t.Fatal(err)
	}
	f, _, err = st.SecFeed(ctx, "kev")
	if err != nil || f.Version != "2026.12.11" || string(f.Counts) != `{}` {
		t.Fatalf("after the second save: %+v %v", f, err)
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "other", ImportedAt: t0}); err == nil {
		t.Fatal("a feed name outside the eight must be refused")
	}
}

// A run's longest wait for data goes into the feed's counts beside what the import counted; a
// feed never imported has no row, and nothing is written.
func TestSecFeedLongestWaitJoinsTheCounts(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.SetSecFeedLongestWait(ctx, "kev", 712); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.SecFeed(ctx, "kev"); err != nil || ok {
		t.Fatalf("a feed never imported: ok=%v err=%v", ok, err)
	}
	t0 := time.Date(2026, 12, 10, 8, 30, 15, 0, time.UTC)
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "kev", Version: "2026.12.10", ImportedAt: t0, Counts: json.RawMessage(`{"entries":1824}`)}); err != nil {
		t.Fatal(err)
	}
	for _, ms := range []int64{712, 1250} {
		if err := st.SetSecFeedLongestWait(ctx, "kev", ms); err != nil {
			t.Fatal(err)
		}
		f, _, err := st.SecFeed(ctx, "kev")
		var counts map[string]int64
		if err != nil || json.Unmarshal(f.Counts, &counts) != nil || len(counts) != 2 || counts["entries"] != 1824 || counts["longest_wait_ms"] != ms ||
			f.Version != "2026.12.10" || !f.ImportedAt.Equal(t0) {
			t.Fatalf("after %d ms: %+v %s %v", ms, f, f.Counts, err)
		}
	}
}

func TestReplaceKEV(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	count := func() int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM sec_kev`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	feedVersion := func() string {
		t.Helper()
		f, ok, err := st.SecFeed(ctx, "kev")
		if err != nil || !ok {
			t.Fatalf("feed: ok=%v err=%v", ok, err)
		}
		return f.Version
	}
	a := security.KEVEntry{CVE: "CVE-2024-6387", VendorProject: "OpenBSD", Product: "OpenSSH", Name: "n", DateAdded: "2024-07-02",
		DueDate: "2024-07-23", Ransomware: true, ShortDescription: "d", RequiredAction: "a", Notes: "x"}
	b := security.KEVEntry{CVE: "CVE-2021-44228", DateAdded: "2021-12-10"}
	t0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	if err := st.ReplaceKEV(ctx, "v1", []security.KEVEntry{a, b}, 1, t0); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("rows %d", n)
	}
	var nulls int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM sec_kev WHERE due_date IS NULL AND cve_id = 'CVE-2021-44228'`).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("due_date NULL rows %d (%v)", nulls, err)
	}
	f, _, _ := st.SecFeed(ctx, "kev")
	var kevCounts map[string]int
	if err := json.Unmarshal(f.Counts, &kevCounts); f.Version != "v1" || err != nil || !reflect.DeepEqual(kevCounts, map[string]int{"entries": 2, "items_skipped": 1}) {
		t.Fatalf("feed %+v counts %s", f, f.Counts)
	}

	if err := st.ReplaceKEV(ctx, "v2", []security.KEVEntry{a}, 0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 || feedVersion() != "v2" {
		t.Fatalf("after v2: rows %d version %s", n, feedVersion())
	}

	bad := security.KEVEntry{CVE: "CVE-2000-0001", DateAdded: "not a date"}
	if err := st.ReplaceKEV(ctx, "v3", []security.KEVEntry{b, bad}, 0, t0.Add(2*time.Hour)); err == nil {
		t.Fatal("a date that is not a date must fail the replace")
	}
	var cve string
	if err := d.QueryRowContext(ctx, `SELECT cve_id FROM sec_kev`).Scan(&cve); err != nil || cve != a.CVE || feedVersion() != "v2" {
		t.Fatalf("table not as it was: %q %v version %s", cve, err, feedVersion())
	}
}

// KEV's replace rebuilds the levels in its transaction: a CVE in KEV is at level 4, and one that
// left KEV has no level any more.
func TestKEVRebuildsTheLevels(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	x := security.KEVEntry{CVE: "CVE-2024-6387", DateAdded: "2024-07-02"}
	t0 := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	if err := st.ReplaceKEV(ctx, "v1", []security.KEVEntry{x}, 0, t0); err != nil {
		t.Fatal(err)
	}
	if got, want := exploitLevels(t, d), []levelRow{{"CVE-2024-6387", 4, "kev", 0}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("levels with the CVE in KEV\n got %+v\nwant %+v", got, want)
	}
	if err := st.ReplaceKEV(ctx, "v2", []security.KEVEntry{{CVE: "CVE-2021-44228", DateAdded: "2021-12-10"}}, 0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, want := exploitLevels(t, d), []levelRow{{"CVE-2021-44228", 4, "kev", 0}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("levels after the CVE left KEV\n got %+v\nwant %+v", got, want)
	}
}

func TestReplaceEPSS(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	count := func() int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM sec_epss`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	a := security.EPSSScore{CVE: "CVE-2024-6387", Score: "0.61234", Percentile: "0.98765"}
	b := security.EPSSScore{CVE: "CVE-1999-0001", Score: "0.04753", Percentile: "0.92221"}
	c := security.EPSSScore{CVE: "CVE-2021-44228", Score: "0.97", Percentile: "1"}

	if err := st.ReplaceEPSS(ctx, "d1", []security.EPSSScore{a, b, c}, t0); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 3 {
		t.Fatalf("rows %d", n)
	}
	var score string
	if err := d.QueryRowContext(ctx, `SELECT score::text FROM sec_epss WHERE cve_id = 'CVE-2024-6387'`).Scan(&score); err != nil || score != "0.61234" {
		t.Fatalf("score %q (%v)", score, err)
	}
	f, ok, err := st.SecFeed(ctx, "epss")
	if err != nil || !ok || f.Version != "d1" {
		t.Fatalf("feed %+v ok=%v err=%v", f, ok, err)
	}
	var counts map[string]int
	if err := json.Unmarshal(f.Counts, &counts); err != nil || counts["scores"] != 3 {
		t.Fatalf("counts %s (%v)", f.Counts, err)
	}

	if err := st.ReplaceEPSS(ctx, "d2", []security.EPSSScore{a, b}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var gone int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM sec_epss WHERE cve_id = 'CVE-2021-44228'`).Scan(&gone); err != nil || count() != 2 || gone != 0 {
		t.Fatalf("after d2: rows %d, third %d (%v)", count(), gone, err)
	}

	t.Cleanup(store.SetBatchRows(2))
	five := []security.EPSSScore{a, b, c,
		{CVE: "CVE-2020-0001", Score: "0.1", Percentile: "0.2"}, {CVE: "CVE-2020-0002", Score: "0", Percentile: "0"}}
	if err := st.ReplaceEPSS(ctx, "d3", five, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 5 {
		t.Fatalf("batched rows %d", n)
	}

	bad := []security.EPSSScore{a, {CVE: "CVE-2020-0003", Score: "abc", Percentile: "0.5"}}
	if err := st.ReplaceEPSS(ctx, "d4", bad, t0.Add(3*time.Hour)); err == nil {
		t.Fatal("a score that is not a number must fail the replace")
	}
	f, _, _ = st.SecFeed(ctx, "epss")
	if n := count(); n != 5 || f.Version != "d3" {
		t.Fatalf("not as it was: rows %d version %s", n, f.Version)
	}
}

func eolProducts() (nginx, alma security.EOLProduct) {
	nginx = security.EOLProduct{Name: "nginx", Label: "nginx", Category: "server-app", Link: "https://endoflife.date/nginx",
		CPEs: []security.EOLCPE{{Part: "a", Vendor: "f5", Product: "nginx"}, {Part: "a", Vendor: "f5", Product: "nginx_plus"}},
		Releases: []security.EOLRelease{
			{Cycle: "1.31", Label: "1.31", ReleaseDate: "2026-05-13", IsMaintained: true, Latest: "1.31.11", LatestDate: "2026-12-09"},
			{Cycle: "1.28", Label: "1.28", ReleaseDate: "2025-04-23", EOLFrom: "2026-04-21", IsEOL: true, Latest: "1.28.3", LatestDate: "2026-03-10"}}}
	alma = security.EOLProduct{Name: "almalinux", Label: "AlmaLinux OS", Category: "os", Link: "https://endoflife.date/almalinux",
		CPEs:     []security.EOLCPE{{Part: "o", Vendor: "almalinux", Product: "almalinux"}},
		Releases: []security.EOLRelease{{Cycle: "9", Label: "9", ReleaseDate: "2022-05-26", EOLFrom: "2032-05-31", IsMaintained: true}}}
	return nginx, alma
}

func TestReplaceEOL(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	n := func(table string) int {
		t.Helper()
		var c int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	t0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	nginx, alma := eolProducts()
	if err := st.ReplaceEOL(ctx, "h1", []security.EOLProduct{nginx, alma}, 1, 2, t0); err != nil {
		t.Fatal(err)
	}
	if p, c, r := n("sec_eol_products"), n("sec_eol_cpes"), n("sec_eol_releases"); p != 2 || c != 3 || r != 3 {
		t.Fatalf("products %d, cpes %d, releases %d", p, c, r)
	}
	var ords, cycles string
	if err := d.QueryRowContext(ctx, `SELECT string_agg(ord::text, ',' ORDER BY ord), string_agg(cycle, ',' ORDER BY ord) FROM sec_eol_releases WHERE name = 'nginx'`).Scan(&ords, &cycles); err != nil || ords != "0,1" || cycles != "1.31,1.28" {
		t.Fatalf("ords %q cycles %q (%v)", ords, cycles, err)
	}
	var eolNull, eoasNull, relNull, latestNull, eolSet bool
	if err := d.QueryRowContext(ctx, `SELECT
		(SELECT eol_from IS NULL FROM sec_eol_releases WHERE name='nginx' AND ord=0),
		(SELECT eoas_from IS NULL FROM sec_eol_releases WHERE name='nginx' AND ord=0),
		(SELECT release_date IS NULL FROM sec_eol_releases WHERE name='nginx' AND ord=0),
		(SELECT latest_date IS NULL FROM sec_eol_releases WHERE name='almalinux'),
		(SELECT eol_from = DATE '2026-04-21' FROM sec_eol_releases WHERE name='nginx' AND ord=1)`).Scan(&eolNull, &eoasNull, &relNull, &latestNull, &eolSet); err != nil {
		t.Fatal(err)
	}
	if !eolNull || !eoasNull || relNull || !latestNull || !eolSet {
		t.Fatalf("dates: eolNull %v eoasNull %v relNull %v latestNull %v eolSet %v", eolNull, eoasNull, relNull, latestNull, eolSet)
	}
	f, ok, err := st.SecFeed(ctx, "eol")
	if err != nil || !ok || f.Version != "h1" {
		t.Fatalf("feed %+v ok=%v err=%v", f, ok, err)
	}
	var counts map[string]int
	if err := json.Unmarshal(f.Counts, &counts); err != nil || !reflect.DeepEqual(counts, map[string]int{"products": 2, "releases": 3, "cpes": 3, "cpes_refused": 1, "items_skipped": 2}) {
		t.Fatalf("counts %s (%v)", f.Counts, err)
	}

	if err := st.ReplaceEOL(ctx, "h2", []security.EOLProduct{nginx}, 0, 0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, c, r := n("sec_eol_products"), n("sec_eol_cpes"), n("sec_eol_releases"); p != 1 || c != 2 || r != 2 {
		t.Fatalf("after h2: products %d, cpes %d, releases %d", p, c, r)
	}

	t.Cleanup(store.SetBatchRows(2))
	if err := st.ReplaceEOL(ctx, "h3", []security.EOLProduct{nginx, alma}, 0, 0, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r := n("sec_eol_releases"); r != 3 {
		t.Fatalf("batched releases %d", r)
	}
	bad := alma
	bad.Releases = []security.EOLRelease{{Cycle: "x", EOLFrom: "not a date"}}
	if err := st.ReplaceEOL(ctx, "h4", []security.EOLProduct{nginx, bad}, 0, 0, t0.Add(3*time.Hour)); err == nil {
		t.Fatal("a date that is not a date must fail the replace")
	}
	f, _, _ = st.SecFeed(ctx, "eol")
	if f.Version != "h3" || n("sec_eol_products") != 2 {
		t.Fatalf("not as it was: version %s, products %d", f.Version, n("sec_eol_products"))
	}
}

func nvdFixture(t *testing.T) []security.NVDItem {
	t.Helper()
	f, err := os.Open("../security/testdata/nvd-2024.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var items []security.NVDItem
	if _, _, err := nvd.Read(f, func(it security.NVDItem) error { items = append(items, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("fixture has %d items", len(items))
	}
	return items
}

func TestWriteNVD(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	count := func(q string) int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	items := nvdFixture(t)
	if _, err := d.ExecContext(ctx, `INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2024-6387', 'cna', 0, 'a', 'openbsd', 'openssh')`); err != nil {
		t.Fatal(err)
	}

	changed, err := st.WriteNVD(ctx, items)
	if err != nil || changed != 3 {
		t.Fatalf("changed %d, %v", changed, err)
	}
	if n := count(`SELECT count(*) FROM sec_nvd`); n != 3 {
		t.Fatalf("sec_nvd rows %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE source = 'nvd' AND ord IN (0, 1) AND cve_id = 'CVE-2024-6387'`); n != 2 {
		t.Fatalf("nvd match rows %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE source = 'nvd'`); n != 2 {
		t.Fatalf("all nvd match rows %d", n)
	}
	var upd, start, end string
	var score string
	var mod time.Time
	if err := d.QueryRowContext(ctx, `SELECT "update" FROM sec_cpe_matches WHERE source = 'nvd' AND ord = 1`).Scan(&upd); err != nil || upd != "p1" {
		t.Fatalf("update %q %v", upd, err)
	}
	if err := d.QueryRowContext(ctx, `SELECT start_including, end_excluding FROM sec_cpe_matches WHERE source = 'nvd' AND ord = 0`).Scan(&start, &end); err != nil || start != "8.5" || end != "9.8" {
		t.Fatalf("bounds %q %q %v", start, end, err)
	}
	if err := d.QueryRowContext(ctx, `SELECT cvss_score::text, modified_at FROM sec_nvd WHERE cve_id = 'CVE-2024-6387'`).Scan(&score, &mod); err != nil || score != "8.1" || !mod.Equal(items[0].Modified) {
		t.Fatalf("nvd row %q %v %v", score, mod, err)
	}

	if changed, err = st.WriteNVD(ctx, items); err != nil || changed != 0 {
		t.Fatalf("same items: changed %d, %v", changed, err)
	}

	edited := items[0]
	edited.Matches = edited.Matches[:1]
	edited.Hash = "new"
	if changed, err = st.WriteNVD(ctx, []security.NVDItem{edited, items[1]}); err != nil || changed != 1 {
		t.Fatalf("edited: changed %d, %v", changed, err)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE source = 'nvd'`); n != 1 {
		t.Fatalf("nvd match rows after edit %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE source = 'cna' AND cve_id = 'CVE-2024-6387'`); n != 1 {
		t.Fatalf("cna row lost: %d", n)
	}
}

func TestWriteNVDInBatches(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	t.Cleanup(store.SetBatchRows(2))
	items := nvdFixture(t)
	if changed, err := st.WriteNVD(ctx, items); err != nil || changed != 3 {
		t.Fatalf("changed %d, %v", changed, err)
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM sec_cpe_matches WHERE source = 'nvd'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows %d %v", n, err)
	}
}

// One id twice in one call is written once, as its last copy, in one statement or across two.
func TestWriteNVDTakesTheLastCopyOfAnID(t *testing.T) {
	for _, rows := range []int{1000, 1} {
		t.Run(fmt.Sprintf("%d rows a statement", rows), func(t *testing.T) {
			st, d := newStoreDB(t)
			ctx := t.Context()
			t.Cleanup(store.SetBatchRows(rows))
			first := nvdFixture(t)[0] // two match rows
			last := first
			last.Hash, last.Matches, last.CVSS.Score = "last", first.Matches[:1], 5.5
			if changed, err := st.WriteNVD(ctx, []security.NVDItem{first, last}); err != nil || changed != 1 {
				t.Fatalf("changed %d, %v", changed, err)
			}
			var hash, score string
			var matches int
			if err := d.QueryRowContext(ctx, `SELECT item_hash, cvss_score::text, (SELECT count(*) FROM sec_cpe_matches WHERE source = 'nvd')
				FROM sec_nvd WHERE cve_id = $1`, first.ID).Scan(&hash, &score, &matches); err != nil || hash != "last" || score != "5.5" || matches != 1 {
				t.Fatalf("stored %q %q, %d match rows (%v)", hash, score, matches, err)
			}
		})
	}
}

func TestNVDFileHash(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if h, err := st.NVDFileHash(ctx, 2024); err != nil || h != "" {
		t.Fatalf("first: %q %v", h, err)
	}
	t0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	if err := st.SaveNVDFile(ctx, 2024, "ABC", t0); err != nil {
		t.Fatal(err)
	}
	if h, err := st.NVDFileHash(ctx, 2024); err != nil || h != "ABC" {
		t.Fatalf("after save: %q %v", h, err)
	}
	if err := st.SaveNVDFile(ctx, 2024, "DEF", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if h, err := st.NVDFileHash(ctx, 2024); err != nil || h != "DEF" {
		t.Fatalf("after second save: %q %v", h, err)
	}
	if h, _ := st.NVDFileHash(ctx, 2023); h != "" {
		t.Fatalf("other year %q", h)
	}
}

func cveFixtures(t *testing.T) []security.CVE {
	t.Helper()
	var out []security.CVE
	for _, id := range []string{"CVE-2024-6387", "CVE-2024-0002", "CVE-2025-1000"} {
		raw, err := os.ReadFile("../security/testdata/cve/" + id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := cvelist.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func TestWriteCVEs(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	count := func(q string) int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	recs := cveFixtures(t)
	if err := st.WriteCVEs(ctx, recs); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM sec_cves`); n != 3 {
		t.Fatalf("sec_cves %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cna_affected`); n != 4 {
		t.Fatalf("sec_cna_affected %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE source = 'cna' AND cve_id = 'CVE-2024-6387'`); n != 1 {
		t.Fatalf("cna matches of 6387: %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE cve_id = 'CVE-2025-1000' AND ((source = 'cna' AND ord = 0) OR (source = 'adp' AND ord = 0))`); n != 2 {
		t.Fatalf("matches of 1000: %d", n)
	}
	var end string
	if err := d.QueryRowContext(ctx, `SELECT end_excluding FROM sec_cpe_matches WHERE cve_id = 'CVE-2025-1000' AND source = 'cna'`).Scan(&end); err != nil || end != "2.0.1" {
		t.Fatalf("end %q %v", end, err)
	}
	hashes, err := st.CVEHashes(ctx)
	if err != nil || len(hashes) != 3 {
		t.Fatalf("hashes %v %v", hashes, err)
	}
	for _, r := range recs {
		if hashes[r.ID] != r.Hash || r.Hash == "" {
			t.Fatalf("hash of %s: %q want %q", r.ID, hashes[r.ID], r.Hash)
		}
	}
	var cwes, severity, source string
	var score sql.NullString
	var pub sql.NullTime
	if err := d.QueryRowContext(ctx, `SELECT to_jsonb(cwes)::text, cvss_severity, cvss_source, cvss_score::text, published_at FROM sec_cves WHERE id = 'CVE-2024-6387'`).Scan(&cwes, &severity, &source, &score, &pub); err != nil {
		t.Fatal(err)
	}
	if cwes != `["CWE-364"]` || severity != "high" || source != "cna" || score.String != "8.1" || !pub.Time.Equal(recs[0].Published) {
		t.Fatalf("row %s %s %s %v %v", cwes, severity, source, score, pub)
	}
	var nullScore bool
	var nullSource string
	var nullPub bool
	if err := d.QueryRowContext(ctx, `SELECT cvss_score IS NULL, cvss_source, published_at IS NULL FROM sec_cves WHERE id = 'CVE-2024-0002'`).Scan(&nullScore, &nullSource, &nullPub); err != nil || !nullScore || nullSource != "" || nullPub {
		t.Fatalf("unscored row: %v %q %v %v", nullScore, nullSource, nullPub, err)
	}

	// A record again as rejected: its affected and cna/adp matches go, its nvd match stays.
	if _, err := d.ExecContext(ctx, `INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2024-6387', 'nvd', 0, 'a', 'openbsd', 'openssh')`); err != nil {
		t.Fatal(err)
	}
	again := security.CVE{ID: "CVE-2024-6387", State: "rejected", Hash: "new"}
	if err := st.WriteCVEs(ctx, []security.CVE{again}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := d.QueryRowContext(ctx, `SELECT state FROM sec_cves WHERE id = 'CVE-2024-6387'`).Scan(&state); err != nil || state != "rejected" {
		t.Fatalf("state %q %v", state, err)
	}
	if n := count(`SELECT count(*) FROM sec_cna_affected WHERE cve_id = 'CVE-2024-6387'`); n != 0 {
		t.Fatalf("affected left %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE cve_id = 'CVE-2024-6387' AND source IN ('cna', 'adp')`); n != 0 {
		t.Fatalf("cna matches left %d", n)
	}
	if n := count(`SELECT count(*) FROM sec_cpe_matches WHERE cve_id = 'CVE-2024-6387' AND source = 'nvd'`); n != 1 {
		t.Fatalf("nvd match lost: %d", n)
	}
}

func TestWriteCVEsInBatches(t *testing.T) {
	st, d := newStoreDB(t)
	t.Cleanup(store.SetBatchRows(2))
	if err := st.WriteCVEs(t.Context(), cveFixtures(t)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM sec_cpe_matches`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("rows %d %v", n, err)
	}
}

func TestCountNVDCVEsWithCPE(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	if n, err := st.CountNVDCVEsWithCPE(ctx); err != nil || n != 0 {
		t.Fatalf("empty: %d %v", n, err)
	}
	if _, err := st.WriteNVD(ctx, nvdFixture(t)); err != nil { // two nvd rows, both of CVE-2024-6387
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2024-0001', 'cna', 0, 'a', 'x', 'y')`); err != nil {
		t.Fatal(err)
	}
	if n, err := st.CountNVDCVEsWithCPE(ctx); err != nil || n != 1 {
		t.Fatalf("with cpe %d %v", n, err)
	}
}

func TestCountPublishedCVEs(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if n, err := st.CountPublishedCVEs(ctx); err != nil || n != 0 {
		t.Fatalf("empty: %d %v", n, err)
	}
	if err := st.WriteCVEs(ctx, cveFixtures(t)); err != nil { // CVE-2024-0002 is rejected
		t.Fatal(err)
	}
	if n, err := st.CountPublishedCVEs(ctx); err != nil || n != 2 {
		t.Fatalf("published %d %v", n, err)
	}
}

func TestWriteCVEsWritesSSVC(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	raw, err := os.ReadFile("../security/testdata/cve/CVE-2024-3400.json")
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cvelist.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteCVEs(ctx, []security.CVE{c}); err != nil {
		t.Fatal(err)
	}
	read := func() (e, a, i string, at *time.Time) {
		t.Helper()
		var n sql.NullTime
		if err := d.QueryRowContext(ctx, `SELECT ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_at FROM sec_cves WHERE id = 'CVE-2024-3400'`).Scan(&e, &a, &i, &n); err != nil {
			t.Fatal(err)
		}
		if n.Valid {
			at = &n.Time
		}
		return
	}
	e, a, i, at := read()
	if e != "active" || a != "yes" || i != "total" || at == nil || !at.Equal(c.SSVC.At.Truncate(time.Millisecond)) {
		t.Fatalf("%q %q %q %v", e, a, i, at)
	}
	c.SSVC = security.SSVC{}
	if err := st.WriteCVEs(ctx, []security.CVE{c}); err != nil {
		t.Fatal(err)
	}
	if e, a, i, at = read(); e != "" || a != "" || i != "" || at != nil {
		t.Fatalf("not cleared: %q %q %q %v", e, a, i, at)
	}
}

// A record whose SSVC time is year 0000 is written; Postgres would refuse that time and with it
// the whole batch.
func TestWriteCVEsTakesARecordWithAYear0000SSVCTime(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	raw, err := os.ReadFile("../security/testdata/cve/CVE-2024-3400.json")
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cvelist.Parse([]byte(strings.Replace(string(raw), `"2024-04-17T04:00:13.543064Z"`, `"0000-01-01T00:00:00Z"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteCVEs(ctx, []security.CVE{c}); err != nil {
		t.Fatal(err)
	}
	var e string
	var at sql.NullTime
	if err := d.QueryRowContext(ctx, `SELECT ssvc_exploitation, ssvc_at FROM sec_cves WHERE id = 'CVE-2024-3400'`).Scan(&e, &at); err != nil {
		t.Fatal(err)
	}
	if e != "active" || at.Valid {
		t.Fatalf("%q %v", e, at)
	}
}
