package store_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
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
		t.Fatal("a feed name outside the five must be refused")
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

	if err := st.ReplaceKEV(ctx, "v1", []security.KEVEntry{a, b}, t0); err != nil {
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
	if f.Version != "v1" || string(f.Counts) != `{"entries": 2}` && string(f.Counts) != `{"entries":2}` {
		t.Fatalf("feed %+v counts %s", f, f.Counts)
	}

	if err := st.ReplaceKEV(ctx, "v2", []security.KEVEntry{a}, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 || feedVersion() != "v2" {
		t.Fatalf("after v2: rows %d version %s", n, feedVersion())
	}

	bad := security.KEVEntry{CVE: "CVE-2000-0001", DateAdded: "not a date"}
	if err := st.ReplaceKEV(ctx, "v3", []security.KEVEntry{b, bad}, t0.Add(2*time.Hour)); err == nil {
		t.Fatal("a date that is not a date must fail the replace")
	}
	var cve string
	if err := d.QueryRowContext(ctx, `SELECT cve_id FROM sec_kev`).Scan(&cve); err != nil || cve != a.CVE || feedVersion() != "v2" {
		t.Fatalf("table not as it was: %q %v version %s", cve, err, feedVersion())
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
	if err := st.ReplaceEOL(ctx, "h1", []security.EOLProduct{nginx, alma}, 1, t0); err != nil {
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
	if err := json.Unmarshal(f.Counts, &counts); err != nil || !reflect.DeepEqual(counts, map[string]int{"products": 2, "releases": 3, "cpes": 3, "cpes_refused": 1}) {
		t.Fatalf("counts %s (%v)", f.Counts, err)
	}

	if err := st.ReplaceEOL(ctx, "h2", []security.EOLProduct{nginx}, 0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, c, r := n("sec_eol_products"), n("sec_eol_cpes"), n("sec_eol_releases"); p != 1 || c != 2 || r != 2 {
		t.Fatalf("after h2: products %d, cpes %d, releases %d", p, c, r)
	}

	t.Cleanup(store.SetBatchRows(2))
	if err := st.ReplaceEOL(ctx, "h3", []security.EOLProduct{nginx, alma}, 0, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r := n("sec_eol_releases"); r != 3 {
		t.Fatalf("batched releases %d", r)
	}
	bad := alma
	bad.Releases = []security.EOLRelease{{Cycle: "x", EOLFrom: "not a date"}}
	if err := st.ReplaceEOL(ctx, "h4", []security.EOLProduct{nginx, bad}, 0, t0.Add(3*time.Hour)); err == nil {
		t.Fatal("a date that is not a date must fail the replace")
	}
	f, _, _ = st.SecFeed(ctx, "eol")
	if f.Version != "h3" || n("sec_eol_products") != 2 {
		t.Fatalf("not as it was: version %s, products %d", f.Version, n("sec_eol_products"))
	}
}
