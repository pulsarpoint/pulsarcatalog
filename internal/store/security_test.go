package store_test

import (
	"encoding/json"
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
