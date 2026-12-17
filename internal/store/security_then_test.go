package store

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// The two-level order over orderFixture's CVEs (a..h as in TestCVEsAreOrderedByAColumn):
//
//	published: a 2024-07-01, b 2025-03-01, c 2025-06-01, d and e 2025-02-01 together, f 2025-05-01, g 2023-01-01, h 2023-06-01
//	severity:  a 9.1 (NVD), b 9.8, c none, d 5.0, e 9.8, f 5.0, g none, h 7.0
//	EPSS:      a .61234, b .001, c .7, d .5, e .5, f .5, g and h none (whole percent: b is 0.00)
//
// Every filter that drives the list reads the same order.
func TestCVEsAreOrderedByTwoLevels(t *testing.T) {
	st := catalogue(t)
	p := orderFixture(t, st)
	const a, b, c, d, e, f = "CVE-2024-6387", "CVE-2025-1000", "CVE-2025-2000", "CVE-2025-10000", "CVE-2025-9999", "CVE-2025-5000"
	const g, h = "CVE-2023-0500", "CVE-2023-0400"
	if _, err := st.db.ExecContext(t.Context(), `INSERT INTO sec_exploit_levels (cve_id, level, sources, entries)
		SELECT id, 1, '{kev}', 1 FROM sec_cves ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	driving := []struct {
		name string
		f    CVEFilter
	}{
		{"the whole list", CVEFilter{}},
		{"an id prefix", CVEFilter{Query: "CVE-202"}},
		{"KEV", CVEFilter{KEV: true}},
		{"a catalogue product", CVEFilter{Product: p.Key}},
		{"a vendor", CVEFilter{Vendors: []string{"acme"}}},
		{"a vendor's product", CVEFilter{Vendors: []string{"acme"}, VProduct: "gadget"}},
		{"linked", CVEFilter{Linked: true}},
		{"exploit evidence", CVEFilter{Exploit: 1}},
		{"exploit evidence and linked", CVEFilter{Exploit: 1, Linked: true}},
	}
	for _, tc := range []struct {
		sort, dir, then, thendir string
		want                     []string
	}{
		// by day: d and e (one day) are told apart by the score, either way
		{"published", "desc", "severity", "desc", []string{c, f, b, e, d, a, h, g}},
		{"", "", "severity", "asc", []string{c, f, b, d, e, a, h, g}},
		{"published", "asc", "severity", "desc", []string{g, h, a, e, d, b, f, c}},
		{"published", "asc", "severity", "asc", []string{g, h, a, d, e, b, f, c}},
		{"", "", "severity", "", []string{c, f, b, e, d, a, h, g}}, // thendir absent = desc
		// by score: e and b (9.8) and d and f (5.0) by the exact publication time; no score last at both levels
		{"severity", "desc", "published", "desc", []string{b, e, a, h, f, d, c, g}},
		{"severity", "desc", "published", "asc", []string{e, b, a, h, d, f, g, c}},
		{"severity", "asc", "published", "desc", []string{f, d, h, a, b, e, c, g}},
		{"severity", "asc", "published", "asc", []string{d, f, h, a, e, b, g, c}},
		{"severity", "desc", "epss", "desc", []string{e, b, a, h, f, d, c, g}}, // e .5 before b .001; d and f tie: newest first; c has a score, g none
		{"severity", "desc", "epss", "asc", []string{b, e, a, h, f, d, c, g}},
		// by whole percent: d, e and f (.50) are told apart by the score, b (.001, 0.00) is still scored, g and h have none
		{"epss", "desc", "severity", "desc", []string{c, a, e, f, d, b, h, g}},
		{"epss", "desc", "severity", "asc", []string{c, a, f, d, e, b, h, g}},
		{"epss", "asc", "severity", "desc", []string{b, e, f, d, a, c, h, g}},
		{"epss", "asc", "severity", "asc", []string{b, f, d, e, a, c, h, g}},
		{"epss", "desc", "cve", "desc", []string{c, a, d, e, f, b, g, h}}, // by year and number: 10000 is after 9999
		{"epss", "desc", "cve", "asc", []string{c, a, f, e, d, b, h, g}},
		{"epss", "desc", "published", "desc", []string{c, a, f, e, d, b, h, g}},
		// the id as the second level
		{"severity", "desc", "cve", "desc", []string{e, b, a, h, d, f, c, g}},
		{"published", "desc", "cve", "asc", []string{c, f, b, e, d, a, h, g}},
	} {
		for _, dr := range driving {
			fl := dr.f
			fl.Sort, fl.Dir, fl.Then, fl.ThenDir = tc.sort, tc.dir, tc.then, tc.thendir
			if got := cveIDs(t, st, fl); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s %s then %s %s, driven by %s: %v, want %v", tc.sort, tc.dir, tc.then, tc.thendir, dr.name, got, tc.want)
			}
		}
	}
	// a filter keeps its meaning with a second level
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Severity: "critical", Sort: "epss", Then: "published", ThenDir: "asc"}, []string{a, e, b}},
		{CVEFilter{Severity: "unscored", Sort: "severity", Then: "epss"}, []string{c, g}},
		{CVEFilter{Linked: true, Severity: "medium", Sort: "published", Dir: "asc", Then: "severity"}, []string{d, f}},
		{CVEFilter{Vendors: []string{"acme"}, KEV: true, Query: "CVE-2025", Sort: "severity", Then: "cve", ThenDir: "asc"}, []string{b, e, f, d, c}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

// A second level that breaks a rule is the list's bad filter, as is a bad value; thendir alone
// is ignored.
func TestATwoLevelOrderIsChecked(t *testing.T) {
	st := catalogue(t)
	for _, f := range []CVEFilter{
		{Then: "published"},                    // the first level is the date
		{Sort: "published", Then: "published"}, // the first level
		{Sort: "severity", Dir: "asc", Then: "severity"},
		{Sort: "epss", Then: "epss", ThenDir: "asc"},
		{Sort: "cve", Then: "severity"}, // an id is unique
		{Sort: "cve", Then: "cve"},
		{Sort: "severity", Then: "title"},
		{Sort: "severity", Then: "published", ThenDir: "up"},
		{Sort: "severity", Then: "PUBLISHED"},
	} {
		if _, _, err := st.CVEs(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v, want ErrBadFilter", f, err)
		}
		if _, err := st.CountCVEs(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: count %v, want ErrBadFilter", f, err)
		}
	}
	for _, f := range []CVEFilter{{ThenDir: "asc"}, {Sort: "cve", ThenDir: "asc"}, {Then: "severity"}, {Sort: "epss", Then: "published"}} {
		if _, _, err := st.CVEs(t.Context(), f, 1); err != nil {
			t.Errorf("%+v: %v", f, err)
		}
	}
	// the same function judges a pinned sort
	if err := (VulnSort{Sort: "cve", Then: "epss"}).Check(); !errors.Is(err, ErrBadFilter) {
		t.Errorf("a pin of cve then epss: %v", err)
	}
	if err := (VulnSort{Sort: "published", Dir: "desc", Then: "severity", ThenDir: "desc"}).Check(); err != nil {
		t.Errorf("a good pin: %v", err)
	}
}

// Two levels across two pages are the one order cut in two, through the statement that sorts
// the whole list and through a driven one; and thendir with no second level changes nothing.
func TestATwoLevelOrderIsPaged(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	type item struct {
		id   string
		at   time.Time
		epss int // -1 none
	}
	var items []item
	var cves []security.CVE
	var scores []security.EPSSScore
	for i := range PageSize + 6 {
		id := fmt.Sprintf("CVE-2025-%d", 10000+i)
		at := secDay(t, "2025-01-01").AddDate(0, 0, i%3).Add(time.Duration(i) * time.Minute)
		cves = append(cves, security.CVE{ID: id, State: "published", Published: at, Hash: id})
		it := item{id: id, at: at, epss: -1}
		if i%5 != 0 {
			it.epss = (i * 7) % 11
			scores = append(scores, security.EPSSScore{CVE: id, Score: fmt.Sprintf("0.%05d", it.epss*100), Percentile: "0.5"})
		}
		items = append(items, it)
	}
	if err := st.WriteCVEs(ctx, cves); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", scores, at); err != nil {
		t.Fatal(err)
	}
	// the day newest first, then the score highest first (none last), then newest first
	sort.Slice(items, func(i, j int) bool {
		x, y := items[i], items[j]
		if dx, dy := x.at.Format("2006-01-02"), y.at.Format("2006-01-02"); dx != dy {
			return dx > dy
		}
		if (x.epss < 0) != (y.epss < 0) {
			return x.epss >= 0
		}
		if x.epss != y.epss {
			return x.epss > y.epss
		}
		return x.at.After(y.at)
	})
	want := []string{}
	for _, it := range items {
		want = append(want, it.id)
	}
	for _, f := range []CVEFilter{{Sort: "published", Then: "epss"}, {Sort: "published", Then: "epss", Query: "CVE-2025"}} {
		var got []string
		for pg := int64(1); ; pg++ {
			rows, more, err := st.CVEs(ctx, f, pg)
			if err != nil {
				t.Fatal(err)
			}
			if pg == 1 && !more {
				t.Fatalf("%+v: one page only", f)
			}
			for _, r := range rows {
				got = append(got, r.ID)
			}
			if !more {
				break
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%+v: the pages read %v, want %v", f, got, want)
		}
		if n, err := st.CountCVEs(ctx, f); err != nil || n != int64(len(want)) {
			t.Errorf("%+v: count %d (%v), want %d", f, n, err, len(want))
		}
	}
	one, _, err := st.CVEs(ctx, CVEFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	more, _, err := st.CVEs(ctx, CVEFilter{ThenDir: "asc"}, 1)
	if err != nil || !reflect.DeepEqual(one, more) {
		t.Errorf("thendir with no second level changed the page: %v", err)
	}
}

// A pinned sort is one row per user, written out in full, read back, replaced, removed, and
// gone with its user; the list's rules judge it.
func TestAPinnedVulnSort(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	for _, u := range []string{"ann", "bob"} {
		if err := st.AddUser(ctx, u, "hash", at); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := st.VulnSortPref(ctx, "ann"); err != nil || got != nil {
		t.Fatalf("before a pin: %+v, %v", got, err)
	}
	if err := st.SetVulnSortPref(ctx, "ann", VulnSort{Sort: "published", Then: "severity"}, at); err != nil {
		t.Fatal(err)
	}
	want := VulnSort{Sort: "published", Dir: "desc", Then: "severity", ThenDir: "desc"}
	if got, err := st.VulnSortPref(ctx, "ann"); err != nil || got == nil || *got != want {
		t.Errorf("after a pin: %+v, %v, want %+v", got, err, want)
	}
	if got, err := st.VulnSortPref(ctx, "bob"); err != nil || got != nil {
		t.Errorf("another user's: %+v, %v", got, err)
	}
	if err := st.SetVulnSortPref(ctx, "ann", VulnSort{Sort: "epss", Dir: "asc", ThenDir: "asc"}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := st.VulnSortPref(ctx, "ann"); err != nil || got == nil || *got != (VulnSort{Sort: "epss", Dir: "asc"}) {
		t.Errorf("replaced: %+v, %v", got, err)
	}
	for _, v := range []VulnSort{{Sort: "title"}, {Dir: "up"}, {Sort: "cve", Then: "epss"}, {Then: "published"}, {Sort: "severity", Then: "severity"}} {
		if err := st.SetVulnSortPref(ctx, "ann", v, at); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v, want ErrBadFilter", v, err)
		}
	}
	if err := st.SetVulnSortPref(ctx, "nobody", VulnSort{}, at); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such user: %v", err)
	}
	if err := st.ClearVulnSortPref(ctx, "ann"); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearVulnSortPref(ctx, "ann"); err != nil {
		t.Errorf("clearing when nothing is pinned: %v", err)
	}
	if got, err := st.VulnSortPref(ctx, "ann"); err != nil || got != nil {
		t.Errorf("after clearing: %+v, %v", got, err)
	}
	if err := st.SetVulnSortPref(ctx, "bob", VulnSort{Sort: "cve"}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `DELETE FROM users WHERE username = 'bob'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM user_prefs`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows after the user went: %d, %v", n, err)
	}
}
