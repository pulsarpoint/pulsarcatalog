package store

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// orderFixture writes eight published CVEs that every driving filter of the list matches (each
// has the application CPE acme:gadget of a catalogue product, the name Acme Gadget, and is in
// KEV), so one table of orders can be read through every list statement:
//
//	a CVE-2024-6387   published 2024-07-01; the record's score 4.0, NVD's 9.1; EPSS 0.61234
//	b CVE-2025-1000   published 2025-03-01; score 9.8; EPSS 0.00100
//	c CVE-2025-2000   published 2025-06-01; no score; EPSS 0.70000
//	d CVE-2025-10000  published 2025-02-01; score 5.0; EPSS 0.50000
//	e CVE-2025-9999   published 2025-02-01; score 9.8; EPSS 0.50000
//	f CVE-2025-5000   published 2025-05-01; score 5.0; EPSS 0.50000
//	g CVE-2023-0500   published 2023-01-01; no score; no EPSS
//	h CVE-2023-0400   published 2023-06-01; score 7.0; no EPSS
//
// The record's score of a is below every other score and NVD's is among them. d and e are
// published at the same moment; d, e and f have the same EPSS score, and neither order of their
// ids is the order of their dates; b and e have the same score, and so have d and f; d's id is
// after e's by its number and before it as a text. c and g have no score, g and h no EPSS score,
// and neither pair's dates are in the order of its ids.
func orderFixture(t *testing.T, st *Store) ProductRef {
	t.Helper()
	ctx := t.Context()
	var p ProductRef
	if err := st.db.QueryRowContext(ctx, `SELECT key, name FROM products WHERE retired_at IS NULL ORDER BY key LIMIT 1`).Scan(&p.Key, &p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('acme', 'gadget', $1, 'test')`, p.Key); err != nil {
		t.Fatal(err)
	}
	cve := func(id, day string, score float64, severity string) security.CVE {
		c := security.CVE{ID: id, State: "published", Published: secDay(t, day), Title: id, Hash: id,
			Affected: []security.NameAffected{{Vendor: "Acme", Product: "Gadget", DefaultStatus: "affected"}},
			CPEs:     []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "acme", Product: "gadget"}}}
		if severity != "" {
			c.CVSS, c.CVSSSource = security.CVSS{Version: "3.1", Score: score, Severity: severity}, "cna"
		}
		return c
	}
	if err := st.WriteCVEs(ctx, []security.CVE{
		cve("CVE-2024-6387", "2024-07-01", 4.0, "medium"), cve("CVE-2025-1000", "2025-03-01", 9.8, "critical"),
		cve("CVE-2025-2000", "2025-06-01", 0, ""), cve("CVE-2025-10000", "2025-02-01", 5.0, "medium"),
		cve("CVE-2025-9999", "2025-02-01", 9.8, "critical"), cve("CVE-2025-5000", "2025-05-01", 5.0, "medium"),
		cve("CVE-2023-0500", "2023-01-01", 0, ""), cve("CVE-2023-0400", "2023-06-01", 7.0, "high"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: "CVE-2024-6387", Status: "Analyzed",
		CVSS: security.CVSS{Version: "3.1", Score: 9.1, Severity: "critical"}, Hash: "n6387"}}); err != nil {
		t.Fatal(err)
	}
	var kev []security.KEVEntry
	for _, id := range []string{"CVE-2024-6387", "CVE-2025-1000", "CVE-2025-2000", "CVE-2025-10000", "CVE-2025-9999", "CVE-2025-5000",
		"CVE-2023-0500", "CVE-2023-0400"} {
		kev = append(kev, security.KEVEntry{CVE: id, VendorProject: "Acme", Product: "Gadget", Name: id, DateAdded: "2025-07-01", DueDate: "2025-07-22"})
	}
	if err := st.ReplaceKEV(ctx, "v", kev, 0, at); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", []security.EPSSScore{{CVE: "CVE-2024-6387", Score: "0.61234", Percentile: "0.9"},
		{CVE: "CVE-2025-1000", Score: "0.00100", Percentile: "0.2"}, {CVE: "CVE-2025-2000", Score: "0.70000", Percentile: "0.95"}, {CVE: "CVE-2025-10000", Score: "0.50000", Percentile: "0.8"},
		{CVE: "CVE-2025-9999", Score: "0.50000", Percentile: "0.8"}, {CVE: "CVE-2025-5000", Score: "0.50000", Percentile: "0.8"}}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildSecNames(ctx, at, nil); err != nil {
		t.Fatal(err)
	}
	return p
}

// Every order, read through the whole list's statements and through each driven statement: the
// same CVEs come in the same order whatever filter drives the list. The CVEs without a score
// are last in both directions, newest first, and equal severity scores are newest first in
// both; everything else of lowest first is highest first turned round.
func TestCVEsAreOrderedByAColumn(t *testing.T) {
	st := catalogue(t)
	p := orderFixture(t, st)
	const a, b, c, d, e, f = "CVE-2024-6387", "CVE-2025-1000", "CVE-2025-2000", "CVE-2025-10000", "CVE-2025-9999", "CVE-2025-5000"
	const g, h = "CVE-2023-0500", "CVE-2023-0400"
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
	}
	for _, tc := range []struct {
		sort, dir string
		want      []string
	}{
		{"", "", []string{c, f, b, e, d, a, h, g}}, // newest first; d and e, published together, by id as a text
		{"published", "desc", []string{c, f, b, e, d, a, h, g}},
		{"", "asc", []string{g, h, a, d, e, b, f, c}},
		{"published", "asc", []string{g, h, a, d, e, b, f, c}},
		// NVD's 9.1 counts for a, not the record's 4.0; equal scores newest first; no score last, newest first
		{"severity", "", []string{b, e, a, h, f, d, c, g}},
		{"severity", "desc", []string{b, e, a, h, f, d, c, g}},
		{"severity", "asc", []string{f, d, h, a, b, e, c, g}},
		// equal scores by id as a text (the index's order); no EPSS score last, newest first
		{"epss", "", []string{c, a, d, f, e, b, h, g}},
		{"epss", "asc", []string{b, e, f, d, a, c, h, g}},
		{"cve", "", []string{d, e, f, c, b, a, g, h}}, // by year and number: 10000 is after 9999
		{"cve", "asc", []string{h, g, a, b, c, f, e, d}},
	} {
		for _, dr := range driving {
			fl := dr.f
			fl.Sort, fl.Dir = tc.sort, tc.dir
			if got := cveIDs(t, st, fl); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("sort %q dir %q, driven by %s: %v, want %v", tc.sort, tc.dir, dr.name, got, tc.want)
			}
		}
	}
}

// An order is no filter: with a severity filter the list is the same CVEs, ordered.
func TestAnOrderKeepsTheFilters(t *testing.T) {
	st := catalogue(t)
	orderFixture(t, st)
	const a, b, c, e, g = "CVE-2024-6387", "CVE-2025-1000", "CVE-2025-2000", "CVE-2025-9999", "CVE-2023-0500"
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Severity: "critical", Sort: "severity", Dir: "asc"}, []string{a, b, e}},
		{CVEFilter{Severity: "critical", Sort: "cve"}, []string{e, b, a}},
		{CVEFilter{Severity: "critical", Sort: "epss", Dir: "asc"}, []string{b, e, a}},
		{CVEFilter{Severity: "critical", Dir: "asc"}, []string{a, e, b}},
		{CVEFilter{Severity: "unscored", Sort: "severity"}, []string{c, g}},
		{CVEFilter{Severity: "unscored", Sort: "epss", Dir: "asc"}, []string{c, g}},
		{CVEFilter{Linked: true, Severity: "critical", Sort: "severity"}, []string{b, e, a}},
		{CVEFilter{Vendors: []string{"acme"}, KEV: true, Severity: "critical", Query: "CVE-2025", Sort: "cve", Dir: "asc"}, []string{b, e}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestAnUnknownOrderIsABadFilter(t *testing.T) {
	st := newStore(t)
	for _, f := range []CVEFilter{{Sort: "title"}, {Dir: "up"}, {Sort: "epss", Dir: "ASC"}, {Sort: "Severity"}} {
		if _, _, err := st.CVEs(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: list %v, want ErrBadFilter", f, err)
		}
		if _, err := st.CountCVEs(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: count %v, want ErrBadFilter", f, err)
		}
	}
}

// Every order pages the list without losing or repeating a CVE, the whole list and a driven one
// (an id prefix that every CVE has): one more CVE than a page holds, half of them with equal
// scores, one without an EPSS score.
func TestEveryOrderPagesTheList(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	var cves []security.CVE
	var scores []security.EPSSScore
	for i := range PageSize + 1 {
		id := fmt.Sprintf("CVE-2025-%d", 9980+i) // four and five digits
		c := security.CVE{ID: id, State: "published", Published: secDay(t, "2025-01-01").Add(time.Duration(i/3) * time.Hour), Hash: id}
		if i%2 == 0 {
			c.CVSS, c.CVSSSource = security.CVSS{Version: "3.1", Score: float64(i%10) + 0.5, Severity: "medium"}, "cna"
		}
		cves = append(cves, c)
		if i > 0 {
			scores = append(scores, security.EPSSScore{CVE: id, Score: fmt.Sprintf("0.%05d", i/4), Percentile: "0.5"})
		}
	}
	if err := st.WriteCVEs(ctx, cves); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", scores, at); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"", "CVE-2025"} {
		for _, sort := range []string{"", "severity", "epss", "cve"} {
			for _, dir := range []string{"", "asc"} {
				f := CVEFilter{Query: q, Sort: sort, Dir: dir}
				one, more, err := st.CVEs(ctx, f, 1)
				if err != nil || len(one) != PageSize || !more {
					t.Fatalf("%+v page 1: %d rows, more %v (%v)", f, len(one), more, err)
				}
				two, more, err := st.CVEs(ctx, f, 2)
				if err != nil || len(two) != 1 || more {
					t.Fatalf("%+v page 2: %d rows, more %v (%v)", f, len(two), more, err)
				}
				seen := map[string]bool{}
				for _, r := range append(one, two...) {
					seen[r.ID] = true
				}
				if len(seen) != PageSize+1 {
					t.Errorf("%+v: the two pages hold %d different CVEs, want %d", f, len(seen), PageSize+1)
				}
				if three, _, err := st.CVEs(ctx, f, 3); err != nil || len(three) != 0 {
					t.Errorf("%+v page 3: %d rows (%v)", f, len(three), err)
				}
			}
		}
	}
}
