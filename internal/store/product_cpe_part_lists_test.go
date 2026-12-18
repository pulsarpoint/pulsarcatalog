package store

import (
	"slices"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// osAndApp gives two living products of catalogue(t) the names o:linux:linux_kernel (os) and
// a:linux:linux_kernel (app): the same vendor and product, two parts.
func osAndApp(t *testing.T, st *Store) {
	t.Helper()
	ctx := t.Context()
	for _, p := range []struct{ key, part string }{{"solo", "o"}, {"bare", "a"}} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_part, cpe_vendor, cpe_product, product_key, source) VALUES ($1, 'linux', 'linux_kernel', $2, 'test')`, p.part, p.key); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `UPDATE products SET cpe_part = $1, cpe_vendor = 'linux', cpe_product = 'linux_kernel' WHERE key = $2`, p.part, p.key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEntryListsFilterAndSearchByThePartOfACPEName(t *testing.T) {
	st := catalogue(t)
	osAndApp(t, st)
	for _, c := range []struct {
		name string
		f    EntryFilter
		want []string
	}{
		{"part o", EntryFilter{CPEPart: "o"}, []string{"solo"}},
		{"part a", EntryFilter{CPEPart: "a"}, []string{"bare"}},
		{"part o and vendor", EntryFilter{CPEPart: "o", CPEVendor: "linux"}, []string{"solo"}},
		{"vendor of any part", EntryFilter{CPEVendor: "linux"}, []string{"bare", "solo"}},
		{"part h", EntryFilter{CPEPart: "h"}, []string{}},
		{"search with the part o", EntryFilter{Search: "cpe:2.3:o:linux"}, []string{"solo"}},
		{"search with the part a", EntryFilter{Search: "cpe:2.3:a:linux"}, []string{"bare"}},
	} {
		if got := keysOf(t, st, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if n, err := st.CountEntries(t.Context(), c.f); err != nil || int(n) != len(c.want) {
			t.Errorf("%s: count %d (%v)", c.name, n, err)
		}
	}
	rows, _, err := st.Entries(t.Context(), EntryFilter{CPEPart: "o"}, 1)
	if err != nil || len(rows) != 1 || rows[0].CPEPart != "o" {
		t.Fatalf("the row's part: %+v (%v)", rows, err)
	}
}

func TestCPEOptionsCountEveryPart(t *testing.T) {
	st := catalogue(t)
	osAndApp(t, st)
	ctx := t.Context()
	o, err := st.CPEOptions(ctx, "o", "", "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int64{}
	for _, p := range o.Parts {
		counts[p.Value] = p.Count
	}
	if counts["o"] != 1 || counts["a"] != 1 || counts["h"] != 0 {
		t.Errorf("counts %v", counts)
	}
	if len(o.Vendors) != 1 || o.Vendors[0].Value != "linux" {
		t.Errorf("vendors of o: %+v", o.Vendors)
	}
	o, err = st.CPEOptions(ctx, "o", "linux", "", "", false)
	if err != nil || len(o.Products) != 1 || o.Products[0].Value != "linux_kernel" {
		t.Errorf("products of o:linux: %+v (%v)", o.Products, err)
	}
	h, err := st.CPEOptions(ctx, "h", "", "", "", false)
	if err != nil || len(h.Vendors) != 0 {
		t.Errorf("vendors of h: %+v (%v)", h.Vendors, err)
	}
}

// Two CVEs name linux:linux_kernel, one as o and one as a; each is of the product with that
// part, in the lists, the counts, the links, and so is the end-of-life product.
func TestCVEAndEOLLinksFollowThePartOfTheCPEName(t *testing.T) {
	st := catalogue(t)
	osAndApp(t, st)
	ctx := t.Context()
	if err := st.WriteCVEs(ctx, []security.CVE{
		{ID: "CVE-2025-0001", State: "published", Published: secDay(t, "2025-01-01"), Hash: "ha",
			CPEs: []security.CPEMatch{{Source: "cna", Part: "o", Vendor: "linux", Product: "linux_kernel", Version: "6.1"}}},
		{ID: "CVE-2025-0002", State: "published", Published: secDay(t, "2025-02-01"), Hash: "hb",
			CPEs: []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "linux", Product: "linux_kernel", Version: "6.1"}}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Product: "solo"}, []string{"CVE-2025-0001"}},
		{CVEFilter{Product: "bare"}, []string{"CVE-2025-0002"}},
		{CVEFilter{Linked: true}, []string{"CVE-2025-0002", "CVE-2025-0001"}},
	} {
		if got := cveIDs(t, st, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%+v: %v, want %v", c.f, got, c.want)
		}
	}
	rows, _, err := st.CVEs(ctx, CVEFilter{Linked: true}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		want := map[string]string{"CVE-2025-0001": "solo", "CVE-2025-0002": "bare"}[r.ID]
		if len(r.Products) != 1 || r.Products[0].Key != want {
			t.Errorf("%s products %+v, want %s", r.ID, r.Products, want)
		}
	}
	if s, err := st.CVESummary(ctx); err != nil || s.Linked != 2 {
		t.Errorf("summary %+v (%v)", s, err)
	}

	eol := security.EOLProduct{Name: "kernel", Label: "Kernel", CPEs: []security.EOLCPE{{Part: "o", Vendor: "linux", Product: "linux_kernel"}},
		Releases: []security.EOLRelease{{Cycle: "6", Label: "6", ReleaseDate: "2023-01-01", IsMaintained: true}}}
	if err := st.ReplaceEOL(ctx, "h", []security.EOLProduct{eol}, 0, 0, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if got := text(t, st, `SELECT string_agg(product_key, ' ' ORDER BY product_key) FROM sec_product_eol WHERE name = 'kernel'`); got != "solo" {
		t.Errorf("the end-of-life product is of %q, want solo", got)
	}
	list, err := st.EOLProducts(ctx, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	if err != nil || len(list) != 1 || len(list[0].Products) != 1 || list[0].Products[0].Key != "solo" {
		t.Errorf("end-of-life list %+v (%v)", list, err)
	}
}
