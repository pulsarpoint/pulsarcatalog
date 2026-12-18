package store

import (
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

const (
	appUbuntu = "cpe:2.3:a:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"
	osUbuntu  = "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"
)

// An a: name and an o: name with the same vendor and product are two names, each owned by its
// product, shown and published with its own part; the publisher writes each with its part.
func TestAProductCPENameKeepsItsPart(t *testing.T) {
	st := newStore(t)
	p1, p2 := product("p1", "norm:p1"), product("p2", "norm:p2")
	p1.CPEs = []merge.ProductCPE{{Part: "a", Vendor: "canonical", Product: "ubuntu_linux", Source: source.Local}}
	p2.CPEPart, p2.CPEVendor, p2.CPEProduct = "o", "canonical", "ubuntu_linux"
	p2.CPEs = []merge.ProductCPE{{Part: "o", Vendor: "canonical", Product: "ubuntu_linux", Source: source.Local}}
	if err := writeOnce(t, st, merge.Result{Products: []merge.Product{p1, p2}}); err != nil {
		t.Fatal(err)
	}
	if got := text(t, st, `SELECT string_agg(product_key || '=' || cpe_part, ' ' ORDER BY product_key) FROM product_cpes`); got != "p1=a p2=o" {
		t.Fatalf("product_cpes: %s", got)
	}
	if got := text(t, st, `SELECT string_agg(key || '=' || cpe_part, ' ' ORDER BY key) FROM products`); got != "p1=a p2=o" {
		t.Fatalf("products: %s", got)
	}
	for key, want := range map[string]string{"p1": appUbuntu, "p2": osUbuntu} {
		d, err := st.Entry(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d.CPEs, []string{want}) {
			t.Errorf("%s entry CPEs = %v, want %s", key, d.CPEs, want)
		}
	}

	snap, _, err := st.PublishSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	published := map[string][]string{}
	for _, p := range snap.Products {
		if p.CPEs == nil {
			t.Fatalf("%s: nil CPEs", p.Key)
		}
		published[p.Key] = *p.CPEs
	}
	if !slices.Equal(published["p1"], []string{appUbuntu}) || !slices.Equal(published["p2"], []string{osUbuntu}) {
		t.Errorf("published: %v", published)
	}
}
