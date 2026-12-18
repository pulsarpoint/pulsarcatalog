package merge_test

import (
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

func TestMergeCollectsCPEsAndNmapAliasesWithoutPollutingAliases(t *testing.T) {
	r := merge1(t, recs(
		wapDoc("Nginx", `{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`),
		ppFile("nginx", map[string]any{
			"name":         "Nginx",
			"cpe_vendor":   "f5",
			"cpe_product":  "nginx",
			"cpe_aliases":  []string{"cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*"},
			"nmap_aliases": []string{"nginx", "nginx http proxy"},
		}),
	), merge.Known{})

	p := productNamed(t, r, "Nginx")
	wantCPEs := []merge.ProductCPE{
		{Part: "a", Vendor: "f5", Product: "nginx", Source: source.Local},
		{Part: "a", Vendor: "igor_sysoev", Product: "nginx", Source: source.Local},
	}
	if !slices.Equal(p.CPEs, wantCPEs) {
		t.Fatalf("CPEs = %+v, want %+v", p.CPEs, wantCPEs)
	}
	wantNmap := []merge.NmapAlias{
		{Normalized: "nginx", Alias: "nginx"},
		{Normalized: "nginx http proxy", Alias: "nginx http proxy"},
	}
	if !slices.Equal(p.NmapAliases, wantNmap) {
		t.Fatalf("NmapAliases = %+v, want %+v", p.NmapAliases, wantNmap)
	}
	for _, a := range p.Aliases {
		if a.Name == "nginx http proxy" {
			t.Fatalf("nmap_alias leaked into product.Aliases: %+v", p.Aliases)
		}
	}
	if len(r.Report.DuplicateProductCPEs) != 0 || len(r.Report.DuplicateNmapAliases) != 0 {
		t.Fatalf("unexpected collisions: cpe=%+v nmap=%+v", r.Report.DuplicateProductCPEs, r.Report.DuplicateNmapAliases)
	}
}

func TestMergeSuppressesAndReportsDuplicateCPEsAndNmapAliases(t *testing.T) {
	r := merge1(t, recs(
		wapDoc("Product A", `{"cpe":"cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"}`),
		wapDoc("Product B", `{"cpe":"cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"}`),
		wapDoc("Product C", `{"cpe":"cpe:2.3:a:acme:unique:*:*:*:*:*:*:*:*"}`),
		ppFile("local-a", map[string]any{"name": "Local A", "nmap_aliases": []string{"Shared Banner", "Unique A"}}),
		ppFile("local-b", map[string]any{"name": "Local B", "nmap_aliases": []string{"shared banner", "Unique B"}}),
	), merge.Known{})

	if got := productNamed(t, r, "Product A").CPEs; len(got) != 0 {
		t.Errorf("Product A kept colliding CPE: %+v", got)
	}
	if got := productNamed(t, r, "Product B").CPEs; len(got) != 0 {
		t.Errorf("Product B kept colliding CPE: %+v", got)
	}
	if got := productNamed(t, r, "Product C").CPEs; len(got) != 1 || got[0].Product != "unique" {
		t.Errorf("Product C lost unique CPE: %+v", got)
	}
	if len(r.Report.DuplicateProductCPEs) != 1 || r.Report.DuplicateProductCPEs[0].CPE != "cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*" {
		t.Fatalf("DuplicateProductCPEs = %+v", r.Report.DuplicateProductCPEs)
	}
	if !slices.Equal(r.Report.DuplicateProductCPEs[0].Products, []string{"product-a", "product-b"}) {
		t.Errorf("DuplicateProductCPEs products = %v", r.Report.DuplicateProductCPEs[0].Products)
	}

	if got := productNamed(t, r, "Local A").NmapAliases; len(got) != 1 || got[0].Alias != "Unique A" {
		t.Errorf("Local A NmapAliases = %+v, want only Unique A", got)
	}
	if got := productNamed(t, r, "Local B").NmapAliases; len(got) != 1 || got[0].Alias != "Unique B" {
		t.Errorf("Local B NmapAliases = %+v, want only Unique B", got)
	}
	if len(r.Report.DuplicateNmapAliases) != 1 || r.Report.DuplicateNmapAliases[0].Alias != "shared banner" {
		t.Fatalf("DuplicateNmapAliases = %+v", r.Report.DuplicateNmapAliases)
	}
	if !slices.Equal(r.Report.DuplicateNmapAliases[0].Products, []string{"local-a", "local-b"}) {
		t.Errorf("DuplicateNmapAliases products = %v", r.Report.DuplicateNmapAliases[0].Products)
	}
}

func TestMergeKeepsThePartOfAWappalyzerName(t *testing.T) {
	r := merge1(t, recs(
		wapDoc("Ubuntu", `{"cpe":"cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"}`),
		wapDoc("Nginx", `{"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`),
	), merge.Known{})
	u := productNamed(t, r, "Ubuntu")
	if u.CPEPart != "o" || u.CPEVendor != "canonical" || u.CPEProduct != "ubuntu_linux" {
		t.Fatalf("Ubuntu pair = %q %q %q", u.CPEPart, u.CPEVendor, u.CPEProduct)
	}
	want := []merge.ProductCPE{{Part: "o", Vendor: "canonical", Product: "ubuntu_linux", Source: source.Wappalyzer}}
	if !slices.Equal(u.CPEs, want) {
		t.Fatalf("CPEs = %+v, want %+v", u.CPEs, want)
	}
	if got := fieldValues(u, "cpe"); !slices.Equal(got, []string{"wappalyzer=o:canonical:ubuntu_linux*"}) {
		t.Fatalf("Ubuntu cpe field = %v", got)
	}
	if got := fieldValues(productNamed(t, r, "Nginx"), "cpe"); !slices.Equal(got, []string{"wappalyzer=f5:nginx*"}) {
		t.Fatalf("Nginx cpe field = %v", got)
	}
}

func TestMergeKeysCollisionsByPart(t *testing.T) {
	r := merge1(t, recs(
		wapDoc("Product A", `{"cpe":"cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"}`),
		wapDoc("Product B", `{"cpe":"cpe:2.3:o:x:y:*:*:*:*:*:*:*:*"}`),
	), merge.Known{})
	if len(productNamed(t, r, "Product A").CPEs) != 1 || len(productNamed(t, r, "Product B").CPEs) != 1 {
		t.Fatalf("an a: and an o: name lost their CPEs: %+v", r.Products)
	}
	if len(r.Report.DuplicateProductCPEs) != 0 {
		t.Fatalf("DuplicateProductCPEs = %+v", r.Report.DuplicateProductCPEs)
	}

	r = merge1(t, recs(
		wapDoc("Product A", `{"cpe":"cpe:2.3:o:x:y:*:*:*:*:*:*:*:*"}`),
		wapDoc("Product B", `{"cpe":"cpe:2.3:o:x:y:*:*:*:*:*:*:*:*"}`),
	), merge.Known{})
	if len(productNamed(t, r, "Product A").CPEs) != 0 || len(productNamed(t, r, "Product B").CPEs) != 0 {
		t.Fatalf("a contested o: name was kept")
	}
	if len(r.Report.DuplicateProductCPEs) != 1 || r.Report.DuplicateProductCPEs[0].CPE != "cpe:2.3:o:x:y:*:*:*:*:*:*:*:*" {
		t.Fatalf("DuplicateProductCPEs = %+v", r.Report.DuplicateProductCPEs)
	}
}

func TestMergeThePartFollowsTheWinningSource(t *testing.T) {
	r := merge1(t, recs(
		wapDoc("Linux", `{"cpe":"cpe:2.3:a:linux:linux_kernel:*:*:*:*:*:*:*:*"}`),
		ppFile("linux", map[string]any{"name": "Linux", "cpe_part": "o", "cpe_vendor": "linux", "cpe_product": "linux_kernel"}),
	), merge.Known{})
	p := productNamed(t, r, "Linux")
	if p.CPEPart != "o" || p.CPEVendor != "linux" || p.CPEProduct != "linux_kernel" {
		t.Fatalf("pair = %q %q %q", p.CPEPart, p.CPEVendor, p.CPEProduct)
	}
	want := []merge.ProductCPE{{Part: "o", Vendor: "linux", Product: "linux_kernel", Source: source.Local}}
	if !slices.Equal(p.CPEs, want) {
		t.Fatalf("CPEs = %+v, want %+v", p.CPEs, want)
	}
}
