package publish_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

func TestPublishProductCPEsAndNmapAliases(t *testing.T) {
	e := newEnv(t)
	e.load(t,
		batch(source.Wappalyzer,
			tech("Nginx", `{"cats":[22],"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`),
			tech("PlainApp", `{"cats":[22]}`),
		),
		batch(source.Local,
			localProduct("nginx", `{
				"name": "Nginx",
				"cpe_vendor": "f5",
				"cpe_product": "nginx",
				"cpe_aliases": ["cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*"],
				"nmap_aliases": ["nginx", "nginx http proxy"]
			}`),
		),
	)

	sources := map[string]string{source.Wappalyzer: strings.Repeat("a", 40)}

	// 1. Build always emits sorted canonical CPEs and sorted nmap_aliases (and non-nil
	// empty slices for products with none).
	snap, _, err := publish.Build(t.Context(), e.q, sources, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawJSON), `"cpes"`) || !strings.Contains(string(rawJSON), `"nmap_aliases"`) {
		t.Fatalf("snapshot did not emit cpes/nmap_aliases: %s", rawJSON)
	}
	var foundNginx, foundPlain bool
	for _, p := range snap.Products {
		if p.CPEs == nil || p.NmapAliases == nil {
			t.Fatalf("product %s has nil CPEs or NmapAliases", p.Key)
		}
		switch p.Key {
		case "nginx":
			foundNginx = true
			wantCPEs := []string{
				"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
				"cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*",
			}
			if !slices.Equal(*p.CPEs, wantCPEs) {
				t.Errorf("nginx CPEs = %v, want %v", *p.CPEs, wantCPEs)
			}
			wantAliases := []string{"nginx", "nginx http proxy"}
			if !slices.Equal(*p.NmapAliases, wantAliases) {
				t.Errorf("nginx NmapAliases = %v, want %v", *p.NmapAliases, wantAliases)
			}
		case "plainapp":
			foundPlain = true
			if len(*p.CPEs) != 0 || len(*p.NmapAliases) != 0 {
				t.Errorf("plainapp got cpes=%v aliases=%v, want empty", *p.CPEs, *p.NmapAliases)
			}
		}
	}
	if !foundNginx || !foundPlain {
		t.Fatalf("missing expected products: nginx=%v plainapp=%v", foundNginx, foundPlain)
	}

	// 2. Changing a CPE or Nmap alias changes ContentHash.
	hashBefore := snap.ContentHash()
	e.load(t,
		batch(source.Wappalyzer,
			tech("Nginx", `{"cats":[22],"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`),
			tech("PlainApp", `{"cats":[22]}`),
		),
		batch(source.Local,
			localProduct("nginx", `{
				"name": "Nginx",
				"cpe_vendor": "f5",
				"cpe_product": "nginx",
				"cpe_aliases": ["cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*"],
				"nmap_aliases": ["nginx", "nginx http proxy", "nginx reverse proxy"]
			}`),
		),
	)
	snap2, _, err := publish.Build(t.Context(), e.q, sources, publish.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if snap2.ContentHash() == hashBefore {
		t.Fatal("adding an nmap alias did not change ContentHash")
	}
}
