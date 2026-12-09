package publish_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// legacyProduct models the pre-CPE snapshot product shape decoded with
// DisallowUnknownFields() by older PulsarProtect readers.
type legacyProduct struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Vendor      string   `json:"vendor"`
	Description string   `json:"description"`
	Website     string   `json:"website"`
	Icon        string   `json:"icon"`
	SaaS        *bool    `json:"saas"`
	OSS         *bool    `json:"oss"`
	Protocol    bool     `json:"protocol"`
	Categories  []int    `json:"categories"`
	Names       []string `json:"names"`
	Aliases     []string `json:"aliases"`
	Retired     bool     `json:"retired"`
	ReplacedBy  string   `json:"replaced_by"`
}

type legacySnapshot struct {
	Format        string            `json:"format"`
	Version       int64             `json:"version"`
	CreatedAt     string            `json:"created_at"`
	ContentSHA256 string            `json:"content_sha256"`
	Sources       map[string]string `json:"sources"`
	Categories    json.RawMessage   `json:"categories"`
	Vendors       json.RawMessage   `json:"vendors"`
	Products      []legacyProduct   `json:"products"`
	Services      json.RawMessage   `json:"services"`
	Rules         json.RawMessage   `json:"rules"`
	PageRules     json.RawMessage   `json:"page_rules"`
	Ranges        json.RawMessage   `json:"ranges"`
}

func decodeLegacy(t *testing.T, data []byte) legacySnapshot {
	t.Helper()
	var s legacySnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		t.Fatalf("legacy strict decoder rejected snapshot: %v", err)
	}
	return s
}

func TestPublishProductCPEsGateAndRollback(t *testing.T) {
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

	// 1. Default (gate off): cpes and nmap_aliases must be completely omitted so
	// legacy strict readers decode cleanly.
	offSnap, _, err := publish.Build(t.Context(), e.q, sources)
	if err != nil {
		t.Fatal(err)
	}
	offJSON, err := json.Marshal(offSnap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(offJSON), `"cpes"`) || strings.Contains(string(offJSON), `"nmap_aliases"`) {
		t.Fatalf("gate off leaked cpes/nmap_aliases into JSON: %s", offJSON)
	}
	decodeLegacy(t, offJSON)

	// 2. Gate on: emits sorted canonical CPEs and sorted nmap_aliases (and non-nil
	// empty slices for products with none).
	onSnap, _, err := publish.Build(t.Context(), e.q, sources, publish.WithProductCPEs(true))
	if err != nil {
		t.Fatal(err)
	}
	if onSnap.ContentHash() == offSnap.ContentHash() {
		t.Fatal("enabling product CPEs did not change ContentHash")
	}
	onJSON, err := json.Marshal(onSnap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(onJSON), `"cpes"`) || !strings.Contains(string(onJSON), `"nmap_aliases"`) {
		t.Fatalf("gate on did not emit cpes/nmap_aliases: %s", onJSON)
	}
	var foundNginx, foundPlain bool
	for _, p := range onSnap.Products {
		if p.CPEs == nil || p.NmapAliases == nil {
			t.Fatalf("product %s has nil CPEs or NmapAliases when gate is on", p.Key)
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

	// 3. Changing a CPE or Nmap alias changes ContentHash when gated on.
	hashBefore := onSnap.ContentHash()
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
	onSnap2, _, err := publish.Build(t.Context(), e.q, sources, publish.WithProductCPEs(true))
	if err != nil {
		t.Fatal(err)
	}
	if onSnap2.ContentHash() == hashBefore {
		t.Fatal("adding an nmap alias did not change ContentHash")
	}

	// 4. Forward-only rollback: building with gate off again omits both fields and
	// decodes under the legacy strict decoder.
	rollbackSnap, _, err := publish.Build(t.Context(), e.q, sources, publish.WithProductCPEs(false))
	if err != nil {
		t.Fatal(err)
	}
	rollbackJSON, err := json.Marshal(rollbackSnap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rollbackJSON), `"cpes"`) || strings.Contains(string(rollbackJSON), `"nmap_aliases"`) {
		t.Fatalf("rollback snapshot still contains cpes/nmap_aliases")
	}
	decodeLegacy(t, rollbackJSON)
}
