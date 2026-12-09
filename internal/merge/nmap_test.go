package merge_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

func nmapRecs(t *testing.T, probes string) []rec {
	t.Helper()
	b, err := nmap.Parse([]byte(probes), strings.Repeat("a", 40))
	if err != nil {
		t.Fatalf("nmap.Parse: %v", err)
	}
	out := make([]rec, len(b.Records))
	for i, r := range b.Records {
		out[i] = rec{source.Nmap, r}
	}
	return out
}

func nmapIgnoresRec(t *testing.T, items ...local.NmapIgnore) []rec {
	t.Helper()
	doc, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	return []rec{{source.Local, source.Record{Kind: local.KindNmapIgnore, Key: local.NmapIgnoresKey, Document: doc}}}
}

func findNmapEntry(t *testing.T, r merge.Result, kind, key string) merge.NmapEntry {
	t.Helper()
	for _, e := range r.NmapEntries {
		if e.Kind == kind && e.Key == key {
			return e
		}
	}
	t.Fatalf("missing nmap entry %s:%q in %+v", kind, key, r.NmapEntries)
	return merge.NmapEntry{}
}

func TestMergeEvaluatesNmapEntriesSeparatelyAndNeverCreatesProducts(t *testing.T) {
	probes := `
Probe TCP NULL q||
match ssh m|^SSH-2\.0-OpenSSH| p/OpenSSH/ cpe:/a:openbsd:openssh:$1/
match ssh m|^SSH-2\.0-OpenSSH_Win| p/OpenSSH for Windows/ cpe:/a:openbsd:openssh/
match http m|^HTTP.*SplitA| p/SplitApp/ cpe:/a:vendor_a:split_a/
match http m|^HTTP.*SplitB| p/SplitApp/ cpe:/a:vendor_b:split_b/
match http m|^HTTP.*PromDyn| p/PromExporter/ cpe:/a:prometheus:$1:$2/
match http m|^HTTP.*PromStatic| p/PromExporter/ cpe:/a:prometheus:prometheus/
match http m|^HTTP.*Partial1| p/PartialCPE/ cpe:/a:openbsd:openssh/
match http m|^HTTP.*Partial2| p/PartialCPE/
match http m|^HTTP.*Disagree| p/Beta/ cpe:/a:openbsd:openssh/
match http m|^HTTP.*Contested| p/SharedName/ cpe:/a:acme:shared/
match http m|^HTTP.*NoCPE| p/Embedded HTTP Server/
match http m|^HTTP.*BrandNew| p/BrandNewDaemon/ cpe:/a:brandnew:daemon/
`
	r := merge1(t, recs(
		ppFile("openssh", map[string]any{
			"name":         "OpenSSH",
			"cpe_vendor":   "openbsd",
			"cpe_product":  "openssh",
			"nmap_aliases": []string{"OpenSSH"},
		}),
		ppFile("beta", map[string]any{"name": "Beta"}),
		wapDoc("Prod A", `{"cpe":"cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"}`),
		wapDoc("Prod B", `{"cpe":"cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"}`),
		nmapRecs(t, probes),
		nmapIgnoresRec(t,
			local.NmapIgnore{Kind: nmap.KindProductName, Key: "embedded http server", Reason: "generic_banner"},
			local.NmapIgnore{Kind: nmap.KindProductName, Key: "openssh", Reason: "noise"},
		),
	), merge.Known{})

	// source.Nmap must NEVER create products.
	for _, p := range r.Products {
		if p.Key == "brandnewdaemon" || p.Key == "splitapp" || p.Key == "embedded-http-server" {
			t.Fatalf("source.Nmap created unexpected product %q", p.Key)
		}
	}

	// Approved CPE.
	sshCPE := findNmapEntry(t, r, nmap.KindCPE, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*")
	if sshCPE.ApprovedProductKey != "openssh" || sshCPE.ApprovedVia != "cpe" || sshCPE.Resolution != "approved" || sshCPE.Ignored {
		t.Errorf("sshCPE = %+v", sshCPE)
	}

	// Approved AND ignored keeps BOTH dimensions intact and surfaces in NmapIgnoredButMapped.
	sshName := findNmapEntry(t, r, nmap.KindProductName, "openssh")
	if sshName.ApprovedProductKey != "openssh" || sshName.ApprovedVia != "nmap_alias" || sshName.Resolution != "approved" || !sshName.Ignored || sshName.IgnoreReason != "noise" {
		t.Errorf("sshName = %+v", sshName)
	}
	if !slices.Contains(r.Report.NmapIgnoredButMapped, merge.KeyNote{Key: "product_name:openssh", Name: "openssh"}) {
		t.Errorf("NmapIgnoredButMapped = %+v, want product_name:openssh", r.Report.NmapIgnoredButMapped)
	}

	// Unanimous single-CPE name NOT in product_nmap_aliases is inferred_cpe, NOT approved!
	winSSH := findNmapEntry(t, r, nmap.KindProductName, "openssh for windows")
	if winSSH.ApprovedProductKey != "" || winSSH.Resolution != "inferred_cpe" || winSSH.InferredProductKey != "openssh" {
		t.Errorf("winSSH = %+v", winSSH)
	}

	// Cross-line split -> ambiguous_evidence.
	splitApp := findNmapEntry(t, r, nmap.KindProductName, "splitapp")
	if splitApp.Resolution != "ambiguous_evidence" || splitApp.ApprovedProductKey != "" {
		t.Errorf("splitApp = %+v", splitApp)
	}

	// Mixed static + dynamic CPE -> ambiguous_evidence (dynamic CPE never dropped silently!).
	prom := findNmapEntry(t, r, nmap.KindProductName, "promexporter")
	if prom.Resolution != "ambiguous_evidence" || prom.LinesWithDynamic != 1 {
		t.Errorf("prom = %+v", prom)
	}

	// Partial no-CPE -> ambiguous_evidence.
	partial := findNmapEntry(t, r, nmap.KindProductName, "partialcpe")
	if partial.Resolution != "ambiguous_evidence" || partial.LinesWithNoAppCPE != 1 {
		t.Errorf("partial = %+v", partial)
	}

	// CPE vs name disagreement -> disagreement.
	disagree := findNmapEntry(t, r, nmap.KindProductName, "beta")
	if disagree.Resolution != "disagreement" || disagree.ApprovedProductKey != "" {
		t.Errorf("disagree = %+v", disagree)
	}

	// Contested CPE -> contested on KindCPE, ambiguous_evidence on product_name referencing it.
	sharedCPE := findNmapEntry(t, r, nmap.KindCPE, "cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*")
	if sharedCPE.Resolution != "contested" || sharedCPE.ApprovedProductKey != "" || !strings.Contains(sharedCPE.ResolutionDetail, "prod-a") {
		t.Errorf("sharedCPE = %+v", sharedCPE)
	}

	// Ignored unmatched product_name keeps Resolution = "unmatched" AND Ignored = true.
	embedded := findNmapEntry(t, r, nmap.KindProductName, "embedded http server")
	if embedded.Resolution != "unmatched" || !embedded.Ignored || embedded.IgnoreReason != "generic_banner" {
		t.Errorf("embedded = %+v", embedded)
	}
}
