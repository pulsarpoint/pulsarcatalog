package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const testNmapProbes = `
Probe TCP NULL q||
match http m|^HTTP.*Shared| p/Shared Daemon/ cpe:/a:acme:shared/
match http m|^HTTP.*Foo| p/Foo Daemon/ cpe:/a:foo:daemon:$1/
match http m|^HTTP.*Noise| p/Embedded HTTP Server/
match http m|^HTTP.*Fresh| p/FreshDaemon/ cpe:/a:fresh:daemon/
`

func setupNmapStore(t *testing.T, withContest bool) *store.Store {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)

	recs := []source.Record{
		rec("product", "prod-c", `{"name":"Prod C","banner_patterns":["(?i)\\bprodc\\b"]}`),
	}
	if withContest {
		recs = append(recs,
			rec("product", "prod-a", `{"name":"Prod A","cpe_vendor":"acme","cpe_product":"shared","nmap_aliases":["Shared Daemon"]}`),
			rec("product", "prod-b", `{"name":"Prod B","cpe_vendor":"acme","cpe_product":"shared","nmap_aliases":["Shared Daemon"]}`),
		)
	}
	if _, err := st.ApplyLocal(t.Context(), folder(recs...), local.Pulled{}, "fp-init", at); err != nil {
		t.Fatal(err)
	}
	nmapBatch, err := nmap.Parse([]byte(testNmapProbes), strings.Repeat("1", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), nmapBatch, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	return st
}

// Verifies review finding #1: when A and B already contest a CPE or Nmap alias (so
// product_cpes / product_nmap_aliases have 0 rows for it), a third product C attempting
// to claim it via MapNmapEntryToProduct OR AcceptProposal is rejected and rolled back.
func TestThirdProductCannotClaimAlreadyContestedCPEOrAlias(t *testing.T) {
	st := setupNmapStore(t, true)
	svc := catalog.New(st, proposalClock)

	// Confirm acme:shared is contested (not approved).
	sharedCPE := "cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"
	ne, err := st.NmapEntryByKey(t.Context(), nmap.KindCPE, sharedCPE)
	if err != nil {
		t.Fatal(err)
	}
	if ne.Resolution != "contested" || ne.ApprovedProductKey != "" {
		t.Fatalf("expected contested CPE, got %+v", ne)
	}

	// 1. MapNmapEntryToProduct on already-contested CPE must fail and roll back.
	_, err = st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        sharedCPE,
		ProductKey: "prod-c",
	}, "admin", at.Add(time.Minute))
	if !errors.Is(err, store.ErrClaimConflict) {
		t.Fatalf("mapping contested CPE got %v, want ErrClaimConflict", err)
	}

	// 2. MapNmapEntryToProduct on already-contested Nmap alias must fail and roll back.
	_, err = st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindProductName,
		Key:        "shared daemon",
		ProductKey: "prod-c",
	}, "admin", at.Add(2*time.Minute))
	if !errors.Is(err, store.ErrClaimConflict) {
		t.Fatalf("mapping contested alias got %v, want ErrClaimConflict", err)
	}

	// 3. AcceptProposal claiming the already-contested CPE on prod-c must fail and roll back.
	id := propose(t, st, definition("prod-c", `{"name":"Prod C","cpe_vendor":"acme","cpe_product":"shared"}`))
	if _, err := svc.Accept(t.Context(), id, "owner"); !errors.Is(err, store.ErrProposalCannotApply) {
		t.Fatalf("accepting proposal for contested CPE got %v, want ErrProposalCannotApply", err)
	}

	// Verify prod-c's local record was NOT modified by any rolled-back attempt.
	exp, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exp.Definitions["prod-c"]), "acme") || strings.Contains(string(exp.Definitions["prod-c"]), "Shared Daemon") {
		t.Fatalf("rolled-back claims leaked into prod-c: %s", exp.Definitions["prod-c"])
	}
}

func TestMapAndCreateFromNmapEntryPreservesFieldsAndClearsIgnore(t *testing.T) {
	st := setupNmapStore(t, false)
	fooCPE := "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"

	// First ignore fooCPE, then map it to prod-c -> ignore must be cleared and prod-c's
	// existing banner_patterns preserved.
	ig, err := st.SetNmapIgnore(t.Context(), nmap.KindCPE, fooCPE, "noise", "temp", "admin", at.Add(time.Minute))
	if err != nil || !ig.Ignored {
		t.Fatalf("SetNmapIgnore: %+v %v", ig, err)
	}

	mapped, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        fooCPE,
		ProductKey: "prod-c",
		AddAliases: []string{"Foo Daemon"},
	}, "admin", at.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("MapNmapEntryToProduct: %v", err)
	}
	if mapped.ApprovedProductKey != "prod-c" || mapped.Resolution != "approved" || mapped.Ignored {
		t.Fatalf("mapped = %+v", mapped)
	}

	// Verify existing banner_patterns on prod-c survived intact.
	exp, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(exp.Definitions["prod-c"]), "banner_patterns") {
		t.Fatalf("banner_patterns lost on prod-c: %s", exp.Definitions["prod-c"])
	}

	// Entries(Source: "nmap") filters to entries with approved Nmap mappings, and Entry("prod-c")
	// includes its mapped NmapEntries.
	nmapFiltered, _, err := st.Entries(t.Context(), store.EntryFilter{Source: source.Nmap}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nmapTotal, err := st.CountEntries(t.Context(), store.EntryFilter{Source: source.Nmap})
	if err != nil {
		t.Fatal(err)
	}
	if len(nmapFiltered) != 1 || nmapTotal != 1 || nmapFiltered[0].Key != "prod-c" {
		t.Fatalf("source=nmap filter got %+v (total %d), want only prod-c", nmapFiltered, nmapTotal)
	}
	detail, err := st.Entry(t.Context(), "prod-c")
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.NmapEntries) != 2 {
		t.Fatalf("prod-c NmapEntries = %+v, want 2 (cpe + product_name)", detail.NmapEntries)
	}

	// Create a new curated product from FreshDaemon.
	v, p := "fresh", "daemon"
	pk, created, err := st.CreateProductFromNmapEntry(t.Context(), store.CreateProductFromNmapRequest{
		Kind: nmap.KindCPE,
		Key:  "cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*",
		Definition: local.Product{
			Name:        "FreshDaemon",
			CPEVendor:   &v,
			CPEProduct:  &p,
			NmapAliases: []string{"FreshDaemon"},
		},
	}, "admin", at.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("CreateProductFromNmapEntry: %v", err)
	}
	if pk != "freshdaemon" || created.ApprovedProductKey != "freshdaemon" || created.Resolution != "approved" {
		t.Fatalf("created = pk=%q %+v", pk, created)
	}
}

// Verifies review finding #3: unignoring writes explicit [] + fresh local_marks so an
// older Git checkout cannot overwrite the unignore, while deploying a checkout with
// explicit [] clears previously deployed ignores.
func TestUnignoreSurvivesOlderCheckoutAndExplicitEmptyClearsDeployedIgnores(t *testing.T) {
	st := setupNmapStore(t, false)

	// 1. Ignore "embedded http server" in live UI and pull into checkout1 (older checkout).
	if _, err := st.SetNmapIgnore(t.Context(), nmap.KindProductName, "embedded http server", "generic_banner", "generic", "admin", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	oldDir := t.TempDir()
	exp1, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := local.WriteFolder(oldDir, exp1); err != nil {
		t.Fatal(err)
	}

	// 2. Unignore in live UI -> writes explicit "[]" + new edit mark on (nmap_ignore, nmap_ignores).
	unig, err := st.DeleteNmapIgnore(t.Context(), nmap.KindProductName, "embedded http server", "admin", at.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if unig.Ignored {
		t.Fatalf("entry still ignored after DeleteNmapIgnore: %+v", unig)
	}

	// 3. Guard against oldDir MUST flag unpulled nmap_ignore:nmap_ignores!
	exp2, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if unpulled := local.Guard(os.DirFS(oldDir), exp2); !slices.Contains(unpulled, "nmap_ignore:nmap_ignores") {
		t.Fatalf("Guard(oldDir) = %v, want nmap_ignore:nmap_ignores", unpulled)
	}

	// 4. Deploying oldDir via ApplyLocal MUST leave live "[]" intact!
	oldBatch, err := local.Read(os.DirFS(oldDir))
	if err != nil {
		t.Fatal(err)
	}
	oldPulled, err := local.ReadPulled(os.DirFS(oldDir))
	if err != nil {
		t.Fatal(err)
	}
	ap, err := st.ApplyLocal(t.Context(), oldBatch, oldPulled, "fp-old", at.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ap.LeftAlone, "nmap_ignore:nmap_ignores") {
		t.Fatalf("ApplyLocal(oldDir) LeftAlone = %v, want nmap_ignore:nmap_ignores", ap.LeftAlone)
	}
	if _, err := st.Merge(t.Context(), ap.ImportID, at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	stillUnig, err := st.NmapEntryByKey(t.Context(), nmap.KindProductName, "embedded http server")
	if err != nil || stillUnig.Ignored {
		t.Fatalf("older checkout overwrote live unignore: %+v %v", stillUnig, err)
	}

	// 5. Pull live "[]" into newDir and deploy to a fresh DB that has the ignore active ->
	// explicit "[]" clears the deployed ignore cleanly!
	newDir := t.TempDir()
	if err := local.WriteFolder(newDir, exp2); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(newDir, local.NmapIgnoresFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("exported empty nmap_ignores.json = %q, want []", raw)
	}
	if unpulled := local.Guard(os.DirFS(newDir), exp2); len(unpulled) != 0 {
		t.Fatalf("Guard(newDir) = %v, want empty", unpulled)
	}

	fresh := setupNmapStore(t, false)
	if _, err := fresh.ApplyLocal(t.Context(), oldBatch, local.Pulled{}, "fp-with-ignore", at.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Merge(t.Context(), 0, at.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if e, err := fresh.NmapEntryByKey(t.Context(), nmap.KindProductName, "embedded http server"); err != nil || !e.Ignored {
		t.Fatalf("fresh DB should have ignore from oldBatch: %+v %v", e, err)
	}
	newBatch, err := local.Read(os.DirFS(newDir))
	if err != nil {
		t.Fatal(err)
	}
	newPulled, err := local.ReadPulled(os.DirFS(newDir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.ApplyLocal(t.Context(), newBatch, newPulled, "fp-cleared", at.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Merge(t.Context(), 0, at.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if e, err := fresh.NmapEntryByKey(t.Context(), nmap.KindProductName, "embedded http server"); err != nil || e.Ignored {
		t.Fatalf("deploying explicit [] did not clear ignore on fresh DB: %+v %v", e, err)
	}

	// 6. Verify ListNmapEntries filtering & summary work cleanly.
	list, err := fresh.ListNmapEntries(t.Context(), store.NmapFilter{Kind: nmap.KindProductName}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if list.Total == 0 || list.Summary.Total == 0 || len(list.Services) == 0 {
		t.Fatalf("unexpected list/summary: %+v", list)
	}
}

// Sanity check that importing a valid batch followed by a failed empty/bad batch never
// wipes existing source = "nmap" records or nmap_entries.
func TestFailedNmapReplacementImportLeavesQueueIntact(t *testing.T) {
	st := setupNmapStore(t, false)
	before, err := st.NmapSummary(t.Context())
	if err != nil || before.Total == 0 {
		t.Fatalf("before summary = %+v %v", before, err)
	}
	if _, err := st.Import(t.Context(), source.Batch{Source: source.Nmap, Version: "bad"}, nil, "cli", at.Add(time.Minute)); err == nil {
		t.Fatal("empty nmap batch succeeded")
	}
	after, err := st.NmapSummary(t.Context())
	if err != nil || after.Total != before.Total {
		t.Fatalf("after summary = %+v, want %+v", after, before)
	}
}
