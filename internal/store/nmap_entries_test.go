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

func TestUnmapAndRemapNmapEntry(t *testing.T) {
	st := setupNmapStore(t, false)

	// Add a second living product prod-d via CreateProductFromNmapEntry.
	v, p := "fresh", "daemon"
	if _, _, err := st.CreateProductFromNmapEntry(t.Context(), store.CreateProductFromNmapRequest{
		Kind: nmap.KindCPE,
		Key:  "cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*",
		Definition: local.Product{
			Name:        "Prod D",
			CPEVendor:   &v,
			CPEProduct:  &p,
			NmapAliases: []string{"FreshDaemon"},
		},
	}, "admin", at.Add(time.Minute)); err != nil {
		t.Fatalf("create prod-d: %v", err)
	}

	fooCPE := "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"
	// 1. Map fooCPE + "Foo Daemon" onto prod-c.
	mapped, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        fooCPE,
		ProductKey: "prod-c",
		AddAliases: []string{"Foo Daemon"},
	}, "admin", at.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("initial map: %v", err)
	}
	if mapped.ApprovedProductKey != "prod-c" {
		t.Fatalf("initial mapped = %+v", mapped)
	}

	// 2. Remap product_name "foo daemon" directly from prod-c to prod-d in one transaction.
	remappedName, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindProductName,
		Key:        "foo daemon",
		ProductKey: "prod-d",
	}, "admin", at.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("remap product_name: %v", err)
	}
	if remappedName.ApprovedProductKey != "prod-d" || remappedName.Resolution != "approved" {
		t.Fatalf("remappedName = %+v", remappedName)
	}
	prodC, err := st.Entry(t.Context(), "prod-c")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(prodC.NmapAliases, "Foo Daemon") {
		t.Fatalf("prod-c still has Foo Daemon after remap: %v", prodC.NmapAliases)
	}
	// Existing CPE on prod-c is preserved.
	if !slices.Contains(prodC.CPEs, fooCPE) {
		t.Fatalf("prod-c lost fooCPE after remapping only name: %v", prodC.CPEs)
	}

	// 3. Remap fooCPE directly from prod-c to prod-d.
	remappedCPE, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        fooCPE,
		ProductKey: "prod-d",
	}, "admin", at.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("remap cpe: %v", err)
	}
	if remappedCPE.ApprovedProductKey != "prod-d" || remappedCPE.Resolution != "approved" {
		t.Fatalf("remappedCPE = %+v", remappedCPE)
	}
	prodC, err = st.Entry(t.Context(), "prod-c")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(prodC.CPEs, fooCPE) {
		t.Fatalf("prod-c still has fooCPE after remap: %v", prodC.CPEs)
	}
	// Existing banner_patterns on prod-c survived both edits, and stale CPE fields were removed.
	exp, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(exp.Definitions["prod-c"]), "banner_patterns") {
		t.Fatalf("prod-c lost banner_patterns: %s", exp.Definitions["prod-c"])
	}
	if strings.Contains(string(exp.Definitions["prod-c"]), "cpe_vendor") || strings.Contains(string(exp.Definitions["prod-c"]), "cpe_product") {
		t.Fatalf("prod-c retained stale cpe_vendor/cpe_product: %s", exp.Definitions["prod-c"])
	}

	// 4. Unmap primary CPE (fresh:daemon) from prod-d: foo:daemon alias should be promoted
	// to primary cpe_vendor/cpe_product and fresh:daemon should become unapproved.
	freshCPE := "cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*"
	unmappedFresh, err := st.UnmapNmapEntry(t.Context(), nmap.KindCPE, freshCPE, "admin", at.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("unmap primary cpe: %v", err)
	}
	if unmappedFresh.ApprovedProductKey != "" || unmappedFresh.Resolution == "approved" {
		t.Fatalf("unmappedFresh = %+v", unmappedFresh)
	}
	prodD, err := st.Entry(t.Context(), "prod-d")
	if err != nil {
		t.Fatal(err)
	}
	if prodD.CPEVendor != "foo" || prodD.CPEProduct != "daemon" {
		t.Fatalf("prod-d primary CPE after promotion = %q:%q, want foo:daemon", prodD.CPEVendor, prodD.CPEProduct)
	}

	// 5. Unmap product_name "foo daemon" from prod-d.
	unmappedName, err := st.UnmapNmapEntry(t.Context(), nmap.KindProductName, "foo daemon", "admin", at.Add(6*time.Minute))
	if err != nil {
		t.Fatalf("unmap product_name: %v", err)
	}
	if unmappedName.ApprovedProductKey != "" {
		t.Fatalf("unmappedName = %+v", unmappedName)
	}

	// 6. Unmapping an already-unmapped entry fails with ErrBadInput.
	if _, err := st.UnmapNmapEntry(t.Context(), nmap.KindProductName, "foo daemon", "admin", at.Add(7*time.Minute)); !errors.Is(err, store.ErrBadInput) {
		t.Fatalf("unmapping unmapped entry got %v, want ErrBadInput", err)
	}

	// 7. Remap and unmap must leave UnmergedImports empty.
	if unmerged, err := st.UnmergedImports(t.Context()); err != nil || len(unmerged) != 0 {
		t.Fatalf("UnmergedImports = %v (err=%v), want empty", unmerged, err)
	}
}

func TestUpstreamCPEPreservationAndUnmapRefusal(t *testing.T) {
	st := setupNmapStore(t, false)
	// Add a Wappalyzer technology owning cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:* and a second
	// Nmap CPE entry for cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*.
	wapBatch := source.Batch{
		Source:  source.Wappalyzer,
		Version: "w1",
		Records: []source.Record{
			rec("technology", "Upstream Foo", `{"cpe":"cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"}`),
		},
	}
	if _, err := st.Import(t.Context(), wapBatch, nil, "test", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), 0, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	fooCPE := "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"
	freshCPE := "cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*"

	// Confirm foo:daemon is approved on upstream-foo via Wappalyzer.
	ne, err := st.NmapEntryByKey(t.Context(), nmap.KindCPE, fooCPE)
	if err != nil {
		t.Fatal(err)
	}
	if ne.ApprovedProductKey != "upstream-foo" || ne.Resolution != "approved" {
		t.Fatalf("expected fooCPE owned by upstream-foo, got %+v", ne)
	}

	// 1. Unmapping an upstream-owned CPE must be refused with ErrBadInput.
	if _, err := st.UnmapNmapEntry(t.Context(), nmap.KindCPE, fooCPE, "admin", at.Add(2*time.Minute)); !errors.Is(err, store.ErrBadInput) {
		t.Fatalf("unmap upstream CPE got %v, want ErrBadInput", err)
	}

	// 2. Remapping an upstream-owned CPE onto prod-c must be refused with ErrClaimConflict.
	if _, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        fooCPE,
		ProductKey: "prod-c",
	}, "admin", at.Add(3*time.Minute)); !errors.Is(err, store.ErrClaimConflict) {
		t.Fatalf("remap upstream CPE got %v, want ErrClaimConflict", err)
	}

	// 3. Mapping an additional CPE (fresh:daemon) onto upstream-foo must NOT shadow
	// Wappalyzer's primary foo:daemon CPE — both CPEs must remain on upstream-foo.
	mappedFresh, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind:       nmap.KindCPE,
		Key:        freshCPE,
		ProductKey: "upstream-foo",
	}, "admin", at.Add(4*time.Minute))
	if err != nil {
		t.Fatalf("map freshCPE onto upstream-foo: %v", err)
	}
	if mappedFresh.ApprovedProductKey != "upstream-foo" {
		t.Fatalf("mappedFresh = %+v", mappedFresh)
	}
	upstream, err := st.Entry(t.Context(), "upstream-foo")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(upstream.CPEs, fooCPE) || !slices.Contains(upstream.CPEs, freshCPE) {
		t.Fatalf("upstream-foo CPEs = %v, want both %q and %q", upstream.CPEs, fooCPE, freshCPE)
	}
	if upstream.CPEVendor != "foo" || upstream.CPEProduct != "daemon" {
		t.Fatalf("upstream-foo primary CPE = %q:%q, want foo:daemon", upstream.CPEVendor, upstream.CPEProduct)
	}
}

// An nmap entry is an application name: mapping it onto a product whose own pair is an o:
// name adds it to cpe_aliases and leaves the pair and cpe_part alone; unmapping removes only it.
func TestNmapMappingLeavesAnOSPairAlone(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	if _, err := st.ApplyLocal(t.Context(), folder(
		rec("product", "os-c", `{"name":"OS C","cpe_part":"o","cpe_vendor":"foo","cpe_product":"daemon"}`),
	), local.Pulled{}, "fp-init", at); err != nil {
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

	const fooCPE = "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"
	const fooOS = "cpe:2.3:o:foo:daemon:*:*:*:*:*:*:*:*"
	def := func() string {
		exp, err := st.ExportLocal(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return string(exp.Definitions["os-c"])
	}
	if _, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{
		Kind: nmap.KindCPE, Key: fooCPE, ProductKey: "os-c",
	}, "admin", at.Add(time.Minute)); err != nil {
		t.Fatalf("map: %v", err)
	}
	got := def()
	for _, want := range []string{`"cpe_part":"o"`, `"cpe_vendor":"foo"`, `"cpe_product":"daemon"`, `"cpe_aliases":["` + fooCPE + `"]`} {
		if !strings.Contains(strings.ReplaceAll(got, " ", ""), want) {
			t.Fatalf("after map, missing %s in %s", want, got)
		}
	}
	e, err := st.Entry(t.Context(), "os-c")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(e.CPEs, fooCPE) || !slices.Contains(e.CPEs, fooOS) {
		t.Fatalf("CPEs = %v", e.CPEs)
	}

	if _, err := st.UnmapNmapEntry(t.Context(), nmap.KindCPE, fooCPE, "admin", at.Add(2*time.Minute)); err != nil {
		t.Fatalf("unmap: %v", err)
	}
	got = strings.ReplaceAll(def(), " ", "")
	for _, want := range []string{`"cpe_part":"o"`, `"cpe_vendor":"foo"`, `"cpe_product":"daemon"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("after unmap, missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "cpe_aliases") {
		t.Fatalf("alias not removed: %s", got)
	}
}

const testNmapUpstreamProbes = `
Probe TCP NULL q||
match http m|^HTTP.*Shared| p/Shared Daemon/ cpe:/a:acme:shared/
match http m|^HTTP.*Foo| p/Foo Daemon/ cpe:/a:foo:daemon/
match http m|^HTTP.*Fresh| p/FreshDaemon/ cpe:/a:fresh:daemon/
`

// setupUpstreamPair makes the product "up-prod" whose only CPE pair comes from Wappalyzer.
func setupUpstreamPair(t *testing.T, wappalyzerCPE string) *store.Store {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	if _, err := st.ApplyLocal(t.Context(), folder(), local.Pulled{}, "fp-init", at); err != nil {
		t.Fatal(err)
	}
	b, err := nmap.Parse([]byte(testNmapUpstreamProbes), strings.Repeat("1", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), b, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "w1", Records: []source.Record{
		rec("technology", "Up Prod", `{"cpe":"`+wappalyzerCPE+`"}`)}}, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	return st
}

func upProdCPEs(t *testing.T, st *store.Store) []string {
	t.Helper()
	e, err := st.Entry(t.Context(), "up-prod")
	if err != nil {
		t.Fatal(err)
	}
	return e.CPEs
}

func upProdDefinition(t *testing.T, st *store.Store) string {
	t.Helper()
	exp, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return string(exp.Definitions["up-prod"])
}

// Unmapping an nmap name never promotes a remaining alias over a pair an upstream source gives.
func TestUnmapNeverReplacesAnUpstreamPair(t *testing.T) {
	const fresh = "cpe:2.3:a:fresh:daemon:*:*:*:*:*:*:*:*"
	const shared = "cpe:2.3:a:acme:shared:*:*:*:*:*:*:*:*"
	for _, upstream := range []string{"cpe:2.3:o:foo:daemon:*:*:*:*:*:*:*:*", "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"} {
		t.Run(upstream, func(t *testing.T) {
			st := setupUpstreamPair(t, upstream)
			for i, k := range []string{fresh, shared} {
				if _, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{Kind: nmap.KindCPE, Key: k, ProductKey: "up-prod"},
					"admin", at.Add(time.Duration(i+1)*time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.UnmapNmapEntry(t.Context(), nmap.KindCPE, shared, "admin", at.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
			got := upProdCPEs(t, st)
			if !slices.Contains(got, upstream) || !slices.Contains(got, fresh) || slices.Contains(got, shared) {
				t.Fatalf("CPEs = %v", got)
			}
			def := upProdDefinition(t, st)
			for _, f := range []string{"cpe_vendor", "cpe_product", "cpe_part"} {
				if strings.Contains(def, f) {
					t.Fatalf("the definition has its own %s: %s", f, def)
				}
			}
		})
	}
}

// An application name with the vendor and product of an upstream o: pair is a second name.
func TestMapSameVendorProductOntoAnUpstreamOSPair(t *testing.T) {
	const osName = "cpe:2.3:o:foo:daemon:*:*:*:*:*:*:*:*"
	const appName = "cpe:2.3:a:foo:daemon:*:*:*:*:*:*:*:*"
	st := setupUpstreamPair(t, osName)
	if _, err := st.MapNmapEntryToProduct(t.Context(), store.MapNmapEntryRequest{Kind: nmap.KindCPE, Key: appName, ProductKey: "up-prod"},
		"admin", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got := upProdCPEs(t, st)
	if !slices.Contains(got, osName) || !slices.Contains(got, appName) {
		t.Fatalf("CPEs = %v", got)
	}
	def := upProdDefinition(t, st)
	if !strings.Contains(def, "cpe_aliases") || strings.Contains(def, "cpe_vendor") || strings.Contains(def, "cpe_part") {
		t.Fatalf("definition: %s", def)
	}
}

// The part of an entry without a pair is empty; with a pair it is the pair's.
func TestEntryPartIsEmptyWithoutAPair(t *testing.T) {
	st := setupUpstreamPair(t, "cpe:2.3:o:foo:daemon:*:*:*:*:*:*:*:*")
	if _, err := st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "w2", Records: []source.Record{
		rec("technology", "Up Prod", `{"cpe":"cpe:2.3:o:foo:daemon:*:*:*:*:*:*:*:*"}`),
		rec("technology", "No Pair", `{}`)}}, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(t.Context(), 0, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"up-prod": "o", "no-pair": ""} {
		d, err := st.Entry(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if d.CPEPart != want {
			t.Errorf("%s detail part = %q, want %q", key, d.CPEPart, want)
		}
	}
	rows, _, err := st.Entries(t.Context(), store.EntryFilter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		want := map[string]string{"up-prod": "o", "no-pair": ""}[r.Key]
		if (r.Key == "up-prod" || r.Key == "no-pair") && r.CPEPart != want {
			t.Errorf("%s row part = %q, want %q", r.Key, r.CPEPart, want)
		}
	}
}
