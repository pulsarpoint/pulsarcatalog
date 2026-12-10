package store_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestSeedDefinitionsPopulateProductCPEsAndNmapAliases(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyLocal(t.Context(), b, local.Pulled{}, "test", at); err != nil {
		t.Fatal(err)
	}
	rep, err := st.Merge(t.Context(), 0, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DuplicateProductCPEs) != 0 {
		t.Fatalf("seed has duplicate CPEs: %+v", rep.DuplicateProductCPEs)
	}
	if len(rep.DuplicateNmapAliases) != 0 {
		t.Fatalf("seed has duplicate Nmap aliases: %+v", rep.DuplicateNmapAliases)
	}

	nginx, err := st.Entry(t.Context(), "nginx")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nginx.CPEs, "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*") ||
		!slices.Contains(nginx.CPEs, "cpe:2.3:a:igor_sysoev:nginx:*:*:*:*:*:*:*:*") {
		t.Errorf("nginx CPEs = %v", nginx.CPEs)
	}
	if !slices.Contains(nginx.NmapAliases, "nginx") {
		t.Errorf("nginx NmapAliases = %v", nginx.NmapAliases)
	}

	openssh, err := st.Entry(t.Context(), "openssh")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(openssh.CPEs, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*") {
		t.Errorf("openssh CPEs = %v", openssh.CPEs)
	}
	if !slices.Contains(openssh.NmapAliases, "OpenSSH") {
		t.Errorf("openssh NmapAliases = %v", openssh.NmapAliases)
	}

	iis, err := st.Entry(t.Context(), "iis")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(iis.CPEs, "cpe:2.3:a:microsoft:ftp_service:*:*:*:*:*:*:*:*") {
		t.Errorf("iis CPEs = %v", iis.CPEs)
	}
	if !slices.Contains(iis.NmapAliases, "Microsoft ftpd") {
		t.Errorf("iis NmapAliases = %v", iis.NmapAliases)
	}

	httpapi, err := st.Entry(t.Context(), "microsoft-httpapi")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(httpapi.NmapAliases, "Microsoft HTTPAPI httpd") {
		t.Errorf("microsoft-httpapi NmapAliases = %v", httpapi.NmapAliases)
	}

	// Verify nmap_aliases are isolated from product_aliases (web/mail lookup unaffected).
	var leaked int
	if err := d.QueryRowContext(t.Context(),
		`SELECT count(*) FROM product_aliases WHERE lower(alias) IN ('redis key-value store', 'postfix smtpd')`).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Errorf("found %d nmap_aliases leaked into product_aliases", leaked)
	}
}

func TestProposalCPEAndNmapAliasLifecycleAndCollisionRefusal(t *testing.T) {
	st, _ := proposalCatalogue(t,
		rec("product", "exim", `{"name":"Exim","banner_patterns":["(?i)\\bexim\\b"]}`),
		rec("product", "openssh", `{"name":"OpenSSH","cpe_vendor":"openbsd","cpe_product":"openssh","nmap_aliases":["OpenSSH"]}`),
	)
	svc := catalog.New(st, proposalClock)

	// 1. Accepting a proposal adding cpe_aliases + nmap_aliases to exim preserves
	// existing banner_patterns, populates product_cpes & product_nmap_aliases, and
	// round-trips through ExportLocal.
	eximDoc := `{
		"name": "Exim",
		"cpe_vendor": "exim",
		"cpe_product": "exim",
		"cpe_aliases": ["cpe:2.3:a:university_of_cambridge:exim:*:*:*:*:*:*:*:*"],
		"nmap_aliases": ["Exim smtpd"],
		"banner_patterns": ["(?i)\\bexim\\b"]
	}`
	id := propose(t, st, definition("exim", eximDoc))
	if _, err := svc.Accept(t.Context(), id, "owner"); err != nil {
		t.Fatalf("accept exim CPE proposal: %v", err)
	}

	exim, err := st.Entry(t.Context(), "exim")
	if err != nil {
		t.Fatal(err)
	}
	wantCPEs := []string{
		"cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*",
		"cpe:2.3:a:university_of_cambridge:exim:*:*:*:*:*:*:*:*",
	}
	if !slices.Equal(exim.CPEs, wantCPEs) {
		t.Errorf("exim CPEs = %v, want %v", exim.CPEs, wantCPEs)
	}
	if !slices.Equal(exim.NmapAliases, []string{"Exim smtpd"}) {
		t.Errorf("exim NmapAliases = %v, want [Exim smtpd]", exim.NmapAliases)
	}

	// ExportLocal round-trip preserves cpe_aliases and nmap_aliases.
	exportDir := t.TempDir()
	exp, err := st.ExportLocal(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := local.WriteFolder(exportDir, exp); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(exportDir, "products", "exim.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cpe_aliases"`) || !strings.Contains(string(raw), `"nmap_aliases"`) {
		t.Fatalf("exported exim.json missing cpe_aliases/nmap_aliases:\n%s", raw)
	}
	if _, err := local.Read(os.DirFS(exportDir)); err != nil {
		t.Fatalf("exported folder failed local.Read: %v", err)
	}

	// 2. Accepting a proposal claiming a CPE already owned by openssh fails cleanly.
	cpeConflict := `{
		"name": "Exim",
		"cpe_vendor": "exim",
		"cpe_product": "exim",
		"cpe_aliases": ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"]
	}`
	id2 := propose(t, st, definition("exim", cpeConflict))
	if _, err := svc.Accept(t.Context(), id2, "owner"); !errors.Is(err, store.ErrProposalCannotApply) {
		t.Fatalf("CPE conflict accept got %v, want ErrProposalCannotApply", err)
	}
	if err := st.Reject(t.Context(), id2, "owner", "conflict", at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// 3. Accepting a proposal claiming an nmap_alias already owned by openssh fails cleanly.
	aliasConflict := `{
		"name": "Exim",
		"nmap_aliases": ["openssh"]
	}`
	id3 := propose(t, st, definition("exim", aliasConflict))
	if _, err := svc.Accept(t.Context(), id3, "owner"); !errors.Is(err, store.ErrProposalCannotApply) {
		t.Fatalf("nmap_alias conflict accept got %v, want ErrProposalCannotApply", err)
	}
}
