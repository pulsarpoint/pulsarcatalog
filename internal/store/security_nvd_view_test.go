package store

import (
	"os"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
)

// The view test is in package store: it needs the catalogue helpers.
func TestProductCVEsViewFollowsNVDMatches(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	var key string
	if err := st.db.QueryRowContext(ctx, `SELECT key FROM products ORDER BY key LIMIT 1`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('openbsd', 'openssh', $1, 'test')`, key); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("../security/testdata/nvd-2024.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var items []security.NVDItem
	if _, _, err := nvd.Read(f, func(it security.NVDItem) error { items = append(items, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, items); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM sec_product_cves WHERE product_key = $1 AND cve_id = 'CVE-2024-6387'`, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 0 {
		t.Fatalf("without a sec_cves row the view shows %d", n)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sec_cves (id, state) VALUES ('CVE-2024-6387', 'published')`); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("published: view shows %d, want 1 (two matches, one row)", n)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE sec_cves SET state = 'rejected' WHERE id = 'CVE-2024-6387'`); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("rejected: view shows %d", n)
	}
}
