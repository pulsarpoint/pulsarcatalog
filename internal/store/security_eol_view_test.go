package store

import (
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// The view test is in package store: it needs the catalogue helpers.
func TestProductEOLViewFollowsTheCatalogueCPE(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	var key string
	if err := st.db.QueryRowContext(ctx, `SELECT key FROM products ORDER BY key LIMIT 1`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"f5", "nginx"}, {"almalinux", "almalinux"}} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ($1, $2, $3, 'test')`, c[0], c[1], key); err != nil {
			t.Fatal(err)
		}
	}
	nginx := security.EOLProduct{Name: "nginx", CPEs: []security.EOLCPE{{Part: "a", Vendor: "f5", Product: "nginx"}}}
	alma := security.EOLProduct{Name: "almalinux", CPEs: []security.EOLCPE{{Part: "o", Vendor: "almalinux", Product: "almalinux"}}}
	if err := st.ReplaceEOL(ctx, "h", []security.EOLProduct{nginx, alma}, 0, 0, time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	rows, err := st.db.QueryContext(ctx, `SELECT product_key, name FROM sec_product_eol ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got [][2]string
	for rows.Next() {
		var k, n string
		if err := rows.Scan(&k, &n); err != nil {
			t.Fatal(err)
		}
		got = append(got, [2]string{k, n})
	}
	if len(got) != 1 || got[0] != [2]string{key, "nginx"} {
		t.Fatalf("view rows %v", got)
	}
}
