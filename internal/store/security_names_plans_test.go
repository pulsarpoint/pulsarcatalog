package store

import (
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
)

// Each branch of the two long searches' UNION reads its table through the trigram index in a
// generic plan, for a typed name, for a text of 2,000 characters and for one with no trigram at
// all: one bitmap index scan per branch, no sequential scan. Sequential and plain index scans are
// off, so a branch that the trigram index can answer is answered by it: on tables of this size
// (5,000 rows; 50,000 were tried) the generic plan's default estimates prefer a sequential scan,
// and with only that off, a walk of the primary key. That the planner takes the indexes by
// itself on the real tables, in generic plans and for long texts, was measured on the copy
// database (206,163 names, 55,719 vendors; the outside review's report, round 2).
// SearchSecNames runs these two statements under generic plans
// (TestTheLongSearchesRunUnderGenericPlans).
func TestNameSearchesReadTheirTrigramIndexes(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO sec_vendors (vendor_key, vendor, cves) SELECT 'vendor' || i, 'Vendor ' || i, i FROM generate_series(1, 5000) i`,
		`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			SELECT 'vendor' || (i % 500), 'product ' || i, 'Vendor', 'Product ' || i, 'vendor' || (i % 500) || ' product ' || i, i, TRUE, FALSE
			FROM generate_series(1, 5000) i`,
		`ANALYZE sec_vendors`, `ANALYZE sec_names`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	c, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{`SET plan_cache_mode = force_generic_plan`, `SET enable_seqscan = off`, `SET enable_indexscan = off`, `SET pg_trgm.similarity_threshold = ` + secNamesSimilarityThreshold,
		`SET pg_trgm.word_similarity_threshold = ` + secNamesWordSimilarityThreshold} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	pl := &genericPlans{c: c, t: t}
	q := dbq.New(pl)
	long := strings.Repeat("server x1 ", 200) // 2,000 characters
	for _, text := range []string{"product 12", "microsft", long, strings.Repeat("%", 2000)} {
		p := namekey.ProductKey(text)
		pl.plans = nil
		if _, err := q.SearchSecProducts(ctx, dbq.SearchSecProductsParams{Pattern: likeEscaper.Replace(p), Q: rankWords(p)}); err != nil || len(pl.plans) != 1 {
			t.Fatalf("%.20q: %v, %d plans", text, err, len(pl.plans))
		}
		if n := strings.Count(pl.plans[0], "Bitmap Index Scan on sec_names_search_trgm"); n != 2 || strings.Contains(pl.plans[0], "Seq Scan") {
			t.Errorf("products, %.20q: %d index scans:\n%s", text, n, pl.plans[0])
		}
		k := namekey.VendorKey(text)
		if k == "" {
			continue
		}
		pl.plans = nil
		if _, err := q.SearchSecVendors(ctx, k); err != nil || len(pl.plans) != 1 {
			t.Fatalf("%.20q: %v, %d plans", text, err, len(pl.plans))
		}
		if n := strings.Count(pl.plans[0], "Bitmap Index Scan on sec_vendors_key_trgm"); n != 2 || strings.Contains(pl.plans[0], "Seq Scan") {
			t.Errorf("vendors, %.20q: %d index scans:\n%s", text, n, pl.plans[0])
		}
	}
}

// SearchSecNames runs the two long statements under generic plans from their first run, and
// the two short ones under the plans Postgres chooses (custom for the first five runs): read
// from pg_prepared_statements of the one connection the store has.
func TestTheLongSearchesRunUnderGenericPlans(t *testing.T) {
	st := newStore(t)
	st.db.SetMaxOpenConns(1)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO sec_names_build (cvelist_version, nvd_version, built_at, rule) VALUES ('a', 'b', now(), 1)`,
		`INSERT INTO sec_vendors (vendor_key, vendor, cves) VALUES ('fortinet', 'Fortinet', 1288)`,
		`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
			VALUES ('fortinet', 'fortios', 'Fortinet', 'FortiOS', 'fortinet fortios', 295, TRUE, TRUE)`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"fortinet fortios", "fo"} {
		if _, err := st.SearchSecNames(ctx, text); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.db.QueryContext(ctx, `SELECT statement, generic_plans, custom_plans FROM pg_prepared_statements`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string][2]int64{}
	for rows.Next() {
		var stmt string
		var generic, custom int64
		if err := rows.Scan(&stmt, &generic, &custom); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"SearchSecVendors", "SearchSecVendorsShort", "SearchSecProducts", "SearchSecProductsShort"} {
			if strings.HasPrefix(stmt, "-- name: "+name+" :many") {
				got[name] = [2]int64{generic, custom}
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]int64{"SearchSecVendors": {1, 0}, "SearchSecProducts": {1, 0}, "SearchSecVendorsShort": {0, 1}, "SearchSecProductsShort": {0, 1}}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: %d generic, %d custom plans, want %d and %d", name, got[name][0], got[name][1], w[0], w[1])
		}
	}
}
