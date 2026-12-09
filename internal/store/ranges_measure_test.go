//go:build measure

package store_test

// The measurements of the address ranges at the real size (57,538 ranges of six providers). Run
// them with
//
//	go test -tags measure -count=1 -v -run 'TestImportOfTheRealSizedRangesIsMeasured|TestAnAddressSearchUsesTheIndex' ./internal/store/

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// realSized is a registry batch the size of the real one's ranges (measured 2026-12-09: the six
// providers with the most ranges), every range in the generator's pattern: 57,538 ranges.
func realSized(t *testing.T, lastSeen string) source.Batch {
	t.Helper()
	b := source.Batch{Source: source.Registry, Version: "big " + lastSeen, Ranges: map[string][]source.Range{}}
	base := 0
	for _, p := range []struct {
		slug     string
		services []int
	}{
		{"akamai", []int{6526}}, {"aws", []int{9000, 3500}}, {"digitalocean", []int{1245}}, {"google", []int{1001, 300}},
		{"linode", []int{5511}}, {"microsoft", []int{20000, 10000, 455}},
	} {
		rec, rs := genProvider(t, p.slug, base, lastSeen, p.services...)
		b.Records = append(b.Records, rec)
		b.Ranges[p.slug] = rs
		base += len(rs)
	}
	return b
}

// The measurement behind writing a provider's ranges in one statement with no batch size: the
// first import of the real-sized set, and the import after every range's last_seen moved
// (every provider is replaced, Microsoft's 30,455 ranges among them). The times are logged
// (go test -v -run TestImportOfTheRealSizedRangesIsMeasured ./internal/store/) and written
// beside InsertProviderRanges (internal/db/queries/ranges.sql); the test asserts the rows, not
// the time.
func TestImportOfTheRealSizedRangesIsMeasured(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	first := realSized(t, "2026-12-01")
	t0 := time.Now()
	if _, err := st.Import(ctx, first, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	firstTook := time.Since(t0)
	next := realSized(t, "2026-12-02")
	t0 = time.Now()
	res, err := st.Import(ctx, next, nil, "cli", at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	againTook := time.Since(t0)
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges`); n != 57538 || res.Ranges != 57538 || res.RangeProviders != 6 {
		t.Fatalf("%d rows; result %+v", n, res)
	}
	if n := countOf(t, d, `SELECT count(*) FROM provider_ranges WHERE provider = 'microsoft' AND last_seen = '2026-12-02'`); n != 30455 {
		t.Fatalf("microsoft has %d ranges of the second import", n)
	}
	// Microsoft alone: its ranges replaced, the others unchanged.
	ms := realSized(t, "2026-12-02")
	_, msR := genProvider(t, "microsoft", 57538-30455, "2026-12-03", 20000, 10000, 455)
	ms.Ranges["microsoft"] = msR
	t0 = time.Now()
	if res, err = st.Import(ctx, ms, nil, "cli", at.Add(2*time.Hour)); err != nil || res.RangeProviders != 1 || res.Ranges != 30455 {
		t.Fatalf("%+v %v", res, err)
	}
	msTook := time.Since(t0)
	t.Logf("57,538 ranges of 6 providers: first import %v, every provider replaced %v; Microsoft's 30,455 replaced alone %v",
		firstTook.Round(time.Millisecond), againTook.Round(time.Millisecond), msTook.Round(time.Millisecond))
}

// planner is a dbq.DBTX that runs each query under EXPLAIN ANALYZE first and keeps the plan.
type planner struct {
	d     *sql.DB
	t     *testing.T
	plans []string
}

func (p *planner) explain(ctx context.Context, q string, a ...any) {
	rows, err := p.d.QueryContext(ctx, "EXPLAIN (ANALYZE) "+q, a...)
	if err != nil {
		p.t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			p.t.Fatal(err)
		}
		lines = append(lines, l)
	}
	p.plans = append(p.plans, strings.Join(lines, "\n"))
}
func (p *planner) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return p.d.ExecContext(ctx, q, a...)
}
func (p *planner) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.d.PrepareContext(ctx, q)
}
func (p *planner) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	p.explain(ctx, q, a...)
	return p.d.QueryContext(ctx, q, a...)
}
func (p *planner) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	p.explain(ctx, q, a...)
	return p.d.QueryRowContext(ctx, q, a...)
}

// On the real-sized table (57,538 ranges) an address or a block is answered through the GiST
// index, in the search across providers and in a provider's list (Microsoft's 30,455), and in
// their counts; the plans' times are logged.
func TestAnAddressSearchUsesTheIndex(t *testing.T) {
	st, d := newStoreDB(t)
	ctx := t.Context()
	if _, err := st.Import(ctx, realSized(t, "2026-12-01"), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `ANALYZE provider_ranges`); err != nil {
		t.Fatal(err)
	}
	// a range of microsoft's: the generator's /24 number 40,000 is 20.156.64.0/24
	addr := store.ReadRangeQuery("20.156.64.77")
	block := store.ReadRangeQuery("20.156.0.0/16")
	p := &planner{d: d, t: t}
	q := dbq.New(p)
	rows, err := q.SearchRangesInBlock(ctx, dbq.SearchRangesInBlockParams{Net: addr.Net, PageLimit: 51})
	if err != nil || len(rows) != 1 || rows[0].Provider != "microsoft" || rows[0].Cidr != "20.156.64.0/24" {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := q.CountSearchRangesInBlock(ctx, dbq.CountSearchRangesInBlockParams{Net: block.Net}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ListProviderRangesInBlock(ctx, dbq.ListProviderRangesInBlockParams{Provider: "microsoft", Net: addr.Net, PageLimit: 51}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.CountProviderRangesInBlock(ctx, dbq.CountProviderRangesInBlockParams{Provider: "microsoft", Net: block.Net}); err != nil {
		t.Fatal(err)
	}
	for i, plan := range p.plans {
		if !strings.Contains(plan, "provider_ranges_cidr") {
			t.Errorf("plan %d does not use the GiST index:\n%s", i, plan)
		}
		lines := strings.Split(plan, "\n")
		t.Logf("plan %d: %s | %s", i, strings.TrimSpace(lines[0]), lines[len(lines)-1])
	}
	t0 := time.Now()
	got, _, err := st.SearchRanges(ctx, store.RangeFilter{Query: "20.156.64.77"}, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	t.Logf("SearchRanges for an address through the store: %v", time.Since(t0).Round(time.Microsecond))
	// the providers' lists count each provider's and service's active ranges from the table
	for name, run := range map[string]func() error{
		"Providers (sort=ranges) with its count and totals": func() error {
			if _, _, err := st.Providers(ctx, store.ProviderFilter{Sort: "ranges"}, 1); err != nil {
				return err
			}
			if _, err := st.CountProviders(ctx, store.ProviderFilter{}); err != nil {
				return err
			}
			_, err := st.ProviderTotals(ctx)
			return err
		},
		"ProviderServices (sort=ranges) with its count": func() error {
			if _, _, err := st.ProviderServices(ctx, store.ProviderServiceFilter{Sort: "ranges"}, 1); err != nil {
				return err
			}
			_, err := st.CountProviderServices(ctx, store.ProviderServiceFilter{})
			return err
		},
		"Provider microsoft": func() error { _, err := st.Provider(ctx, "microsoft"); return err },
	} {
		t0 = time.Now()
		if err := run(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %v", name, time.Since(t0).Round(time.Microsecond))
	}
	// the lists without a block read every row: measured, not asserted
	for _, f := range []store.RangeFilter{{}, {Query: "region-7"}} {
		for _, page := range []int64{1, 1000} {
			t0 = time.Now()
			if _, _, err := st.SearchRanges(ctx, f, page); err != nil {
				t.Fatal(err)
			}
			if _, err := st.CountSearchRanges(ctx, f); err != nil {
				t.Fatal(err)
			}
			t.Logf("SearchRanges %q page %d with its count: %v", f.Query, page, time.Since(t0).Round(time.Microsecond))
		}
	}
}
