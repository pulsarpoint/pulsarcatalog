//go:build measure

package store

// The measurement behind reading the Providers pages straight from the registry's records
// (providers.sql): every query of the pages runs under EXPLAIN ANALYZE on the small fixture
// (2 providers), on the real snapshot (185 providers, 274 services) and on the snapshot ten
// times over (1,850 providers). Run it with
//
//	go test -tags measure -count=1 -run TestMeasureProviderQueries -v ./internal/store/

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// explainer runs every query once under EXPLAIN ANALYZE and logs its plan's head and times,
// then runs it for the caller.
type explainer struct {
	d *sql.DB
	t *testing.T
}

func (x explainer) explain(ctx context.Context, q string, args ...any) {
	rows, err := x.d.QueryContext(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+q, args...)
	if err != nil {
		x.t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			x.t.Fatal(err)
		}
		lines = append(lines, l)
	}
	name := strings.TrimPrefix(strings.SplitN(q, "\n", 2)[0], "-- name: ")
	var times []string
	for _, l := range lines {
		if strings.HasPrefix(l, "Planning Time") || strings.HasPrefix(l, "Execution Time") {
			times = append(times, l)
		}
	}
	x.t.Logf("%-40s %s | %s", name, strings.Join(times, ", "), strings.TrimSpace(lines[0]))
	if os.Getenv("PC_MEASURE_PLANS") != "" {
		x.t.Log("\n" + strings.Join(lines, "\n"))
	}
}

func (x explainer) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return x.d.ExecContext(ctx, q, a...)
}
func (x explainer) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return x.d.PrepareContext(ctx, q)
}
func (x explainer) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	x.explain(ctx, q, a...)
	return x.d.QueryContext(ctx, q, a...)
}
func (x explainer) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	x.explain(ctx, q, a...)
	return x.d.QueryRowContext(ctx, q, a...)
}

func TestMeasureProviderQueries(t *testing.T) {
	small, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	// the snapshot ten times over, each copy's slugs and service keys made unique
	var tenfold []source.Record
	for i := range 10 {
		for _, r := range snap.Records {
			key := fmt.Sprintf("%s-%d", r.Key, i)
			doc := bytes.ReplaceAll(r.Document, []byte(`"slug":"`+r.Key+`"`), []byte(`"slug":"`+key+`"`))
			doc = bytes.ReplaceAll(doc, []byte(`"service_key":"`), []byte(fmt.Sprintf(`"service_key":"c%d.`, i)))
			if !json.Valid(doc) {
				t.Fatal("copy is not JSON")
			}
			tenfold = append(tenfold, source.Record{Kind: r.Kind, Key: key, Document: doc})
		}
	}
	sets := []struct {
		name string
		b    source.Batch
	}{
		{"fixture (2 providers)", small},
		{"snapshot (185 providers)", snap},
		{"snapshot x10 (1850 providers)", source.Batch{Source: source.Registry, Version: "x10", Records: tenfold, Ranges: map[string][]source.Range{}}},
	}
	for _, set := range sets {
		t.Run(set.name, func(t *testing.T) {
			d := storeOn(t, dbtest.New(t))
			ctx := t.Context()
			now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
			if _, err := d.Import(ctx, set.b, nil, "cli", now); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Merge(ctx, 0, now); err != nil {
				t.Fatal(err)
			}
			if _, err := d.db.ExecContext(ctx, `ANALYZE`); err != nil {
				t.Fatal(err)
			}
			m := &Store{db: d.db, q: dbq.New(explainer{d: d.db, t: t})}
			slug := set.b.Records[len(set.b.Records)/2].Key
			for _, f := range []ProviderFilter{{}, {Sort: "rules"}, {Search: "azure", Category: "cloud"}, {HasRanges: "1", Sort: "ranges"}} {
				if _, _, err := m.Providers(ctx, f, 2); err != nil {
					t.Fatal(err)
				}
				if _, err := m.CountProviders(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.ProviderTotals(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := m.ProviderCategories(ctx); err != nil {
				t.Fatal(err)
			}
			for _, f := range []ProviderServiceFilter{{}, {Sort: "provider"}, {Search: "mail", Type: "email_sending"}, {Provider: slug}} {
				if _, _, err := m.ProviderServices(ctx, f, 2); err != nil {
					t.Fatal(err)
				}
				if _, err := m.CountProviderServices(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := m.ProviderServiceTypes(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := m.ProviderNames(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Provider(ctx, slug); err != nil {
				t.Fatal(err)
			}
			if _, _, err := m.ProviderSource(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
