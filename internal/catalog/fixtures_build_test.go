//go:build fixtures

package catalog_test

// The builder of testdata/published/ (make fixtures BASELINE=...): each fixture is built in a
// throwaway database of the tests' Postgres, its imports merged and definitions/ applied and
// merged as serve does, then made once (version 1) and pushed to a fileblob target, whose two
// files are copied out. The clock is fixed, so the same inputs give the same bytes.

import (
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// fixtureTime is every fixture's created_at and the time of its imports.
var fixtureTime = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

// forkCommit is the version testdata/fork-mini is imported as.
var forkCommit = strings.Repeat("a", 40)

// legacyTech is the Wappalyzer technology the small fixture imports once and then drops, so
// its product is retired; it is then replaced by the product of Acme.
const legacyTech = "Acme Legacy"

func TestBuildPublishedFixtures(t *testing.T) {
	baseline := os.Getenv("PC_FIXTURE_BASELINE")
	if baseline == "" {
		t.Fatal("PC_FIXTURE_BASELINE is not set: the path of PulsarProtect's internal/provrecon/baseline/provider-recon-baseline.json.gz")
	}
	// the icon objects of both fixtures, written again by each fixture's publish
	icons := testdata.Path("published", "icons")
	if err := os.RemoveAll(icons); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(icons, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Run("small", func(t *testing.T) {
		b := newFixture(t)
		fork, warnings, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), forkCommit)
		if err != nil || len(warnings) != 0 {
			t.Fatal(err, warnings)
		}
		// the fork once had a technology it dropped: its product is retired by the next import
		withLegacy := fork
		withLegacy.Version = strings.Repeat("0", 40)
		withLegacy.Records = append(append([]source.Record{}, fork.Records...), source.Record{Kind: "technology", Key: legacyTech,
			Document: json.RawMessage(`{"cats":[22],"headers":{"Server":"acme-legacy"},"website":"https://acme.example"}`)})
		b.importBatch(withLegacy)
		b.importBatch(fork)
		reg, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
		if err != nil {
			t.Fatal(err)
		}
		b.importBatch(reg)
		b.custom()
		b.definitions()
		retired, target := b.key(`SELECT key FROM products WHERE name = $1 AND retired_at IS NOT NULL`, legacyTech),
			b.key(`SELECT key FROM products WHERE name = 'Acme' AND retired_at IS NULL`)
		if err := b.st.ChangeReplacedBy(t.Context(), retired, target, "fixtures", fixtureTime); err != nil {
			t.Fatal(err)
		}
		b.publish("small")
	})
	t.Run("baseline", func(t *testing.T) {
		b := newFixture(t)
		reg, err := registry.ReadFile(baseline)
		if err != nil {
			t.Fatal(err)
		}
		b.importBatch(reg)
		b.custom()
		b.definitions()
		b.publish("baseline")
	})
}

type fixture struct {
	t  *testing.T
	d  *sql.DB
	st *store.Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return &fixture{t: t, d: d, st: store.New(d)}
}

// key is the one text the query returns.
func (f *fixture) key(query string, args ...any) string {
	f.t.Helper()
	var s string
	if err := f.d.QueryRowContext(f.t.Context(), query, args...).Scan(&s); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
	return s
}

// importBatch imports and merges b without publishing.
func (f *fixture) importBatch(b source.Batch) {
	f.t.Helper()
	res, err := f.st.Import(f.t.Context(), b, nil, "fixtures", fixtureTime)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.Merge(f.t.Context(), res.ID, fixtureTime); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) custom() {
	f.t.Helper()
	b, warnings, err := custom.Read(os.DirFS(testdata.Path("custom")))
	if err != nil || len(warnings) != 0 {
		f.t.Fatal(err, warnings)
	}
	f.importBatch(b)
}

// definitions applies definitions/ and merges it, as serve's start does.
func (f *fixture) definitions() {
	f.t.Helper()
	b, err := local.Read(definitions.FS())
	if err != nil {
		f.t.Fatal(err)
	}
	pulled, err := local.ReadPulled(definitions.FS())
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.ApplyLocal(f.t.Context(), b, pulled, b.Version, fixtureTime); err != nil {
		f.t.Fatal(err)
	}
	svc := catalog.New(f.st, func() time.Time { return fixtureTime })
	if _, err := svc.MergeUnmerged(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
}

// publish makes version 1, pushes it to a fileblob target and copies its two files to
// testdata/published/<name>.json.gz and <name>.latest.json, and its icon objects
// (v1/icons/<sha256>.<ext>) to testdata/published/icons/<sha256>.<ext>.
func (f *fixture) publish(name string) {
	f.t.Helper()
	ctx := f.t.Context()
	dir := f.t.TempDir()
	open := func(publish.S3) (*blob.Bucket, error) { return fileblob.OpenBucket(dir, nil) }
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		f.t.Fatal(err)
	}
	svc := catalog.New(f.st, func() time.Time { return fixtureTime }, catalog.WithKey(key), catalog.WithOpener(open))
	id, err := svc.AddTarget(ctx, catalog.TargetInput{Name: "fixture", Endpoint: "https://fixture.example", Bucket: "fixture",
		AccessKey: "a", SecretKey: "s"}, "fixture")
	if err != nil {
		f.t.Fatal(err)
	}
	if err := svc.SwitchTarget(ctx, id, store.KindCatalogue, true, "fixture"); err != nil {
		f.t.Fatal(err)
	}
	v, res, err := svc.MakeAndPush(ctx)
	if err != nil || v != 1 || len(res) != 1 || res[0].Outcome != catalog.Pushed {
		f.t.Fatalf("made %d, pushed %+v: %v", v, res, err)
	}
	bk, err := fileblob.OpenBucket(dir, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer bk.Close()
	for key, file := range map[string]string{publish.VersionKey(1): name + ".json.gz", publish.LatestKey: name + ".latest.json"} {
		data, err := bk.ReadAll(ctx, key)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(testdata.Path("published", file), data, 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	listed, err := publish.ListIcons(ctx, bk)
	if err != nil {
		f.t.Fatal(err)
	}
	for key := range listed {
		data, err := bk.ReadAll(ctx, key)
		if err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(testdata.Path("published", "icons", strings.TrimPrefix(key, publish.IconsPrefix)), data, 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
}
