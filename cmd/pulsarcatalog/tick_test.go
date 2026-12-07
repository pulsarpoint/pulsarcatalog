package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// A registry import whose merge failed is merged by the next tick (not imported again), and
// the snapshot that tick publishes names its version as the registry's.
func TestATickMergesAnImportWhoseMergeFailed(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	svc := catalog.New(st, bk, func() time.Time { return now })

	b, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	b.Version = "run-1"
	if _, _, _, err := svc.Import(ctx, b, nil, "test"); err != nil {
		t.Fatal(err)
	}
	b.Version = "run-2"
	res, err := st.Import(ctx, b, nil, "schedule", now)
	if err != nil {
		t.Fatal(err)
	}
	// its merge failed (a database outage): the row says so and nothing was merged
	if _, err := d.ExecContext(ctx, `UPDATE imports SET status = 'merge_failed', error = 'the merge failed' WHERE id = $1`, res.ID); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	publishTick(svc, func(f string, a ...any) { fmt.Fprintf(&logs, f+"\n", a...) })(ctx)

	var status, errText string
	if err := d.QueryRowContext(ctx, `SELECT status, error FROM imports WHERE id = $1`, res.ID).Scan(&status, &errText); err != nil {
		t.Fatal(err)
	}
	if status != "merged" || errText != "" {
		t.Fatalf("after the tick the import is %s (%q); log %q", status, errText, logs.String())
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM imports WHERE source = 'registry'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("%d registry imports (%v)", n, err)
	}
	raw, err := bk.ReadAll(ctx, publish.LatestKey)
	if err != nil {
		t.Fatalf("latest.json: %v; log %q", err, logs.String())
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	gz, err := bk.ReadAll(ctx, publish.VersionKey(p.Version))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	js, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var s publish.Snapshot
	if err := json.Unmarshal(js, &s); err != nil {
		t.Fatal(err)
	}
	if s.Sources["registry"] != "run-2" {
		t.Fatalf("the snapshot names the registry's version %q, want run-2", s.Sources["registry"])
	}
}
