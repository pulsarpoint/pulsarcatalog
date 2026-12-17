package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"
)

// A registry import whose merge failed is merged by the next tick (not imported again), the
// version that tick makes names its version as the registry's, and the tick pushes it to the
// target that is behind.
func TestATickMergesAnImportWhoseMergeFailed(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	dir := t.TempDir()
	open := func() *blob.Bucket {
		b, err := fileblob.OpenBucket(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	svc := catalog.New(st, func() time.Time { return now }, catalog.WithKey(key),
		catalog.WithOpener(func(publish.S3) (*blob.Bucket, error) { return open(), nil }))

	b, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	b.Version = "run-1"
	if _, _, _, err := svc.Import(ctx, b, nil, "test"); err != nil {
		t.Fatal(err)
	}
	// the target is added after version 1, before the background starts: only the tick pushes to it
	if _, err := svc.AddTarget(ctx, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "catalog",
		AccessKey: "a", SecretKey: "s"}, "owner"); err != nil {
		t.Fatal(err)
	}
	bg, stop := context.WithCancel(ctx)
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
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
	bk := open()
	defer bk.Close()
	var raw []byte
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) { // the bound only keeps a broken test from hanging
		if raw, err = bk.ReadAll(ctx, publish.LatestKey); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("latest.json: %v; log %q", err, logs.String())
		}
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
	// the tick pushes the templates too (no source is published yet: a pointer that names none)
	svc.Wait()
	if raw, err = bk.ReadAll(ctx, publish.NucleiLatestKey); err != nil {
		t.Fatalf("%s: %v; log %q", publish.NucleiLatestKey, err, logs.String())
	}
	var np publish.NucleiPointer
	if err := json.Unmarshal(raw, &np); err != nil || np.Format != publish.NucleiFormat || len(np.Sources) != 0 {
		t.Fatalf("%s: %v", raw, err)
	}
}

// While an import is being written (it holds the templates' lock past the store's wait) the
// tick neither makes nor pushes the templates, says so in one line, and records no failure on
// a target; the next tick makes and pushes them.
func TestATickWhileAnImportIsWrittenWaitsForTheNext(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	dir := t.TempDir()
	open := func() *blob.Bucket {
		b, err := fileblob.OpenBucket(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := secret.ParseKey(strings.Repeat("0a", 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var logs bytes.Buffer
	logf := func(f string, a ...any) { // the tick's lines and the service's (its pushes run in the background)
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(&logs, f+"\n", a...)
	}
	logged := func() string {
		mu.Lock()
		defer mu.Unlock()
		return logs.String()
	}
	svc := catalog.New(st, func() time.Time { return now }, catalog.WithKey(key), catalog.WithLog(logf),
		catalog.WithOpener(func(publish.S3) (*blob.Bucket, error) { return open(), nil }))
	// added before the background starts: the add pushes nothing, only the ticks do
	if _, err := svc.AddTarget(ctx, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "catalog",
		AccessKey: "a", SecretKey: "s"}, "owner"); err != nil {
		t.Fatal(err)
	}
	bg, stop := context.WithCancel(ctx)
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	if _, err := d.ExecContext(ctx, `UPDATE nuclei_state SET pending = true`); err != nil { // a change waits
		t.Fatal(err)
	}
	st.SetNucleiWait(50 * time.Millisecond)
	c, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock(7050241)`); err != nil { // as an import being written holds it
		t.Fatal(err)
	}
	publishTick(svc, logf)(ctx)
	svc.Wait()
	if n := strings.Count(logged(), "an import is being written"); n != 1 {
		t.Errorf("%d lines say an import is being written; log %q", n, logged())
	}
	var errText string
	if err := d.QueryRowContext(ctx, `SELECT nuclei_error FROM publish_targets`).Scan(&errText); err != nil || errText != "" {
		t.Errorf("the target's template error %q (%v)", errText, err)
	}
	bk := open()
	defer bk.Close()
	if ok, _ := bk.Exists(ctx, publish.NucleiLatestKey); ok {
		t.Error("templates were pushed while the import was written")
	}
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_unlock(7050241)`); err != nil {
		t.Fatal(err)
	}
	publishTick(svc, logf)(ctx)
	svc.Wait()
	if ok, _ := bk.Exists(ctx, publish.NucleiLatestKey); !ok {
		t.Errorf("the next tick pushed no templates; log %q", logged())
	}
}

// The old tasks are pruned at the first tick of a process and then once a day, not at every tick.
func TestTheTickPrunesOldTasksOnceADay(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	svc := catalog.New(store.New(d), func() time.Time { return now })
	old := func() {
		t.Helper()
		if _, err := d.ExecContext(ctx, `INSERT INTO tasks (kind, started_by, status, started_at, finished_at)
			VALUES ('check', 'owner', 'done', '2026-09-01T10:00:00Z', '2026-09-01T10:01:00Z')`); err != nil {
			t.Fatal(err)
		}
	}
	count := func() (n int) {
		t.Helper()
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM tasks`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tickOnce := publishTick(svc, func(string, ...any) {})
	old()
	tickOnce(ctx)
	if n := count(); n != 0 {
		t.Fatalf("%d tasks after the first tick, the old one is pruned", n)
	}
	old()
	tickOnce(ctx)
	if n := count(); n != 1 {
		t.Fatalf("%d tasks after the second tick, the prune was due only once a day", n)
	}
}
