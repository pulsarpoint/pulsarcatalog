package schedule_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type logs struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logs) logf(f string, a ...any) { l.mu.Lock(); fmt.Fprintf(&l.b, f+"\n", a...); l.mu.Unlock() }
func (l *logs) String() string          { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type rig struct {
	t   *testing.T
	dsn string
	d   *sql.DB
	st  *store.Store
	clk *clock
	log *logs
}

func newRig(t *testing.T) *rig {
	t.Helper()
	return newRigOn(t, dbtest.New(t))
}

// newRigOn is a rig on the database at dsn, which the test prepared (a migration's test).
func newRigOn(t *testing.T, dsn string) *rig {
	t.Helper()
	r := &rig{t: t, dsn: dsn, clk: &clock{t: time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC)}, log: &logs{}}
	r.d, r.st = openStore(t, dsn)
	return r
}

func openStore(t *testing.T, dsn string) (*sql.DB, *store.Store) {
	t.Helper()
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, store.New(d)
}

func (r *rig) config(st *store.Store) schedule.Config {
	return schedule.Config{Store: st, Catalog: catalog.New(st, r.clk.now), Clock: r.clk.now, Logf: r.log.logf}
}

func (r *rig) count(query string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.d.QueryRowContext(r.t.Context(), query, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// fakeCommand writes a script that stands for a command the jobs run (pg_dump): body is its
// shell text.
func fakeCommand(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "command")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func exists(p string) func() bool {
	return func() bool { _, err := os.Stat(p); return err == nil }
}

// blockingCommand is a command that notes it started (one line in calls) and waits for the go
// file.
func blockingCommand(t *testing.T) (cmd, calls, release string) {
	dir := t.TempDir()
	calls, release = filepath.Join(dir, "calls"), filepath.Join(dir, "go")
	cmd = fakeCommand(t, fmt.Sprintf(`echo x >> %q; while [ ! -f %q ]; do sleep 0.02; done`, calls, release))
	return cmd, calls, release
}

func TestAScheduleHoldsNoTransactionWhileItRuns(t *testing.T) {
	r := newRig(t)
	pgDump, calls, release := blockingCommand(t)
	cfg := r.backupConfig(memBucket(t), pgDump)
	done := make(chan struct{})
	go func() { defer close(done); schedule.New(cfg).Backup(context.Background()) }()
	waitFor(t, "the fake pg_dump to start", exists(calls))
	// the schedule's lock is a session lock; no connection of the database is in a transaction
	if n := r.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND xact_start IS NOT NULL`); n != 0 {
		t.Errorf("%d connections are in a transaction while pg_dump runs", n)
	}
	if n := r.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`); n != 1 {
		t.Errorf("%d advisory locks held while pg_dump runs, want the schedule's one", n)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-done
	if n := r.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`); n != 0 {
		t.Errorf("%d advisory locks held after the run", n)
	}
}

func TestOneServerRunsASchedule(t *testing.T) {
	r := newRig(t)
	pgDump, calls, release := blockingCommand(t)
	_, st2 := openStore(t, r.dsn) // the other server's own pool
	bk := memBucket(t)
	a := r.backupConfig(bk, pgDump)
	b := a
	b.Store = st2
	first := make(chan struct{})
	go func() { defer close(first); schedule.New(a).Backup(context.Background()) }()
	waitFor(t, "the first runner's pg_dump", exists(calls))
	schedule.New(b).Backup(context.Background()) // returns at once: the lock is taken
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-first
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'backup'`); n != 1 {
		t.Errorf("%d schedule rows, want 1", n)
	}
	raw, err := os.ReadFile(calls)
	if err != nil || strings.Count(string(raw), "x") != 1 {
		t.Errorf("pg_dump ran %q times (%v), want once", raw, err)
	}
}

func put(t *testing.T, bk *blob.Bucket, key, body string) {
	t.Helper()
	if err := bk.WriteAll(t.Context(), key, []byte(body), nil); err != nil {
		t.Fatal(err)
	}
}

func providerDoc(slug string) string {
	return `{"version":"provider-recon/v1","slug":"` + slug + `","display_name":"` + slug + `","category":"x","aliases":[],"provider_keys":[],"services":[],"candidates":[]}`
}

func TestRegistryImportsOnlyANewRun(t *testing.T) {
	r := newRig(t)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	index := func(run string) string {
		return `{"runs":[{"run_id":"` + run + `","published_at":"2026-12-02T00:00:00Z"}],"providers":["acme"]}`
	}
	put(t, bk, "changes/index.json", index("r1"))
	put(t, bk, "providers/acme/latest.json", providerDoc("acme"))
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	imports := func() int { return r.count(`SELECT count(*) FROM imports WHERE source = 'registry'`) }

	s.Registry(t.Context())
	if imports() != 1 {
		t.Fatalf("the first tick made %d imports; log: %s", imports(), r.log.String())
	}
	s.Registry(t.Context()) // the same run
	if imports() != 1 {
		t.Errorf("the same run was imported again (%d imports)", imports())
	}
	put(t, bk, "changes/index.json", index("r2"))
	s.Registry(t.Context())
	if imports() != 2 {
		t.Errorf("a new run made %d imports in all, want 2", imports())
	}
}

// A run whose import was stored but whose merge failed is merged by the next tick, not
// imported again and not taken as done; the schedule's run says so.
func TestRegistryMergesARunWhoseMergeFailed(t *testing.T) {
	r := newRig(t)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"r1","published_at":"2026-12-02T00:00:00Z"}],"providers":["acme"]}`)
	put(t, bk, "providers/acme/latest.json", providerDoc("acme"))
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	s.Registry(t.Context())
	if _, err := r.d.ExecContext(t.Context(), `UPDATE imports SET status = 'merge_failed', error = 'x' WHERE source = 'registry'`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.ExecContext(t.Context(), `DELETE FROM catalogue_source_heads WHERE source = 'registry'`); err != nil {
		t.Fatal(err)
	}
	s.Registry(t.Context()) // the same run
	if n := r.count(`SELECT count(*) FROM imports WHERE source = 'registry'`); n != 1 {
		t.Fatalf("the run was imported again (%d imports)", n)
	}
	if n := r.count(`SELECT count(*) FROM imports WHERE source = 'registry' AND status = 'merged' AND error = ''`); n != 1 {
		t.Fatalf("the run was not merged; log: %s", r.log.String())
	}
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'registry' AND last_result LIKE 'merged r1%'`); n != 1 {
		t.Fatalf("the run's result does not say it merged r1; log: %s", r.log.String())
	}
	s.Registry(t.Context())
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'registry' AND last_result = 'no new run'`); n != 1 {
		t.Fatal("a merged run is not taken as done")
	}
}

// A database address pg_dump cannot use fails the backup before the bucket's writer is opened:
// the bucket holds nothing, not even a temporary file.
func TestBackupWithABadDatabaseAddressLeavesTheBucketEmpty(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	bk, err := fileblob.OpenBucket(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bk.Close() })
	cfg := r.config(r.st)
	cfg.BackupBucket, cfg.DatabaseURL = bk, "host=x dbname=y password=secret"
	schedule.New(cfg).Backup(t.Context())
	run, ok, err := r.st.ScheduleRun(t.Context(), "backup")
	if err != nil || !ok || run.LastError == "" || strings.Contains(run.LastError, "secret") {
		t.Fatalf("the failure is not recorded: %+v %v %v", run, ok, err)
	}
	var left []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			left = append(left, p)
		}
		return nil
	})
	if len(left) != 0 {
		t.Errorf("the bucket directory holds %v", left)
	}
}

// "Import now" on the Imports page runs the poll's job at once under the poll's lock: the new
// run is imported (recorded as the person who pressed it), the same run again is "no new run",
// and the page reads the last check.
func TestStartRegistryRunsThePollNow(t *testing.T) {
	r := newRig(t)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"r1","published_at":"2026-12-02T00:00:00Z"}],"providers":["acme"]}`)
	put(t, bk, "providers/acme/latest.json", providerDoc("acme"))
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	if !s.RegistryConfigured() {
		t.Fatal("a bucket is set: configured")
	}
	if run, err := s.RegistryRun(t.Context()); err != nil || run.Ran {
		t.Fatalf("before: %+v %v", run, err)
	}
	work, err := s.StartRegistry(t.Context(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	if run, err := s.RegistryRun(t.Context()); err != nil || !run.Running {
		t.Errorf("not running while its work waits: %+v %v", run, err)
	}
	work()
	if n := r.count(`SELECT count(*) FROM imports WHERE source = 'registry' AND imported_by = 'owner' AND status = 'merged'`); n != 1 {
		t.Fatalf("%d imports by owner; log: %s", n, r.log.String())
	}
	run, err := s.RegistryRun(t.Context())
	if err != nil || run.Running || run.Error != "" || !strings.HasPrefix(run.Result, "imported r1") || run.Finished.IsZero() {
		t.Fatalf("after: %+v %v", run, err)
	}
	work, err = s.StartRegistry(t.Context(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	work()
	if run, _ := s.RegistryRun(t.Context()); run.Result != "no new run" {
		t.Errorf("the same run again: %+v", run)
	}
}

// While the poll runs (its lock is held, here or on another server) "Import now" is refused,
// and without a registry bucket it says so.
func TestStartRegistryRefusals(t *testing.T) {
	r := newRig(t)
	if _, err := schedule.New(r.config(r.st)).StartRegistry(t.Context(), "owner"); !errors.Is(err, schedule.ErrRegistryNotConfigured) {
		t.Fatalf("no bucket: %v", err)
	}
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	l, taken, err := r.st.TryLockSchedule(t.Context(), "registry")
	if err != nil || !taken {
		t.Fatal(err)
	}
	if _, err := s.StartRegistry(t.Context(), "owner"); !errors.Is(err, schedule.ErrRegistryBusy) {
		t.Fatalf("while the poll runs: %v", err)
	}
	if run, err := s.RegistryRun(t.Context()); err != nil || run.Ran {
		t.Errorf("a refused start is recorded: %+v %v", run, err)
	}
	l.Release()
}

// A registry bucket that cannot be read ends the check with a reason, and nothing is imported.
func TestStartRegistryRecordsAFailure(t *testing.T) {
	r := newRig(t)
	bk := memblob.OpenBucket(nil) // no changes/index.json
	t.Cleanup(func() { bk.Close() })
	cfg := r.config(r.st)
	cfg.RegistryBucket = bk
	s := schedule.New(cfg)
	work, err := s.StartRegistry(t.Context(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	work()
	run, err := s.RegistryRun(t.Context())
	if err != nil || run.Error == "" || run.Running {
		t.Fatalf("%+v %v", run, err)
	}
	if n := r.count(`SELECT count(*) FROM imports`); n != 0 {
		t.Errorf("%d imports", n)
	}
}
