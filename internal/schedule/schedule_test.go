package schedule_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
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
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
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
	dsn := dbtest.New(t)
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
	return schedule.Config{Store: st, Catalog: catalog.New(st, nil, r.clk.now), Clock: r.clk.now, Logf: r.log.logf}
}

func (r *rig) count(query string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.d.QueryRowContext(r.t.Context(), query, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// fakeGit writes a script that stands for git: body is its shell text.
func fakeGit(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "git")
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

// blockingGit is a git that notes it started (one line in calls) and waits for the go file.
func blockingGit(t *testing.T) (git, calls, release string) {
	dir := t.TempDir()
	calls, release = filepath.Join(dir, "calls"), filepath.Join(dir, "go")
	git = fakeGit(t, fmt.Sprintf(`echo x >> %q; while [ ! -f %q ]; do sleep 0.02; done`, calls, release))
	return git, calls, release
}

func TestAScheduleHoldsNoTransactionWhileItRuns(t *testing.T) {
	r := newRig(t)
	git, calls, release := blockingGit(t)
	cfg := r.config(r.st)
	cfg.CompanyCollectDir, cfg.Git = t.TempDir(), git
	done := make(chan struct{})
	go func() { defer close(done); schedule.New(cfg).CompanyCollect(context.Background()) }()
	waitFor(t, "the fake git to start", exists(calls))
	// the schedule's lock is a session lock; no connection of the database is in a transaction
	if n := r.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND xact_start IS NOT NULL`); n != 0 {
		t.Errorf("%d connections are in a transaction while git runs", n)
	}
	if n := r.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`); n != 1 {
		t.Errorf("%d advisory locks held while git runs, want the schedule's one", n)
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
	git, calls, release := blockingGit(t)
	_, st2 := openStore(t, r.dsn) // the other server's own pool
	a, b := r.config(r.st), r.config(st2)
	a.CompanyCollectDir, a.Git = t.TempDir(), git
	b.CompanyCollectDir, b.Git = a.CompanyCollectDir, git
	first := make(chan struct{})
	go func() { defer close(first); schedule.New(a).CompanyCollect(context.Background()) }()
	waitFor(t, "the first runner's git", exists(calls))
	schedule.New(b).CompanyCollect(context.Background()) // returns at once: the lock is taken
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-first
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = 'companycollect'`); n != 1 {
		t.Errorf("%d schedule rows, want 1", n)
	}
	raw, err := os.ReadFile(calls)
	if err != nil || strings.Count(string(raw), "x") != 1 {
		t.Errorf("git ran %q times (%v), want once", raw, err)
	}
}

func TestAFailedGitPullIsRecordedWithoutItsOutput(t *testing.T) {
	r := newRig(t)
	git := fakeGit(t, `echo "secret-token-1 https://user:secret-token-2@host/x.git" >&2; echo secret-token-3; exit 3`)
	cfg := r.config(r.st)
	cfg.CompanyCollectDir, cfg.Git = t.TempDir(), git
	schedule.New(cfg).CompanyCollect(t.Context())
	run, ok, err := r.st.ScheduleRun(t.Context(), "companycollect")
	if err != nil || !ok {
		t.Fatalf("no schedule row: %v", err)
	}
	if run.LastError == "" || run.LastFinished.IsZero() {
		t.Fatalf("the failure is not recorded: %+v", run)
	}
	for _, s := range []string{run.LastError, run.LastResult, r.log.String()} {
		if strings.Contains(s, "secret-token") {
			t.Errorf("git's output reached a record or a log: %q", s)
		}
	}
	if r.log.String() == "" {
		t.Error("the failure is not logged")
	}
	if n := r.count(`SELECT count(*) FROM imports`); n != 0 {
		t.Errorf("%d imports after a failed pull", n)
	}
}

// gitIn runs real git in dir.
func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)
	if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestCompanyCollectSkipsAnUnchangedFingerprint(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not on PATH")
	}
	r := newRig(t)
	origin := t.TempDir()
	for _, f := range []string{"technologies.json", "categories.json", "vendors.json", "technology_vendors.json", "technology_aliases.json"} {
		copyFile(t, filepath.Join(testdata.Path("companycollect"), companycollect.CustomDir, f), filepath.Join(origin, companycollect.CustomDir, f))
	}
	copyFile(t, filepath.Join(testdata.Path("companycollect"), companycollect.SignalsFile), filepath.Join(origin, companycollect.SignalsFile))
	gitIn(t, origin, "init", "-q")
	gitIn(t, origin, "add", "-A")
	gitIn(t, origin, "commit", "-q", "-m", "one")
	checkout := filepath.Join(t.TempDir(), "checkout")
	if out, err := exec.Command("git", "clone", "-q", origin, checkout).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	cfg := r.config(r.st)
	cfg.CompanyCollectDir = checkout
	s := schedule.New(cfg)
	imports := func() int { return r.count(`SELECT count(*) FROM imports WHERE source = 'companycollect'`) }

	s.CompanyCollect(t.Context())
	if imports() != 1 {
		t.Fatalf("the first run made %d imports, log: %s", imports(), r.log.String())
	}
	s.CompanyCollect(t.Context()) // not due yet: a day has not passed
	r.clk.add(25 * time.Hour)
	s.CompanyCollect(t.Context()) // due, the files are the same
	if imports() != 1 {
		t.Errorf("an unchanged fingerprint was imported again (%d imports)", imports())
	}
	// the files change upstream
	p := filepath.Join(origin, companycollect.CustomDir, "technology_aliases.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, origin, "commit", "-q", "-am", "two")
	r.clk.add(25 * time.Hour)
	s.CompanyCollect(t.Context())
	if imports() != 2 {
		t.Errorf("a changed fingerprint made %d imports in all, want 2; log: %s", imports(), r.log.String())
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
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

func TestBackupWritesADump(t *testing.T) {
	path, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Skip("pg_dump is not on PATH: nothing to check; the runtime image installs pg_dump 18")
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil || !strings.HasPrefix(string(out), "pg_dump (PostgreSQL) 18") {
		t.Fatalf("pg_dump is %q (%v); the runtime image must have pg_dump 18, the server's major version", out, err)
	}
	r := newRig(t)
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	cfg := r.config(r.st)
	cfg.BackupBucket, cfg.DatabaseURL = bk, r.dsn
	schedule.New(cfg).Backup(t.Context())
	got, err := bk.ReadAll(t.Context(), "backups/2026-12-07.dump")
	if err != nil {
		t.Fatalf("no dump in the bucket: %v; log: %s", err, r.log.String())
	}
	if !strings.HasPrefix(string(got), "PGDMP") {
		t.Errorf("the object is not a custom-format dump: %.20q", got)
	}
	run, _, _ := r.st.ScheduleRun(t.Context(), "backup")
	if run.LastError != "" {
		t.Errorf("last_error %q", run.LastError)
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
