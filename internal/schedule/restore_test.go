package schedule_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// withDatabase is dsn with another database name.
func withDatabase(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("the test database address cannot be read")
	}
	u.Path = "/" + name
	return u.String()
}

func liveName(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("the test database address cannot be read")
	}
	return strings.TrimPrefix(u.Path, "/")
}

// server is a connection to the tests' server's maintenance database, which outlives the
// rig's pool (a restore closes it).
func server(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	d, err := db.Open(t.Context(), withDatabase(t, dsn, "postgres"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func databases(t *testing.T, srv *sql.DB, like string) []string {
	t.Helper()
	// not the test's context: a cleanup calls it too
	rows, err := srv.QueryContext(context.Background(), `SELECT datname FROM pg_database WHERE datname LIKE $1 ORDER BY 1`, like)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func users(t *testing.T, dsn string) []string {
	t.Helper()
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rows, err := d.QueryContext(t.Context(), `SELECT username FROM users ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("the temporary directory holds %v", left)
	}
}

// restoreRig is a rig whose backup is on with the real pg_dump and pg_restore and whose
// restarts are counted.
type restoreRig struct {
	*rig
	bk       *blob.Bucket
	cfg      schedule.Config
	s        *schedule.Schedules
	srv      *sql.DB
	live     string
	restarts int
}

func newRestoreRig(t *testing.T) *restoreRig {
	t.Helper()
	needPgTools(t)
	r := newRig(t)
	rr := &restoreRig{rig: r, bk: memBucket(t), srv: server(t, r.dsn), live: liveName(t, r.dsn)}
	rr.cfg = r.backupConfig(rr.bk, "")
	rr.cfg.Restart = func() { rr.restarts++ }
	rr.s = schedule.New(rr.cfg)
	// whatever a failing test leaves: the restore's working databases and the kept ones
	t.Cleanup(func() {
		for _, n := range databases(t, rr.srv, rr.live+"\\_%") {
			rr.srv.Exec(`DROP DATABASE IF EXISTS ` + pgx.Identifier{n}.Sanitize() + ` WITH (FORCE)`)
		}
	})
	return rr
}

func (rr *restoreRig) addUser(name string) {
	rr.t.Helper()
	if err := rr.st.AddUser(rr.t.Context(), name, "h", rr.clk.now()); err != nil {
		rr.t.Fatal(err)
	}
}

// backup takes a manual backup and returns its name.
func (rr *restoreRig) backup(s *schedule.Schedules) string {
	rr.t.Helper()
	run, err := s.StartBackup(rr.t.Context())
	if err != nil {
		rr.t.Fatal(err)
	}
	run()
	d, err := s.Dumps(rr.t.Context())
	if err != nil || len(d) == 0 {
		rr.t.Fatalf("no dump: %v; log: %s", err, rr.log.String())
	}
	return d[0].Name
}

// untouched checks that a refused or failed restore left everything as it was.
func (rr *restoreRig) untouched(wantUsers []string) {
	rr.t.Helper()
	if got := users(rr.t, rr.dsn); strings.Join(got, ",") != strings.Join(wantUsers, ",") {
		rr.t.Errorf("the live database's users are %v, want %v", got, wantUsers)
	}
	if left := databases(rr.t, rr.srv, rr.live+"\\_%"); len(left) != 0 {
		rr.t.Errorf("databases left behind: %v", left)
	}
	if rr.restarts != 0 {
		rr.t.Errorf("%d restarts", rr.restarts)
	}
	emptyDir(rr.t, rr.cfg.TempDir)
}

func TestARestoreReplacesTheLiveDatabaseAndKeepsTheOldOne(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	rr.addUser("kept")
	name := rr.backup(rr.s)
	rr.addUser("later") // changed after the dump
	if err := rr.st.CreateSession(ctx, "token-hash", "kept", rr.clk.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("%d restarts after the swap, want 1; log: %s", rr.restarts, rr.log.String())
	}
	before := store.BeforeName(rr.live, rr.clk.now())
	if got := users(t, rr.dsn); strings.Join(got, ",") != "kept" {
		t.Errorf("the live database's users are %v: the change after the dump is not gone", got)
	}
	if got := users(t, withDatabase(t, rr.dsn, before)); strings.Join(got, ",") != "kept,later" {
		t.Errorf("the old database %s holds %v", before, got)
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.New(d)
	res, ok, err := st.NewestRestore(ctx)
	if err != nil || !ok || res.RestoredFrom != name || res.RestoredBy != "owner" || res.PreviousDatabase != before || !res.RestoredAt.Equal(rr.clk.now()) {
		t.Errorf("restores row %+v %v %v", res, ok, err)
	}
	run2, ok, err := st.ScheduleRun(ctx, "restore")
	if err != nil || !ok || run2.LastError != "" || run2.LastFinished.IsZero() || !strings.Contains(run2.LastResult, name) {
		t.Errorf("the restore's run in the restored database: %+v %v %v", run2, ok, err)
	}
	if b, _, _ := st.ScheduleRun(ctx, "backup"); b.LastFinished.Before(b.LastStarted) || b.LastResult != "wrote "+name {
		t.Errorf("the backup's run is not the live one's: %+v", b)
	}
	var sessions int
	var version int64
	if err := d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions), (SELECT version FROM schema_migrations)`).Scan(&sessions, &version); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 || version != db.LatestVersion() {
		t.Errorf("%d sessions, version %d", sessions, version)
	}
	dumps, err := rr.s.Dumps(ctx)
	if err != nil || len(dumps) != 2 || dumps[0].Kind != schedule.KindBeforeRestore || dumps[0].Name != "20261207T040000Z-before-restore.dump" {
		t.Errorf("dumps %+v %v", dumps, err)
	}
	if left := databases(t, rr.srv, rr.live+"\\_restore\\_%"); len(left) != 0 {
		t.Errorf("the restore's database is left: %v", left)
	}
	emptyDir(t, rr.cfg.TempDir)
	// the old database is connectable, for a person to look into it
	if got := users(t, withDatabase(t, rr.dsn, before)); len(got) != 2 {
		t.Errorf("the old database: %v", got)
	}
}

func TestARestoreOfANameNotInTheListIsRefused(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	name := rr.backup(rr.s)
	for _, n := range []string{"20261201T000000Z-manual.dump", prefix + name, "../" + name, name + " ", "x.dump", ""} {
		if _, err := rr.s.StartRestore(t.Context(), n, "owner"); !errors.Is(err, schedule.ErrNoSuchDump) {
			t.Errorf("%q: %v", n, err)
		}
	}
	rr.untouched([]string{"kept"})
	if _, ok, _ := rr.st.ScheduleRun(t.Context(), "restore"); ok {
		t.Error("a refused restore is recorded as a run")
	}
	// the lock is free again
	if run, err := rr.s.StartBackup(t.Context()); err != nil {
		t.Errorf("after a refusal: %v", err)
	} else {
		run()
	}
}

// A role that may not create databases is refused before anything is done. The role is made
// for this test and dropped after it.
func TestARestoreByAUserWhoMayNotCreateDatabasesIsRefused(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	name := rr.backup(rr.s)
	var b [6]byte
	rand.Read(b[:])
	role, pw := "t_role_"+hex.EncodeToString(b[:]), hex.EncodeToString(b[:])
	if _, err := rr.srv.ExecContext(t.Context(), fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB PASSWORD '%s'`, role, pw)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rr.srv.Exec(`DROP ROLE IF EXISTS ` + role) })
	u, _ := url.Parse(rr.dsn)
	u.User = url.UserPassword(role, pw)
	cfg := rr.cfg
	cfg.DatabaseURL = u.String()
	_, err := schedule.New(cfg).StartRestore(t.Context(), name, "owner")
	if !errors.Is(err, schedule.ErrNotAllowed) || err.Error() != schedule.ErrNotAllowed.Error() {
		t.Fatalf("%v", err)
	}
	rr.untouched([]string{"kept"})
}

func TestARestoreOfADumpNewerThanTheBuildIsRefused(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	other := dbtest.New(t) // a database of a newer build
	od, err := db.Open(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := od.ExecContext(t.Context(), `UPDATE schema_migrations SET version = $1`, db.LatestVersion()+1); err != nil {
		t.Fatal(err)
	}
	ocfg := rr.cfg
	ocfg.Store, ocfg.DatabaseURL = store.New(od), other
	t.Cleanup(func() { od.Close() })
	name := rr.backup(schedule.New(ocfg))
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(t.Context(), name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	res, _, _ := rr.st.ScheduleRun(t.Context(), "restore")
	if !strings.Contains(res.LastError, "newer") || res.LastFinished.IsZero() {
		t.Errorf("the refusal is not recorded: %+v", res)
	}
	rr.untouched([]string{"kept"})
}

// A dump made before migration 0034 (the targets' three switch columns still there, some off)
// restores: the restore migrates the restored database forward, which drops the columns, and the
// location is kept.
func TestARestoreOfADumpWithTheTargetSwitchesDropsThem(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	other := dbtest.NewEmpty(t) // a database of the build before 0034
	if err := db.MigrateTo(t.Context(), other, 33); err != nil {
		t.Fatal(err)
	}
	od, err := db.Open(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { od.Close() })
	if _, err := od.ExecContext(t.Context(), `INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key,
			enabled, nuclei, security, updated_by, updated_at) VALUES
		('old', 'https://s3.example', 'k', 'auto', 'old', '', '\x00', '\x00', false, true, false, 'o', now())`); err != nil {
		t.Fatal(err)
	}
	ocfg := rr.cfg
	ocfg.Store, ocfg.DatabaseURL = store.New(od), other
	name := rr.backup(schedule.New(ocfg))
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(t.Context(), name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("%d restarts; log: %s", rr.restarts, rr.log.String())
	}
	d, err := db.Open(t.Context(), rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var version int64
	var targets, switches int
	if err := d.QueryRowContext(t.Context(), `SELECT (SELECT version FROM schema_migrations), (SELECT count(*) FROM publish_targets WHERE name = 'old'),
		(SELECT count(*) FROM information_schema.columns WHERE table_name = 'publish_targets' AND column_name IN ('enabled', 'nuclei', 'security'))`).
		Scan(&version, &targets, &switches); err != nil {
		t.Fatal(err)
	}
	if version != int64(db.LatestVersion()) || targets != 1 || switches != 0 {
		t.Errorf("version %d, %d locations, %d switch columns", version, targets, switches)
	}
}

func TestARestoreThatFailsInPgRestoreLeavesTheLiveDatabase(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	name := "20261207T020000Z-manual.dump"
	put(t, rr.bk, prefix+name, "PGDMP this is not a dump")
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(t.Context(), name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	res, _, _ := rr.st.ScheduleRun(t.Context(), "restore")
	if !strings.Contains(res.LastError, "pg_restore") || res.LastFinished.IsZero() {
		t.Errorf("the failure is not recorded: %+v", res)
	}
	rr.untouched([]string{"kept"})
	// the before-restore backup was taken all the same
	dumps, _ := rr.s.Dumps(t.Context())
	if len(dumps) != 2 || dumps[0].Kind != schedule.KindBeforeRestore {
		t.Errorf("dumps %+v", dumps)
	}
}

// The backup taken before a restore keeps the dump being restored, whatever keep says.
func TestTheBackupBeforeARestoreKeepsTheDumpBeingRestored(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	if err := rr.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 24, Keep: 1}); err != nil {
		t.Fatal(err)
	}
	name := rr.backup(rr.s)
	rr.addUser("later")
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(t.Context(), name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("the restore did not swap; log: %s", rr.log.String())
	}
	if got := users(t, rr.dsn); strings.Join(got, ",") != "kept" {
		t.Errorf("users %v", got)
	}
}

// While a restore holds the backup lock the overview shows the restore running at its step,
// and not a backup that a stop cut off earlier (both have a start and no end).
func TestTheOverviewShowsTheRunThatHoldsTheLock(t *testing.T) {
	needPgTools(t)
	r := newRig(t)
	bk := memBucket(t)
	put(t, bk, prefix+"20261201T030000Z-scheduled.dump", "PGDMP")
	pgDump, calls, release := blockingCommand(t) // a pg_dump that waits: the backup before the restore
	cfg := r.backupConfig(bk, pgDump)
	s := schedule.New(cfg)
	if err := r.st.ScheduleStarted(t.Context(), "backup", r.clk.now()); err != nil { // cut off by a stop
		t.Fatal(err)
	}
	ov, err := s.BackupOverview(t.Context(), 1)
	if err != nil || ov.Backup.Running || !ov.Backup.Finished.IsZero() || !ov.Backup.Ran {
		t.Fatalf("a cut-off backup: %+v %v", ov.Backup, err)
	}
	r.clk.add(time.Minute)
	run, err := s.StartRestore(t.Context(), "20261201T030000Z-scheduled.dump", "owner")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	waitFor(t, "the backup before the restore", exists(calls))
	ov, err = s.BackupOverview(t.Context(), 1)
	if err != nil || !ov.Restore.Running || ov.Restore.Result != "taking a backup first" || ov.Backup.Running {
		t.Errorf("while the restore runs: restore %+v, backup %+v, %v", ov.Restore, ov.Backup, err)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-done // the dump in the bucket is not a real one: pg_restore fails, nothing is changed
	ov, _ = s.BackupOverview(t.Context(), 1)
	if ov.Restore.Running || ov.Restore.Error == "" {
		t.Errorf("after: %+v", ov.Restore)
	}
}

// The backup's settings are the live database's after a restore, not the dump's: a dump taken
// with keep 1 and the backup off must not prune the shared bucket or stop the backups.
func TestARestoreKeepsTheLiveBackupSettings(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	if err := rr.st.SaveBackupSettings(ctx, store.BackupSettings{Enabled: false, EveryHours: 1, Keep: 1, UpdatedBy: "then", UpdatedAt: rr.clk.now()}); err != nil {
		t.Fatal(err)
	}
	rr.addUser("kept")
	name := rr.backup(rr.s)
	rr.clk.add(time.Hour)
	live := store.BackupSettings{Enabled: true, EveryHours: 6, Keep: 5, UpdatedBy: "now", UpdatedAt: rr.clk.now()}
	if err := rr.st.SaveBackupSettings(ctx, live); err != nil {
		t.Fatal(err)
	}
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("no swap; log: %s", rr.log.String())
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	got, err := store.New(d).BackupSettings(ctx)
	if err != nil || !got.UpdatedAt.Equal(live.UpdatedAt) {
		t.Fatalf("%+v %v", got, err)
	}
	got.UpdatedAt = live.UpdatedAt
	if got != live {
		t.Errorf("settings after the restore %+v, want the live ones %+v", got, live)
	}
}

// A restore from the page carries the live database's newest published version (and its floor)
// into the restored one as its floor, and sets pending: no number at or below the live newest is
// made again, also for a target that is down at the next start.
func TestARestoreCarriesTheLiveNewestVersionAsTheFloor(t *testing.T) {
	for _, c := range []struct {
		name                     string
		dumpFloor, live, liveFlr int64
		want                     int64
	}{
		{"the live newest above the dump's", 0, 7, 0, 7},
		{"the live floor above its newest", 0, 7, 9, 9},
		{"the dump's floor above both", 12, 7, 0, 12},
	} {
		t.Run(c.name, func(t *testing.T) {
			rr := newRestoreRig(t)
			ctx := t.Context()
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := rr.d.ExecContext(ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`UPDATE publish_state SET pending = false, version_floor = $1`, c.dumpFloor)
			name := rr.backup(rr.s)
			// after the dump the live database made versions up to c.live
			for v := int64(1); v <= c.live; v++ {
				exec(`INSERT INTO published_versions (version, content_sha256, file_sha256, bytes, created_at, report)
					VALUES ($1, 'c', 'f', 1, now(), '{}')`, v)
			}
			exec(`UPDATE publish_state SET version_floor = $1`, c.liveFlr)
			run, err := rr.s.StartRestore(ctx, name, "owner")
			if err != nil {
				t.Fatal(err)
			}
			run()
			if rr.restarts != 1 {
				t.Fatalf("no swap; log: %s", rr.log.String())
			}
			d, err := db.Open(ctx, rr.dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			var floor int64
			var pending bool
			if err := d.QueryRowContext(ctx, `SELECT version_floor, pending FROM publish_state`).Scan(&floor, &pending); err != nil {
				t.Fatal(err)
			}
			if floor != c.want || !pending {
				t.Fatalf("restored floor %d pending %v, want %d and pending", floor, pending, c.want)
			}
		})
	}
}

// A swap that fails (here: the name the live database would be kept under is taken) renames
// nothing: the live database and the database already under that name are as they were, the
// restore's database is gone, the failure is recorded in the live database on a connection of
// its own (the pool is closed), and the service restarts once.
func TestASwapThatFailsLeavesTheLiveDatabase(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	rr.addUser("kept")
	name := rr.backup(rr.s)
	rr.addUser("later")
	rr.clk.add(time.Hour)
	taken := store.BeforeName(rr.live, rr.clk.now())
	if _, err := rr.srv.ExecContext(ctx, `CREATE DATABASE `+pgx.Identifier{taken}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := rr.srv.ExecContext(ctx, `COMMENT ON DATABASE `+pgx.Identifier{taken}.Sanitize()+` IS 'made by the test'`); err != nil {
		t.Fatal(err)
	}
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Errorf("%d restarts, want 1", rr.restarts)
	}
	if got := users(t, rr.dsn); strings.Join(got, ",") != "kept,later" {
		t.Errorf("the live database's users are %v", got)
	}
	if left := databases(t, rr.srv, rr.live+"\\_restore\\_%"); len(left) != 0 {
		t.Errorf("the restore's database is left: %v", left)
	}
	var comment string
	if err := rr.srv.QueryRowContext(ctx, `SELECT coalesce(shobj_description(oid, 'pg_database'), '') FROM pg_database WHERE datname = $1`, taken).Scan(&comment); err != nil || comment != "made by the test" {
		t.Errorf("the database under the taken name: %q %v", comment, err)
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	res, ok, err := store.New(d).ScheduleRun(ctx, "restore")
	if err != nil || !ok || res.LastFinished.IsZero() || !strings.Contains(res.LastError, "it is as it was") {
		t.Errorf("the failure is not recorded: %+v %v %v", res, ok, err)
	}
	emptyDir(t, rr.cfg.TempDir)
}

// A dump file a kill left in the temporary directory (it holds password and key hashes) is
// removed by the next restore; other files are not touched.
func TestARestoreRemovesTheDumpFilesAStopLeft(t *testing.T) {
	rr := newRestoreRig(t)
	rr.addUser("kept")
	left := filepath.Join(rr.cfg.TempDir, "pulsarcatalog-restore-123456.dump")
	other := filepath.Join(rr.cfg.TempDir, "notes.txt")
	for _, p := range []string{left, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	name := "20261207T020000Z-manual.dump"
	put(t, rr.bk, prefix+name, "PGDMP this is not a dump")
	run, err := rr.s.StartRestore(t.Context(), name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the left dump file is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another file was removed: %v", err)
	}
}

// A restore brings the icon files and their names back like every other table: the bytes of
// the dump's moment, not the ones imported after it.
func TestARestoreBringsTheIconsBack(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	rr.addUser("kept")
	icons := func(body string) source.Batch {
		return source.Batch{Source: source.Wappalyzer, Version: body, Records: []source.Record{{Kind: "technology", Key: "A", Document: []byte(`{"icon":"A.svg"}`)}},
			Icons: []source.Icon{{Kind: source.IconProduct, Name: "A.svg", Data: []byte("<svg>" + body + "</svg>")},
				{Kind: source.IconProduct, Name: "B.png", Data: []byte("\x89PNG\r\n\x1a\n" + body)}}}
	}
	if _, err := rr.st.Import(ctx, icons("dumped"), nil, "test", rr.clk.now()); err != nil {
		t.Fatal(err)
	}
	name := rr.backup(rr.s)
	if _, err := rr.st.Import(ctx, icons("later"), nil, "test", rr.clk.now()); err != nil {
		t.Fatal(err)
	}
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("%d restarts; log: %s", rr.restarts, rr.log.String())
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rows, err := d.QueryContext(ctx, `SELECT r.name, b.data FROM icon_refs r JOIN icon_blobs b ON b.sha256 = r.sha256 ORDER BY r.name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var n string
		var data []byte
		if err := rows.Scan(&n, &data); err != nil {
			t.Fatal(err)
		}
		got = append(got, n+"="+string(data))
	}
	if want := "A.svg=<svg>dumped</svg>|B.png=\x89PNG\r\n\x1a\ndumped"; strings.Join(got, "|") != want {
		t.Fatalf("%q", got)
	}
	var blobs int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM icon_blobs`).Scan(&blobs); err != nil || blobs != 2 {
		t.Fatalf("%d blobs %v", blobs, err)
	}
}

// A restore brings no security list back (the dump leaves their rows out) and forgets their
// runs, so the next tick imports each list at once.
func TestARestoreLeavesTheSecurityListsToTheNextTick(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	rr.addUser("kept")
	now := rr.clk.now()
	for _, f := range security.Feeds {
		run := store.ScheduleRun{Name: "security-" + string(f), LastStarted: now.Add(-time.Hour), LastFinished: now.Add(-time.Hour), LastError: "x"}
		if err := rr.st.SetScheduleRun(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	if err := rr.st.SaveSecFeed(ctx, store.SecFeed{Name: string(security.KEV), Version: "2026.12.10", ImportedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := rr.st.SetScheduleRun(ctx, store.ScheduleRun{Name: "registry", LastStarted: now, LastFinished: now, LastResult: "no new run"}); err != nil {
		t.Fatal(err)
	}
	name := rr.backup(rr.s)
	rr.clk.add(time.Hour)
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("no swap; log: %s", rr.log.String())
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := store.New(d)
	if _, ok, err := st.SecFeed(ctx, string(security.KEV)); err != nil || ok {
		t.Errorf("the restored database has the KEV state: %v %v", ok, err)
	}
	for _, f := range security.Feeds {
		if r, ok, err := st.ScheduleRun(ctx, "security-"+string(f)); err != nil || ok {
			t.Errorf("the restored database has the run of %s: %+v %v", f, r, err)
		}
	}
	if _, ok, err := st.ScheduleRun(ctx, "registry"); err != nil || !ok {
		t.Errorf("the registry's run is gone: %v %v", ok, err)
	}
}

// nucRestore is a restore rig with one Nuclei source (no automatic import, publishing on) on a
// fake GitHub, and a catalogue that pushes to directories as the targets' buckets.
type nucRestore struct {
	*restoreRig
	g       *nucGitHub
	id      int32
	buckets string // the directory the targets' buckets are in
	svc     *catalog.Service
}

const nucRestoreKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// the files of the first commit: a is to be allowed, b disallowed, c runs code (held), d is left
const (
	nucCode = "id: c\ninfo:\n  name: n\n  severity: low\ncode:\n  - engine: [sh]\n    source: echo\n"
)

func nucFirstCommit() map[string]string {
	return map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b"), "code/c.yaml": nucCode, "http/d.yaml": nucGood("d")}
}

func newNucRestore(t *testing.T) *nucRestore {
	t.Helper()
	n := &nucRestore{restoreRig: newRestoreRig(t), g: newNucGitHub(t), buckets: t.TempDir()}
	n.cfg.NucleiRemote = n.g.remote
	n.use(n.st)
	id, err := n.st.AddNucleiSource(t.Context(), store.NucleiSource{Slug: "mine", Name: "Mine", Repository: nucRepo, Branch: "main",
		RunsMode: "hold_listed", Runs: []string{"code"}, Publishing: true, LicenceNote: "MIT"})
	if err != nil {
		t.Fatal(err)
	}
	n.id = id
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, nucFirstCommit())})
	return n
}

// use points the schedules and the catalogue at st (the rig's store, or the restored database's).
func (n *nucRestore) use(st *store.Store) {
	n.t.Helper()
	key, err := secret.ParseKey(nucRestoreKey)
	if err != nil {
		n.t.Fatal(err)
	}
	open := func(s3 publish.S3) (*blob.Bucket, error) {
		return fileblob.OpenBucket(filepath.Join(n.buckets, s3.Bucket), &fileblob.Options{CreateDir: true})
	}
	n.svc = catalog.New(st, n.clk.now, catalog.WithKey(key), catalog.WithOpener(open), catalog.WithLog(n.log.logf))
	n.cfg.Store, n.cfg.Catalog = st, n.svc
	n.s = schedule.New(n.cfg)
}

// importNow is "Import now" of the source, run to its end.
func (n *nucRestore) importNow() schedule.Run {
	n.t.Helper()
	work, err := n.s.StartNuclei(n.t.Context(), n.id, schedule.NucleiAsk{}, "goran")
	if err != nil {
		n.t.Fatal(err)
	}
	work()
	runs, err := n.s.NucleiRuns(n.t.Context())
	if err != nil {
		n.t.Fatal(err)
	}
	return runs[n.id]
}

func (n *nucRestore) decide(path, action string) {
	n.t.Helper()
	d, err := n.st.NucleiTemplate(n.t.Context(), "mine", path)
	if err != nil {
		n.t.Fatal(err)
	}
	rev, err := n.st.NucleiRevision(n.t.Context())
	if err != nil {
		n.t.Fatal(err)
	}
	seen := store.NucleiSeen{Revision: rev, Fingerprint: d.Fingerprint, Reasons: d.Kinds}
	if err := n.st.DecideNucleiTemplate(n.t.Context(), n.id, path, action, seen, "ann", n.clk.now()); err != nil {
		n.t.Fatalf("%s %s: %v", action, path, err)
	}
}

func (n *nucRestore) revision() int64 {
	n.t.Helper()
	r, err := n.st.NucleiRevision(n.t.Context())
	if err != nil {
		n.t.Fatal(err)
	}
	return r
}

func (n *nucRestore) source() store.NucleiSource {
	n.t.Helper()
	src, err := n.st.NucleiSource(n.t.Context(), n.id)
	if err != nil {
		n.t.Fatal(err)
	}
	return src
}

// failedImport is an "Import now" of the branch's newest commit, which cannot be downloaded:
// its run row records the failure, as a restored row would delay the next run by an hour.
func (n *nucRestore) failedImport() {
	n.t.Helper()
	n.g.set(sha2c, nil)
	if r := n.importNow(); r.Error == "" {
		n.t.Fatalf("the import of a commit that is not there did not fail: %+v", r)
	}
}

// states is every template's state and reasons, by path.
func (n *nucRestore) states() map[string]string {
	n.t.Helper()
	rows, _, err := n.st.NucleiTemplates(n.t.Context(), store.NucleiFilter{}, 1)
	if err != nil {
		n.t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Path] = r.State + " " + strings.Join(r.Reasons, ",")
	}
	return out
}

// archive is the source's stored archive.
func (n *nucRestore) archive() store.NucleiArchive {
	n.t.Helper()
	rows, err := n.st.NucleiArchives(n.t.Context())
	if err != nil || len(rows) != 1 {
		n.t.Fatalf("archives %+v: %v", rows, err)
	}
	return rows[0]
}

// decisions is the rows of nuclei_decisions, in text.
func (n *nucRestore) decisions() string {
	n.t.Helper()
	rows, err := n.d.QueryContext(n.t.Context(), `SELECT source_id, template_id, decision, decided_by FROM nuclei_decisions ORDER BY 1, 2`)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id int32
		var tpl, dec, by string
		if err := rows.Scan(&id, &tpl, &dec, &by); err != nil {
			n.t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d %s %s %s", id, tpl, dec, by))
	}
	return strings.Join(out, "; ")
}

// makeAndPush is what the tick does after the imports: the archives are made while a change
// waits, and the target's templates are pushed.
func (n *nucRestore) makeAndPush(target int32) catalog.PushResult {
	n.t.Helper()
	if _, err := n.svc.MakeNucleiIfPending(n.t.Context(), "test"); err != nil {
		n.t.Fatal(err)
	}
	return n.svc.PushNuclei(n.t.Context(), target, "test")
}

// restore restores name and moves the rig onto the restored database.
func (n *nucRestore) restore(name string) {
	n.t.Helper()
	run, err := n.s.StartRestore(n.t.Context(), name, "owner")
	if err != nil {
		n.t.Fatal(err)
	}
	run()
	if n.restarts != 1 {
		n.t.Fatalf("no swap; log: %s", n.log.String())
	}
	n.d, n.st = openStore(n.t, n.dsn)
	n.use(n.st)
}

// bucket is everything in the target's bucket, by key.
func (n *nucRestore) bucket(name string) map[string]string {
	n.t.Helper()
	bk, err := fileblob.OpenBucket(filepath.Join(n.buckets, name), &fileblob.Options{CreateDir: true})
	if err != nil {
		n.t.Fatal(err)
	}
	defer bk.Close()
	out := map[string]string{}
	it := bk.List(nil)
	for {
		o, err := it.Next(n.t.Context())
		if err != nil {
			break
		}
		b, err := bk.ReadAll(n.t.Context(), o.Key)
		if err != nil {
			n.t.Fatal(err)
		}
		out[o.Key] = string(b)
	}
	return out
}

// A restore brings the sources with their commits and the decisions, and not the templates: each
// imported source waits, and no restored run row delays its reading.
func TestARestoreMakesEverySourceWait(t *testing.T) {
	n := newNucRestore(t)
	ctx := t.Context()
	if r := n.importNow(); r.Error != "" || !strings.HasPrefix(r.Result, "4 templates") {
		t.Fatalf("%+v", r)
	}
	n.decide("http/a.yaml", "allow")
	n.decide("http/b.yaml", "disallow")
	revision, decisions := n.revision(), n.decisions()
	if revision == 0 || decisions == "" {
		t.Fatalf("no decisions: %d %q", revision, decisions)
	}
	if _, ok, _ := n.st.ScheduleRun(ctx, "nuclei-source-"+fmt.Sprint(n.id)); !ok {
		t.Fatal("the import left no run row to restore")
	}
	// an import never commits a staged row; one put there by hand is not in the backup either
	staged := `SELECT (SELECT count(*) FROM sec_nuclei_staged_templates) + (SELECT count(*) FROM sec_nuclei_staged_contents)
		+ (SELECT count(*) FROM sec_nuclei_staged_files)`
	for _, insert := range []string{`INSERT INTO sec_nuclei_staged_templates (source_id, path) VALUES (1, 'a.yaml')`,
		`INSERT INTO sec_nuclei_staged_contents (source_id, path, content) VALUES (1, 'a.yaml', 'a')`,
		`INSERT INTO sec_nuclei_staged_files (source_id, path, kind, content) VALUES (1, 'helpers/a.txt', 'helper', 'a')`} {
		if _, err := n.d.ExecContext(ctx, insert); err != nil {
			t.Fatal(err)
		}
	}
	if got := n.count(staged); got != 3 {
		t.Fatalf("%d staged rows put there", got)
	}
	n.restore(n.backup(n.s))
	if got := n.count(staged); got != 0 {
		t.Errorf("%d staged rows restored", got)
	}
	src := n.source()
	if src.HasData || src.ImportedCommit != sha1c {
		t.Errorf("source: data %v, commit %q", src.HasData, src.ImportedCommit)
	}
	if got := n.decisions(); got != decisions {
		t.Errorf("decisions %q, want %q", got, decisions)
	}
	if got := n.revision(); got != revision {
		t.Errorf("revision %d, want %d", got, revision)
	}
	if got := n.count(`SELECT count(*) FROM schedule_runs WHERE name LIKE 'nuclei-source-%'`); got != 0 {
		t.Errorf("%d restored run rows of the sources", got)
	}
}

// The tick reads the saved commit (the branch having moved on) and the same decisions give the
// same states and the same archive, byte for byte.
func TestAfterARestoreTheSameDecisionsGiveTheSameList(t *testing.T) {
	n := newNucRestore(t)
	n.importNow()
	n.decide("http/a.yaml", "allow")
	n.decide("http/b.yaml", "disallow")
	n.failedImport() // the run row of a failure within the hour: a restored one would hold the re-read back
	if _, err := n.svc.MakeNucleiIfPending(t.Context(), "test"); err != nil {
		t.Fatal(err)
	}
	states, archive := n.states(), n.archive()
	if len(states) != 4 || !strings.HasPrefix(states["http/a.yaml"], "published") || !strings.HasPrefix(states["http/b.yaml"], "disallowed") ||
		!strings.HasPrefix(states["code/c.yaml"], "held") {
		t.Fatalf("the states before the backup do not differ enough to prove anything: %v", states)
	}
	n.restore(n.backup(n.s))
	// the branch moved on, and the commit after the saved one holds other files
	n.g.set(sha3c, map[string][]byte{sha2c: nucArchive(t, sha2c, map[string]string{"http/a.yaml": nucGood("a"), "http/z.yaml": nucGood("z")}),
		sha3c: nucArchive(t, sha3c, map[string]string{"http/z.yaml": nucGood("z")})})
	hits, heads := n.g.archiveHits(sha1c), n.g.headHits()
	n.s.Nuclei(t.Context())
	if got := n.g.archiveHits(sha1c); got != hits+1 || n.g.archiveHits(sha3c) != 0 || n.g.headHits() != heads {
		t.Fatalf("archive of the saved commit %d (was %d), of the newest %d, head reads %d (was %d); log: %s", got, hits, n.g.archiveHits(sha3c), n.g.headHits(), heads, n.log.String())
	}
	if src := n.source(); !src.HasData || src.ImportedCommit != sha1c {
		t.Fatalf("source: data %v, commit %q", src.HasData, src.ImportedCommit)
	}
	if _, err := n.svc.MakeNucleiIfPending(t.Context(), "test"); err != nil {
		t.Fatal(err)
	}
	if got := n.states(); !reflect.DeepEqual(got, states) {
		t.Errorf("states %v, before the backup %v", got, states)
	}
	if got := n.archive(); got.ListSHA256 != archive.ListSHA256 || got.SHA256 != archive.SHA256 || got.Templates != archive.Templates {
		t.Errorf("archive %+v, before the backup %+v", got, archive)
	}
}

// A target that received newer decisions after the backup is not written to by the archives a
// restore makes again: it is ahead, and says so.
func TestARestoreDoesNotUndoADisallow(t *testing.T) {
	n := newNucRestore(t)
	ctx := t.Context()
	n.importNow()
	n.decide("http/a.yaml", "allow")
	n.decide("http/d.yaml", "allow")
	n.failedImport()
	target, err := n.svc.AddTarget(ctx, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: "r2",
		AccessKey: "access", SecretKey: "secret"}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if r := n.makeAndPush(target); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	backedUp := n.revision()
	name := n.backup(n.s) // A is allowed
	n.decide("http/a.yaml", "disallow")
	if r := n.makeAndPush(target); r.Outcome != catalog.Pushed || r.Version != n.revision() || n.revision() <= backedUp {
		t.Fatalf("%+v at revision %d (backup %d)", r, n.revision(), backedUp)
	}
	held := n.bucket("r2")
	pointer := held[publish.NucleiLatestKey]
	if pointer == "" {
		t.Fatalf("the bucket holds no pointer: %d objects", len(held))
	}
	n.restore(name)
	if got := n.revision(); got != backedUp {
		t.Fatalf("revision after the restore %d, backup's %d", got, backedUp)
	}
	n.g.set(sha3c, map[string][]byte{sha3c: nucArchive(t, sha3c, map[string]string{"http/z.yaml": nucGood("z")})})
	n.s.Nuclei(ctx) // the tick: the saved commit is read again
	if src := n.source(); !src.HasData || src.ImportedCommit != sha1c {
		t.Fatalf("source: data %v, commit %q; log: %s", src.HasData, src.ImportedCommit, n.log.String())
	}
	if got := n.revision(); got != backedUp {
		t.Fatalf("the re-read moved the revision to %d, the backup's is %d", got, backedUp)
	}
	r := n.makeAndPush(target)
	if r.Outcome != catalog.Ahead || r.Version != backedUp+1 {
		t.Fatalf("%+v, want ahead of the backup's revision %d", r, backedUp)
	}
	if mine := n.archive(); strings.Contains(pointer, mine.SHA256) {
		t.Fatalf("the archive made from the restored decisions is the one with A disallowed")
	}
	// again after another tick
	n.clk.add(time.Hour)
	n.s.Nuclei(ctx)
	if r := n.makeAndPush(target); r.Outcome != catalog.Ahead {
		t.Fatalf("second tick: %+v", r)
	}
	if got := n.bucket("r2"); !reflect.DeepEqual(got, held) {
		t.Fatalf("the target was written to: %d objects, were %d", len(got), len(held))
	}
}

// floors is the restore's floor of every target, by name ("" when there is none).
func (n *nucRestore) floors() map[string]string {
	n.t.Helper()
	rows, err := n.d.QueryContext(n.t.Context(), `SELECT name, COALESCE(nuclei_floor::text, '') FROM publish_targets`)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, floor string
		if err := rows.Scan(&name, &floor); err != nil {
			n.t.Fatal(err)
		}
		out[name] = floor
	}
	if err := rows.Err(); err != nil {
		n.t.Fatal(err)
	}
	return out
}

// F4 of the final review: after a restore, decisions made on the restored database raise its
// revision past the pointer a target holds, which has a disallow made after the backup. The
// restore set a floor on every target (one that holds no pointer as well): the
// pointer is above it, so the target is ahead and nothing is written; "Publish anyway" pushes
// and clears the floor.
func TestARestoreFloorKeepsLaterDecisionsFromWritingOverANewerTarget(t *testing.T) {
	n := newNucRestore(t)
	ctx := t.Context()
	n.importNow()
	n.decide("http/a.yaml", "allow")
	n.decide("http/d.yaml", "allow")
	n.failedImport()
	target, err := n.svc.AddTarget(ctx, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: "r2",
		AccessKey: "access", SecretKey: "secret"}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.svc.AddTarget(ctx, catalog.TargetInput{Name: "other", Endpoint: "https://s3.example", Region: "auto", Bucket: "other",
		AccessKey: "access", SecretKey: "secret"}, "owner"); err != nil {
		t.Fatal(err)
	}
	if r := n.makeAndPush(target); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	backedUp := n.revision()
	name := n.backup(n.s) // A is allowed
	n.decide("http/a.yaml", "disallow")
	if r := n.makeAndPush(target); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	heldRevision := n.revision()
	held := n.bucket("r2")
	n.restore(name)
	want := strconv.FormatInt(backedUp, 10)
	if f := n.floors(); f["r2"] != want || f["other"] != want {
		t.Fatalf("floors %v, want %s on both", f, want)
	}
	n.g.set(sha3c, map[string][]byte{sha3c: nucArchive(t, sha3c, map[string]string{"http/z.yaml": nucGood("z")})})
	n.s.Nuclei(ctx)                    // the tick: the saved commit is read again
	for n.revision() <= heldRevision { // decisions on the restored database pass the target's revision
		n.decide("http/d.yaml", "disallow")
		n.decide("http/d.yaml", "allow")
	}
	if r := n.makeAndPush(target); r.Outcome != catalog.Ahead || r.Version != heldRevision {
		t.Fatalf("%+v, want ahead at the target's revision %d", r, heldRevision)
	}
	if got := n.bucket("r2"); !reflect.DeepEqual(got, held) {
		t.Fatalf("the target was written to: %d objects, were %d", len(got), len(held))
	}
	if err := n.svc.PublishNucleiAnyway(ctx, target, "owner"); err != nil {
		t.Fatal(err)
	}
	if r := n.makeAndPush(target); r.Outcome != catalog.Pushed || r.Version != n.revision() {
		t.Fatalf("after Publish anyway: %+v at revision %d", r, n.revision())
	}
	if f := n.floors(); f["r2"] != "" || f["other"] != want {
		t.Fatalf("floors %v: cleared on r2 only", f)
	}
}

// A restore clears the checks: what a bucket held is not known of the restored database, so each
// kind reads "not checked yet" until the next tick checks it.
func TestARestoreClearsTheChecks(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := rr.d.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key,
			updated_by, updated_at) VALUES
		('r2', 'https://s3.example', 'k', 'auto', 'b', '', '\x00', '\x00', 'o', now())`)
	exec(`INSERT INTO target_checks (target_id, kind, checked_at, found) SELECT id, 'catalogue', now(), 'none' FROM publish_targets`)
	name := rr.backup(rr.s)
	run, err := rr.s.StartRestore(ctx, name, "owner")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if rr.restarts != 1 {
		t.Fatalf("no swap; log: %s", rr.log.String())
	}
	d, err := db.Open(ctx, rr.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var targets, checks int
	if err := d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM publish_targets), (SELECT count(*) FROM target_checks)`).Scan(&targets, &checks); err != nil {
		t.Fatal(err)
	}
	if targets != 1 || checks != 0 {
		t.Fatalf("%d locations and %d checks after the restore, want 1 and 0", targets, checks)
	}
}
