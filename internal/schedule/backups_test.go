package schedule_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/driver"
	"gocloud.dev/blob/fileblob"
	"gocloud.dev/blob/memblob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const prefix = "pulsarcatalog/"

// needPgDump skips a test that runs the real pg_dump or pg_restore when they are not 18.
func needPgTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s is not on PATH: nothing to check; the runtime image installs it (18)", tool)
		}
		out, err := exec.Command(path, "--version").Output()
		if err != nil || !strings.Contains(string(out), "(PostgreSQL) 18") {
			t.Fatalf("%s is %q (%v); the runtime image must have 18, the server's major version", tool, out, err)
		}
	}
}

// fakeDump is a pg_dump that notes each call in calls and writes a few bytes (or fails with
// exit 3 after writing them, when fail exists).
func fakeDump(t *testing.T) (pgDump, calls, fail string) {
	t.Helper()
	dir := t.TempDir()
	calls, fail = filepath.Join(dir, "calls"), filepath.Join(dir, "fail")
	pgDump = fakeCommand(t, fmt.Sprintf(`echo x >> %q; printf 'PGDMP-fake'; if [ -f %q ]; then exit 3; fi`, calls, fail))
	return pgDump, calls, fail
}

func lines(t *testing.T, p string) int {
	t.Helper()
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(raw), "\n")
}

func keys(t *testing.T, bk *blob.Bucket) []string {
	t.Helper()
	var out []string
	it := bk.List(nil)
	for {
		o, err := it.Next(t.Context())
		if err != nil {
			break
		}
		out = append(out, o.Key)
	}
	slices.Sort(out)
	return out
}

// backupConfig is the rig's config with the backup on: a memory bucket and the fake pg_dump
// unless the caller replaces them.
func (r *rig) backupConfig(bk *blob.Bucket, pgDump string) schedule.Config {
	cfg := r.config(r.st)
	cfg.BackupBucket, cfg.BackupPrefix, cfg.DatabaseURL, cfg.PgDump = bk, prefix, r.dsn, pgDump
	cfg.TempDir = r.t.TempDir()
	return cfg
}

func memBucket(t *testing.T) *blob.Bucket {
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	return bk
}

func TestABackupIsWrittenUnderThePrefixWithItsKind(t *testing.T) {
	needPgTools(t)
	r := newRig(t)
	bk := memBucket(t)
	s := schedule.New(r.backupConfig(bk, ""))
	s.Backup(t.Context())
	r.clk.add(time.Minute + 2*time.Second)
	run, err := s.StartBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	run()
	want := []string{prefix + "20261207T030000Z-scheduled.dump", prefix + "20261207T030102Z-manual.dump"}
	if got := keys(t, bk); !slices.Equal(got, want) {
		t.Fatalf("objects %v, want %v; log: %s", got, want, r.log.String())
	}
	got, err := bk.ReadAll(t.Context(), want[0])
	if err != nil || !strings.HasPrefix(string(got), "PGDMP") {
		t.Errorf("not a custom-format dump: %.20q %v", got, err)
	}
	run2, _, _ := r.st.ScheduleRun(t.Context(), "backup")
	if run2.LastError != "" || run2.LastResult != "wrote 20261207T030102Z-manual.dump" {
		t.Errorf("run %+v", run2)
	}
}

// A dump that fails half way is not left in the bucket: fileblob would leave its temporary
// file or the object itself.
func TestAFailedDumpLeavesNoObject(t *testing.T) {
	r := newRig(t)
	dir := t.TempDir()
	bk, err := fileblob.OpenBucket(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bk.Close() })
	pgDump, _, fail := fakeDump(t)
	if err := os.WriteFile(fail, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	schedule.New(r.backupConfig(bk, pgDump)).Backup(t.Context())
	run, ok, err := r.st.ScheduleRun(t.Context(), "backup")
	if err != nil || !ok || run.LastError == "" {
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

func TestRetentionKeepsTheNewestOfItsPatternAndNothingElse(t *testing.T) {
	r := newRig(t)
	bk := memBucket(t)
	others := []string{
		"other/20261201T000000Z-scheduled.dump",           // another prefix (PulsarProtect's)
		prefix + "notes.txt",                              // another name under the prefix
		prefix + "20261201T000000Z-weekly.dump",           // a kind that is not ours
		prefix + "sub/20261201T000000Z-scheduled.dump",    // deeper than the prefix
		prefix + "20261201T000000Z-scheduled.dump.backup", // a longer name
	}
	ours := []string{
		prefix + "20261201T030000Z-scheduled.dump",
		prefix + "20261202T030000Z-manual.dump",
		prefix + "20261203T030000Z-before-restore.dump",
		prefix + "20261204T030000Z-scheduled.dump",
	}
	for _, k := range append(slices.Clone(others), ours...) {
		put(t, bk, k, "x")
	}
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 24, Keep: 3}); err != nil {
		t.Fatal(err)
	}
	pgDump, _, _ := fakeDump(t)
	schedule.New(r.backupConfig(bk, pgDump)).Backup(t.Context())
	want := append(slices.Clone(others), ours[2], ours[3], prefix+"20261207T030000Z-scheduled.dump")
	slices.Sort(want)
	if got := keys(t, bk); !slices.Equal(got, want) {
		t.Errorf("objects\n%v\nwant\n%v\nlog: %s", got, want, r.log.String())
	}
	run, _, _ := r.st.ScheduleRun(t.Context(), "backup")
	if run.LastError != "" || !strings.Contains(run.LastResult, "removed 2") {
		t.Errorf("run %+v", run)
	}
}

func TestTheBackupJobIsOffWhenDisabled(t *testing.T) {
	r := newRig(t)
	pgDump, calls, _ := fakeDump(t)
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: false, EveryHours: 1, Keep: 1}); err != nil {
		t.Fatal(err)
	}
	s := schedule.New(r.backupConfig(memBucket(t), pgDump))
	s.Backup(t.Context())
	r.clk.add(48 * time.Hour)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 0 {
		t.Errorf("pg_dump ran %d times while the backup is off", n)
	}
	if _, ok, _ := r.st.ScheduleRun(t.Context(), "backup"); ok {
		t.Error("a run is recorded while the backup is off")
	}
	// and without a bucket, it is off whatever the settings say
	cfg := r.backupConfig(nil, pgDump)
	cfg.BackupBucket = nil
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 1, Keep: 1}); err != nil {
		t.Fatal(err)
	}
	schedule.New(cfg).Backup(t.Context())
	if n := lines(t, calls); n != 0 {
		t.Errorf("pg_dump ran %d times without a bucket", n)
	}
}

func TestTheBackupIsDueByEveryHours(t *testing.T) {
	r := newRig(t)
	pgDump, calls, _ := fakeDump(t)
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 6, Keep: 30}); err != nil {
		t.Fatal(err)
	}
	s := schedule.New(r.backupConfig(memBucket(t), pgDump))
	s.Backup(t.Context()) // never ran: due
	r.clk.add(5*time.Hour + 59*time.Minute)
	s.Backup(t.Context()) // not yet
	if n := lines(t, calls); n != 1 {
		t.Fatalf("%d runs before six hours, want 1", n)
	}
	r.clk.add(time.Minute)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 2 {
		t.Fatalf("%d runs after six hours, want 2", n)
	}
	// a manual backup is a start too: the next is six hours after it
	r.clk.add(3 * time.Hour)
	run, err := s.StartBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	run()
	r.clk.add(4 * time.Hour)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 3 {
		t.Errorf("%d runs, want 3 (the scheduled one is not due four hours after the manual one)", n)
	}
	// the largest setting does not overflow: never due again
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 1<<31 - 1, Keep: 30}); err != nil {
		t.Fatal(err)
	}
	r.clk.add(10 * 365 * 24 * time.Hour)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 3 {
		t.Errorf("%d runs with every_hours at its largest, want 3", n)
	}
}

func TestAFailedBackupIsRetriedAtTheNextTick(t *testing.T) {
	r := newRig(t)
	pgDump, calls, fail := fakeDump(t)
	if err := os.WriteFile(fail, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	bk := memBucket(t)
	s := schedule.New(r.backupConfig(bk, pgDump))
	s.Backup(t.Context())
	if run, _, _ := r.st.ScheduleRun(t.Context(), "backup"); run.LastError == "" {
		t.Fatalf("not failed: %+v", run)
	}
	if err := os.Remove(fail); err != nil {
		t.Fatal(err)
	}
	r.clk.add(5 * time.Minute)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 2 {
		t.Fatalf("%d runs, want 2 (the failed one is tried again)", n)
	}
	if run, _, _ := r.st.ScheduleRun(t.Context(), "backup"); run.LastError != "" {
		t.Errorf("the retry failed: %+v", run)
	}
	// a run that never finished (a stop cut it off) is tried again too
	r.clk.add(time.Minute)
	if err := r.st.ScheduleStarted(t.Context(), "backup", r.clk.now()); err != nil {
		t.Fatal(err)
	}
	r.clk.add(5 * time.Minute)
	s.Backup(t.Context())
	if n := lines(t, calls); n != 3 {
		t.Errorf("%d runs, want 3 (the unfinished one is tried again)", n)
	}
}

// The list is read from the bucket alone: a database with nothing in it (a new server) lists
// the dumps, newest first, with what their names say and their size.
func TestTheListComesFromTheBucketAlone(t *testing.T) {
	r := newRig(t)
	bk := memBucket(t)
	put(t, bk, prefix+"20261201T030000Z-scheduled.dump", "12345")
	put(t, bk, prefix+"20261203T101500Z-before-restore.dump", "123")
	put(t, bk, prefix+"20261202T030000Z-manual.dump", "1")
	put(t, bk, prefix+"readme.txt", "x")
	put(t, bk, "elsewhere/20261204T030000Z-manual.dump", "1")
	got, err := schedule.New(r.backupConfig(bk, "")).Dumps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := []schedule.Dump{
		{Name: "20261203T101500Z-before-restore.dump", Kind: "before-restore", At: time.Date(2026, 12, 3, 10, 15, 0, 0, time.UTC), Bytes: 3},
		{Name: "20261202T030000Z-manual.dump", Kind: "manual", At: time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC), Bytes: 1},
		{Name: "20261201T030000Z-scheduled.dump", Kind: "scheduled", At: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC), Bytes: 5},
	}
	if !slices.Equal(got, want) {
		t.Errorf("list\n%+v\nwant\n%+v", got, want)
	}
	if n := r.count(`SELECT count(*) FROM schedule_runs`); n != 0 {
		t.Errorf("%d schedule rows: the list wrote to the database", n)
	}
}

func TestABackupOrRestoreWhileAnotherRunsIsBusy(t *testing.T) {
	r := newRig(t)
	bk := memBucket(t)
	put(t, bk, prefix+"20261201T030000Z-scheduled.dump", "PGDMP")
	pgDump, calls, release := blockingCommand(t) // a pg_dump that waits
	s := schedule.New(r.backupConfig(bk, pgDump))
	run, err := s.StartBackup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	waitFor(t, "the first pg_dump to start", exists(calls))
	if _, err := s.StartBackup(t.Context()); !errors.Is(err, schedule.ErrBusy) {
		t.Errorf("a second backup: %v", err)
	}
	if _, err := s.StartRestore(t.Context(), "20261201T030000Z-scheduled.dump", "owner"); !errors.Is(err, schedule.ErrBusy) {
		t.Errorf("a restore while a backup runs: %v", err)
	}
	r.clk.add(48 * time.Hour)
	s.Backup(t.Context()) // the tick skips it
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-done
	if n := lines(t, calls); n != 1 {
		t.Errorf("pg_dump ran %d times, want 1", n)
	}
	if _, ok, _ := r.st.ScheduleRun(t.Context(), "restore"); ok {
		t.Error("the refused restore is recorded as a run")
	}
}

// leakyBucket fails every call with a text that names the endpoint, the bucket and the keys,
// as an S3 client's error does.
type leakyBucket struct{}

var secrets = []string{"r2-endpoint.example", "secret-bucket-name", "AKIASECRETKEY", "secret-access-value", "db-secret-pw", "db-host.example"}

var errLeak = errors.New("operation error S3: https://r2-endpoint.example/secret-bucket-name/pulsarcatalog/x: " +
	"InvalidAccessKeyId: key AKIASECRETKEY secret secret-access-value")

func (leakyBucket) ErrorCode(error) gcerrors.ErrorCode { return gcerrors.PermissionDenied }
func (leakyBucket) As(any) bool                        { return false }
func (leakyBucket) ErrorAs(error, any) bool            { return false }
func (leakyBucket) Attributes(context.Context, string) (*driver.Attributes, error) {
	return nil, errLeak
}
func (leakyBucket) ListPaged(context.Context, *driver.ListOptions) (*driver.ListPage, error) {
	return nil, errLeak
}
func (leakyBucket) NewRangeReader(context.Context, string, int64, int64, *driver.ReaderOptions) (driver.Reader, error) {
	return nil, errLeak
}
func (leakyBucket) NewTypedWriter(context.Context, string, string, *driver.WriterOptions) (driver.Writer, error) {
	return nil, errLeak
}
func (leakyBucket) Copy(context.Context, string, string, *driver.CopyOptions) error { return errLeak }
func (leakyBucket) Delete(context.Context, string, *driver.DeleteOptions) error     { return errLeak }
func (leakyBucket) SignedURL(context.Context, string, *driver.SignedURLOptions) (string, error) {
	return "", errLeak
}
func (leakyBucket) Close() error { return nil }

func noSecret(t *testing.T, where, s string) {
	t.Helper()
	for _, x := range secrets {
		if strings.Contains(s, x) {
			t.Errorf("%s carries %q: %q", where, x, s)
		}
	}
}

func TestNoBucketOrDatabaseSecretReachesARecordOrALog(t *testing.T) {
	r := newRig(t)
	bk := blob.NewBucket(leakyBucket{})
	t.Cleanup(func() { bk.Close() })
	pgDump, _, _ := fakeDump(t)
	s := schedule.New(r.backupConfig(bk, pgDump))
	s.Backup(t.Context())
	run, _, _ := r.st.ScheduleRun(t.Context(), "backup")
	if run.LastError == "" {
		t.Fatal("the scheduled backup did not fail")
	}
	noSecret(t, "the scheduled run's error", run.LastError)
	r.clk.add(time.Hour)
	if do, err := s.StartBackup(t.Context()); err != nil {
		t.Fatal(err)
	} else {
		do()
	}
	run, _, _ = r.st.ScheduleRun(t.Context(), "backup")
	noSecret(t, "the manual run's error", run.LastError)
	_, err := s.Dumps(t.Context())
	if err == nil {
		t.Fatal("the list did not fail")
	}
	noSecret(t, "the list's error", err.Error())
	_, err = s.StartRestore(t.Context(), "20261201T030000Z-scheduled.dump", "owner")
	if err == nil {
		t.Fatal("the restore did not fail")
	}
	noSecret(t, "the restore's error", err.Error())
	ov, err := s.BackupOverview(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	noSecret(t, "the overview's list error", ov.DumpsError)

	// a database address that does not answer
	mem := memBucket(t)
	put(t, mem, prefix+"20261201T030000Z-scheduled.dump", "PGDMP")
	cfg := r.backupConfig(mem, pgDump)
	cfg.DatabaseURL = "postgres://pc:db-secret-pw@db-host.example:1/pc?sslmode=disable"
	_, err = schedule.New(cfg).StartRestore(t.Context(), "20261201T030000Z-scheduled.dump", "owner")
	if err == nil {
		t.Fatal("a restore with an unreachable database did not fail")
	}
	noSecret(t, "the restore's error with an unreachable database", err.Error())
	noSecret(t, "the log", r.log.String())
}

// A running backup shows what it does, not the result of the run before it.
func TestARunningBackupShowsItsStep(t *testing.T) {
	r := newRig(t)
	if err := r.st.SetScheduleRun(t.Context(), store.ScheduleRun{Name: "backup", LastStarted: r.clk.now().Add(-48 * time.Hour),
		LastFinished: r.clk.now().Add(-47 * time.Hour), LastResult: "wrote old.dump"}); err != nil {
		t.Fatal(err)
	}
	pgDump, calls, release := blockingCommand(t)
	s := schedule.New(r.backupConfig(memBucket(t), pgDump))
	done := make(chan struct{})
	go func() { defer close(done); s.Backup(context.Background()) }()
	waitFor(t, "pg_dump to start", exists(calls))
	ov, err := s.BackupOverview(t.Context(), 1)
	if err != nil || !ov.Backup.Running || ov.Backup.Result != "writing the dump" {
		t.Errorf("while it runs: %+v %v", ov.Backup, err)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	<-done
}

// The dump just written is never removed, even when names stamped later (a clock that went
// back, a dump copied in) fill keep.
func TestRetentionKeepsTheDumpJustWritten(t *testing.T) {
	r := newRig(t)
	bk := memBucket(t)
	later := prefix + "20991231T000000Z-manual.dump"
	put(t, bk, later, "x")
	if err := r.st.SaveBackupSettings(t.Context(), store.BackupSettings{Enabled: true, EveryHours: 24, Keep: 1}); err != nil {
		t.Fatal(err)
	}
	pgDump, _, _ := fakeDump(t)
	schedule.New(r.backupConfig(bk, pgDump)).Backup(t.Context())
	want := []string{prefix + "20261207T030000Z-scheduled.dump", later}
	if got := keys(t, bk); !slices.Equal(got, want) {
		t.Errorf("objects %v, want %v; log: %s", got, want, r.log.String())
	}
}

// A backup bucket that is a publish target's is off, for the job, the button and a restore,
// and the page says why; the check is made again on every tick, so a target moved away
// switches the backup on again.
func TestABackupBucketThatIsATargetsIsOffAndSaysWhy(t *testing.T) {
	needPgTools(t)
	r := newRig(t)
	bk := memBucket(t)
	cfg := r.backupConfig(bk, "")
	reason := "its bucket is the bucket of publish target r2"
	cfg.BackupBlocked = func(context.Context) (string, error) { return reason, nil }
	s := schedule.New(cfg)
	s.Backup(t.Context())
	if got := keys(t, bk); len(got) != 0 {
		t.Fatalf("a blocked backup wrote %v", got)
	}
	if _, err := s.StartBackup(t.Context()); err == nil || !strings.Contains(err.Error(), reason) || !errors.Is(err, schedule.ErrBlocked) {
		t.Fatalf("the button: %v", err)
	}
	if _, err := s.StartRestore(t.Context(), "20261207T030000Z-manual.dump", "owner"); err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("a restore: %v", err)
	}
	o, err := s.BackupOverview(t.Context(), 1)
	if err != nil || !o.Configured || !strings.Contains(o.Blocked, reason) {
		t.Fatalf("%+v %v", o, err)
	}
	reason = ""
	s.Backup(t.Context())
	if got := keys(t, bk); len(got) != 1 {
		t.Fatalf("the next tick wrote %v; log %s", got, r.log.String())
	}
}
