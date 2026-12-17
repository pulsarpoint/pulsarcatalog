package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The answers of a restore that is refused before anything is done.
var (
	ErrNoSuchDump = errors.New("there is no dump of that name in the list")
	ErrNotAllowed = errors.New("the database user may not create and rename databases, which a restore beside the live " +
		"database needs (the compose's pc is the superuser of its own Postgres)")
)

// maintenanceDatabase is the database a restore is connected to while it creates, renames and
// drops the others: Postgres makes it on every server.
const maintenanceDatabase = "postgres"

// maxNameBytes is Postgres's longest database name (NAMEDATALEN - 1): a longer name is cut
// short without an error, so a restore whose names would be longer is refused.
const maxNameBytes = 63

// StartRestore is a restore from the admin (approach A: beside the live database, then a
// swap). It takes the backup lock (ErrBusy when a backup or a restore holds it), checks that
// name is a dump in the list (ErrNoSuchDump) and that the database user may create and rename
// databases (ErrNotAllowed), records the start and returns the work, which the caller runs in
// the background; each step is recorded as the run's result. A refusal changes nothing and is
// not recorded as a run (it is the answer).
//
// The work takes a backup first (kind before-restore), downloads the dump, restores it into
// a new database <db>_restore_<stamp>, checks and migrates it and records the restore in it;
// then it closes the service's own connections, ends the other sessions of the live database
// and renames it to <db>_before_<stamp> and the restored one to <db>, both in one transaction,
// and calls Restart. A failure before the swap drops the restore's database and its file and
// leaves the live database as it was.
func (s *Schedules) StartRestore(ctx context.Context, name, by string) (func(), error) {
	if s.c.BackupBucket == nil {
		return nil, ErrNotConfigured
	}
	if err := s.blocked(ctx); err != nil { // a restore writes a dump first
		return nil, err
	}
	l, taken, err := s.c.Store.TryLockSchedule(ctx, "backup")
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrBusy
	}
	r, err := s.prepareRestore(ctx, name, by)
	if err != nil {
		l.Release()
		return nil, err
	}
	if err := s.c.Store.ScheduleStarted(ctx, "restore", r.started); err != nil {
		r.maint.Close()
		l.Release()
		return nil, err
	}
	r.step(ctx, "starting")
	return func() { r.run(ctx, l) }, nil
}

// restoreRun is one restore.
type restoreRun struct {
	s            *Schedules
	maint        *sql.DB // on maintenanceDatabase
	name, by     string
	live         string // the live database's name
	before, work string // the names the live database is kept under and the restore builds
	started      time.Time
	file         string // the downloaded dump
	workCreated  bool
}

// prepareRestore checks the name and the user's rights and opens the maintenance connection.
func (s *Schedules) prepareRestore(ctx context.Context, name, by string) (*restoreRun, error) {
	dumps, err := s.Dumps(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(dumps, func(d Dump) bool { return d.Name == name }) {
		return nil, ErrNoSuchDump
	}
	live, err := databaseName(s.c.DatabaseURL)
	if err != nil {
		return nil, err
	}
	started := s.c.Clock()
	r := &restoreRun{s: s, name: name, by: by, live: live, started: started,
		before: store.BeforeName(live, started), work: store.RestoreName(live, started)}
	if len(r.before) > maxNameBytes || len(r.work) > maxNameBytes {
		return nil, fmt.Errorf("restore: the database's name is too long for the names a restore gives (%s, at most %d bytes)", r.before, maxNameBytes)
	}
	maintDSN, err := withDatabase(s.c.DatabaseURL, maintenanceDatabase)
	if err != nil {
		return nil, err
	}
	if r.maint, err = db.Open(ctx, maintDSN); err != nil {
		return nil, fmt.Errorf("restore: %w", err)
	}
	var allowed bool
	err = r.maint.QueryRowContext(ctx, `SELECT r.rolsuper OR (r.rolcreatedb AND EXISTS (SELECT 1 FROM pg_database d
		WHERE d.datname = $1 AND d.datdba = r.oid)) FROM pg_roles r WHERE r.rolname = current_user`, live).Scan(&allowed)
	if err != nil {
		r.maint.Close()
		return nil, fmt.Errorf("restore: %w", db.CleanError(err))
	}
	if !allowed {
		r.maint.Close()
		return nil, ErrNotAllowed
	}
	return r, nil
}

// step records the step the restore is at.
func (r *restoreRun) step(ctx context.Context, text string) {
	if err := r.s.c.Store.ScheduleStep(ctx, "restore", text); err != nil {
		r.s.c.Logf("schedule restore: recording its step: %v", err)
	}
}

// run is the restore's work, holding the backup lock l.
func (r *restoreRun) run(ctx context.Context, l *store.SessionLock) {
	s := r.s
	defer r.maint.Close()
	r.removeLeftFiles()
	err := r.build(ctx)
	r.removeFile()
	if err != nil {
		r.dropWork()
		s.finished(ctx, "restore", "", err)
		l.Release()
		return
	}
	r.step(ctx, "replacing the live database; the service then starts again")
	// the service's own connections: none may be open in the live database when it is renamed,
	// and the pool must not open new ones. The lock's session ends with the others.
	if err := s.c.Store.Close(); err != nil {
		s.c.Logf("schedule restore: closing the service's connections: %v", err)
	}
	if err := r.swap(ctx); err != nil {
		r.dropWork()
		err = fmt.Errorf("restore: replacing the live database failed, it is as it was: %w", err)
		s.c.Logf("schedule restore failed: %v", err)
		r.recordOnOwnConnection(err)
		s.c.Logf("the service stops so that it starts again: its connections are closed")
		s.c.Restart()
		return
	}
	s.c.Logf("restored from %s by %s; the previous database is kept as %s; the service stops so that it starts again on the restored database",
		r.name, r.by, r.before)
	s.c.Restart()
}

// build is everything before the swap: the backup first, the download, the restore into the
// work database, its check, its migration and the records written into it.
func (r *restoreRun) build(ctx context.Context) error {
	s := r.s
	r.step(ctx, "taking a backup first")
	set, err := s.c.Store.BackupSettings(ctx)
	if err != nil {
		return err
	}
	first, err := s.dump(ctx, KindBeforeRestore)
	if err != nil {
		return fmt.Errorf("restore: the backup before it failed, nothing was restored: %w", err)
	}
	if _, err := s.prune(ctx, set.Keep, first, r.name); err != nil {
		s.c.Logf("schedule restore: %s is written; %v", first, err)
	}
	r.step(ctx, "downloading "+r.name)
	if err := r.download(ctx); err != nil {
		return err
	}
	if err := r.dropLeftovers(ctx); err != nil {
		return err
	}
	r.step(ctx, "restoring "+r.name+" into "+r.work)
	// template0: nothing added to template1 on this server comes into the restored database
	if _, err := r.maint.ExecContext(ctx, `CREATE DATABASE `+pgx.Identifier{r.work}.Sanitize()+` TEMPLATE template0`); err != nil {
		return fmt.Errorf("restore: creating %s: %w", r.work, db.CleanError(err))
	}
	r.workCreated = true
	workDSN, err := withDatabase(s.c.DatabaseURL, r.work)
	if err != nil {
		return err
	}
	env, err := pgEnv(workDSN)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, s.c.PgRestore, "--no-owner", "--exit-on-error", "--dbname="+r.work, r.file)
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("restore: %w", exitText("pg_restore", err))
	}
	r.step(ctx, "checking and migrating the restored database")
	if err := r.check(ctx, workDSN); err != nil {
		return err
	}
	if err := db.Migrate(ctx, workDSN); err != nil {
		return fmt.Errorf("restore: the restored database does not migrate: %w", err)
	}
	return r.record(ctx, workDSN)
}

// download copies the dump into a temporary file.
func (r *restoreRun) download(ctx context.Context) error {
	f, err := os.CreateTemp(r.s.c.TempDir, tempPattern)
	if err != nil {
		return errors.New("restore: the temporary file cannot be made")
	}
	r.file = f.Name()
	defer f.Close()
	rd, err := r.s.c.BackupBucket.NewReader(ctx, r.s.c.BackupPrefix+r.name, nil)
	if err != nil {
		return bucketError("reading "+r.name, err)
	}
	defer rd.Close()
	if _, err := io.Copy(f, rd); err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return errors.New("restore: writing the temporary file failed")
		}
		return bucketError("reading "+r.name, err)
	}
	if err := f.Close(); err != nil {
		return errors.New("restore: writing the temporary file failed")
	}
	return nil
}

// dropLeftovers drops the work databases of earlier restores of this database that a stop
// cut off (no other restore runs: the backup lock is held).
func (r *restoreRun) dropLeftovers(ctx context.Context) error {
	rows, err := r.maint.QueryContext(ctx, `SELECT datname FROM pg_database WHERE left(datname, length($1)) = $1
		AND substr(datname, length($1) + 1) ~ '^_restore_[0-9]{8}t[0-9]{6}$'`, r.live)
	if err != nil {
		return fmt.Errorf("restore: %w", db.CleanError(err))
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return fmt.Errorf("restore: %w", db.CleanError(err))
		}
		names = append(names, n)
	}
	rows.Close()
	for _, n := range names {
		r.step(ctx, "dropping "+n+", left by a restore a stop cut off")
		if _, err := r.maint.ExecContext(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{n}.Sanitize()+` WITH (FORCE)`); err != nil {
			return fmt.Errorf("restore: dropping %s: %w", n, db.CleanError(err))
		}
	}
	return nil
}

// check reads the restored database's migration version: readable, not dirty, not newer than
// this build's.
func (r *restoreRun) check(ctx context.Context, workDSN string) error {
	d, err := db.Open(ctx, workDSN)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	defer d.Close()
	var version int64
	var dirty bool
	if err := d.QueryRowContext(ctx, `SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		return errors.New("restore: the dump has no readable migration version; it is not a PulsarCatalog database")
	}
	switch latest := db.LatestVersion(); {
	case dirty:
		return fmt.Errorf("restore: the dump's migration %d is marked failed (dirty)", version)
	case version > latest:
		return fmt.Errorf("restore: the dump is of a newer build (migration %d; this build knows up to %d)", version, latest)
	}
	return nil
}

// record writes into the restored database what the page shows after the restart: the
// restores row, the live database's record of the backup (the dump's is of the moment it was
// taken), the live backup settings (a dump's keep or "off" must not prune the shared bucket
// or stop the backups) and the restore's own run, finished; no run of a security list (the dump
// leaves the lists' rows out, so each is imported at the next tick) and none of a Nuclei source (each
// waits with its saved commit and is read again at the next tick); the live newest published version
// (or the live floor, when higher) as the restored database's version floor, with pending set,
// so no number at or below the live newest is made again, whatever a target that is down
// holds; the restored decisions' revision as the Nuclei floor of every target (a pointer above it
// is ahead until a push or "Publish anyway"); no check of a target (each kind reads "not checked yet"
// until the next tick checks it); and signs everybody out (the dump's sessions are not the people's of now).
func (r *restoreRun) record(ctx context.Context, workDSN string) error {
	s := r.s
	liveBackup, hasBackup, err := s.c.Store.ScheduleRun(ctx, "backup")
	if err != nil {
		return err
	}
	liveNewest, _, err := s.c.Store.NewestPublished(ctx)
	if err != nil {
		return err
	}
	liveFloor, err := s.c.Store.VersionFloor(ctx)
	if err != nil {
		return err
	}
	liveSettings, err := s.c.Store.BackupSettings(ctx)
	if err != nil {
		return err
	}
	d, err := db.Open(ctx, workDSN)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	defer d.Close()
	ws := store.New(d)
	now := s.c.Clock()
	if err := ws.InsertRestore(ctx, store.Restore{RestoredFrom: r.name, RestoredAt: now, RestoredBy: r.by, PreviousDatabase: r.before}); err != nil {
		return err
	}
	if hasBackup {
		err = ws.SetScheduleRun(ctx, liveBackup)
	} else {
		err = ws.DeleteScheduleRun(ctx, "backup")
	}
	if err != nil {
		return err
	}
	for _, f := range security.Feeds { // the dump has no security list: each is imported at the next tick
		if err := ws.DeleteScheduleRun(ctx, securityName(f)); err != nil {
			return err
		}
	}
	if err := ws.DeleteNucleiRuns(ctx); err != nil { // the sources wait for their saved commits: no run may delay that
		return err
	}
	if err := ws.SetNucleiFloors(ctx); err != nil { // a target's pointer above the restored decisions is ahead
		return err
	}
	if err := ws.DeleteAllTargetChecks(ctx); err != nil { // what a bucket held is not known of the restored database: checked again at the next tick
		return err
	}
	if err := ws.DeleteScheduleRun(ctx, securityNamesName); err != nil { // nor the names: built once the lists are back
		return err
	}
	if err := ws.SaveBackupSettings(ctx, liveSettings); err != nil {
		return err
	}
	if err := ws.RaisePublishFloor(ctx, max(liveNewest, liveFloor)); err != nil {
		return err
	}
	if err := ws.SetScheduleRun(ctx, store.ScheduleRun{Name: "restore", LastStarted: r.started, LastFinished: now,
		LastResult: "restored from " + r.name + "; the previous database is kept as " + r.before}); err != nil {
		return err
	}
	return ws.DeleteAllSessions(ctx)
}

// swap ends the other sessions of the live database and renames it and the restored one, in
// one transaction: a failure renames neither. Postgres waits a few seconds for the ended
// sessions to go before it refuses a rename. It is not cancelled with ctx: a stop during the
// commit would leave its outcome unknown, and the record would say "as it was" wrongly.
func (r *restoreRun) swap(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	c, err := r.maint.Conn(ctx)
	if err != nil {
		return db.CleanError(err)
	}
	defer c.Close()
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, r.live); err != nil {
		return db.CleanError(err)
	}
	for _, q := range []string{
		`ALTER DATABASE ` + pgx.Identifier{r.live}.Sanitize() + ` RENAME TO ` + pgx.Identifier{r.before}.Sanitize(),
		`ALTER DATABASE ` + pgx.Identifier{r.work}.Sanitize() + ` RENAME TO ` + pgx.Identifier{r.live}.Sanitize(),
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return db.CleanError(err)
		}
	}
	return db.CleanError(tx.Commit())
}

// dropWork drops the restore's database, even when ctx has ended.
func (r *restoreRun) dropWork() {
	if !r.workCreated {
		return
	}
	ctx := context.WithoutCancel(context.Background())
	if _, err := r.maint.ExecContext(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{r.work}.Sanitize()+` WITH (FORCE)`); err != nil {
		r.s.c.Logf("schedule restore: dropping %s failed, drop it by hand: %v", r.work, db.CleanError(err))
	}
}

// tempPattern is the name of a restore's temporary dump file.
const tempPattern = "pulsarcatalog-restore-*.dump"

// removeLeftFiles removes the dump files a restore that was killed left in the temporary
// directory (they hold password and key hashes); no other restore runs, the backup lock is held.
func (r *restoreRun) removeLeftFiles() {
	dir := r.s.c.TempDir
	if dir == "" {
		dir = os.TempDir()
	}
	left, err := filepath.Glob(filepath.Join(dir, tempPattern))
	if err != nil {
		return
	}
	for _, p := range left {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			r.s.c.Logf("schedule restore: a dump file an earlier restore left could not be removed")
		}
	}
}

func (r *restoreRun) removeFile() {
	if r.file == "" {
		return
	}
	if err := os.Remove(r.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.s.c.Logf("schedule restore: the temporary file could not be removed")
	}
	r.file = ""
}

// recordOnOwnConnection records the restore's failure after the pool is closed, on a
// connection of its own to the live database.
func (r *restoreRun) recordOnOwnConnection(failure error) {
	ctx := context.Background()
	d, err := db.Open(ctx, r.s.c.DatabaseURL)
	if err != nil {
		r.s.c.Logf("schedule restore: recording its end: %v", err)
		return
	}
	defer d.Close()
	if err := store.New(d).ScheduleFinished(ctx, "restore", r.s.c.Clock(), "", failure.Error()); err != nil {
		r.s.c.Logf("schedule restore: recording its end: %v", err)
	}
}

// databaseName is the database a postgres URL names.
func databaseName(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", errors.New("restore: the database address is not a postgres:// URL")
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "" || strings.Contains(name, "/") {
		return "", errors.New("restore: the database address names no database")
	}
	return name, nil
}

// withDatabase is the postgres URL dsn with another database.
func withDatabase(dsn, name string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", errors.New("restore: the database address is not a postgres:// URL")
	}
	u.Path = "/" + name
	u.RawPath = ""
	return u.String(), nil
}
