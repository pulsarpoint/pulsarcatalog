package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// BackupSettings is the one row of backup_settings: whether the job runs, how many hours
// after the last start it runs again and how many dumps it keeps. UpdatedBy and UpdatedAt
// are the last Save ("" and zero while the defaults stand).
type BackupSettings struct {
	Enabled    bool
	EveryHours int32
	Keep       int32
	UpdatedBy  string
	UpdatedAt  time.Time
}

// ErrBadSettings is returned for settings below 1 hour or below 1 dump kept.
var ErrBadSettings = errors.New("every_hours and keep are at least 1")

// BackupSettings reads the settings.
func (s *Store) BackupSettings(ctx context.Context) (BackupSettings, error) {
	r, err := s.q.BackupSettings(ctx)
	if err != nil {
		return BackupSettings{}, db.CleanError(err)
	}
	return BackupSettings{Enabled: r.Enabled, EveryHours: r.EveryHours, Keep: r.Keep, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt.Time}, nil
}

// SaveBackupSettings replaces the settings; ErrBadSettings when a number is below 1.
func (s *Store) SaveBackupSettings(ctx context.Context, set BackupSettings) error {
	if set.EveryHours < 1 || set.Keep < 1 {
		return ErrBadSettings
	}
	return db.CleanError(s.q.SaveBackupSettings(ctx, dbq.SaveBackupSettingsParams{Enabled: set.Enabled, EveryHours: set.EveryHours,
		Keep: set.Keep, UpdatedBy: set.UpdatedBy, UpdatedAt: sqlTime(set.UpdatedAt)}))
}

// Restore is a row of restores: a restore from the admin, as the restored database records it.
type Restore struct {
	RestoredFrom     string // the dump's name, without the bucket's prefix
	RestoredAt       time.Time
	RestoredBy       string
	PreviousDatabase string // the name the replaced database is kept under
}

// InsertRestore records a restore (written into the restored database before the swap).
func (s *Store) InsertRestore(ctx context.Context, r Restore) error {
	return db.CleanError(s.q.InsertRestore(ctx, dbq.InsertRestoreParams{RestoredFrom: r.RestoredFrom,
		RestoredAt: r.RestoredAt.UTC().Truncate(time.Millisecond), RestoredBy: r.RestoredBy, PreviousDatabase: r.PreviousDatabase}))
}

// NewestRestore reads the newest restore; ok is false when the database was never restored.
func (s *Store) NewestRestore(ctx context.Context) (Restore, bool, error) {
	r, err := s.q.NewestRestore(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return Restore{}, false, nil
	}
	if err != nil {
		return Restore{}, false, db.CleanError(err)
	}
	return Restore{RestoredFrom: r.RestoredFrom, RestoredAt: r.RestoredAt, RestoredBy: r.RestoredBy, PreviousDatabase: r.PreviousDatabase}, true, nil
}

// ScheduleStep records the step a running job is at as its result, so the page can show it.
func (s *Store) ScheduleStep(ctx context.Context, name, step string) error {
	return db.CleanError(s.q.ScheduleStep(ctx, dbq.ScheduleStepParams{Name: name, Result: step}))
}

// SetScheduleRun writes a schedule's whole record (a zero time is "never"): a restore writes
// the restored database's records of the backup and of itself before the swap.
func (s *Store) SetScheduleRun(ctx context.Context, r ScheduleRun) error {
	return db.CleanError(s.q.SetScheduleRun(ctx, dbq.SetScheduleRunParams{Name: r.Name, LastStarted: sqlTime(r.LastStarted),
		LastFinished: sqlTime(r.LastFinished), LastResult: r.LastResult, LastError: r.LastError}))
}

// DeleteAllSessions signs everybody out (a restored database's sessions are the dump's).
func (s *Store) DeleteAllSessions(ctx context.Context) error {
	return db.CleanError(s.q.DeleteAllSessions(ctx))
}

// ScheduleLockHeld says whether some session holds a schedule's lock in this database, so
// the page tells a running job from one a stop cut off (both have a start and no end).
func (s *Store) ScheduleLockHeld(ctx context.Context, name string) (bool, error) {
	key, ok := scheduleLocks[name]
	if !ok {
		return false, ErrUnknownSchedule
	}
	return s.advisoryHeld(ctx, key)
}

// advisoryHeld says whether some session holds the advisory lock of key in this database.
func (s *Store) advisoryHeld(ctx context.Context, key int64) (bool, error) {
	var held bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
		AND classid::bigint = (($1::bigint >> 32) & 4294967295) AND objid::bigint = ($1::bigint & 4294967295) AND objsubid = 1)`, key).Scan(&held)
	return held, db.CleanError(err)
}

// DatabaseName is the name of the database the pool works in.
func (s *Store) DatabaseName(ctx context.Context) (string, error) {
	var n string
	err := s.db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&n)
	return n, db.CleanError(err)
}

// Close closes the pool. A restore closes the service's own connections before the swap.
func (s *Store) Close() error { return s.db.Close() }

// stampFormat is the time in the names of a restore's databases: UTC, lower case, so the
// name needs no quoting in psql.
const stampFormat = "20060102t150405"

// BeforeName is the name the live database is kept under when a restore at "at" replaces it.
func BeforeName(live string, at time.Time) string {
	return live + "_before_" + at.UTC().Format(stampFormat)
}

// RestoreName is the name of the database a restore at "at" builds beside the live one.
func RestoreName(live string, at time.Time) string {
	return live + "_restore_" + at.UTC().Format(stampFormat)
}

// stampRule is the end of an old database's name after the live database's name.
var stampRule = regexp.MustCompile(`^_before_[0-9]{8}t[0-9]{6}$`)

// isOldDatabase says whether name is BeforeName(live, some time).
func isOldDatabase(live, name string) bool {
	return len(name) > len(live) && name[:len(live)] == live && stampRule.MatchString(name[len(live):])
}

// OldDatabase is a database a restore replaced, kept until a person deletes it.
type OldDatabase struct {
	Name  string
	Bytes int64
}

// OldDatabases lists the databases restores replaced (BeforeName of this database), newest
// first, one page.
func (s *Store) OldDatabases(ctx context.Context, page int64) ([]OldDatabase, bool, error) {
	page = Page(page)
	rows, err := s.db.QueryContext(ctx, `SELECT datname, pg_database_size(oid) FROM pg_database
		WHERE left(datname, length(current_database())) = current_database()
		  AND substr(datname, length(current_database()) + 1) ~ '^_before_[0-9]{8}t[0-9]{6}$'
		ORDER BY datname DESC LIMIT $1 OFFSET $2`, PageSize+1, (page-1)*PageSize)
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	defer rows.Close()
	out := []OldDatabase{}
	for rows.Next() {
		var o OldDatabase
		if err := rows.Scan(&o.Name, &o.Bytes); err != nil {
			return nil, false, db.CleanError(err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(out) > PageSize
	if more {
		out = out[:PageSize]
	}
	return out, more, nil
}

// DropOldDatabase drops a database a restore replaced. Any other name (the live database, a
// restore's working database, a database of another service) is ErrNotFound, as is one that
// does not exist. A database someone is connected to is not dropped (Postgres refuses).
func (s *Store) DropOldDatabase(ctx context.Context, name string) error {
	live, err := s.DatabaseName(ctx)
	if err != nil {
		return err
	}
	if !isOldDatabase(live, name) {
		return ErrNotFound
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name).Scan(&exists); err != nil {
		return db.CleanError(err)
	}
	if !exists {
		return ErrNotFound
	}
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`DROP DATABASE %s`, pgx.Identifier{name}.Sanitize())); err != nil {
		return db.CleanError(err)
	}
	return nil
}

// sqlTime is t as a nullable column: NULL for the zero time.
func sqlTime(t time.Time) sql.NullTime {
	if t.IsZero() {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC().Truncate(time.Millisecond), Valid: true}
}

// DeleteScheduleRun removes a schedule's record: the schedule never ran.
func (s *Store) DeleteScheduleRun(ctx context.Context, name string) error {
	return db.CleanError(s.q.DeleteScheduleRun(ctx, name))
}
