package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// The session lock keys of the schedules: none is lockCatalogue, lockPublish or the
// migration lock. 7050240 is taken too, by the exploit levels' rebuild (LockExploitLevels in
// internal/db/queries/security.sql, a transaction lock): no schedule may use it.
var scheduleLocks = map[string]int64{
	"registry":            7050211,
	"wappalyzer":          7050214,
	"backup":              7050213,
	"security-cvelist":    7050231,
	"security-nvd":        7050232,
	"security-kev":        7050233,
	"security-epss":       7050234,
	"security-eol":        7050235,
	"security-names":      7050236,
	"security-exploitdb":  7050237,
	"security-metasploit": 7050238,
	"security-pocgithub":  7050239,
}

// ErrUnknownSchedule is returned for a schedule name the store has no lock for.
var ErrUnknownSchedule = errors.New("unknown schedule")

// TryLockSchedule takes the session lock of a schedule without waiting: taken is false when
// another server (or another run) holds it. The lock is a session lock on a connection of
// its own with no timeouts (see lockSession), so no transaction is open while the run works.
func (s *Store) TryLockSchedule(ctx context.Context, name string) (l *SessionLock, taken bool, err error) {
	key, ok := scheduleLocks[name]
	if !ok {
		return nil, false, ErrUnknownSchedule
	}
	return s.lockSession(ctx, key, true)
}

// nucleiSourceLock is the key of the session lock of one source's import.
func nucleiSourceLock(id int32) int64 { return lockNucleiSources<<32 | int64(uint32(id)) }

// TryLockNucleiSource takes the session lock of one Nuclei source's import without waiting:
// taken is false when another server (or another run) holds it. See TryLockSchedule.
func (s *Store) TryLockNucleiSource(ctx context.Context, id int32) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, nucleiSourceLock(id), true)
}

// NucleiSourceLockHeld says whether some session holds the lock of the source's import.
func (s *Store) NucleiSourceLockHeld(ctx context.Context, id int32) (bool, error) {
	return s.advisoryHeld(ctx, nucleiSourceLock(id))
}

// ScheduleRun is the record of one schedule's last run; a zero time is "never".
type ScheduleRun struct {
	Name         string
	LastStarted  time.Time
	LastFinished time.Time
	LastResult   string
	LastError    string
}

// ScheduleStarted records the start of a run, in a transaction of its own, and clears the
// result of the run before (the error stays until the run ends).
func (s *Store) ScheduleStarted(ctx context.Context, name string, at time.Time) error {
	return db.CleanError(s.q.ScheduleStarted(ctx, dbq.ScheduleStartedParams{Name: name, At: sql.NullTime{Time: at.UTC().Truncate(time.Millisecond), Valid: true}}))
}

// ScheduleFinished records the end of a run, even when ctx has ended: result says what it
// did, errText what it failed with ("" when it did not fail).
func (s *Store) ScheduleFinished(ctx context.Context, name string, at time.Time, result, errText string) error {
	return db.CleanError(s.q.ScheduleFinished(context.WithoutCancel(ctx), dbq.ScheduleFinishedParams{Name: name,
		At: sql.NullTime{Time: at.UTC().Truncate(time.Millisecond), Valid: true}, Result: result, Error: errText}))
}

// ScheduleRun reads a schedule's record; ok is false when it never ran.
func (s *Store) ScheduleRun(ctx context.Context, name string) (ScheduleRun, bool, error) {
	r, err := s.q.ScheduleRun(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return ScheduleRun{}, false, nil
	}
	if err != nil {
		return ScheduleRun{}, false, db.CleanError(err)
	}
	return ScheduleRun{Name: r.Name, LastStarted: r.LastStarted.Time, LastFinished: r.LastFinished.Time,
		LastResult: r.LastResult, LastError: r.LastError}, true, nil
}

// PublishedVersionRow is a published version as the Imports page lists it.
type PublishedVersionRow struct {
	Version   int64
	CreatedAt time.Time
	Bytes     int64
	LeftOut   int64       // how many rules the Go check left out of it
	Icons     *IconCounts // nil when the version was made before its icons were counted
}

// PublishedVersions lists the published versions, newest first, one page.
func (s *Store) PublishedVersions(ctx context.Context, page int64) ([]PublishedVersionRow, bool, error) {
	page = Page(page)
	rows, err := s.q.ListPublishedVersions(ctx, dbq.ListPublishedVersionsParams{Limit: PageSize + 1, Offset: int32((page - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]PublishedVersionRow, len(rows))
	for i, r := range rows {
		out[i] = PublishedVersionRow{Version: r.Version, CreatedAt: r.CreatedAt, Bytes: r.Bytes, LeftOut: r.LeftOut,
			Icons: iconCounts(r.IconNamesProduct, r.IconNamesVendor, r.IconFiles)}
	}
	return out, more, nil
}

// CountPublishedVersions is the number of published versions.
func (s *Store) CountPublishedVersions(ctx context.Context) (int64, error) {
	n, err := s.q.CountPublishedVersions(ctx)
	return n, db.CleanError(err)
}
