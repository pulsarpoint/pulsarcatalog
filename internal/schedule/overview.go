package schedule

import (
	"context"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// Run is a backup's or a restore's last run as the page shows it. Running is read from the
// tables and the lock: a run with a start and no end is running while the backup lock is
// held, and was cut off by a stop when it is not.
type Run struct {
	Ran      bool // false: never ran
	Started  time.Time
	Finished time.Time // zero while running or when cut off
	Result   string    // while running: the step it is at
	Error    string
	Running  bool
}

// Overview is everything the Backups page shows.
type Overview struct {
	Configured   bool
	Blocked      string // why the backup bucket may not be used now; "" when it may
	Settings     store.BackupSettings
	Backup       Run
	Restore      Run
	LastRestore  *store.Restore // the newest restores row; nil when never restored
	Dumps        []Dump         // newest first; bounded by keep
	DumpsError   string         // the list's failure, its class only
	OldDatabases []store.OldDatabase
	OldMore      bool // another page of old databases follows
}

// BackupOverview reads the page's state: the settings, the last backup and restore runs, the
// newest restore, the dumps (from the bucket) and one page of the old databases.
func (s *Schedules) BackupOverview(ctx context.Context, oldPage int64) (Overview, error) {
	st := s.c.Store
	var o Overview
	var err error
	o.Configured = s.BackupConfigured()
	if o.Configured {
		if err := s.blocked(ctx); err != nil {
			o.Blocked = err.Error()
		}
	}
	if o.Settings, err = st.BackupSettings(ctx); err != nil {
		return Overview{}, err
	}
	backup, okB, err := st.ScheduleRun(ctx, "backup")
	if err != nil {
		return Overview{}, err
	}
	restore, okR, err := st.ScheduleRun(ctx, "restore")
	if err != nil {
		return Overview{}, err
	}
	held, err := st.ScheduleLockHeld(ctx, "backup")
	if err != nil {
		return Overview{}, err
	}
	o.Backup, o.Restore = view(backup, okB), view(restore, okR)
	// the lock is held by the newest run that has not ended (a backup and a restore share it)
	open := func(r Run) bool { return r.Ran && r.Finished.IsZero() }
	switch {
	case !held:
	case open(o.Backup) && open(o.Restore):
		if o.Restore.Started.After(o.Backup.Started) {
			o.Restore.Running = true
		} else {
			o.Backup.Running = true
		}
	case open(o.Backup):
		o.Backup.Running = true
	case open(o.Restore):
		o.Restore.Running = true
	}
	if r, ok, err := st.NewestRestore(ctx); err != nil {
		return Overview{}, err
	} else if ok {
		o.LastRestore = &r
	}
	o.Dumps = []Dump{}
	if o.Configured {
		if d, err := s.Dumps(ctx); err != nil {
			o.DumpsError = err.Error()
		} else {
			o.Dumps = d
		}
	}
	if o.OldDatabases, o.OldMore, err = st.OldDatabases(ctx, oldPage); err != nil {
		return Overview{}, err
	}
	return o, nil
}

// view is a schedule's record as a Run; a run whose end is before its start has not ended, and
// carries no error: the record's error is the run's before (a start keeps it).
func view(r store.ScheduleRun, ok bool) Run {
	if !ok || r.LastStarted.IsZero() {
		return Run{}
	}
	v := Run{Ran: true, Started: r.LastStarted, Result: r.LastResult}
	if !r.LastFinished.Before(r.LastStarted) {
		v.Finished, v.Error = r.LastFinished, r.LastError
	}
	return v
}
