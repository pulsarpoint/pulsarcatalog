// Package schedule is the jobs serve runs on its own: the registry poll (every tick), the
// database backup (as often as its settings say), the imports of the security lists (hourly for
// the CVE list and NVD, daily for the others) and,
// as a sixth security job after them, the build of the names for search (when the CVE list's or
// NVD's version is not the one of the last build), and the work the admin starts: the registry
// check now, a backup now, a restore, a security list's import now and the names' build now.
//
// A run takes the schedule's session advisory lock without waiting (so with several servers
// one runs it and the others skip it), records its start and its end in short transactions of
// their own, and holds no transaction while it works: a download or a pg_dump can take long,
// and an open transaction would hold back the database's cleanup. Nothing a job runs (pg_dump,
// pg_restore) has its output logged or recorded: it can hold addresses and keys.
package schedule

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// Config is what the jobs work with. A job whose setting is empty does nothing: serve says
// once at start which are off.
type Config struct {
	Store   *store.Store
	Catalog *catalog.Service
	Clock   func() time.Time
	Logf    func(format string, args ...any)

	RegistryBucket *blob.Bucket // the registry poll; nil: off
	BackupBucket   *blob.Bucket // the backup's bucket; nil: off
	BackupPrefix   string       // the prefix of the dumps' names in it
	DatabaseURL    string       // what pg_dump dumps; passed through its environment
	PgDump         string       // the pg_dump command; "" is "pg_dump"
	PgRestore      string       // the pg_restore command; "" is "pg_restore"
	TempDir        string       // where a restore downloads its dump and the CVE list its archive; "" is os.TempDir()

	Security *SecuritySources // where the security lists are read from; nil: the security jobs are off
	// SecurityScheduleOff (PC_SECURITY_SCHEDULE=off, a development stack): the tick starts no
	// security list by itself; with Security set, "Import now" still imports one.
	SecurityScheduleOff bool

	// NucleiRemote reads a Nuclei source's repository (serve's opens the source's sealed token);
	// nil: the Nuclei jobs are off, "Import now" included.
	NucleiRemote func(store.NucleiSource) (github.Remote, error)

	// BackupBlocked says why the backup bucket may not be used now ("" when it may): serve's
	// says so when it is a publish target's bucket (readers read it; the dumps hold password and
	// key hashes). It is asked on every backup, button and restore, and by the page. nil: never.
	BackupBlocked func(ctx context.Context) (reason string, err error)

	// Restart ends the process after a restore swapped the databases (or closed the pool and
	// could not), so that its supervisor starts it again on the restored database. nil: none.
	Restart func()
}

// Schedules runs the jobs of one Config.
type Schedules struct {
	c Config
	// namesStep, when set (by a test, through export_test.go), is told each step of a names build
	// after it is recorded.
	namesStep func(step string)
}

// New returns the jobs of c.
func New(c Config) *Schedules {
	if c.PgDump == "" {
		c.PgDump = "pg_dump"
	}
	if c.PgRestore == "" {
		c.PgRestore = "pg_restore"
	}
	if c.Restart == nil {
		c.Restart = func() {}
	}
	return &Schedules{c: c}
}

// run is one run of the named schedule: lock, skip when not due (every 0: due on every tick),
// record the start, work, record the end, unlock. The job's error is logged and recorded as
// text.
func (s *Schedules) run(ctx context.Context, name string, every time.Duration, job func(context.Context) (string, error)) {
	st := s.c.Store
	l, taken, err := st.TryLockSchedule(ctx, name)
	if err != nil {
		s.c.Logf("schedule %s: taking its lock: %v", name, err)
		return
	}
	if !taken {
		return // another server runs it
	}
	defer l.Release()
	if every > 0 {
		prev, ok, err := st.ScheduleRun(ctx, name)
		if err != nil {
			s.c.Logf("schedule %s: reading its last run: %v", name, err)
			return
		}
		if ok && !s.due(prev, every) {
			return
		}
	}
	if err := st.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		s.c.Logf("schedule %s: recording its start: %v", name, err)
		return
	}
	result, err := job(ctx)
	s.finished(ctx, name, result, err)
}

// finished records the end of a run of name and logs its error.
func (s *Schedules) finished(ctx context.Context, name, result string, err error) {
	errText := ""
	if err != nil {
		errText = err.Error()
		s.c.Logf("schedule %s failed: %v", name, err)
	}
	if err := s.c.Store.ScheduleFinished(ctx, name, s.c.Clock(), result, errText); err != nil {
		s.c.Logf("schedule %s: recording its end: %v", name, err)
	}
}

// due says whether a job runs again: every after its last start, or at once after a run that
// failed or never finished (the next tick tries again, as a failed publish does).
func (s *Schedules) due(prev store.ScheduleRun, every time.Duration) bool {
	switch {
	case prev.LastStarted.IsZero(), prev.LastError != "", prev.LastFinished.Before(prev.LastStarted):
		return true
	}
	return s.c.Clock().Sub(prev.LastStarted) >= every
}

// importedBy is who the schedules' imports are recorded as.
const importedBy = "schedule"

// importBatch imports, merges and publishes b through the catalogue service, recorded as by,
// and says what it did (for the registry, to the address ranges too); warnings are the reader's, kept on the
// import's row. The error of a publish that failed after the import and the merge committed is
// returned with the text: the retry of the publish is serve's tick.
func (s *Schedules) importBatch(ctx context.Context, b source.Batch, warnings []string, by string) (string, error) {
	res, _, _, err := s.c.Catalog.Import(ctx, b, warnings, by)
	if res.ID == 0 {
		return "", err
	}
	text := fmt.Sprintf("imported %s: +%d ~%d -%d =%d", b.Version, res.Added, res.Changed, res.Removed, res.Unchanged)
	if b.Source == source.Registry {
		text += fmt.Sprintf("; ranges: %d written for %d providers, %d skipped, %d dates unreadable", res.Ranges, res.RangeProviders,
			res.RangesSkipped, res.DatesUnreadable)
	}
	return text, err
}

// mergeAgain merges (and publishes) the source's last import, which was read but whose merge
// failed or did not run: its version is not imported again, and not taken as done either.
// The error of a merge that fails again is the run's error, so it stays visible.
func (s *Schedules) mergeAgain(ctx context.Context, last store.LastImport) (string, error) {
	if _, _, err := s.c.Catalog.Merge(ctx, last.ID); err != nil {
		if errors.Is(err, catalog.ErrNotPublished) {
			return fmt.Sprintf("merged %s (its earlier merge had not run or had failed)", last.Version), err
		}
		return "", fmt.Errorf("merging %s again: %w", last.Version, err)
	}
	return fmt.Sprintf("merged %s (its earlier merge had not run or had failed)", last.Version), nil
}

// exitText says how a command ended without its output: the output of pg_dump and pg_restore can
// hold addresses, tokens and keys.
func exitText(what string, err error) error {
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return fmt.Errorf("%s failed (%s)", what, ee.ProcessState)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s cancelled", what)
	default:
		return fmt.Errorf("%s could not run", what)
	}
}
