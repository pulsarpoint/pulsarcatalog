package schedule

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The due rule of a Nuclei source (nucleiDue).
const (
	// nucleiRetry is the wait after a run that failed or was cut off: a policy choice, as
	// securityRetry is, to stay inside GitHub's request limits and spare repeated archive
	// downloads, not a measured limit. A stopped import of a source with an automatic import is
	// such a run, read again every hour until a person applies or leaves it: measured 2026-12-14,
	// one try is 10,563,285 bytes and about 5 s holding the decisions' lock for official,
	// 15,321,226 bytes and 25 to 40 s for WordPress (about 250 MB and 370 MB a day).
	nucleiRetry = 1 * time.Hour
	// nucleiEvery is the interval of a source with an automatic import.
	nucleiEvery = 24 * time.Hour
)

// The refusals of "Import now" of a Nuclei source.
var (
	ErrNucleiBusy       = errors.New("this source is being imported")
	ErrNucleiOff        = errors.New("the Nuclei sources are not set up in this process")
	ErrNucleiNotStopped = errors.New("that commit is not the one waiting for a person")
)

// nucleiRunName is a source's schedule record (its lock is TryLockNucleiSource's).
func nucleiRunName(id int32) string { return "nuclei-source-" + strconv.Itoa(int(id)) }

// NucleiAsk is what "Import now" asks of a source. ConfirmCommit applies the commit whose import
// stopped (it must be the source's StoppedCommit); Newest reads the newest commit of a source
// that waits for its saved one.
type NucleiAsk struct {
	ConfirmCommit string
	Newest        bool
}

// nucleiWaits says whether a source has a commit and no data: after a restore the backup holds
// the commit and not the templates, which are read again so that what is published does not move.
func nucleiWaits(src store.NucleiSource) bool { return src.ImportedCommit != "" && !src.HasData }

// nucleiDue says whether a source is imported now: after a run that failed or was cut off,
// nucleiRetry after its start (for a source that waits or has an automatic import); a source
// that waits, at once; a source with an automatic import, nucleiEvery after its last finished
// run (or when it never ran); nothing else.
func nucleiDue(src store.NucleiSource, prev store.ScheduleRun, now time.Time) bool {
	if !src.AutoImport && !nucleiWaits(src) {
		return false
	}
	if !prev.LastStarted.IsZero() && (prev.LastError != "" || prev.LastFinished.Before(prev.LastStarted)) {
		return now.Sub(prev.LastStarted) >= nucleiRetry
	}
	if nucleiWaits(src) || prev.LastFinished.IsZero() {
		return true
	}
	return now.Sub(prev.LastFinished) >= nucleiEvery
}

// Nuclei imports every source that is due, one after another, each under its own lock with its
// own schedule_runs record. Off without NucleiRemote, and with the security lists' daily
// schedule off (PC_SECURITY_SCHEDULE=off): only "Import now" imports.
func (s *Schedules) Nuclei(ctx context.Context) {
	if s.c.NucleiRemote == nil || s.c.SecurityScheduleOff {
		return
	}
	sources, err := s.c.Store.NucleiSources(ctx)
	if err != nil {
		s.c.Logf("schedule nuclei: reading the sources: %v", err)
		return
	}
	for _, src := range sources {
		if ctx.Err() != nil {
			return
		}
		s.runNuclei(ctx, src.ID)
	}
}

// runNuclei is one run of a source when it is due: lock, due check (on what the lock keeps
// still), start, work, end, unlock.
func (s *Schedules) runNuclei(ctx context.Context, id int32) {
	st, name := s.c.Store, nucleiRunName(id)
	l, taken, err := st.TryLockNucleiSource(ctx, id)
	if err != nil {
		s.c.Logf("schedule %s: taking its lock: %v", name, err)
		return
	}
	if !taken {
		return // another server, or Import now, has it
	}
	defer l.Release()
	src, err := st.NucleiSource(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) { // a source removed meanwhile
			s.c.Logf("schedule %s: reading the source: %v", name, err)
		}
		return
	}
	prev, _, err := st.ScheduleRun(ctx, name)
	if err != nil {
		s.c.Logf("schedule %s: reading its last run: %v", name, err)
		return
	}
	if !nucleiDue(src, prev, s.c.Clock()) {
		return
	}
	if err := st.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		s.c.Logf("schedule %s: recording its start: %v", name, err)
		return
	}
	result, err := s.importNuclei(ctx, src, NucleiAsk{})
	s.finished(ctx, name, result, err)
}

// StartNuclei is "Import now" of one source: it takes the source's lock (ErrNucleiBusy when it
// is being imported, here or on another server), checks the ask, records the start and returns
// the work, which the caller runs in the background; the work records the end and releases the
// lock. by is logged. A refused ask (ErrNucleiNotStopped) starts nothing.
func (s *Schedules) StartNuclei(ctx context.Context, id int32, ask NucleiAsk, by string) (func(), error) {
	if s.c.NucleiRemote == nil {
		return nil, ErrNucleiOff
	}
	name := nucleiRunName(id)
	l, taken, err := s.c.Store.TryLockNucleiSource(ctx, id)
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrNucleiBusy
	}
	src, err := s.c.Store.NucleiSource(ctx, id)
	if err == nil && ask.ConfirmCommit != "" && ask.ConfirmCommit != src.StoppedCommit {
		err = ErrNucleiNotStopped
	}
	if err == nil {
		err = s.c.Store.ScheduleStarted(ctx, name, s.c.Clock())
	}
	if err != nil {
		l.Release()
		return nil, err
	}
	s.c.Logf("schedule %s: import started by %s", name, by)
	return func() {
		defer l.Release()
		result, err := s.importNuclei(ctx, src, ask)
		s.finished(ctx, name, result, err)
	}, nil
}

// NucleiRuns reads the last run of every source, by the source's id.
func (s *Schedules) NucleiRuns(ctx context.Context) (map[int32]Run, error) {
	sources, err := s.c.Store.NucleiSources(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int32]Run, len(sources))
	for _, src := range sources {
		r, ok, err := s.c.Store.ScheduleRun(ctx, nucleiRunName(src.ID))
		if err != nil {
			return nil, err
		}
		v := view(r, ok)
		if v.Ran && v.Finished.IsZero() {
			if v.Running, err = s.c.Store.NucleiSourceLockHeld(ctx, src.ID); err != nil {
				return nil, err
			}
		}
		out[src.ID] = v
	}
	return out, nil
}

// importNuclei is a source's work; it says what it did. Its errors name the source and never
// carry a token or an address with one.
func (s *Schedules) importNuclei(ctx context.Context, src store.NucleiSource, ask NucleiAsk) (string, error) {
	result, err := s.readNuclei(ctx, src, ask)
	if err != nil && !errors.Is(err, errNucleiStopped) {
		err = fmt.Errorf("source %s: %w", src.Name, err)
	}
	return result, err
}

// errNucleiStopped marks the error that already says what stopped.
var errNucleiStopped = errors.New("stopped")

func (s *Schedules) readNuclei(ctx context.Context, src store.NucleiSource, ask NucleiAsk) (string, error) {
	remote, err := s.c.NucleiRemote(src)
	if err != nil {
		return "", err
	}
	confirm := ask.ConfirmCommit != ""
	var commit string
	switch {
	case confirm:
		commit = ask.ConfirmCommit
	case nucleiWaits(src) && !ask.Newest:
		commit = src.ImportedCommit
	default:
		newest, err := remote.Newest(ctx)
		if err != nil {
			return "", err
		}
		commit = newest.SHA
	}
	if !confirm && src.HasData && commit == src.Read.Commit && src.Folder == src.Read.Folder &&
		slices.Equal(src.HelperFolders, src.Read.HelperFolders) {
		return "no change (" + commit[:7] + ")", nil
	}
	s.step(ctx, nucleiRunName(src.ID), "reading "+commit[:7])
	resp, err := remote.Archive(ctx, commit)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	counts, err := s.c.Store.WriteNucleiRead(ctx, store.NucleiWrite{Source: src, Commit: commit, At: s.c.Clock(), Confirm: confirm},
		func(sink nuclei.Sink) (nuclei.Report, error) {
			return nuclei.Read(resp.Body, nuclei.Options{Folder: src.Folder, HelperFolders: src.HelperFolders}, sink)
		})
	if errors.Is(err, store.ErrNucleiStopped) {
		return "", fmt.Errorf("%w: %s could no longer be read; open the source to look",
			errNucleiStopped, count(counts.RejectedKept, "template", "templates"))
	}
	if err != nil {
		return "", err
	}
	text := fmt.Sprintf("%s: %s new, %s changed, %s changed in info only, %s gone", count(counts.Templates, "template", "templates"),
		number(counts.New), number(counts.ChangedCheck), number(counts.ChangedInfo), number(counts.Gone))
	if counts.Rejected > 0 {
		text += "; " + count(counts.Rejected, "file", "files") + " not kept: " + notKeptNames(counts.NotKept)
	}
	return text, nil
}

// notKeptNamed is how many files not kept the result text names; the rest are counted.
// shownRunes is the most runes of a path and of a reason in it: the text is stored and read by
// the Sources page on every poll, and an archive's path may be of any length.
const notKeptNamed, shownRunes = 5, 200

// notKeptNames names the first files not kept in path order, each with its reason, both cut to
// shownRunes, and counts the others.
func notKeptNames(files []nuclei.Rejected) string {
	files = slices.Clone(files)
	slices.SortFunc(files, func(a, b nuclei.Rejected) int { return strings.Compare(a.Path, b.Path) })
	var names []string
	for _, f := range files[:min(len(files), notKeptNamed)] {
		names = append(names, nuclei.Cut(f.Path, shownRunes)+" ("+nuclei.Cut(f.Why, shownRunes)+")")
	}
	text := strings.Join(names, ", ")
	if more := len(files) - len(names); more > 0 {
		text += " and " + number(more) + " more"
	}
	return text
}
