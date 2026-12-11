package schedule_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const namesJob = "security-names"

func (r *rig) exec(query string, args ...any) {
	r.t.Helper()
	if _, err := r.d.ExecContext(r.t.Context(), query, args...); err != nil {
		r.t.Fatal(err)
	}
}

// saveFeed writes a list's state as an import of version would.
func saveFeed(t *testing.T, st *store.Store, feed security.Feed, version string) {
	t.Helper()
	if err := st.SaveSecFeed(t.Context(), store.SecFeed{Name: string(feed), Version: version, ImportedAt: time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
}

// oneCPEName writes a published CVE with one NVD CPE row (acme widget).
func (r *rig) oneCPEName() {
	r.t.Helper()
	r.exec(`INSERT INTO sec_cves (id, state) VALUES ('CVE-2026-0001', 'published')`)
	r.exec(`INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2026-0001', 'nvd', 0, 'a', 'acme', 'widget')`)
}

func namesRun(t *testing.T, s *schedule.Schedules) schedule.SecurityNamesRun {
	t.Helper()
	n, err := s.SecurityNamesRun(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// onNamesStep calls fn with each step of a names build, after the step is recorded.
func onNamesStep(t *testing.T, fn func(step string)) {
	t.Cleanup(schedule.SetNamesStep(fn))
}

// countBuilds counts the names builds (each begins with the step "reading the names").
func countBuilds(t *testing.T) *atomic.Int32 {
	n := new(atomic.Int32)
	onNamesStep(t, func(step string) {
		if step == "reading the names" {
			n.Add(1)
		}
	})
	return n
}

func TestNamesDue(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	done := store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-2 * time.Hour), LastFinished: now.Add(-2*time.Hour + time.Minute)}
	failed := func(ago time.Duration) store.ScheduleRun {
		return store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-ago), LastFinished: now.Add(-ago + time.Second), LastError: "x"}
	}
	cutOff := func(ago time.Duration) store.ScheduleRun {
		return store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-ago), LastFinished: now.Add(-3 * time.Hour)}
	}
	built := store.SecNamesBuild{CVEListVersion: "a", NVDVersion: "b"}
	for _, c := range []struct {
		name         string
		prev         store.ScheduleRun
		built        store.SecNamesBuild
		cvelist, nvd string
		want         bool
	}{
		{"never built, both versions empty", store.ScheduleRun{}, store.SecNamesBuild{}, "", "", false},
		{"never built, the CVE list imported", store.ScheduleRun{}, store.SecNamesBuild{}, "a", "", true},
		{"built from the versions of the lists", done, built, "a", "b", false},
		{"NVD moved", done, built, "a", "c", true},
		{"failed 30 minutes ago, versions differ", failed(30 * time.Minute), built, "a", "c", false},
		{"failed 61 minutes ago, versions differ", failed(61 * time.Minute), built, "a", "c", true},
		{"failed 61 minutes ago, versions equal", failed(61 * time.Minute), built, "a", "b", true},
		{"cut off 30 minutes ago", cutOff(30 * time.Minute), built, "a", "c", false},
		{"cut off 61 minutes ago", cutOff(61 * time.Minute), built, "a", "b", true},
	} {
		if got := schedule.NamesDue(c.prev, c.built, c.cvelist, c.nvd, now); got != c.want {
			t.Errorf("%s: due %v, want %v", c.name, got, c.want)
		}
	}
}

// The names job downloads nothing: the tick builds the names without sources and with the
// daily import off.
func TestTheTickBuildsTheNamesWithTheDailyImportOff(t *testing.T) {
	r := newRig(t)
	cfg := r.config(r.st)
	cfg.SecurityScheduleOff = true // and Security is nil
	s := schedule.New(cfg)
	saveFeed(t, r.st, security.CVEList, "a")
	r.oneCPEName()
	s.Security(t.Context())
	s.SecurityNames(t.Context())
	if n := r.count(`SELECT count(*) FROM sec_vendors WHERE vendor_key = 'acme'`); n != 1 {
		t.Errorf("sec_vendors has %d rows of acme", n)
	}
	n := namesRun(t, s)
	if !n.Run.Ran || n.Run.Running || n.Run.Finished.IsZero() || n.Run.Error != "" || n.Run.Result != "1 pair, 1 name, 1 vendor" {
		t.Errorf("run %+v", n.Run)
	}
	if !n.Built || n.CVEListVersion != "a" || n.NVDVersion != "" || !n.BuiltAt.Equal(r.clk.now()) || len(n.Counts) == 0 {
		t.Errorf("build %+v", n)
	}
	held, err := r.st.ScheduleLockHeld(t.Context(), namesJob)
	if err != nil || held {
		t.Errorf("the lock is held after the tick (%v)", err)
	}
}

// Neither list imported and nothing built: the job is not due and leaves no row.
func TestAFreshDatabaseBuildsNothing(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	s.SecurityNames(t.Context())
	if n := r.count(`SELECT count(*) FROM schedule_runs WHERE name = $1`, namesJob); n != 0 {
		t.Errorf("%d runs of the names", n)
	}
	if n := namesRun(t, s); n.Built || n.Run.Ran {
		t.Errorf("%+v", n)
	}
}

// A version that moves during a build is not recorded by it: the job's second look builds again.
func TestABuildRunsAgainWhenAVersionMovedMeanwhile(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	_, other := openStore(t, r.dsn)
	saveFeed(t, r.st, security.CVEList, "a")
	saveFeed(t, r.st, security.NVD, "n1")
	builds := 0
	onNamesStep(t, func(step string) {
		if step != "reading the names" {
			return
		}
		builds++
		if builds == 1 {
			saveFeed(t, other, security.NVD, "n2")
		}
	})
	s.SecurityNames(t.Context())
	if builds != 2 {
		t.Errorf("%d builds, want 2", builds)
	}
	n := namesRun(t, s)
	if n.CVEListVersion != "a" || n.NVDVersion != "n2" || n.Run.Error != "" || n.Run.Finished.IsZero() {
		t.Errorf("%+v", n)
	}
}

// "Build now" while a build runs (here or on another server) is refused; otherwise it builds,
// due or not.
func TestBuildNowWhileBuildingIsBusy(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	_, other := openStore(t, r.dsn)
	l, taken, err := other.TryLockSchedule(t.Context(), namesJob)
	if err != nil || !taken {
		t.Fatalf("taken %v, %v", taken, err)
	}
	if _, err := s.StartSecurityNames(t.Context(), "goran"); !errors.Is(err, schedule.ErrSecurityBusy) {
		t.Errorf("while held: %v", err)
	}
	l.Release()
	run, err := s.StartSecurityNames(t.Context(), "goran")
	if err != nil {
		t.Fatal(err)
	}
	if n := namesRun(t, s); !n.Run.Running {
		t.Errorf("before its work: %+v", n.Run)
	}
	run()
	n := namesRun(t, s)
	if !n.Built || n.Run.Running || n.Run.Error != "" || n.Run.Result != "0 pairs, 0 names, 0 vendors" {
		t.Errorf("after its work: %+v", n)
	}
	if !strings.Contains(r.log.String(), "goran") {
		t.Errorf("who started it is not logged: %s", r.log.String())
	}
}

// The tick builds once after all five lists: a day on which the CVE list and NVD both changed
// costs one build, and the lists' own runs build nothing.
func TestTheTickBuildsOnceAfterBothLists(t *testing.T) {
	sr := newSecRig(t)
	builds := countBuilds(t)
	sr.s.Security(t.Context())
	if n := builds.Load(); n != 0 {
		t.Fatalf("the lists' tick built the names %d times", n)
	}
	if n := namesRun(t, sr.s); n.Built || n.Run.Ran {
		t.Fatalf("after the lists: %+v", n)
	}
	sr.s.SecurityNames(t.Context())
	if n := builds.Load(); n != 1 {
		t.Errorf("%d builds, want 1", n)
	}
	runs := sr.runs()
	n := namesRun(t, sr.s)
	if n.CVEListVersion != archiveName || n.NVDVersion == "" || n.NVDVersion != runs[security.NVD].Version || n.Run.Error != "" {
		t.Errorf("build %+v; nvd %q", n, runs[security.NVD].Version)
	}
}

// "Import now" of the CVE list ends with the names: the list's run is finished and its lock
// free before the build begins.
func TestAnImportNowOfTheCVEListEndsWithTheNames(t *testing.T) {
	sr := newSecRig(t)
	// a clock that moves a second on every reading: the order of the two runs shows in their times
	var ticks atomic.Int64
	base := sr.clk.now()
	cfg := sr.cfg
	cfg.Clock = func() time.Time { return base.Add(time.Duration(ticks.Add(1)) * time.Second) }
	s := schedule.New(cfg)
	looked := false
	var listLockFree bool
	var list schedule.SecurityRun
	onNamesStep(t, func(string) {
		if looked {
			return
		}
		looked = true
		listLockFree = sr.lockFree("security-cvelist")
		list = sr.runs()[security.CVEList]
	})
	run, err := s.StartSecurity(t.Context(), security.CVEList, "goran")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if !looked {
		t.Fatal("no names build")
	}
	if !listLockFree || list.Run.Running || list.Run.Finished.IsZero() || list.Run.Error != "" {
		t.Errorf("the list when the build began: lock free %v, %+v", listLockFree, list.Run)
	}
	n := namesRun(t, s)
	cve := sr.runs()[security.CVEList]
	if n.CVEListVersion != archiveName || n.NVDVersion != "" || n.Run.Error != "" || n.Run.Finished.IsZero() {
		t.Errorf("names %+v", n)
	}
	if cve.Run.Error != "" || !cve.Run.Finished.Before(n.Run.Started) {
		t.Errorf("the list's run %+v ends after the names' %+v", cve.Run, n.Run)
	}
	if !sr.lockFree(namesJob) || !sr.lockFree("security-cvelist") {
		t.Error("a lock is held after the work")
	}
}

// A build that fails leaves the import done; the names' run carries the error.
func TestAFailedBuildLeavesTheImportDone(t *testing.T) {
	sr := newSecRig(t)
	sr.exec(`DROP TABLE sec_names`)
	cve := sr.importNow(security.CVEList)
	if cve.Run.Error != "" || cve.Version != archiveName {
		t.Errorf("the list's run %+v", cve)
	}
	n := namesRun(t, sr.s)
	if n.Run.Error == "" || n.Run.Finished.IsZero() || n.Built {
		t.Errorf("names %+v", n)
	}
	if !sr.lockFree(namesJob) {
		t.Error("the names' lock is held")
	}
}

// A clean-up (VACUUM) that fails after the commit leaves the build recorded: the run shows the
// error, and the job does not build again at once; like any failed run, it is tried again an
// hour later.
func TestAFailedCleanUpKeepsTheBuild(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	builds := 0
	onNamesStep(t, func(step string) {
		switch step {
		case "reading the names":
			builds++
		case "cleaning up":
			cancel() // the VACUUM after the commit fails
		}
	})
	s.SecurityNames(ctx)
	n := namesRun(t, s)
	if !n.Built || n.CVEListVersion != "a" || n.Run.Finished.IsZero() || n.Run.Result != "0 pairs, 0 names, 0 vendors" ||
		!strings.Contains(n.Run.Error, "the names were built; cleaning up after them failed") {
		t.Errorf("%+v", n)
	}
	if builds != 1 {
		t.Errorf("%d builds", builds)
	}
	r.clk.add(30 * time.Minute)
	s.SecurityNames(t.Context())
	if builds != 1 {
		t.Errorf("built again %d times half an hour later", builds-1)
	}
	r.clk.add(31 * time.Minute)
	s.SecurityNames(t.Context())
	if n := namesRun(t, s); builds != 2 || n.Run.Error != "" {
		t.Errorf("an hour later: %d builds, %+v", builds, n.Run)
	}
}

// A restore forgets the names' run with the five lists' runs.
func TestARestoreClearsTheNamesRun(t *testing.T) {
	rr := newRestoreRig(t)
	ctx := t.Context()
	rr.addUser("kept")
	now := rr.clk.now()
	if err := rr.st.SetScheduleRun(ctx, store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-time.Hour), LastFinished: now.Add(-time.Hour),
		LastResult: "0 pairs, 0 names, 0 vendors"}); err != nil {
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
	if r, ok, err := store.New(d).ScheduleRun(ctx, namesJob); err != nil || ok {
		t.Errorf("the restored database has the names' run: %+v %v", r, err)
	}
}
