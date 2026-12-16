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

// countBuilds counts s's names builds (each begins with the step "reading the names").
func countBuilds(s *schedule.Schedules) *atomic.Int32 {
	n := new(atomic.Int32)
	s.SetNamesStep(func(step string) {
		if step == "reading the names" {
			n.Add(1)
		}
	})
	return n
}

func TestNamesDue(t *testing.T) {
	built := store.SecNamesBuild{CVEListVersion: "a", NVDVersion: "b", Rule: 1, BuiltAt: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		name         string
		built        store.SecNamesBuild
		cvelist, nvd string
		rule         int
		want         bool
	}{
		{"never built, both versions empty", store.SecNamesBuild{}, "", "", 1, false},
		{"never built, the CVE list imported", store.SecNamesBuild{}, "a", "", 1, true},
		{"built from the versions of the lists", built, "a", "b", 1, false},
		{"NVD moved", built, "a", "c", 1, true},
		{"the CVE list moved", built, "z", "b", 1, true},
		{"built with rule 1, the code's rule 2", built, "a", "b", 2, true},
	} {
		if got := schedule.NamesDue(c.built, c.cvelist, c.nvd, c.rule); got != c.want {
			t.Errorf("%s: due %v, want %v", c.name, got, c.want)
		}
	}
}

// The last run does not delay a build: the build downloads nothing, so a run that failed or was
// cut off (a stop of the service mid-build) a minute ago is followed by a build at the next tick
// when the versions differ, and by nothing when they are equal.
func TestTheLastRunDoesNotDelayABuild(t *testing.T) {
	for _, c := range []struct {
		name     string
		failed   bool
		versions string // the CVE list's version; the last build read "a"
		want     int32
	}{
		{"failed a minute ago, versions differ", true, "b", 1},
		{"failed a minute ago, versions equal", true, "a", 0},
		{"cut off a minute ago, versions differ", false, "b", 1},
		{"cut off a minute ago, versions equal", false, "a", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			s := schedule.New(r.config(r.st))
			saveFeed(t, r.st, security.CVEList, "a")
			s.SecurityNames(t.Context()) // built from "a"
			now := r.clk.now()
			prev := store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-time.Minute), LastFinished: now.Add(-2 * time.Minute)} // cut off
			if c.failed {
				prev = store.ScheduleRun{Name: namesJob, LastStarted: now.Add(-time.Minute), LastFinished: now.Add(-time.Minute + time.Second), LastError: "x"}
			}
			if err := r.st.SetScheduleRun(t.Context(), prev); err != nil {
				t.Fatal(err)
			}
			saveFeed(t, r.st, security.CVEList, c.versions)
			builds := countBuilds(s)
			s.SecurityNames(t.Context())
			if n := builds.Load(); n != c.want {
				t.Errorf("%d builds, want %d", n, c.want)
			}
		})
	}
}

// Names built under an older rule of the keys are built again, the versions unchanged.
func TestAChangedRuleBuildsAgain(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	s.SecurityNames(t.Context())
	r.exec(`UPDATE sec_names_build SET rule = rule - 1`)
	builds := countBuilds(s)
	s.SecurityNames(t.Context())
	s.SecurityNames(t.Context())
	if n := builds.Load(); n != 1 {
		t.Errorf("%d builds, want 1", n)
	}
}

// A build that fails every time is tried at every tick, its error on the card.
func TestAFailingBuildIsTriedAtEveryTick(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	r.exec(`DROP TABLE sec_names`)
	builds := countBuilds(s)
	for i := range 3 {
		s.SecurityNames(t.Context())
		if n := builds.Load(); n != int32(i+1) {
			t.Fatalf("tick %d: %d builds", i+1, n)
		}
		if n := namesRun(t, s); n.Built || n.Run.Error == "" || n.Run.Finished.IsZero() {
			t.Errorf("tick %d: %+v", i+1, n.Run)
		}
		r.clk.add(5 * time.Minute)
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

// A name too long for the indexes is left out and said on the card.
func TestALongNameIsCountedOnTheCard(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	r.oneCPEName()
	r.exec(`INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2026-0001', 'nvd', 1, 'a', 'acme', $1)`,
		strings.Repeat("x", 3000))
	s.SecurityNames(t.Context())
	if n := namesRun(t, s); n.Run.Error != "" || n.Run.Result != "1 pair, 1 name, 1 vendor; 1 name too long, left out" {
		t.Errorf("run %+v", n.Run)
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
	s.SetNamesStep(func(step string) {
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
	if _, err := s.StartSecurityNames(t.Context(), "goran"); !errors.Is(err, schedule.ErrNamesBusy) || err.Error() != "the names are being built already" {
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

// The tick builds once after all eight lists: a day on which the CVE list and NVD both changed
// costs one build, and the lists' own runs build nothing.
func TestTheTickBuildsOnceAfterBothLists(t *testing.T) {
	sr := newSecRig(t)
	builds := countBuilds(sr.s)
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
	s.SetNamesStep(func(string) {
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
// error, and the job does not build again, then or later: the tables are right.
func TestAFailedCleanUpKeepsTheBuild(t *testing.T) {
	r := newRig(t)
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	builds := 0
	s.SetNamesStep(func(step string) {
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
	for _, later := range []time.Duration{time.Minute, 2 * time.Hour} {
		r.clk.add(later)
		s.SecurityNames(t.Context())
		if after := namesRun(t, s); builds != 1 || !strings.Contains(after.Run.Error, "cleaning up after them failed") {
			t.Errorf("%v later: %d builds, run %+v", later, builds, after.Run)
		}
	}
}

// "Import now" of NVD ends with the names, as the CVE list's does.
func TestAnImportNowOfNVDEndsWithTheNames(t *testing.T) {
	sr := newSecRig(t)
	builds := countBuilds(sr.s)
	nvd := sr.importNow(security.NVD)
	if nvd.Run.Error != "" || nvd.Version == "" {
		t.Fatalf("NVD's run %+v", nvd)
	}
	if n := builds.Load(); n != 1 {
		t.Errorf("%d builds, want 1", n)
	}
	if n := namesRun(t, sr.s); !n.Built || n.NVDVersion != nvd.Version || n.Run.Error != "" {
		t.Errorf("names %+v", n)
	}
}

// "Import now" of a list the names are not built from (KEV) starts no build, even when the
// names are due.
func TestAnImportNowOfKEVBuildsNoNames(t *testing.T) {
	sr := newSecRig(t)
	saveFeed(t, sr.st, security.CVEList, "a") // due
	builds := countBuilds(sr.s)
	if kev := sr.importNow(security.KEV); kev.Run.Error != "" {
		t.Fatalf("KEV's run %+v", kev.Run)
	}
	if n := builds.Load(); n != 0 {
		t.Errorf("%d builds, want 0", n)
	}
	if n := namesRun(t, sr.s); n.Built || n.Run.Ran {
		t.Errorf("names %+v", n)
	}
}

// A restore forgets the names' run with the eight lists' runs.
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

// The names are not built from an import that is not whole: while the mark of a list with rows
// is open the tick builds nothing and records no run, and "Build now" says why and leaves the
// lock free; the tick after the mark is closed builds.
func TestTheNamesWaitForAnImportThatIsNotWhole(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	s := schedule.New(r.config(r.st))
	saveFeed(t, r.st, security.CVEList, "a")
	saveFeed(t, r.st, security.NVD, "n")
	r.exec(`INSERT INTO sec_nvd (cve_id) VALUES ('CVE-2026-0001')`) // the NVD has rows
	s.SecurityNames(ctx)
	built := func() string {
		t.Helper()
		var b string
		if err := r.d.QueryRowContext(ctx, `SELECT built_at::text || ' ' || cvelist_version || ' ' || nvd_version FROM sec_names_build`).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	first, firstRun := built(), namesRun(t, s).Run
	if err := r.st.OpenSecImport(ctx, string(security.NVD), r.clk.now()); err != nil {
		t.Fatal(err)
	}
	saveFeed(t, r.st, security.CVEList, "b")
	r.clk.add(time.Minute)
	builds := countBuilds(s)
	s.SecurityNames(ctx)
	if n := builds.Load(); n != 0 || built() != first {
		t.Errorf("with the NVD's mark open: %d builds, the build %q (was %q)", n, built(), first)
	}
	if run := namesRun(t, s).Run; run != firstRun {
		t.Errorf("a run was recorded: %+v, before %+v", run, firstRun)
	}
	_, err := s.StartSecurityNames(ctx, "goran")
	if !errors.Is(err, schedule.ErrNamesWait) || err.Error() != "The names for search wait: an import of the list nvd is running or did not finish." {
		t.Errorf("Build now: %v", err)
	}
	if run := namesRun(t, s).Run; run != firstRun {
		t.Errorf("Build now recorded a run: %+v, before %+v", run, firstRun)
	}
	if held, err := r.st.ScheduleLockHeld(ctx, namesJob); err != nil || held {
		t.Errorf("the lock is held after Build now was refused (%v)", err)
	}
	saveFeed(t, r.st, security.NVD, "n")
	s.SecurityNames(ctx)
	if n := builds.Load(); n != 1 || !strings.HasSuffix(built(), " b n") {
		t.Errorf("after the mark was closed: %d builds, the build %q", n, built())
	}
}

// A list never imported (its table empty) holds nothing back, mark or no mark. With both marks
// open (as migration 0032 leaves them), the CVE list imported (its rows written, its mark closed)
// and the NVD's table empty with its mark still open, the tick builds the names.
func TestANeverImportedListDoesNotHoldTheNamesBack(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	s := schedule.New(r.config(r.st))
	if n := r.count(`SELECT count(*) FROM sec_imports_open`); n != 2 {
		t.Fatalf("%d marks open on a fresh database, want both", n)
	}
	r.oneCPEName()
	saveFeed(t, r.st, security.CVEList, "a")
	if n := r.count(`SELECT count(*) FROM sec_imports_open WHERE feed = 'nvd'`); n != 1 || r.count(`SELECT count(*) FROM sec_nvd`) != 0 {
		t.Fatalf("the NVD's mark open %d, its table not empty", n)
	}
	builds := countBuilds(s)
	s.SecurityNames(ctx)
	if n := builds.Load(); n != 1 {
		t.Errorf("%d builds, want 1", n)
	}
	n := namesRun(t, s)
	if !n.Built || n.CVEListVersion != "a" || n.NVDVersion != "" || n.Run.Error != "" || n.Run.Result != "1 pair, 1 name, 1 vendor" {
		t.Errorf("names %+v", n)
	}
}
