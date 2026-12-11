package schedule

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityNamesName is the names for search's schedule (its lock and its record): the sixth job
// beside the five lists. It downloads nothing: it builds the names from the CVE list and NVD
// already imported.
const securityNamesName = "security-names"

// ErrNamesBusy is the refusal of "Build now" while a build runs, here or on another server.
var ErrNamesBusy = errors.New("the names are being built already")

// namesStepHook, when set (by a test), is told each step of a names build after it is recorded.
var namesStepHook func(step string)

// SecurityNames is the names' part of serve's tick, after the five lists: the names are built
// when due under namesDue. It needs no sources and runs with the daily import off. "Import now"
// of the CVE list or NVD runs it too, after the import has ended.
func (s *Schedules) SecurityNames(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	st, name := s.c.Store, securityNamesName
	l, taken, err := st.TryLockSchedule(ctx, name)
	if err != nil {
		s.c.Logf("schedule %s: taking its lock: %v", name, err)
		return
	}
	if !taken {
		return // a build runs, here or on another server; its second look sees a new version
	}
	defer l.Release()
	built, _, err := st.SecNamesBuild(ctx)
	if err != nil {
		s.c.Logf("schedule %s: reading the last build: %v", name, err)
		return
	}
	cvelist, nvd, err := s.namesVersions(ctx)
	if err != nil {
		s.c.Logf("schedule %s: reading the lists' versions: %v", name, err)
		return
	}
	if !namesDue(built, cvelist, nvd, namekey.Version) {
		return
	}
	if err := st.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		s.c.Logf("schedule %s: recording its start: %v", name, err)
		return
	}
	result, err := s.buildNames(ctx)
	s.finished(ctx, name, result, err)
}

// namesDue says whether the names are built now: when the versions the last build read are not
// the CVE list's and NVD's (a missing row on either side is "": a database where neither list
// was imported and nothing was built is not due), or when the last build used another rule of
// the keys than the code's (rule, namekey.Version), and for no other reason. The last run does not
// count: unlike the lists' imports (securityRetry), a build downloads nothing, so a build that
// failed is tried again at the next tick, and one cut off by a stop at the next start. A build
// that was recorded but whose clean-up failed is not due again: its tables are right.
func namesDue(built store.SecNamesBuild, cvelist, nvd string, rule int) bool {
	ruleMoved := !built.BuiltAt.IsZero() && built.Rule != rule // never built: no rule to compare
	return built.CVEListVersion != cvelist || built.NVDVersion != nvd || ruleMoved
}

// namesVersions is the versions of the CVE list's and NVD's last imports ("" when never imported).
func (s *Schedules) namesVersions(ctx context.Context) (cvelist, nvd string, err error) {
	c, _, err := s.c.Store.SecFeed(ctx, string(security.CVEList))
	if err != nil {
		return "", "", err
	}
	n, _, err := s.c.Store.SecFeed(ctx, string(security.NVD))
	if err != nil {
		return "", "", err
	}
	return c.Version, n.Version, nil
}

// StartSecurityNames is "Build now": it takes the names' lock (ErrNamesBusy when a build
// runs, here or on another server), records the start and returns the work, which builds due or
// not; the caller runs it in the background; the work records the end and releases the lock.
// by is logged.
func (s *Schedules) StartSecurityNames(ctx context.Context, by string) (func(), error) {
	name := securityNamesName
	l, taken, err := s.c.Store.TryLockSchedule(ctx, name)
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrNamesBusy
	}
	if err := s.c.Store.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		l.Release()
		return nil, err
	}
	s.c.Logf("schedule %s: build started by %s", name, by)
	return func() {
		defer l.Release()
		result, err := s.buildNames(ctx)
		s.finished(ctx, name, result, err)
	}, nil
}

// buildNames is the build's work, under the names' lock: it builds, then reads the two versions
// again, and builds once more while they moved during the build (an import that committed
// meanwhile) and the context lives. It says what the last build counted. A build recorded with
// an error (its clean-up after the commit failed) ends the work with that error: the names are
// built from the versions it recorded.
func (s *Schedules) buildNames(ctx context.Context) (string, error) {
	step := func(text string) {
		s.step(ctx, securityNamesName, text)
		if namesStepHook != nil {
			namesStepHook(text)
		}
	}
	for {
		b, err := s.c.Store.BuildSecNames(ctx, s.c.Clock(), step)
		if b.BuiltAt.IsZero() { // not built
			return "", err
		}
		result, rerr := namesResult(b.Counts)
		if err == nil {
			err = rerr
		}
		if err != nil {
			return result, err
		}
		if ctx.Err() != nil {
			return result, nil // the next tick sees versions that moved
		}
		cvelist, nvd, err := s.namesVersions(ctx)
		if err != nil {
			return result, err
		}
		if cvelist == b.CVEListVersion && nvd == b.NVDVersion {
			return result, nil
		}
	}
}

// namesResult is a build's counts as a run's result ("1,501,825 pairs, 209,738 names, 55,879
// vendors"), with the spellings too long for the indexes when there are any ("…; 3 names too
// long, left out").
func namesResult(raw json.RawMessage) (string, error) {
	var c struct {
		Vendors int `json:"vendors"`
		Names   int `json:"names"`
		Pairs   int `json:"pairs"`
		Skipped int `json:"skipped"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", fmt.Errorf("the build's counts: %w", err)
	}
	out := count(c.Pairs, "pair", "pairs") + ", " + count(c.Names, "name", "names") + ", " + count(c.Vendors, "vendor", "vendors")
	if c.Skipped > 0 {
		out += "; " + count(c.Skipped, "name", "names") + " too long, left out"
	}
	return out, nil
}

// SecurityNamesRun is the names' last run and their last build.
type SecurityNamesRun struct {
	Run                        Run
	Built                      bool // false: never built
	CVEListVersion, NVDVersion string
	BuiltAt                    time.Time
	Counts                     json.RawMessage
}

// SecurityNamesRun reads the names' last run and last build.
func (s *Schedules) SecurityNamesRun(ctx context.Context) (SecurityNamesRun, error) {
	run, err := s.lastRun(ctx, securityNamesName)
	if err != nil {
		return SecurityNamesRun{}, err
	}
	b, ok, err := s.c.Store.SecNamesBuild(ctx)
	if err != nil {
		return SecurityNamesRun{}, err
	}
	return SecurityNamesRun{Run: run, Built: ok, CVEListVersion: b.CVEListVersion, NVDVersion: b.NVDVersion,
		BuiltAt: b.BuiltAt, Counts: b.Counts}, nil
}
