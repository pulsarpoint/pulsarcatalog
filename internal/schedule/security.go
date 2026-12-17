package schedule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/eol"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/epss"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/exploitdb"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/kev"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/metasploit"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/pocgithub"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// SecuritySources is where the feeds are read from; serve uses DefaultSecuritySources, tests their httptest servers.
type SecuritySources struct {
	Client                                      *http.Client // built with NewSecurityClient so tests and DefaultSecuritySources exercise the same stall guard
	GitHubAPI, NVDBase, KEVURL, EPSSURL, EOLURL string
	ExploitDBURL, MetasploitURL, PoCGitHubURL   string
	CVEListDownloads                            string     // what the CVE list's archive address must start with
	NVDLastYear                                 func() int // the newest yearly file; default: the clock's year
}

// stallTimeout is how long a request of a security list may wait for data before it fails. It is
// a POLICY, not a measurement (as securityRetry is). The wait it covers is the stall guard's: from
// the start of a request to its answer's headers (the name lookup, the dial, the TLS handshake and
// the server's answer together), and each wait for bytes of a body. 30 s is the dial limit of
// Go's default transport: the guard gives the whole way to an answer what Go gives the dial alone
// (a slow dial followed by a slow TLS handshake can still be cut here before Go's own, separate
// limits would cut it).
// The longest wait measured, on a laptop on 2026-12-10 over two full runs of the five lists, was
// 712 ms (GitHub's release answer); every run records its own longest wait (longest_wait_ms in its
// counts, shown on the Imports card), and this value is to be reviewed against the production
// machine's figures. Too low, a slow connection is cut, a partial download is thrown away and the
// list waits an hour (securityRetry); higher, a connection that really hangs holds only its own
// list's lock for that long: publishing, backups and requests do not wait on it.
var stallTimeout = 30 * time.Second

// DefaultSecuritySources reads the feeds from their public addresses.
func DefaultSecuritySources() *SecuritySources {
	return &SecuritySources{Client: NewSecurityClient(nil, stallTimeout), GitHubAPI: cvelist.GitHubAPI,
		CVEListDownloads: cvelist.Downloads, NVDBase: nvd.Base, KEVURL: kev.URL, EPSSURL: epss.URL, EOLURL: eol.URL,
		ExploitDBURL: exploitdb.URL, MetasploitURL: metasploit.URL, PoCGitHubURL: pocgithub.URL}
}

// NewSecurityClient returns an *http.Client wrapping base (http.DefaultTransport when nil) with a
// no-bytes-read stall guard of stall (applied to response headers and between body reads).
// There is no cap on a download's whole duration: a slow 695 MB transfer goes on as long as
// bytes come, a stalled connection fails and its run ends (and releases its lock). base is
// wrapped as it is, never changed (the publish and backup clients share the default one): the
// guard's own timer alone times the wait for an answer's headers, so a stall has one error text.
func NewSecurityClient(base http.RoundTripper, stall time.Duration) *http.Client {
	if base == nil {
		base = http.DefaultTransport
	}
	return &http.Client{Transport: &stallGuard{base: base, stall: stall}}
}

// stallGuard ends a request whose answer does not come, or whose body stops coming, for stall:
// a timer runs while the request waits for its answer and while a Read of the body waits for
// bytes (not while the caller works between reads), and cancels the request when it fires.
// The same waits go into the run's waitMeter, when the request's context carries one.
type stallGuard struct {
	base  http.RoundTripper
	stall time.Duration
}

// waitMeter is one run's longest wait for data: the longest of the waits the stall guard times
// (for an answer's headers, and of a body read). The job puts it in its context, so a run that
// shares the client with another feed's run at the same time measures only its own requests.
// now is the schedules' clock.
type waitMeter struct {
	now     func() time.Time
	mu      sync.Mutex
	longest time.Duration
	asked   bool // a request was made
}

type waitMeterKey struct{}

// withWaitMeter returns ctx carrying a new meter on the clock now, and the meter.
func withWaitMeter(ctx context.Context, now func() time.Time) (context.Context, *waitMeter) {
	m := &waitMeter{now: now}
	return context.WithValue(ctx, waitMeterKey{}, m), m
}

// waitMeterOf is the meter ctx carries, or nil.
func waitMeterOf(ctx context.Context) *waitMeter {
	m, _ := ctx.Value(waitMeterKey{}).(*waitMeter)
	return m
}

// start is the time a wait starts (zero on a nil meter).
func (m *waitMeter) start() time.Time {
	if m == nil {
		return time.Time{}
	}
	return m.now()
}

// waited records a wait that started at start.
func (m *waitMeter) waited(start time.Time) {
	if m == nil {
		return
	}
	d := m.now().Sub(start)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.asked = true
	if d > m.longest {
		m.longest = d
	}
}

// read is the longest wait; ok is false when no request was made.
func (m *waitMeter) read() (longest time.Duration, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.longest, m.asked
}

func (g *stallGuard) stalled() error {
	return fmt.Errorf("no bytes came for %s: the download stalled", g.stall)
}

func (g *stallGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	meter := waitMeterOf(req.Context())
	ctx, cancel := context.WithCancel(req.Context())
	fired := new(atomic.Bool)
	start := meter.start()
	timer := time.AfterFunc(g.stall, func() { fired.Store(true); cancel() })
	resp, err := g.base.RoundTrip(req.WithContext(ctx))
	timer.Stop()
	meter.waited(start)
	if err != nil {
		cancel()
		if fired.Load() {
			return nil, g.stalled()
		}
		return nil, err
	}
	resp.Body = &stallBody{ReadCloser: resp.Body, g: g, timer: timer, fired: fired, cancel: cancel, meter: meter}
	return resp, nil
}

type stallBody struct {
	io.ReadCloser
	g      *stallGuard
	timer  *time.Timer
	fired  *atomic.Bool
	cancel context.CancelFunc
	meter  *waitMeter
}

func (b *stallBody) Read(p []byte) (int, error) {
	start := b.meter.start()
	b.timer.Reset(b.g.stall)
	n, err := b.ReadCloser.Read(p)
	b.timer.Stop()
	b.meter.waited(start)
	if err != nil && b.fired.Load() {
		return n, b.g.stalled()
	}
	return n, err
}

func (b *stallBody) Close() error {
	b.timer.Stop()
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// The refusals of "Import now" of a security list.
var (
	ErrSecurityBusy = errors.New("this import is running already")
	ErrSecurityOff  = errors.New("the security lists are not set up in this process")
)

// secBatch and secBatchRows are how many records a write of the NVD or the CVE list carries at
// most, and how many child rows (CPE matches, "affected" statements, and the names of the stored
// configurations: every node's matches); a run cut off keeps the writes it finished. The
// configurations' names were not counted yet when these were measured on 2026-12-10 with these
// values, on a laptop's Docker Postgres 18:
//   - NVD, first import: 98 s for 25 years, 444,338 items and 2,697,428 CPE rows in 504 writes,
//     the longest 499 ms; one year read again with no item changed (the daily case): 16 s; a
//     run with no yearly file changed: 4 s (25 .meta reads).
//   - CVE list, first import: 119 s (36 s of it the 694,939,266-byte download) for 444,165
//     records, 1,351,430 "affected" rows and 578,098 CNA/ADP CPE rows in 468 writes, the longest
//     541 ms; a new archive with no record changed (the daily case): 51 s (30 s download, the
//     rest unpacking and hashing); the same archive again: 1.4 s (no download).
//   - One CVE has up to 8,232 sec_cpe_matches rows (CVE-2024-20481; 7,943 of them from an ADP;
//     NVD's most is 4,891, CVE-2016-1409) and up to 9,196 sec_cna_affected rows
//     (CVE-2023-20210): a single record nearly fills secBatchRows on its own.
//
// Measured again on 2026-12-15 with the conditions, the platforms, the status changes and the
// ADPs' entries stored, the same values and the same Postgres, into an empty database:
//   - NVD: 97 s for 25 years, 444,338 items, 2,697,428 CPE rows and 454,457 configurations;
//     2,163 MiB of WAL; the process's peak memory 167 MB; the largest statement carries
//     1,653,045 bytes of JSON and the largest write 3,157,554 in all.
//   - CVE list: 119 s for 446,647 records, 1,502,362 "affected" rows (141,527 of them the ADPs',
//     kept for matching only), 581,635 CNA/ADP CPE rows and 292 configurations; 1,893 MiB of
//     WAL; peak memory 374 MB; the largest statement 2,504,175 bytes, the largest write
//     6,077,683.
//
// Each import takes as long as it did (a single write was not timed again), a statement stays
// far under 64 MiB and a run under 1 GiB of memory: the values stay, and a batch needs no bound
// in bytes beside its rows.
var (
	secBatch     = 1000
	secBatchRows = 10000
)

// The due rule of a security list (securityDue).
const (
	// securityRetry is the wait after a run that failed or was cut off: a policy choice to stay
	// inside GitHub's 60 req/hr unauthenticated window and avoid repeated 1.4 GB archive
	// unpacks, not a measured limit.
	securityRetry = 1 * time.Hour
	// securityHourly is the interval for feeds with intraday updates (CVE list hourly deltas and
	// NVD's 2-hourly modified feed).
	securityHourly = 1 * time.Hour
	// securityEvery is the interval for the daily lists.
	securityEvery = 24 * time.Hour
)

// securityInterval is how often feed is polled in normal operation.
func securityInterval(feed security.Feed) time.Duration {
	switch feed {
	case security.CVEList, security.NVD:
		return securityHourly
	default:
		return securityEvery
	}
}

// securityName is a list's schedule (its lock and its record).
func securityName(f security.Feed) string { return "security-" + string(f) }

// SecurityConfigured says whether the security lists have their sources in this process.
func (s *Schedules) SecurityConfigured() bool { return s.c.Security != nil }

// SecurityScheduled says whether the tick imports the security lists by itself (once a day).
func (s *Schedules) SecurityScheduled() bool { return s.c.Security != nil && !s.c.SecurityScheduleOff }

// Security is serve's tick (in its own goroutine): each feed of security.Feeds runs when due
// under securityDue, one after another, each with its own lock and schedule_runs row. Off
// without sources, and when the daily schedule is off (SecurityScheduleOff: only "Import now"
// imports).
func (s *Schedules) Security(ctx context.Context) {
	if !s.SecurityScheduled() {
		return
	}
	for _, f := range security.Feeds {
		if ctx.Err() != nil {
			return
		}
		s.runSecurity(ctx, f)
	}
}

// runSecurity is one run of a list when it is due: lock, due check, start, work, end, unlock.
// It is not Schedules.run, which tries a failed run again at the very next tick.
func (s *Schedules) runSecurity(ctx context.Context, feed security.Feed) {
	st, name := s.c.Store, securityName(feed)
	l, taken, err := st.TryLockSchedule(ctx, name)
	if err != nil {
		s.c.Logf("schedule %s: taking its lock: %v", name, err)
		return
	}
	if !taken {
		return // another server runs it
	}
	defer l.Release()
	prev, _, err := st.ScheduleRun(ctx, name)
	if err != nil {
		s.c.Logf("schedule %s: reading its last run: %v", name, err)
		return
	}
	_, imported, err := st.SecFeed(ctx, string(feed))
	if err != nil {
		s.c.Logf("schedule %s: reading the list's state: %v", name, err)
		return
	}
	if !securityDue(feed, prev, imported, s.c.Clock()) {
		return
	}
	if err := st.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		s.c.Logf("schedule %s: recording its start: %v", name, err)
		return
	}
	result, err := s.importSecurity(withRunLock(ctx, l), feed)
	s.finished(ctx, name, result, err)
}

// errImportLockLost ends a run of the CVE list or the NVD that no longer holds its schedule lock.
var errImportLockLost = errors.New("the import no longer holds its lock: another run may have started")

// runLockKey is the context key of a list's run's schedule lock.
type runLockKey struct{}

// withRunLock gives the run's lock to the importers in ctx.
func withRunLock(ctx context.Context, l *store.SessionLock) context.Context {
	return context.WithValue(ctx, runLockKey{}, l)
}

// stillHeld is checked by the CVE list's and the NVD's imports before each write: once the run's
// schedule lock is lost (its session ended), another run may be importing the list, and this one
// writes nothing more (errImportLockLost). Without a lock in ctx there is nothing to check. A
// check that fails because ctx ended meanwhile (a stop of the service) answers ctx's error, not
// a lost lock.
func stillHeld(ctx context.Context) error {
	l, _ := ctx.Value(runLockKey{}).(*store.SessionLock)
	if l == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.Held(ctx) != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errImportLockLost
	}
	return nil
}

// securityDue says whether a list runs now, in this order: after a run that failed or was cut
// off, securityRetry after its start; without a sec_feeds row (a fresh install, or after a
// restore), at once; otherwise securityInterval(feed) after the last start (hourly for the CVE
// list and NVD, daily for the others). A list that never ran has a zero start and is due.
func securityDue(feed security.Feed, prev store.ScheduleRun, imported bool, now time.Time) bool {
	switch {
	case prev.LastError != "" || prev.LastFinished.Before(prev.LastStarted):
		return now.Sub(prev.LastStarted) >= securityRetry
	case !imported:
		return true
	}
	return now.Sub(prev.LastStarted) >= securityInterval(feed)
}

// StartSecurity is "Import now" of one list: it takes the list's lock (ErrSecurityBusy when it
// runs, here or on another server), records the start and returns the work, which the caller
// runs in the background; the work records the end and releases the lock. by is logged. After
// the CVE list or NVD, the work then builds the names when due (SecurityNames): the list's card
// says done and its lock is free before the build begins. The tick's runs (runSecurity) do not:
// the tick builds once, after all the lists.
func (s *Schedules) StartSecurity(ctx context.Context, feed security.Feed, by string) (func(), error) {
	if s.c.Security == nil {
		return nil, ErrSecurityOff
	}
	name := securityName(feed)
	l, taken, err := s.c.Store.TryLockSchedule(ctx, name)
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrSecurityBusy
	}
	if err := s.c.Store.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		l.Release()
		return nil, err
	}
	s.c.Logf("schedule %s: import started by %s", name, by)
	return func() {
		func() {
			defer l.Release()
			result, err := s.importSecurity(withRunLock(ctx, l), feed)
			s.finished(ctx, name, result, err)
		}()
		if feed == security.CVEList || feed == security.NVD {
			s.SecurityNames(ctx)
		}
	}, nil
}

// SecurityRun is a list's last run and the state of its last import.
type SecurityRun struct {
	Feed       security.Feed
	Run        Run
	Version    string // "" when never imported
	ImportedAt time.Time
	Counts     json.RawMessage
	CheckedAt  time.Time // when a run last ended well, changed or not; zero: never recorded
}

// SecurityRuns reads every list's last run and state, one per feed, in security.Feeds order.
func (s *Schedules) SecurityRuns(ctx context.Context) ([]SecurityRun, error) {
	out := make([]SecurityRun, 0, len(security.Feeds))
	for _, f := range security.Feeds {
		run, err := s.lastRun(ctx, securityName(f))
		if err != nil {
			return nil, err
		}
		state, _, err := s.c.Store.SecFeed(ctx, string(f))
		if err != nil {
			return nil, err
		}
		out = append(out, SecurityRun{Feed: f, Run: run, Version: state.Version, ImportedAt: state.ImportedAt, Counts: state.Counts,
			CheckedAt: state.CheckedAt})
	}
	return out, nil
}

// step records the step a list's run is at.
func (s *Schedules) step(ctx context.Context, name, text string) {
	if err := s.c.Store.ScheduleStep(ctx, name, text); err != nil {
		s.c.Logf("schedule %s: recording its step: %v", name, err)
	}
}

// importSecurity is a list's work; it says what it did. A run that succeeded, whether it changed
// anything or not, records the clock as the list's check time (checked_at). The run's longest
// wait for data ends its result ("; longest wait for data 712 ms") when it made a request, and
// after a run that succeeded joins the counts of the list's last import as longest_wait_ms.
// Both saves come after the import has committed: a stop in that instant does not end them, and
// their failure is logged, never the run's error.
func (s *Schedules) importSecurity(ctx context.Context, feed security.Feed) (string, error) {
	ctx, meter := withWaitMeter(ctx, s.c.Clock)
	result, err := s.importFeed(ctx, feed)
	if err == nil {
		if cerr := s.c.Store.MarkSecFeedChecked(context.WithoutCancel(ctx), string(feed), s.c.Clock()); cerr != nil {
			s.c.Logf("schedule %s: saving its check time: %v", securityName(feed), cerr)
		}
	}
	longest, asked := meter.read()
	if !asked {
		return result, err
	}
	if err == nil {
		if werr := s.c.Store.SetSecFeedLongestWait(context.WithoutCancel(ctx), string(feed), longest.Milliseconds()); werr != nil {
			s.c.Logf("schedule %s: saving its longest wait for data: %v", securityName(feed), werr)
		}
	}
	text := "longest wait for data " + number(int(longest.Milliseconds())) + " ms"
	if result != "" {
		text = result + "; " + text
	}
	return text, err
}

// importFeed is the import of one list.
func (s *Schedules) importFeed(ctx context.Context, feed security.Feed) (string, error) {
	switch feed {
	case security.CVEList:
		return s.importCVEList(ctx)
	case security.NVD:
		return s.importNVD(ctx)
	case security.KEV:
		return s.importKEV(ctx)
	case security.EPSS:
		return s.importEPSS(ctx)
	case security.EOL:
		return s.importEOL(ctx)
	case security.ExploitDB:
		return s.importExploits(ctx, feed, exploitdb.Fetch, s.c.Security.ExploitDBURL)
	case security.Metasploit:
		return s.importExploits(ctx, feed, metasploit.Fetch, s.c.Security.MetasploitURL)
	case security.PoCGitHub:
		return s.importExploits(ctx, feed, pocgithub.Fetch, s.c.Security.PoCGitHubURL)
	}
	return "", fmt.Errorf("unknown security list %q", feed)
}

// imported says whether version is the list's last imported version.
func (s *Schedules) imported(ctx context.Context, feed security.Feed, version string) (bool, error) {
	f, ok, err := s.c.Store.SecFeed(ctx, string(feed))
	return ok && f.Version == version, err
}

func (s *Schedules) importKEV(ctx context.Context) (string, error) {
	src := s.c.Security
	version, entries, skipped, err := kev.Fetch(ctx, src.Client, src.KEVURL)
	if err != nil {
		return "", err
	}
	if same, err := s.imported(ctx, security.KEV, version); err != nil || same {
		return noChange(version, err)
	}
	if err := s.c.Store.ReplaceKEV(ctx, version, entries, skipped, s.c.Clock()); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%s (%s)", count(len(entries), "entry", "entries"), notRead(skipped), version), nil
}

func (s *Schedules) importEPSS(ctx context.Context) (string, error) {
	src := s.c.Security
	version, scores, err := epss.Fetch(ctx, src.Client, src.EPSSURL)
	if err != nil {
		return "", err
	}
	if same, err := s.imported(ctx, security.EPSS, version); err != nil || same {
		return noChange(version, err)
	}
	if err := s.c.Store.ReplaceEPSS(ctx, version, scores, s.c.Clock()); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s (%s)", count(len(scores), "score", "scores"), version), nil
}

func (s *Schedules) importEOL(ctx context.Context) (string, error) {
	src := s.c.Security
	version, products, refused, skipped, err := eol.Fetch(ctx, src.Client, src.EOLURL)
	if err != nil {
		return "", err
	}
	if same, err := s.imported(ctx, security.EOL, version); err != nil || same {
		if err != nil {
			return "", err
		}
		return "no change", nil // the version is a hash: not shown
	}
	if err := s.c.Store.ReplaceEOL(ctx, version, products, refused, skipped, s.c.Clock()); err != nil {
		return "", err
	}
	releases := 0
	for _, p := range products {
		releases += len(p.Releases)
	}
	text := fmt.Sprintf("%s, %s, %s not read", count(len(products), "product", "products"),
		count(releases, "release", "releases"), count(refused, "CPE identifier", "CPE identifiers"))
	if skipped > 0 {
		// the result already says what CPE identifiers were not read: the products are named
		text += ", " + count(skipped, "product", "products") + " not read"
	}
	return text, nil
}

// maxExploitDetailsBytes caps the bytes of Details over all of one list's rows. An entry is
// stored once per CVE it names, each row with the whole entry, so one entry naming many CVEs
// multiplies its details; the rows are marshalled batchRows at a time in this process. Four
// times the 28,755,807 bytes of PoC-in-GitHub's details measured on 2026-12-14 on the full import
// (sum(octet_length(details::text)); Exploit-DB's 16,677,639, Metasploit's 5,679,879). A variable
// so a test can lower it.
var maxExploitDetailsBytes = 4 * 28_755_807

// exploitFetch is the reader of an exploit list (exploitdb.Fetch, metasploit.Fetch,
// pocgithub.Fetch); version is the sha256 (hex) of what it read.
type exploitFetch func(ctx context.Context, client *http.Client, url string) (version string, rows []security.Exploit, stats security.ExploitStats, err error)

// importExploits is the import of an exploit list: read it, tidy its rows (security.TidyExploits),
// check them (checkExploits), and when its sha256 is not the last imported one replace its rows
// (the levels are rebuilt with them). The result shows the sha256's first 12 characters; the
// whole of it is the stored version. This is the one place all three lists pass.
func (s *Schedules) importExploits(ctx context.Context, feed security.Feed, fetch exploitFetch, url string) (string, error) {
	version, rows, stats, err := fetch(ctx, s.c.Security.Client, url)
	if err != nil {
		return "", err
	}
	rows, stats = security.TidyExploits(rows, stats)
	if err := checkExploits(feed, rows, stats); err != nil {
		return "", err
	}
	short := version[:min(12, len(version))]
	if same, err := s.imported(ctx, feed, version); err != nil || same {
		return noChange(short, err)
	}
	if err := s.c.Store.ReplaceExploits(ctx, feed, version, rows, stats, s.c.Clock()); err != nil {
		return "", err
	}
	cves := map[string]bool{}
	for _, r := range rows {
		cves[r.CVE] = true
	}
	return fmt.Sprintf("%s for %s, %s without a CVE%s (%s)", count(len(rows), "row", "rows"), count(len(cves), "CVE", "CVEs"),
		count(stats.WithoutCVE, "entry", "entries"), notRead(stats.Skipped), short), nil
}

// checkExploits fails a list's run before its rows are replaced, so its rows of the last good
// run, its version and its check time stay: when the list yields no row (a file whose shape
// changed reads as well formed with every entry left out, and replacing would wipe the list's
// rows behind a run that looks well), or when its rows' details pass maxExploitDetailsBytes.
// It is checked whether or not the file is the last imported one: what a file is worth does not
// depend on what came before it.
func checkExploits(feed security.Feed, rows []security.Exploit, stats security.ExploitStats) error {
	if len(rows) == 0 {
		return fmt.Errorf("%s: the list yields no row (%s, %s without a CVE, %s not read)", feed,
			count(stats.Entries, "entry", "entries"), number(stats.WithoutCVE), number(stats.Skipped))
	}
	size := 0
	for _, r := range rows {
		size += len(r.Details)
	}
	if size > maxExploitDetailsBytes {
		return fmt.Errorf("%s: the rows' details are %s bytes, over the cap of %d bytes", feed, number(size), maxExploitDetailsBytes)
	}
	return nil
}

// notRead is ", N not read" for the entries a reader left out (U+0000 in a text), "" for none.
func notRead(n int) string {
	if n == 0 {
		return ""
	}
	return ", " + number(n) + " not read"
}

// noChange is the result of a run whose version is the last imported one.
func noChange(version string, err error) (string, error) {
	if err != nil {
		return "", err
	}
	return "no change (" + version + ")", nil
}

// nvdModifiedYear is the sentinel key under which sec_nvd_files stores the sha256 of
// nvdcve-2.0-modified.json.gz (real NVD yearly files start at nvd.FirstYear = 2002). Storing it
// in sec_nvd_files means migrations that clear sec_nvd_files automatically force a re-read of
// the modified feed too.
const nvdModifiedYear = 0

// importNVD reads each yearly file whose .meta hash is not the one saved for it, in batches,
// and saves the file's hash after its items are written: a run cut off keeps the years it
// finished. It also checks NVD's rolling 8-day modified feed (nvdcve-2.0-modified.meta / .json.gz,
// updated roughly every two hours; skipped on 404, preserving any previously saved modified hash
// in the version so a transient 404 does not churn downstream builds). Yearly files not newer than
// the modified feed are read before it, then the modified feed (when its hash changed, the import
// is open, or any of those yearly files were read), then any yearly files strictly newer than the
// modified feed—so a fresher file is never overwritten by an older one. The newest year's file may
// not be there yet (January 1). Before each batch the run marks the list's import as not whole
// (OpenSecImport); the statement that records the version (SaveSecFeed) removes the mark. Before
// each batch, each file's hash and the version the run checks that it still holds its lock
// (stillHeld); after a loss it writes nothing more and the mark stays. While the mark is there (a
// run that failed or was cut off after it wrote), the run reads every file whatever its saved hash
// and never ends as "no change", so what the run before left is written over by a whole read.
func (s *Schedules) importNVD(ctx context.Context) (string, error) {
	src, st, name := s.c.Security, s.c.Store, securityName(security.NVD)
	last := s.c.Clock().UTC().Year()
	if src.NVDLastYear != nil {
		last = src.NVDLastYear()
	}
	open, err := st.SecImportOpen(ctx, string(security.NVD))
	if err != nil {
		return "", err
	}
	type yearPlan struct {
		year int
		meta nvd.FileMeta
	}
	files := sha256.New() // the version: every (year, sha256) pair and, when present, modified
	years, read, changed, refused, skipped, configs, unreadable := 0, 0, 0, 0, 0, 0, 0
	var pending []yearPlan
	for year := nvd.FirstYear; year <= last; year++ {
		meta, err := nvd.MetaInfo(ctx, src.Client, src.NVDBase, strconv.Itoa(year))
		if errors.Is(err, nvd.ErrNotFound) && year == last {
			continue
		}
		if err != nil {
			return "", err
		}
		years++
		fmt.Fprintf(files, "%d %s\n", year, meta.SHA256)
		saved, err := st.NVDFileHash(ctx, year)
		if err != nil {
			return "", err
		}
		if saved != meta.SHA256 || open {
			pending = append(pending, yearPlan{year: year, meta: meta})
		}
	}
	savedMod, err := st.NVDFileHash(ctx, nvdModifiedYear)
	if err != nil {
		return "", err
	}
	var hasMod bool
	modMeta, err := nvd.MetaInfo(ctx, src.Client, src.NVDBase, nvd.ModifiedFeed)
	switch {
	case err == nil:
		hasMod = true
		fmt.Fprintf(files, "modified %s\n", modMeta.SHA256)
	case errors.Is(err, nvd.ErrNotFound):
		// Preserve a previously imported modified hash in the version so a transient 404
		// during NVD feed regeneration does not flip sec_feeds.version back and forth.
		if savedMod != "" {
			fmt.Fprintf(files, "modified %s\n", savedMod)
		}
	default:
		return "", err
	}
	var beforeMod, afterMod []yearPlan
	for _, y := range pending {
		if hasMod && !modMeta.LastModified.IsZero() && !y.meta.LastModified.IsZero() && y.meta.LastModified.After(modMeta.LastModified) {
			afterMod = append(afterMod, y)
		} else {
			beforeMod = append(beforeMod, y)
		}
	}
	readYear := func(y yearPlan) error {
		s.step(ctx, name, fmt.Sprintf("year %d of %d", y.year, last))
		n, r, sk, cf, un, err := s.readNVDFeed(ctx, strconv.Itoa(y.year), y.meta.SHA256)
		changed += n
		if err != nil {
			return err
		}
		refused += r
		skipped += sk
		configs += cf
		unreadable += un
		if err := stillHeld(ctx); err != nil {
			return err
		}
		if err := st.SaveNVDFile(ctx, y.year, y.meta.SHA256, s.c.Clock()); err != nil {
			return err
		}
		read++
		return nil
	}
	for _, y := range beforeMod {
		if err := readYear(y); err != nil {
			return "", err
		}
	}
	modifiedRead := false
	if hasMod && (savedMod != modMeta.SHA256 || open || len(beforeMod) > 0) {
		s.step(ctx, name, "modified feed")
		n, r, sk, cf, un, err := s.readNVDFeed(ctx, nvd.ModifiedFeed, modMeta.SHA256)
		changed += n
		if err != nil {
			return "", err
		}
		refused += r
		skipped += sk
		configs += cf
		unreadable += un
		if err := stillHeld(ctx); err != nil {
			return "", err
		}
		if err := st.SaveNVDFile(ctx, nvdModifiedYear, modMeta.SHA256, s.c.Clock()); err != nil {
			return "", err
		}
		modifiedRead = true
	}
	for _, y := range afterMod {
		if err := readYear(y); err != nil {
			return "", err
		}
	}
	version := hex.EncodeToString(files.Sum(nil))
	figures := map[string]int64{"years_read": int64(read), "items_changed": int64(changed),
		"cpe_refused": int64(refused), "items_skipped": int64(skipped),
		"configurations": int64(configs), "configurations_unreadable": int64(unreadable)}
	if modifiedRead {
		figures["modified_read"] = 1
	}
	if read == 0 && !modifiedRead {
		stored, ok, err := st.SecFeed(ctx, string(security.NVD))
		if err != nil {
			return "", err
		}
		if ok && stored.Version == version && !open {
			return "no change", nil
		}
		// a new version with no file read (the newest year's file not there yet, a run cut off
		// before this row): the figures stay those of the last run that read something
		if ok && len(stored.Counts) > 0 {
			var old map[string]int64
			if err := json.Unmarshal(stored.Counts, &old); err != nil {
				return "", fmt.Errorf("the NVD's stored counts: %w", err)
			}
			for k := range figures {
				figures[k] = old[k]
			}
		}
	}
	withCPE, err := st.CountNVDCVEsWithCPE(ctx)
	if err != nil {
		return "", err
	}
	figures["with_cpe"] = withCPE
	counts, err := json.Marshal(figures)
	if err != nil {
		return "", err
	}
	if err := stillHeld(ctx); err != nil {
		return "", err
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: string(security.NVD), Version: version, ImportedAt: s.c.Clock(), Counts: counts}); err != nil {
		return "", err
	}
	var text string
	switch {
	case modifiedRead && read == 0:
		text = fmt.Sprintf("modified feed read, %s changed", count(changed, "CVE", "CVEs"))
	case modifiedRead:
		text = fmt.Sprintf("%s of %s read + modified feed, %s changed", number(read), count(years, "year", "years"), count(changed, "CVE", "CVEs"))
	default:
		text = fmt.Sprintf("%s of %s read, %s changed", number(read), count(years, "year", "years"), count(changed, "CVE", "CVEs"))
	}
	if skipped > 0 {
		// an item the database would refuse (U+0000 in a text): left out, the rest of its file read
		text += fmt.Sprintf(", %s not read", number(skipped))
	}
	return text, nil
}

// readNVDFeed downloads one NVD JSON 2.0 feed file (a year or nvd.ModifiedFeed) and writes its
// items; changed counts the items written, skipped the items the reader left out (nvd.Read),
// configs the configurations of the items handed to the store and unreadable those of them stored
// as unreadable. A file whose hash is not sum (its .meta's) fails after its items were written;
// its hash is then not saved, so the next run reads it again, and the list's import stays marked
// as not whole. Each batch marks the import as not whole first (OpenSecImport: a mark another
// run's SaveSecFeed removed meanwhile is made again) and is written only while the mark is there
// (WriteNVDOfImport).
func (s *Schedules) readNVDFeed(ctx context.Context, feed, sum string) (changed, refused, skipped, configs, unreadable int, err error) {
	src := s.c.Security
	rc, err := nvd.OpenFeed(ctx, src.Client, src.NVDBase, feed, sum)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	defer rc.Close()
	var batch []security.NVDItem
	rows := 0
	flush := func() error {
		if err := stillHeld(ctx); err != nil {
			return err
		}
		if err := s.c.Store.OpenSecImport(ctx, string(security.NVD), s.c.Clock()); err != nil {
			return err
		}
		n, err := s.c.Store.WriteNVDOfImport(ctx, batch)
		changed += n
		batch, rows = batch[:0], 0
		return err
	}
	refused, skipped, err = nvd.Read(rc, func(it security.NVDItem) error {
		batch = append(batch, it)
		names, un := configFigures(it.Configurations)
		rows += len(it.Matches) + names
		configs += len(it.Configurations)
		unreadable += un
		if len(batch) >= secBatch || rows >= secBatchRows {
			return flush()
		}
		return nil
	})
	if err == nil && len(batch) > 0 {
		err = flush()
	}
	return changed, refused, skipped, configs, unreadable, err
}

// configFigures is how many names the configurations' nodes hold (child rows of a batch) and how
// many of the configurations are stored as unreadable.
func configFigures(cfgs []security.Configuration) (names, unreadable int) {
	for _, c := range cfgs {
		if c.Expr.Unreadable != "" {
			unreadable++
		}
		for _, n := range c.Expr.Nodes {
			names += len(n.Matches)
		}
	}
	return names, unreadable
}

// importCVEList downloads the newest release's archives when its version is not the last imported
// one: the midnight baseline archive (*_all_CVEs_at_midnight.zip.zip) when the baseline changed
// or an earlier import was not whole, and the cumulative hourly delta (*_delta_CVEs_at_*.zip)
// whenever the release carries one. On an hourly run within the same day, only the small delta
// archive is downloaded and read. It writes records whose hash changed in batches, rebuilds the
// exploit levels (the records' SSVC feeds them), and removes downloaded archives after the import
// and when unreadable; after any other failure an archive (whole and readable) is kept for the
// next run, which then downloads nothing. Before each batch the run marks the list's import as
// not whole (OpenSecImport); the statement that records the version (SaveSecFeed) removes the
// mark. Before each batch, the rebuild and the version the run checks that it still holds its
// lock (stillHeld); after a loss it writes nothing more and the mark stays. While the mark is
// there (a run that failed or was cut off after it wrote), the release last imported is read
// again whole, so what the run before left is written over by a whole read.
func (s *Schedules) importCVEList(ctx context.Context) (string, error) {
	src, st, name := s.c.Security, s.c.Store, securityName(security.CVEList)
	rel, err := cvelist.Latest(ctx, src.Client, src.GitHubAPI)
	if err != nil {
		return "", err
	}
	version := rel.Version()
	displayName := rel.Name
	if rel.Delta != nil && rel.Delta.Name != "" {
		displayName = rel.Delta.Name
	}
	stored, hasStored, err := st.SecFeed(ctx, string(security.CVEList))
	if err != nil {
		return "", err
	}
	open, err := st.SecImportOpen(ctx, string(security.CVEList))
	if err != nil {
		return "", err
	}
	if hasStored && stored.Version == version && !open {
		return noChange(displayName, nil)
	}
	needBaseline := open || !hasStored || cvelist.BaselineOf(stored.Version) != rel.Name
	dir := s.c.TempDir
	if dir == "" {
		dir = os.TempDir()
	}
	var known map[string]string
	loadKnown := func() error {
		if known != nil {
			return nil
		}
		var err error
		known, err = st.CVEHashes(ctx)
		return err
	}
	var batch []security.CVE
	rows, changed, configs, unreadable := 0, 0, 0, 0
	flush := func(stage string) error {
		// every batch marks the import as not whole first (a mark another run's SaveSecFeed
		// removed meanwhile is made again) and is written only while the mark is there, and
		// only while the run holds its lock
		if err := stillHeld(ctx); err != nil {
			return err
		}
		if err := st.OpenSecImport(ctx, string(security.CVEList), s.c.Clock()); err != nil {
			return err
		}
		if err := st.WriteCVEsOfImport(ctx, batch); err != nil {
			return err
		}
		for _, c := range batch {
			known[c.ID] = c.Hash
		}
		changed += len(batch)
		batch, rows = batch[:0], 0
		s.step(ctx, name, stage+": "+count(changed, "record", "records")+" written")
		return nil
	}
	collect := func(stage string) func(security.CVE) error {
		return func(c security.CVE) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			batch = append(batch, c)
			names, un := configFigures(c.Configurations)
			rows += len(c.Affected) + len(c.CPEs) + names
			configs += len(c.Configurations)
			unreadable += un
			if len(batch) >= secBatch || rows >= secBatchRows {
				return flush(stage)
			}
			return nil
		}
	}
	var stats cvelist.Stats
	addStats := func(got cvelist.Stats) {
		stats.Records += got.Records
		stats.Unchanged += got.Unchanged
		stats.Refused += got.Refused
		stats.CPERefused += got.CPERefused
		stats.SSVC += got.SSVC
		stats.SSVCRefused += got.SSVCRefused
	}

	var baselinePath, deltaPath string
	if needBaseline {
		s.step(ctx, name, "downloading archive")
		baselinePath, err = cvelist.Download(ctx, src.Client, src.CVEListDownloads, rel, dir)
		if err != nil {
			return "", err
		}
		if err := loadKnown(); err != nil {
			return "", err
		}
		s.step(ctx, name, "reading archive")
		bstats, err := cvelist.ReadArchive(ctx, baselinePath, known, collect("reading archive"))
		if err == nil && len(batch) > 0 {
			err = flush("reading archive")
		}
		if errors.Is(err, cvelist.ErrBadArchive) {
			s.removeArchive(baselinePath)
			return "", err
		}
		if err != nil {
			return "", err
		}
		addStats(bstats)
	}
	if rel.Delta != nil {
		s.step(ctx, name, "downloading delta")
		deltaPath, err = cvelist.DownloadDelta(ctx, src.Client, src.CVEListDownloads, *rel.Delta, dir)
		if err != nil {
			return "", err
		}
		if err := loadKnown(); err != nil {
			return "", err
		}
		s.step(ctx, name, "reading delta")
		dstats, err := cvelist.ReadDelta(ctx, deltaPath, known, collect("reading delta"))
		if err == nil && len(batch) > 0 {
			err = flush("reading delta")
		}
		if errors.Is(err, cvelist.ErrBadArchive) {
			s.removeArchive(deltaPath)
			return "", err
		}
		if err != nil {
			return "", err
		}
		addStats(dstats)
	}
	// the records' SSVC feeds the levels; before the version is saved, so a failed rebuild
	// fails the run and the next one reads the archive again. Skipped when nothing changed on
	// a clean run (e.g. an empty 0000Z delta) to avoid unnecessary full-table rewrites.
	if changed > 0 || open {
		if err := stillHeld(ctx); err != nil {
			return "", err
		}
		if err := st.RebuildExploitLevels(ctx); err != nil {
			return "", err
		}
	}
	published, err := st.CountPublishedCVEs(ctx)
	if err != nil {
		return "", err
	}
	counts, err := json.Marshal(map[string]int64{"records": int64(stats.Records), "changed": int64(changed),
		"unchanged": int64(stats.Unchanged), "refused": int64(stats.Refused), "cpe_refused": int64(stats.CPERefused),
		"published": published, "ssvc": int64(stats.SSVC), "ssvc_refused": int64(stats.SSVCRefused),
		"configurations": int64(configs), "configurations_unreadable": int64(unreadable)})
	if err != nil {
		return "", err
	}
	if err := stillHeld(ctx); err != nil {
		return "", err
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: string(security.CVEList), Version: version, ImportedAt: s.c.Clock(), Counts: counts}); err != nil {
		return "", err
	}
	if baselinePath != "" {
		s.removeArchive(baselinePath)
	}
	if deltaPath != "" {
		s.removeArchive(deltaPath)
	}
	if !needBaseline {
		return fmt.Sprintf("delta: %s, %s changed, %s not read (%s)", count(stats.Records, "record", "records"), number(changed),
			number(stats.Refused), displayName), nil
	}
	return fmt.Sprintf("%s, %s changed, %s not read (%s)", count(stats.Records, "record", "records"), number(changed),
		number(stats.Refused), displayName), nil
}

// removeArchive removes the archive and its folder (when nothing else is in it).
func (s *Schedules) removeArchive(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.c.Logf("schedule %s: the archive could not be removed: %v", securityName(security.CVEList), err)
	}
	_ = os.Remove(filepath.Dir(path))
}

// number is n with thousands separators ("424,895").
func number(n int) string {
	t := strconv.Itoa(n)
	start := 0
	if n < 0 {
		start = 1
	}
	for i := len(t) - 3; i > start; i -= 3 {
		t = t[:i] + "," + t[i:]
	}
	return t
}

// count is n with thousands separators and the word in its number ("1 entry", "1,824 entries").
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return number(n) + " " + many
}
