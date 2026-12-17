package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/internal/webui"
)

// runServe is `serve`: migrate, then serve the API on PC_LISTEN until ctx ends.
//
// The http.Server's timeouts are the constants below, each from a measured request.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError("usage: pulsarcatalog serve"))
	}
	ctx, restart := newRestarter(ctx)
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	logf := func(format string, args ...any) { fmt.Fprintf(stderr, "pulsarcatalog: "+format+"\n", args...) }
	svc := openCatalog(cfg, st, catalog.WithLog(logf))
	// no task runs yet, before anything can start a run: one left running is one a stop or a crash cut off
	if err := svc.InterruptRunningTasks(ctx); err != nil {
		logf("running tasks not cleared: %v", err)
	}
	// every version made is pushed at once in the background; a stop ends the pushes
	svc.Background(ctx)
	defer svc.Wait()
	if !svc.HasKey() {
		logf("%s", noSecretKey)
	}
	applyDefinitions(ctx, st, definitions.FS(), stderr)
	applyCustom(ctx, st, definitions.Custom(), stderr)
	// no import runs yet: a row left running is one a stop or a crash cut off
	if n, err := st.FailRunningImports(ctx, "interrupted by a stop of the service", time.Now()); err != nil {
		logf("running imports not cleared: %v", err)
	} else if n > 0 {
		logf("%d import(s) left running by a stop were marked failed", n)
	}
	// the import of a source whose merge failed or did not run (this start's apply among them)
	mergeUnmergedLogged(ctx, svc, logf)
	sched, closeSchedules := openSchedules(ctx, cfg, st, svc, logf, restart.Restart)
	defer closeSchedules()
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail(stderr, fmt.Errorf("cannot listen on %s: %w", cfg.Listen, err))
	}
	// the first check of every target, before anything can make a version: the
	// hold is on from here, before the server serves and the jobs run (a request's make answers
	// busy, an import's make is held, pending stays); the first make runs when every check has returned
	svc.CheckFirst(ctx)
	apiServer := api.New(st, svc, time.Now)
	apiServer.Background(ctx)
	apiServer.SetSchedules(sched)
	srv := newServer(siteHandler(apiServer.Handler(), webui.Handler()))
	fmt.Fprintf(stderr, "pulsarcatalog: listening on %s\n", ln.Addr())
	if warnAboutListen(cfg.Listen) {
		fmt.Fprintf(stderr, "pulsarcatalog: warning: %s\n", nonLoopbackWarning)
	}

	// Making versions runs beside the server. At start every target gets its first
	// check (a target ahead of the database, after a restore of an older dump, raises the floor)
	// and no make runs until each check has returned; then one make runs whatever the flag says
	// (a make cut off by a stop has taken it already) and the targets behind are pushed. Then on
	// every tick, after the merge of any import not merged, a make while pending and a push of
	// the targets behind. A make touches no bucket; the pushes run in the background, each
	// target on its own. The registry poll runs with it (an import makes a version). The backup has a
	// goroutine of its own: a long pg_dump never holds back a make. So do the security lists' imports
	// (each daily, one after another), and after them the build of the names for search when the
	// CVE list or NVD changed, and the Nuclei sources' imports: a long import never holds back publishing.
	var jobs sync.WaitGroup
	jobs.Add(4)
	go func() {
		defer jobs.Done()
		sched.Wappalyzer(ctx)
		periodic(ctx, periodicEvery, sched.Wappalyzer)
	}()
	go func() {
		defer jobs.Done()
		sched.Registry(ctx)
		periodic(ctx, periodicEvery, publishTick(svc, logf), sched.Registry)
	}()
	go func() {
		defer jobs.Done()
		sched.Backup(ctx)
		periodic(ctx, periodicEvery, sched.Backup)
	}()
	go func() {
		defer jobs.Done()
		sched.Security(ctx)
		sched.SecurityNames(ctx)
		sched.Nuclei(ctx)
		periodic(ctx, periodicEvery, sched.Security, sched.SecurityNames, sched.Nuclei)
	}()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return fail(stderr, err)
	case <-ctx.Done():
	}
	jobs.Wait() // ends with ctx
	// Graceful stop: wait for the requests in flight. There is no timeout of its own, as no
	// longest handler is measured. writeTimeout does not stop a handler (it only makes the
	// handler's writes fail after it), so the wait lasts as long as the slowest handler in
	// flight takes to return.
	if err := srv.Shutdown(context.WithoutCancel(ctx)); err != nil {
		return fail(stderr, err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fail(stderr, err)
	}
	apiServer.Wait() // the button's imports end with ctx; a restore has ended when it asks for the restart
	if restart.asked.Load() {
		fmt.Fprintf(stderr, "pulsarcatalog: stopped after a restore, so that the supervisor starts it again on the restored database\n")
	}
	return restart.exitCode(0)
}

// exitRestart is serve's exit status after a restore replaced the database: the process
// ends and its supervisor starts it again (compose's restart: unless-stopped restarts it
// whatever the status; one that is not 0 also restarts a supervisor that restarts only after
// a failure). 75 is EX_TEMPFAIL of sysexits.h, "try again later"; it is not 1 (a failure)
// or 2 (a command line not understood).
const exitRestart = 75

// restarter ends serve's context when a restore asks for the restart, and remembers it.
type restarter struct {
	stop  context.CancelFunc
	asked atomic.Bool
}

func newRestarter(ctx context.Context) (context.Context, *restarter) {
	ctx, stop := context.WithCancel(ctx)
	return ctx, &restarter{stop: stop}
}

// Restart asks serve to stop as on a signal and to exit with exitRestart.
func (r *restarter) Restart() {
	r.asked.Store(true)
	r.stop()
}

// exitCode is code, or exitRestart when a restart was asked.
func (r *restarter) exitCode(code int) int {
	if r.asked.Load() {
		return exitRestart
	}
	return code
}

// securitySources is where serve reads the security lists from: their public addresses. Only
// the test binary replaces it (TestMain), so that no test reaches a real host through serve.
var securitySources = schedule.DefaultSecuritySources

// openSchedules opens the buckets of the registry poll and the backup and returns the
// schedules with the close of what it opened; restart is what a restore calls after the swap.
// A schedule whose setting is empty is off, and the line saying so is logged once, here; one
// whose bucket cannot be opened is off with the reason (never the setting's value). The backup
// is off while its bucket is a publish target's (backupBlocked, asked on every run and by the
// page).
func openSchedules(ctx context.Context, cfg *config.Config, st *store.Store, svc *catalog.Service, logf func(string, ...any), restart func()) (*schedule.Schedules, func()) {
	sc := schedule.Config{Store: st, Catalog: svc, Clock: time.Now, Logf: logf,
		DatabaseURL: cfg.DatabaseURL, BackupPrefix: cfg.BackupPrefix, Restart: restart,
		Security: securitySources(), SecurityScheduleOff: !cfg.SecuritySchedule,
		NucleiRemote: svc.ResolveNucleiRemote}
	if sc.SecurityScheduleOff {
		logf("the security lists' automatic import is off (PC_SECURITY_SCHEDULE=off); Import now still imports one")
	}
	var closers []func()
	if cfg.RegistryS3.Set() {
		if b, err := registry.OpenBucket(cfg.RegistryS3); err != nil {
			logf("the registry poll is off: %v", err)
		} else {
			sc.RegistryBucket = b
			closers = append(closers, func() { b.Close() })
		}
	} else {
		logf("the registry poll is off (PC_REGISTRY_S3_* not set)")
	}
	if cfg.BackupS3.Set() {
		if b, err := publish.OpenBucket(publish.S3(cfg.BackupS3)); err != nil {
			logf("the backup is off: the bucket needs PC_BACKUP_S3_ENDPOINT, _BUCKET, _ACCESS_KEY and _SECRET_KEY")
		} else {
			sc.BackupBucket = b
			closers = append(closers, func() { b.Close() })
			sc.BackupBlocked = backupBlocked(svc, cfg.BackupS3.Endpoint, cfg.BackupS3.Bucket)
			if reason, err := sc.BackupBlocked(ctx); err == nil && reason != "" {
				logf("the backup is off while %s", reason)
			}
		}
	} else {
		logf("the backup is off (PC_BACKUP_S3_* not set)")
	}
	return schedule.New(sc), func() {
		for _, c := range closers {
			c()
		}
	}
}

// applyDefinitions applies the definitions/ folder in fsys (built into the binary) unless it is
// the folder applied last (its fingerprint). It does not merge: runServe's merge of the imports
// not merged (mergeUnmergedLogged) merges this apply, or one an earlier start applied and
// could not merge, and publishes after it. A failure is logged and the service starts with
// what it has.
func applyDefinitions(ctx context.Context, st *store.Store, fsys fs.FS, stderr io.Writer) {
	logf := func(format string, args ...any) { fmt.Fprintf(stderr, "pulsarcatalog: "+format+"\n", args...) }
	b, err := local.Read(fsys)
	if err != nil {
		logf("definitions not applied, starting with what the database has: %v", err)
		return
	}
	pulled, err := local.ReadPulled(fsys)
	if err != nil {
		logf("definitions not applied, starting with what the database has: %v", err)
		return
	}
	now := time.Now()
	res, err := st.ApplyLocal(ctx, b, pulled, b.Version, now)
	if err != nil {
		logf("definitions not applied, starting with what the database has: %v", err)
		return
	}
	if len(res.LeftAlone) > 0 {
		logf("warning: definitions left as edited here, not in the folder yet: %s; run make pull-prod",
			strings.Join(res.LeftAlone, ", "))
	}
	if res.Applied {
		logf("definitions applied: %d added, %d changed", res.Added, res.Changed)
	}
}

// applyCustom imports the technologies and vendors built into the service (fsys, the source
// custom) unless they are the version of the last custom import (their fingerprint): a start after a
// deploy that changed none of them imports nothing. Like applyDefinitions it does not merge:
// runServe's merge of the imports not merged merges it, and publishes after it. A failure is
// logged and the service starts with what it has.
func applyCustom(ctx context.Context, st *store.Store, fsys fs.FS, stderr io.Writer) {
	logf := func(format string, args ...any) { fmt.Fprintf(stderr, "pulsarcatalog: "+format+"\n", args...) }
	fp, err := custom.Fingerprint(fsys)
	if err != nil {
		logf("the technologies and vendors built into the service not imported, starting with what the database has: %v", err)
		return
	}
	last, ok, err := st.LastImport(ctx, source.Custom)
	if err != nil {
		logf("the technologies and vendors built into the service not imported, starting with what the database has: %v", err)
		return
	}
	if ok && last.Version == fp {
		return
	}
	b, warnings, err := custom.Read(fsys)
	if err != nil {
		logf("the technologies and vendors built into the service not imported, starting with what the database has: %v", err)
		return
	}
	for _, w := range warnings {
		logf("the technologies and vendors built into the service: warning: %s", w)
	}
	res, err := st.Import(ctx, b, warnings, importedByStart, time.Now())
	if err != nil {
		logf("the technologies and vendors built into the service not imported, starting with what the database has: %v", err)
		return
	}
	logf("the technologies and vendors built into the service imported: +%d ~%d -%d =%d", res.Added, res.Changed, res.Removed, res.Unchanged)
}

// importedByStart is who the start's imports are recorded as (the local definitions' apply
// records the same).
const importedByStart = "start"

// backupBlocked says why the backup bucket may not be used now: while it is a publish target's
// bucket, which readers read, and the dumps hold password and key hashes.
func backupBlocked(svc *catalog.Service, endpoint, bucket string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		name, ok, err := svc.TargetOnBucket(ctx, endpoint, bucket)
		if err != nil || !ok {
			return "", err
		}
		return "its bucket is the bucket of publish target " + name + ", which readers read, and the dumps hold password and " +
			"key hashes; give the backup a bucket of its own (PC_BACKUP_S3_*) or the target another bucket", nil
	}
}

// periodicEvery is how often serve's periodic jobs run: the make of a pending change (a make
// that failed, an accept or a "replaced by" whose own make found the lock held or failed, a
// target found ahead), the pushes to the targets that are behind, and the registry poll. Five
// minutes is the spec's interval (PulsarProtect reads latest.json every 5 minutes; the
// registry is polled every 5 minutes), not a limit.
const periodicEvery = 5 * time.Minute

// periodic runs the jobs one after another on every tick until ctx ends. A job logs its own
// failure; the next tick runs it again.
func periodic(ctx context.Context, every time.Duration, jobs ...func(context.Context)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, job := range jobs {
				if ctx.Err() != nil {
					return
				}
				job(ctx)
			}
		}
	}
}

// pruneEvery is the least time between two prunes of the old tasks.
const pruneEvery = 24 * time.Hour

// publishTick is the publish job of every tick: first the merge of every source's newest
// import that is not merged (its merge failed, Service.MergeUnmerged), so its version is the
// one the snapshot names, then the make while pending, then a push of every target
// and behind (in the background, each on its own: a target that failed is tried again here).
// Then the security set (Service.StartSecuritySet, in the background: a make when one is needed,
// then a push of every target), before the templates, so that their early return
// never skips it. Then the Nuclei templates: their archives are made while a change waits, and
// pushed to every target (in the background, each on its own; a push
// makes what is still pending first, and pushes nothing when that fails). While an import of
// templates is being written (store.ErrNucleiWriting) neither is done in this round: one line
// says so, nothing is recorded on a target, and the next tick does both. Last, in every case,
// the checks that are due (Service.StartChecksDue, in the background): a location with a kind never
// checked, or last checked a day ago, is read from its bucket and its state recorded.
func publishTick(svc *catalog.Service, logf func(string, ...any)) func(context.Context) {
	var lastPrune time.Time // of this process: the old tasks are pruned at the first tick and then once a day
	return func(ctx context.Context) {
		if lastPrune.IsZero() || time.Since(lastPrune) > pruneEvery {
			lastPrune = time.Now()
			if err := svc.PruneTasks(ctx); err != nil {
				logf("old tasks not pruned: %v", err)
			}
		}
		mergeUnmergedLogged(ctx, svc, logf)
		makeLogged(ctx, svc.MakeIfPending, logf)
		defer svc.StartChecksDue() // last: after every path below, and the early return
		svc.StartPushAll(true, catalog.BySchedule)
		svc.StartSecuritySet(catalog.BySchedule)
		_, err := svc.MakeNucleiIfPending(ctx, catalog.BySchedule)
		switch {
		case errors.Is(err, store.ErrNucleiWriting):
			logf("the Nuclei templates are made and pushed at the next tick: an import is being written")
			return
		case err != nil:
			logf("making the Nuclei template archives failed, retried every %s while a change waits: %v", periodicEvery, err)
		}
		svc.StartNucleiPushAll(catalog.BySchedule)
	}
}

// mergeUnmergedLogged runs Service.MergeUnmerged and logs what it merged or why a merge
// failed; the next tick tries a failed one again.
func mergeUnmergedLogged(ctx context.Context, svc *catalog.Service, logf func(string, ...any)) {
	n, err := svc.MergeUnmerged(ctx)
	if n > 0 {
		logf("%d import(s) whose merge had failed or not run were merged", n)
	}
	if err != nil {
		logf("merging an import whose merge had failed or not run failed, tried again every %s: %v", periodicEvery, err)
	}
}

// makeLogged runs one make (Service.Make or MakeIfPending) and logs a new version or a
// failure; nothing to make is not logged.
func makeLogged(ctx context.Context, run func(context.Context) (int64, error), logf func(string, ...any)) {
	v, err := run(ctx)
	switch {
	case err != nil:
		logf("making the version failed, retried every %s while pending: %v", periodicEvery, err)
	case v != 0:
		logf("made version %d", v)
	}
}

// noSecretKey is the line serve logs once when the machine has no secret key.
const noSecretKey = "PC_SECRET_KEY is not set: no publish target can be saved, and none is pushed (the deploy makes the key)"

// siteHandler sends every request whose path starts with /api/ to the API and all others to
// the admin interface.
func siteHandler(apiHandler, ui http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", apiHandler)
	mux.Handle("/", ui)
	return mux
}

// The server's timeouts. Each is 10 times the slowest request of its kind, measured on
// 2026-12-07 with `serve` on a loopback port against a copy of the development database (7,836
// products, 16,476 detections; the Mac's Postgres 18 in Docker, five runs of each):
//   - the largest list page (GET /api/entries?sort=detections, no filter): 12.8 to 32.8 ms, the
//     first run slowest; the largest entry page (mailchimp, 24 rules): 4.0 to 8.6 ms;
//   - sign-in (password hash): 98 ms, the slowest request that is not a body upload;
//   - a request's header, raw on a loopback socket to the first answer byte: 0.06 to 0.14 ms;
//   - POST /api/v1/unknown-names with a generated list of 7,715 names (a 2.97 MB body, 200
//     characters of sample each): 2.03 to 2.22 s. 7,715 is an upper proxy for PulsarProtect's
//     largest list (ruling R3); the number is measured again after PulsarProtect's switch dry run;
//   - an accept of a proposal (one transaction, one merge, publishing off): 1.02 s.
//
// readTimeout and writeTimeout are 10 times the slowest request that carries a body or an answer:
// the 7,715-name POST, 2.22 s, which is read as a stream, so reading and answering overlap.
// readHeaderTimeout is not a measurement: the arrival of a header from a tailnet client cannot
// be measured here (on loopback it is 0.06 to 0.14 ms), and a header can never legitimately take
// longer than the whole slowest request, so it is set equal to readTimeout.
// idleTimeout is not a measurement either: an idle connection has no request of its own (it
// costs one reconnect), so it borrows writeTimeout's basis. The MCP endpoint (a few small store
// reads, no streaming) and the Wappalyzer button (answers at once, the import runs in the
// background) are faster than the list page and need no number of their own; they are bounded
// by these.
const (
	readHeaderTimeout = readTimeout
	readTimeout       = 22 * time.Second
	writeTimeout      = 22 * time.Second
	idleTimeout       = 22 * time.Second
)

// newServer is the http.Server with the measured timeouts.
func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout,
		WriteTimeout: writeTimeout, IdleTimeout: idleTimeout}
}

// nonLoopbackWarning is the one line serve logs when it listens beyond the machine and beyond
// the tailnet.
const nonLoopbackWarning = "listening on an address that is neither loopback nor a tailnet address: " +
	"this service has no TLS; put it behind a proxy or a private network"

// tailnetPrefixes are Tailscale's address ranges: 100.64.0.0/10 and fd7a:115c:a1e0::/48.
var tailnetPrefixes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}

// tailnetListen says whether a listen address (host:port) is a Tailscale address.
func tailnetListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range tailnetPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// warnAboutListen says whether serve logs nonLoopbackWarning for a listen address: it does
// unless the address is loopback or a tailnet address.
func warnAboutListen(addr string) bool {
	return !loopbackListen(addr) && !tailnetListen(addr)
}

// loopbackListen says whether a listen address (host:port) is on the loopback interface
// only: 127.0.0.0/8, ::1 or the name localhost. An empty host (all interfaces), any other
// address or name, and a text that is not host:port are not.
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
