package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/internal/webui"
)

// runServe is `serve`: migrate, then serve the API on PC_LISTEN until ctx ends.
//
// The http.Server has no ReadTimeout or WriteTimeout: no largest real request or answer is
// measured yet, so no number is invented.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return fail(stderr, usageError("usage: pulsarcatalog serve"))
	}
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeDB()
	svc, closeBucket, err := openCatalog(cfg, st)
	if err != nil {
		return fail(stderr, err)
	}
	defer closeBucket()
	logf := func(format string, args ...any) { fmt.Fprintf(stderr, "pulsarcatalog: "+format+"\n", args...) }
	if !svc.Publishing() {
		logf("%s", publishingOff)
	}
	applyDefinitions(ctx, st, definitions.FS(), stderr)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail(stderr, fmt.Errorf("cannot listen on %s: %w", cfg.Listen, err))
	}
	srv := &http.Server{Handler: siteHandler(api.New(st, svc, time.Now).Handler(), webui.Handler())}
	fmt.Fprintf(stderr, "pulsarcatalog: listening on %s\n", ln.Addr())
	if !loopbackListen(cfg.Listen) {
		fmt.Fprintf(stderr, "pulsarcatalog: warning: %s\n", nonLoopbackWarning)
	}

	// Publishing runs beside the server, so a bucket that does not answer never keeps it from
	// starting: once at start whatever the flag says (a publish cut off by a stop has taken
	// it already), then on every tick while pending.
	ticks := make(chan struct{})
	go func() {
		defer close(ticks)
		publishLogged(ctx, svc.Publish, logf)
		periodic(ctx, periodicEvery, func(ctx context.Context) { publishLogged(ctx, svc.PublishIfPending, logf) })
	}()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return fail(stderr, err)
	case <-ctx.Done():
	}
	<-ticks // ends with ctx
	// Graceful stop: wait for the requests in flight. There is no timeout on purpose: no
	// longest real request is measured, so the wait is not cut at an invented number.
	if err := srv.Shutdown(context.WithoutCancel(ctx)); err != nil {
		return fail(stderr, err)
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return fail(stderr, err)
	}
	return 0
}

// applyDefinitions applies the definitions/ folder in fsys (built into the binary), once per
// folder (its fingerprint), then merges the newest local import when it is not merged yet:
// that is the one this start applied, or one an earlier start applied and could not merge.
// A failure is logged and the service starts with what it has. runServe publishes after it.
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
	id, err := st.UnmergedLocalImport(ctx)
	if err != nil {
		logf("definitions applied, but the merge state could not be read; the next start tries again: %v", err)
		return
	}
	if id == 0 {
		return
	}
	if _, err := st.Merge(ctx, id, now); err != nil {
		logf("definitions applied, merge failed; the next start tries again: %v", err)
	}
}

// periodicEvery is how often serve's periodic jobs run: the publish of a pending change (a
// publish that failed in a bucket outage, or an accept or a "replaced by" whose own publish
// failed) and, later, the registry poll. Five minutes is the spec's interval (PulsarProtect
// reads latest.json every 5 minutes; the registry is polled every 5 minutes), not a limit.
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

// publishLogged runs one publish (Service.Publish or PublishIfPending) and logs a new version
// or a failure; nothing to publish (or publishing off) is not logged.
func publishLogged(ctx context.Context, run func(context.Context) (int64, error), logf func(string, ...any)) {
	v, err := run(ctx)
	switch {
	case err != nil:
		logf("publishing failed, retried every %s while pending: %v", periodicEvery, err)
	case v != 0:
		logf("published version %d", v)
	}
}

// siteHandler sends every request whose path starts with /api/ to the API and all others to
// the admin interface.
func siteHandler(apiHandler, ui http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", apiHandler)
	mux.Handle("/", ui)
	return mux
}

// nonLoopbackWarning is the one line serve logs when it listens beyond the machine.
const nonLoopbackWarning = "listening on a non-loopback address: this service has no TLS and no timeouts; " +
	"put it behind a proxy or a private network"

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
