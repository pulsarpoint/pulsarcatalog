package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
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
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fail(stderr, fmt.Errorf("cannot listen on %s: %w", cfg.Listen, err))
	}
	srv := &http.Server{Handler: siteHandler(api.New(st, time.Now).Handler(), webui.Handler())}
	fmt.Fprintf(stderr, "pulsarcatalog: listening on %s\n", ln.Addr())
	if !loopbackListen(cfg.Listen) {
		fmt.Fprintf(stderr, "pulsarcatalog: warning: %s\n", nonLoopbackWarning)
	}

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return fail(stderr, err)
	case <-ctx.Done():
	}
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
