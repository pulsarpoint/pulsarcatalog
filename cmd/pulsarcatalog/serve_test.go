package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
)

func TestSiteHandlerRoutesAPIAndPages(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("api")) })
	ui := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ui")) })
	h := siteHandler(api, ui)
	for path, want := range map[string]string{"/api/me": "api", "/api/nope": "api", "/": "ui", "/entries/x": "ui", "/apix": "ui"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Body.String() != want {
			t.Errorf("GET %s went to %q, want %q", path, rec.Body.String(), want)
		}
	}
}

func TestLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:9020": true, "127.0.0.2:9020": true, "127.255.255.254:80": true, "[::1]:9020": true,
		"localhost:9020": true, "LOCALHOST:9020": true,
		"0.0.0.0:9020": false, ":9020": false, "[::]:9020": false, "192.168.1.10:9020": false, "10.0.0.1:9020": false,
		"[fe80::1]:9020": false, "example.com:9020": false, "127.0.0.1": false, "": false, "[::ffff:127.0.0.1]:9020": true,
	} {
		if got := loopbackListen(addr); got != want {
			t.Errorf("loopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestPeriodicRunsItsJobsOnEveryTickUntilTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var a, b int
	periodic(ctx, time.Millisecond,
		func(context.Context) { a++ },
		func(context.Context) {
			if b++; b == 3 {
				cancel()
			}
		})
	if a != 3 || b != 3 {
		t.Fatalf("jobs ran %d and %d times, want 3 and 3", a, b)
	}
}

func TestServerHasItsTimeouts(t *testing.T) {
	srv := newServer(http.NotFoundHandler())
	for name, c := range map[string][2]time.Duration{
		"ReadHeaderTimeout": {srv.ReadHeaderTimeout, readHeaderTimeout},
		"ReadTimeout":       {srv.ReadTimeout, readTimeout},
		"WriteTimeout":      {srv.WriteTimeout, writeTimeout},
		"IdleTimeout":       {srv.IdleTimeout, idleTimeout},
	} {
		if c[0] == 0 || c[0] != c[1] {
			t.Errorf("%s = %v, want the constant %v and not zero", name, c[0], c[1])
		}
	}
	if srv.ReadHeaderTimeout > srv.ReadTimeout {
		t.Errorf("the header timeout %v is longer than the whole read %v", srv.ReadHeaderTimeout, srv.ReadTimeout)
	}
}

func TestATailnetAddressIsNotWarnedAbout(t *testing.T) {
	for addr, want := range map[string]bool{
		"100.64.0.1:9020": false, "100.127.255.254:9020": false, "[fd7a:115c:a1e0::1]:9020": false,
		"[fd7a:115c:a1e0:ab12:4843:cd96:6200:1]:9020": false,
		"127.0.0.1:9020": false, "[::1]:9020": false,
		"100.63.255.255:9020": true, "100.128.0.1:9020": true, "[fd7a:115c:a1e1::1]:9020": true,
		"0.0.0.0:9020": true, ":9020": true, "192.168.1.10:9020": true, "example.com:9020": true, "100.64.0.1": true,
	} {
		if got := warnAboutListen(addr); got != want {
			t.Errorf("warnAboutListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

// After a restore swapped the databases, serve stops as on a signal and exits with
// exitRestart, so its supervisor (restart: unless-stopped) starts it on the restored database.
func TestARestartStopsServeWithItsOwnExitStatus(t *testing.T) {
	ctx, r := newRestarter(t.Context())
	if r.exitCode(0) != 0 || ctx.Err() != nil {
		t.Fatal("stopped before a restart was asked")
	}
	r.Restart()
	select {
	case <-ctx.Done():
	default:
		t.Fatal("a restart does not end serve's context")
	}
	if got := r.exitCode(0); got != exitRestart || exitRestart == 0 || exitRestart == 1 || exitRestart == 2 {
		t.Errorf("exit status %d after a restart (exitRestart %d): it must differ from success, failure and usage", got, exitRestart)
	}
}

// serve imports the security lists from their public addresses, once a day with the settings'
// default; no setting takes the sources away (PC_SECURITY_SCHEDULE=off only stops the daily
// tick). (The test binary takes them away in TestMain; this test puts serve's own back.)
func TestServeTurnsTheSecurityListsOn(t *testing.T) {
	underTest := securitySources
	securitySources = productionSecuritySources
	t.Cleanup(func() { securitySources = underTest })
	sched, closeSchedules := openSchedules(t.Context(), &config.Config{SecuritySchedule: true}, nil, nil, func(string, ...any) {}, func() {})
	defer closeSchedules()
	if !sched.SecurityConfigured() || !sched.SecurityScheduled() {
		t.Error("the security lists are off in serve")
	}
}
