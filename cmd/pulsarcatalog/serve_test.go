package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
