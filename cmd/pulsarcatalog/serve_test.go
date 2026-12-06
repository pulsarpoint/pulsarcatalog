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
