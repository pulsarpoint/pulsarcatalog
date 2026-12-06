package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestNewHandlerServesFilesAndFallsBackToIndex(t *testing.T) {
	h := NewHandler(fstest.MapFS{
		"index.html":      {Data: []byte("<html>app</html>")},
		"_app/version.js": {Data: []byte("export const v = 1;")},
	})
	for _, p := range []string{"/", "/entries/nginx", "/login", "/index.html", "/_app/missing.js"} {
		rec := get(h, p)
		if rec.Code != http.StatusOK || rec.Body.String() != "<html>app</html>" {
			t.Errorf("GET %s = %d %q, want 200 and index.html", p, rec.Code, rec.Body.String())
		}
	}
	rec := get(h, "/_app/version.js")
	if rec.Code != http.StatusOK || rec.Body.String() != "export const v = 1;" {
		t.Errorf("GET a file = %d %q, want 200 and the file", rec.Code, rec.Body.String())
	}
}

func TestNewHandlerWithoutBuildSays503(t *testing.T) {
	rec := get(NewHandler(fstest.MapFS{}), "/")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "the admin interface is not built: run make web") {
		t.Errorf("got %d %q, want 503 with the build hint", rec.Code, rec.Body.String())
	}
}

// Handler is the embed: with a build it answers the page, without it the 503.
func TestHandlerEmbedded(t *testing.T) {
	rec := get(Handler(), "/entries/nginx")
	switch rec.Code {
	case http.StatusOK:
		if !strings.Contains(rec.Body.String(), "<html") {
			t.Errorf("200 without a page: %q", rec.Body.String())
		}
	case http.StatusServiceUnavailable:
	default:
		t.Errorf("got %d, want 200 (built) or 503 (not built)", rec.Code)
	}
}
