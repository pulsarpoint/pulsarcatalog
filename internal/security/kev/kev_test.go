package kev

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func serve(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchReadsTheCatalogue(t *testing.T) {
	body, err := os.ReadFile("../testdata/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(t, 200, string(body))
	version, entries, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.12.10" || len(entries) != 2 {
		t.Fatalf("version %q, %d entries", version, len(entries))
	}
	a, b := entries[0], entries[1]
	if a.CVE != "CVE-2024-6387" || a.VendorProject != "OpenBSD" || a.Product != "OpenSSH" || a.Name != "OpenSSH Race Condition" ||
		a.DateAdded != "2024-07-02" || a.ShortDescription != "d1" || a.RequiredAction != "a1" || a.Notes != "n1" ||
		!a.Ransomware || a.DueDate != "2024-07-23" {
		t.Fatalf("first entry %+v", a)
	}
	if b.CVE != "CVE-2021-44228" || b.Ransomware || b.DueDate != "" {
		t.Fatalf("second entry %+v", b)
	}
}

func TestAnEmptyCatalogueIsRefused(t *testing.T) {
	srv := serve(t, 200, `{"catalogVersion":"x","vulnerabilities":[]}`)
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "no entries") {
		t.Fatalf("err %v", err)
	}
}

func TestAnAnswerThatIsNotTheCatalogueIsRefused(t *testing.T) {
	srv := serve(t, 200, "<html>maintenance</html>")
	if _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Fatal("an HTML answer must be refused")
	}
	srv = serve(t, 503, "down")
	_, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err %v", err)
	}
}

func TestAnAnswerOverTheCapIsRefused(t *testing.T) {
	body, err := os.ReadFile("../testdata/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	old := maxBytes
	maxBytes = 100
	t.Cleanup(func() { maxBytes = old })
	srv := serve(t, 200, string(body))
	_, _, err = Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "100 bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestTheRequestNamesOnlyTheService(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-1-1","dateAdded":"2024-01-01"}]}`))
	}))
	t.Cleanup(srv.Close)
	if _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if ua := got.Get("User-Agent"); ua != "pulsarcatalog" {
		t.Fatalf("User-Agent %q", ua)
	}
}
