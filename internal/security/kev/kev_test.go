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
	version, entries, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.12.10" || len(entries) != 2 || skipped != 0 {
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
	_, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "no entries") {
		t.Fatalf("err %v", err)
	}
}

func TestAnAnswerThatIsNotTheCatalogueIsRefused(t *testing.T) {
	srv := serve(t, 200, "<html>maintenance</html>")
	if _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Fatal("an HTML answer must be refused")
	}
	srv = serve(t, 503, "down")
	_, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL)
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
	_, _, _, err = Fetch(t.Context(), srv.Client(), srv.URL)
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
	if _, _, _, err := Fetch(t.Context(), srv.Client(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if ua := got.Get("User-Agent"); ua != "pulsarcatalog" {
		t.Fatalf("User-Agent %q", ua)
	}
}

// An entry with U+0000 in a text that is stored is left out and counted: the database would
// refuse the whole replace, on every run.
func TestAnEntryWithUPlus0000IsLeftOutAndCounted(t *testing.T) {
	for _, field := range []string{"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription", "requiredAction", "dueDate", "notes"} {
		// a key given twice: the last one is read
		bad := `{"cveID":"CVE-2000-0001","dateAdded":"2024-01-01","` + field + `":"x\u0000y"}`
		srv := serve(t, 200, `{"catalogVersion":"v","vulnerabilities":[{"cveID":"CVE-1-1","dateAdded":"2024-01-01"},`+bad+`]}`)
		_, entries, skipped, err := Fetch(t.Context(), srv.Client(), srv.URL)
		if err != nil || skipped != 1 || len(entries) != 1 || entries[0].CVE != "CVE-1-1" {
			t.Errorf("%s: %d entries, %d skipped, %v", field, len(entries), skipped, err)
		}
	}
}
