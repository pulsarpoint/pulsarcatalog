package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// namesPage is the part of GET /api/imports the "Names for search" card needs.
type namesPage struct {
	Names *struct {
		Run *struct {
			Running  bool    `json:"running"`
			Finished *string `json:"finished_at"`
			Result   string  `json:"result"`
			Error    string  `json:"error"`
		} `json:"run"`
		Built          bool            `json:"built"`
		CVEListVersion string          `json:"cvelist_version"`
		NVDVersion     string          `json:"nvd_version"`
		BuiltAt        *string         `json:"built_at"`
		Counts         json.RawMessage `json:"counts"`
	} `json:"security_names"`
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.d.ExecContext(e.t.Context(), query, args...); err != nil {
		e.t.Fatal(err)
	}
}

// The card is shown without the lists' sources: "Not built yet" on a fresh database, the build's
// versions and counts after "Build now".
func TestTheNamesCardAndBuildNow(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	var p namesPage
	get(t, e, c, "/api/imports", &p)
	if p.Names == nil || p.Names.Built || p.Names.Run != nil || p.Names.BuiltAt != nil || p.Names.CVEListVersion != "" ||
		p.Names.NVDVersion != "" || string(p.Names.Counts) != "{}" {
		t.Fatalf("before: %+v", p.Names)
	}
	e.saveFeed("cvelist", "a") // as finished imports record them, which closes their marks
	e.saveFeed("nvd", "b")
	e.exec(`INSERT INTO sec_cves (id, state) VALUES ('CVE-2026-0001', 'published')`)
	e.exec(`INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES ('CVE-2026-0001', 'nvd', 0, 'a', 'acme', 'widget')`)
	if w := e.do("POST", "/api/imports/security-names", "", "", c); w.Code != http.StatusAccepted || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	e.srv.Wait()
	p = namesPage{}
	get(t, e, c, "/api/imports", &p)
	n := p.Names
	if n == nil || !n.Built || n.CVEListVersion != "a" || n.NVDVersion != "b" || n.BuiltAt == nil {
		t.Fatalf("after: %+v", n)
	}
	if n.Run == nil || n.Run.Running || n.Run.Finished == nil || n.Run.Error != "" || n.Run.Result != "1 pair, 1 name, 1 vendor" {
		t.Errorf("run %+v", n.Run)
	}
	var counts map[string]int
	if err := json.Unmarshal(n.Counts, &counts); err != nil || counts["pairs"] != 1 || counts["names"] != 1 || counts["vendors"] != 1 {
		t.Errorf("counts %s (%v)", n.Counts, err)
	}
}

// "Build now" while a build runs is refused with the reason; it needs a session.
func TestBuildNowRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	l, taken, err := e.st.TryLockSchedule(t.Context(), "security-names")
	if err != nil || !taken {
		t.Fatalf("taken %v, %v", taken, err)
	}
	w := e.do("POST", "/api/imports/security-names", "", "", c)
	errCode(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), `"error":"the names are being built already"`) {
		t.Errorf("409 %s", w.Body)
	}
	l.Release()
	errCode(t, e.do("POST", "/api/imports/security-names", "", "", nil), http.StatusUnauthorized, "unauthorized")
}

// saveFeed records a list's version as a finished import does, which also closes its mark
// (sec_imports_open).
func (e *env) saveFeed(name, version string) {
	e.t.Helper()
	if err := e.st.SaveSecFeed(e.t.Context(), store.SecFeed{Name: name, Version: version, ImportedAt: e.clk.now()}); err != nil {
		e.t.Fatal(err)
	}
}

// "Build now" while an import of a list with rows is not whole (its mark open) is refused with
// the list's name, and leaves the lock free and no run; once the import has ended it builds.
func TestBuildNowWaitsForAnImportThatIsNotWhole(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.saveFeed("nvd", "b")
	e.exec(`INSERT INTO sec_cves (id, state) VALUES ('CVE-2026-0001', 'published')`) // the CVE list has rows, its mark open
	w := e.do("POST", "/api/imports/security-names", "", "", c)
	errCode(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), `"error":"The names for search wait: an import of the list cvelist is running or did not finish."`) {
		t.Errorf("409 %s", w.Body)
	}
	if held, err := e.st.ScheduleLockHeld(t.Context(), "security-names"); err != nil || held {
		t.Errorf("the lock is held after the refusal (%v)", err)
	}
	var p namesPage
	get(t, e, c, "/api/imports", &p)
	if p.Names == nil || p.Names.Run != nil || p.Names.Built {
		t.Errorf("after the refusal: %+v", p.Names)
	}
	e.saveFeed("cvelist", "a")
	if w := e.do("POST", "/api/imports/security-names", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("after the import ended: %d %s", w.Code, w.Body)
	}
	e.srv.Wait()
	p = namesPage{}
	get(t, e, c, "/api/imports", &p)
	if n := p.Names; n == nil || !n.Built || n.CVEListVersion != "a" || n.NVDVersion != "b" || n.Run == nil || n.Run.Error != "" {
		t.Errorf("after the build: %+v", n)
	}
}

// The suggestions of the "Vendor or product" field, in snake case; without q two empty groups
// (the literal path, not the CVE page: that would answer 404 for the id "names"); a session is
// needed.
func TestNameSuggestions(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.exec(`INSERT INTO sec_vendors (vendor_key, vendor, cves) VALUES ('fortinet', 'Fortinet', 1288)`)
	e.exec(`INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
		VALUES ('fortinet', 'fortios', 'Fortinet', 'FortiOS', 'fortinet fortios', 295, TRUE, TRUE)`)
	// before a build: built false and nothing suggested, though the tables hold a match
	w := e.do("GET", "/api/vulnerabilities/names?q=fortin", "", "", c)
	if w.Code != http.StatusOK || w.Body.String() != `{"built":false,"vendors":[],"products":[]}`+"\n" {
		t.Errorf("not built: %d %s", w.Code, w.Body)
	}
	e.exec(`INSERT INTO sec_names_build (cvelist_version, nvd_version, built_at, rule) VALUES ('a', 'b', now(), 1)`)
	w = e.do("GET", "/api/vulnerabilities/names?q=fortin", "", "", c)
	want := `{"built":true,"vendors":[{"key":"fortinet","name":"Fortinet","cves":1288}],` +
		`"products":[{"vendor_key":"fortinet","vendor":"Fortinet","product_key":"fortios","product":"FortiOS","cves":295}]}` + "\n"
	if w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("q=fortin: %d %s", w.Code, w.Body)
	}
	w = e.do("GET", "/api/vulnerabilities/names", "", "", c)
	if w.Code != http.StatusOK || w.Body.String() != `{"built":true,"vendors":[],"products":[]}`+"\n" {
		t.Errorf("no q: %d %s", w.Code, w.Body)
	}
	// a NUL character (refused by Postgres in a text) finds nothing
	for _, q := range []string{"%00", "fort%00inet"} {
		w = e.do("GET", "/api/vulnerabilities/names?q="+q, "", "", c)
		if w.Code != http.StatusOK || w.Body.String() != `{"built":true,"vendors":[],"products":[]}`+"\n" {
			t.Errorf("q=%s: %d %s", q, w.Code, w.Body)
		}
	}
	errCode(t, e.do("GET", "/api/vulnerabilities/names?q="+strings.Repeat("a", 201), "", "", c), http.StatusBadRequest, "bad_request")
	// bytes that are not UTF-8: a bad request
	errCode(t, e.do("GET", "/api/vulnerabilities/names?q=%ff", "", "", c), http.StatusBadRequest, "bad_request")
	errCode(t, e.do("GET", "/api/vulnerabilities/names?q=fort%c3%28", "", "", c), http.StatusBadRequest, "bad_request")
	errCode(t, e.do("GET", "/api/vulnerabilities/names?q=fortin", "", "", nil), http.StatusUnauthorized, "unauthorized")
}
