package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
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
	e.exec(`INSERT INTO sec_feeds (name, version, imported_at, counts) VALUES ('cvelist', 'a', now(), '{}'), ('nvd', 'b', now(), '{}')`)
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
	l.Release()
	errCode(t, e.do("POST", "/api/imports/security-names", "", "", nil), http.StatusUnauthorized, "unauthorized")
}
