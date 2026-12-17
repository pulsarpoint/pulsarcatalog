package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityPage is the part of GET /api/imports the security lists need.
type securityPage struct {
	Security []struct {
		Feed string `json:"feed"`
		Run  *struct {
			Running  bool    `json:"running"`
			Finished *string `json:"finished_at"`
			Error    string  `json:"error"`
		} `json:"run"`
		Version    string          `json:"version"`
		ImportedAt *string         `json:"imported_at"`
		Counts     json.RawMessage `json:"counts"`
	} `json:"security"`
}

// withSecurity gives the server schedules whose list jobs ask one httptest server: the KEV
// and End of life fixtures. When hold is not nil, the KEV answer waits until it is closed.
func (e *env) withSecurity(hold <-chan struct{}) {
	e.t.Helper()
	e.withSecuritySchedule(hold, false)
}

// withSecuritySchedule is withSecurity with the daily schedule off when off (PC_SECURITY_SCHEDULE=off).
func (e *env) withSecuritySchedule(hold <-chan struct{}, off bool) {
	e.t.Helper()
	fixture := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "security", "testdata", name))
		if err != nil {
			e.t.Fatal(err)
		}
		return b
	}
	kev, eol := fixture("kev.json"), fixture("eol.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			if hold != nil {
				<-hold
			}
			_, _ = w.Write(kev)
		case "/eol":
			_, _ = w.Write(eol)
		default:
			http.NotFound(w, r)
		}
	}))
	e.t.Cleanup(srv.Close)
	e.srv.SetSchedules(schedule.New(schedule.Config{Store: e.st, Catalog: e.cat, Clock: e.clk.now, Logf: func(string, ...any) {},
		Security: &schedule.SecuritySources{Client: schedule.NewSecurityClient(srv.Client().Transport, time.Minute),
			KEVURL: srv.URL + "/kev", EOLURL: srv.URL + "/eol"}, SecurityScheduleOff: off}))
}

func TestImportsListsTheSecurityFeeds(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	// jobs off: an empty list, never null
	w := e.do("GET", "/api/imports", "", "", c)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || string(raw["security"]) != "[]" {
		t.Fatalf("jobs off: %s (%v)", raw["security"], err)
	}
	e.withSecurity(nil)
	var p securityPage
	get(t, e, c, "/api/imports", &p)
	if len(p.Security) != len(security.Feeds) {
		t.Fatalf("%d feeds", len(p.Security))
	}
	for i, f := range p.Security {
		if f.Feed != string(security.Feeds[i]) || f.Run != nil || f.Version != "" || f.ImportedAt != nil || string(f.Counts) != "{}" {
			t.Errorf("%d: %+v", i, f)
		}
	}
}

// security_scheduled says whether the service imports the lists by itself: false with the
// daily schedule off (PC_SECURITY_SCHEDULE=off) and when the jobs are off.
func TestImportsSaysWhetherTheListsAreScheduled(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	scheduled := func() string {
		t.Helper()
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(e.do("GET", "/api/imports", "", "", c).Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		return string(raw["security_scheduled"])
	}
	if got := scheduled(); got != "false" {
		t.Errorf("jobs off: %s", got)
	}
	e.withSecuritySchedule(nil, false)
	if got := scheduled(); got != "true" {
		t.Errorf("scheduled: %s", got)
	}
	e.withSecuritySchedule(nil, true)
	if got := scheduled(); got != "false" {
		t.Errorf("schedule off: %s", got)
	}
}

func TestImportNowStartsAFeed(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.withSecurity(nil)
	if w := e.do("POST", "/api/imports/security/kev", "", "", c); w.Code != http.StatusAccepted || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	e.srv.Wait()
	var p securityPage
	get(t, e, c, "/api/imports", &p)
	for _, f := range p.Security {
		if f.Feed != "kev" {
			if f.Run != nil {
				t.Errorf("%s ran", f.Feed)
			}
			continue
		}
		if f.Run == nil || f.Run.Running || f.Run.Finished == nil || f.Run.Error != "" || f.Version != "2026.12.10" || f.ImportedAt == nil {
			t.Errorf("kev: %+v", f)
		}
	}
}

func TestImportNowOfAnUnknownFeedIsNotFound(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/other", "", "", c), 404, "not_found")
	e.withSecurity(nil)
	errCode(t, e.do("POST", "/api/imports/security/other", "", "", c), 404, "not_found")
}

func TestImportNowWhileItRunsIsAConflict(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	hold := make(chan struct{})
	e.withSecurity(hold)
	if w := e.do("POST", "/api/imports/security/kev", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w := e.do("POST", "/api/imports/security/kev", "", "", c)
	errCode(t, w, 409, "conflict")
	if want := "this import is running already"; !strings.Contains(w.Body.String(), want) {
		t.Errorf("%s", w.Body)
	}
	close(hold)
	e.srv.Wait()
}

func TestImportNowWhenTheJobsAreOffIsAConflict(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", c), 409, "conflict")
}

func TestImportNowNeedsASignIn(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", nil), 401, "unauthorized")
}

func TestImportNowFromAnotherOriginIsRefused(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", c, "Origin", "https://evil.test"), 403, "forbidden")
}

// withVulnerabilities writes CVE-2024-6387 (published 2024-07-01, NVD's score 9.1 critical,
// two NVD matches of which openbsd:openssh is an application CPE of a catalogue product, two
// "affected" rows, in KEV, an EPSS score) and CVE-2025-1000 (not in KEV), and signs in.
func (e *env) withVulnerabilities() *http.Cookie {
	e.t.Helper()
	c := e.signedIn()
	ctx := e.t.Context()
	var key string
	if err := e.d.QueryRowContext(ctx, `SELECT key FROM products ORDER BY key LIMIT 1`).Scan(&key); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('openbsd', 'openssh', $1, 'test')`, key); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.WriteCVEs(ctx, []security.CVE{
		{ID: "CVE-2024-6387", State: "published", Published: time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC), Title: "regreSSHion",
			CVSS: security.CVSS{Version: "3.1", Score: 8.1, Severity: "high"}, CVSSSource: "cna",
			Affected: []security.NameAffected{{Vendor: "OpenBSD", Product: "OpenSSH", Version: "8.5p1", LessThan: "9.8p1", Status: "affected"},
				{Vendor: "Red Hat", Product: "Enterprise Linux", Version: "0", Status: "affected"}}, Hash: "a"},
		{ID: "CVE-2025-1000", State: "published", Published: time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC), Hash: "b"},
	}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.WriteNVD(ctx, []security.NVDItem{{ID: "CVE-2024-6387", Status: "Analyzed",
		CVSS: security.CVSS{Version: "3.1", Score: 9.1, Severity: "critical"},
		Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", EndExcluding: "9.8"},
			{Source: "nvd", Part: "o", Vendor: "redhat", Product: "enterprise_linux", Version: "9.0"}}, Hash: "n"}}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.ReplaceKEV(ctx, "v", []security.KEVEntry{{CVE: "CVE-2024-6387", DateAdded: "2024-07-02"}}, 0, e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.ReplaceEPSS(ctx, "v", []security.EPSSScore{{CVE: "CVE-2024-6387", Score: "0.61234", Percentile: "0.98123"}}, e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func TestVulnerabilitiesAPI(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	var l struct {
		Items    []map[string]json.RawMessage `json:"items"`
		Page     int                          `json:"page"`
		PageSize int                          `json:"page_size"`
		HasMore  bool                         `json:"has_more"`
		Total    int                          `json:"total"`
		Summary  map[string]int64             `json:"summary"`
	}
	get(t, e, c, "/api/vulnerabilities?kev=1", &l)
	if len(l.Items) != 1 || l.Total != 1 || l.Page != 1 || l.PageSize != 50 || l.HasMore {
		t.Fatalf("%+v", l)
	}
	it := l.Items[0]
	for _, k := range []string{"id", "published_at", "title", "summary", "severity", "score", "score_source", "kev", "epss", "products"} {
		if _, ok := it[k]; !ok {
			t.Errorf("no %q in %v", k, it)
		}
	}
	if string(it["id"]) != `"CVE-2024-6387"` || string(it["score_source"]) != `"nvd"` || string(it["kev"]) != "true" ||
		string(it["published_at"]) != `"2024-07-01T00:00:00Z"` || !strings.HasPrefix(string(it["products"]), `[{"key":`) {
		t.Errorf("%v", it)
	}
	if want := map[string]int64{"published": 0, "with_cpe": 0, "in_kev": 1, "linked": 1, "with_exploit": 1}; !reflect.DeepEqual(l.Summary, want) {
		t.Errorf("summary %v, want %v", l.Summary, want)
	}
	var all struct {
		Items []struct {
			ID       string            `json:"id"`
			Products []json.RawMessage `json:"products"`
		} `json:"items"`
	}
	get(t, e, c, "/api/vulnerabilities?q=2025&severity=unscored", &all)
	if len(all.Items) != 1 || all.Items[0].ID != "CVE-2025-1000" || all.Items[0].Products == nil {
		t.Errorf("%+v", all)
	}
	errCode(t, e.do("GET", "/api/vulnerabilities?severity=urgent", "", "", c), 400, "bad_request")
	errCode(t, e.do("GET", "/api/vulnerabilities", "", "", nil), 401, "unauthorized")
}

// exploit keeps the CVEs at that level of exploit evidence or stronger (1 to 4); empty is off,
// and any other value is a bad filter.
func TestVulnerabilitiesByExploitLevel(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities() // CVE-2024-6387 is in KEV: level 4
	if err := e.st.ReplaceExploits(t.Context(), security.PoCGitHub, "p1", []security.Exploit{{CVE: "CVE-2025-1000", SourceID: "o/r",
		Level: security.LevelUnverified, URL: "https://github.com/o/r"}}, security.ExploitStats{Entries: 1}, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string][]string{
		"":                           {"CVE-2025-1000", "CVE-2024-6387"},
		"exploit=":                   {"CVE-2025-1000", "CVE-2024-6387"},
		"exploit=1":                  {"CVE-2025-1000", "CVE-2024-6387"},
		"exploit=2":                  {"CVE-2024-6387"},
		"exploit=4":                  {"CVE-2024-6387"},
		"exploit=1&sort=cve&dir=asc": {"CVE-2024-6387", "CVE-2025-1000"},
		"exploit=2&q=2025":           {},
	} {
		var l struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			Total   int              `json:"total"`
			Summary map[string]int64 `json:"summary"`
		}
		get(t, e, c, "/api/vulnerabilities?"+q, &l)
		got := []string{}
		for _, it := range l.Items {
			got = append(got, it.ID)
		}
		if !reflect.DeepEqual(got, want) || l.Total != len(want) {
			t.Errorf("%q: %v (total %d), want %v", q, got, l.Total, want)
		}
		// a level 1 (an unverified GitHub listing) is no public exploit
		if l.Summary["with_exploit"] != 1 {
			t.Errorf("%q: summary %v", q, l.Summary)
		}
	}
	for _, q := range []string{"exploit=0", "exploit=5", "exploit=-1", "exploit=x", "exploit=2.0", "exploit=+2", "exploit=%202"} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
}

// sort names the column the list is ordered by and dir the direction; the newest or highest
// comes first without a dir.
func TestVulnerabilitiesAPIOrder(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	const old, recent = "CVE-2024-6387", "CVE-2025-1000" // old has a score and an EPSS score, recent has neither
	for q, want := range map[string][]string{
		"":                        {recent, old},
		"sort=published&dir=desc": {recent, old},
		"dir=asc":                 {old, recent},
		"sort=published&dir=asc":  {old, recent},
		"sort=severity":           {old, recent},
		"sort=severity&dir=asc":   {old, recent}, // a CVE without a score is last either way
		"sort=epss&dir=asc":       {old, recent},
		"sort=cve":                {recent, old},
		"sort=cve&dir=asc":        {old, recent},
	} {
		var l struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			Total int `json:"total"`
		}
		get(t, e, c, "/api/vulnerabilities?"+q, &l)
		got := []string{}
		for _, it := range l.Items {
			got = append(got, it.ID)
		}
		if !reflect.DeepEqual(got, want) || l.Total != 2 {
			t.Errorf("%q: %v (total %d), want %v", q, got, l.Total, want)
		}
	}
	for _, q := range []string{"sort=title", "dir=up", "sort=epss&dir=ASC"} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
}

func TestVulnerabilitiesAPITwoLevelOrder(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	const old, recent = "CVE-2024-6387", "CVE-2025-1000" // old has a score and an EPSS score, recent has neither
	for q, want := range map[string][]string{
		"sort=published&then=severity":                     {recent, old},
		"then=severity&thendir=asc":                        {recent, old},
		"sort=published&dir=asc&then=epss&thendir=asc":     {old, recent},
		"sort=severity&then=published":                     {old, recent}, // no score: last
		"sort=severity&dir=asc&then=published&thendir=asc": {old, recent},
		"sort=epss&then=cve":                               {old, recent},
		"sort=epss&then=published&severity=critical":       {old},
		"thendir=asc":          {recent, old}, // no then: ignored
		"sort=cve&thendir=asc": {recent, old},
	} {
		var l struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		get(t, e, c, "/api/vulnerabilities?"+q, &l)
		got := []string{}
		for _, it := range l.Items {
			got = append(got, it.ID)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", q, got, want)
		}
	}
	for _, q := range []string{"then=published", "sort=published&then=published", "sort=severity&then=severity", "sort=cve&then=severity",
		"sort=cve&then=cve", "sort=severity&then=title", "sort=severity&then=published&thendir=up", "sort=severity&then=EPSS"} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
}

func TestAPinnedVulnSortIsMine(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn() // the user "owner"
	me := func() string {
		w := e.do("GET", "/api/me", "", "", c)
		if w.Code != 200 {
			t.Fatalf("me: %d %s", w.Code, w.Body)
		}
		return strings.TrimSpace(w.Body.String())
	}
	if got := me(); got != `{"prefs":{"vuln_sort":null},"username":"owner"}` {
		t.Errorf("before a pin: %s", got)
	}
	if w := e.do("DELETE", "/api/me/prefs/vuln-sort", "", "", c); w.Code != 204 { // nothing is pinned
		t.Errorf("unpin with no pin: %d %s", w.Code, w.Body)
	}
	if w := e.do("PUT", "/api/me/prefs/vuln-sort", `{"sort":"published","dir":"desc","then":"severity","thendir":"desc"}`, "", c); w.Code != 204 {
		t.Fatalf("pin: %d %s", w.Code, w.Body)
	}
	const pinned = `{"prefs":{"vuln_sort":{"sort":"published","dir":"desc","then":"severity","thendir":"desc"}},"username":"owner"}`
	if got := me(); got != pinned {
		t.Errorf("after a pin: %s", got)
	}
	if w := e.do("PUT", "/api/me/prefs/vuln-sort", `{"sort":"epss","dir":"asc","then":"","thendir":""}`, "", c); w.Code != 204 {
		t.Fatalf("pin again: %d %s", w.Code, w.Body)
	}
	if got := me(); got != `{"prefs":{"vuln_sort":{"sort":"epss","dir":"asc","then":"","thendir":""}},"username":"owner"}` {
		t.Errorf("after a second pin: %s", got)
	}
	for _, body := range []string{`{"sort":"title"}`, `{"sort":"cve","then":"epss"}`, `{"sort":"epss","then":"epss"}`, `{"then":"published"}`,
		`{"sort":"severity","dir":"up"}`, `{"sort":"epss","extra":1}`, `[]`, `nope`, ``} {
		errCode(t, e.do("PUT", "/api/me/prefs/vuln-sort", body, "", c), 400, "bad_request")
	}
	if got := me(); got != `{"prefs":{"vuln_sort":{"sort":"epss","dir":"asc","then":"","thendir":""}},"username":"owner"}` {
		t.Errorf("a refused pin changed the pin: %s", got)
	}
	// a pin is the user's own: another user sees none, and unpinning leaves this one alone
	if err := e.st.AddUser(t.Context(), "other", "x", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetVulnSortPref(t.Context(), "other", store.VulnSort{Sort: "cve"}, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if w := e.do("DELETE", "/api/me/prefs/vuln-sort", "", "", c); w.Code != 204 {
		t.Fatalf("unpin: %d %s", w.Code, w.Body)
	}
	if got := me(); got != `{"prefs":{"vuln_sort":null},"username":"owner"}` {
		t.Errorf("after unpinning: %s", got)
	}
	if p, err := e.st.VulnSortPref(t.Context(), "other"); err != nil || p == nil || p.Sort != "cve" {
		t.Errorf("the other user's pin: %+v, %v", p, err)
	}
	// signed in
	errCode(t, e.do("PUT", "/api/me/prefs/vuln-sort", `{"sort":"cve"}`, "", nil), 401, "unauthorized")
	errCode(t, e.do("DELETE", "/api/me/prefs/vuln-sort", "", "", nil), 401, "unauthorized")
}

func TestPinningForAUserThatIsGoneIs401(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	if _, err := e.d.ExecContext(t.Context(), `DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	errCode(t, e.do("PUT", "/api/me/prefs/vuln-sort", `{"sort":"cve"}`, "", c), 401, "unauthorized")
}

func TestVulnerabilityAPI(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	var d struct {
		ID          string          `json:"id"`
		State       string          `json:"state"`
		PublishedAt string          `json:"published_at"`
		NVD         json.RawMessage `json:"nvd"`
		Record      json.RawMessage `json:"record"`
		KEVEntry    json.RawMessage `json:"kev_entry"`
		CWEs        []string        `json:"cwes"`
		Matches     struct {
			Items   []map[string]any `json:"items"`
			Page    int              `json:"page"`
			HasMore bool             `json:"has_more"`
			Total   int              `json:"total"`
		} `json:"matches"`
		Affected struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		} `json:"affected"`
	}
	get(t, e, c, "/api/vulnerabilities/CVE-2024-6387?mpage=1&apage=1", &d)
	if d.ID != "CVE-2024-6387" || d.State != "published" || d.PublishedAt != "2024-07-01T00:00:00Z" || d.CWEs == nil {
		t.Errorf("%+v", d)
	}
	if d.Matches.Total != 2 || len(d.Matches.Items) != 2 || d.Matches.Page != 1 || d.Matches.HasMore || d.Affected.Total != 2 || len(d.Affected.Items) != 2 {
		t.Errorf("matches %+v affected %+v", d.Matches, d.Affected)
	}
	if d.Matches.Items[0]["owner"] == nil || d.Matches.Items[1]["owner"] != nil || d.Matches.Items[0]["end_excluding"] != "9.8" {
		t.Errorf("matches %+v", d.Matches.Items)
	}
	// each row carries the keys of its names, so the page links without knowing the rule
	if m := d.Matches.Items[1]; m["vendor_key"] != "redhat" || m["product_key"] != "enterprise linux" {
		t.Errorf("a match's keys: %+v", m)
	}
	// the new fields: a plain row has no condition, an NVD row no entry; an affected row says whose it is
	if m := d.Matches.Items[0]; m["condition"] != nil || m["affected_entry"] != nil {
		t.Errorf("a plain match: %+v", m)
	}
	if a := d.Affected.Items[0]; a["source"] != "cna" || a["entry_ord"] != float64(0) || a["container"] != "" ||
		!reflect.DeepEqual(a["platforms"], []any{}) || !reflect.DeepEqual(a["changes"], []any{}) {
		t.Errorf("an affected row: %+v", a)
	}
	if a := d.Affected.Items[1]; a["vendor_key"] != "redhat" || a["product_key"] != "enterprise linux" {
		t.Errorf("an affected row's keys: %+v", a)
	}
	if !strings.Contains(string(d.NVD), `"score":9.1`) || !strings.Contains(string(d.Record), `"score":8.1`) ||
		!strings.Contains(string(d.KEVEntry), `"date_added":"2024-07-02"`) {
		t.Errorf("nvd %s record %s kev %s", d.NVD, d.Record, d.KEVEntry)
	}
	if !strings.Contains(string(d.Record), `"source":"cna"`) {
		t.Errorf("the publisher's score: record %s", d.Record)
	}
	// a record whose own score is an ADP's says so, whatever NVD has
	if err := e.st.WriteCVEs(t.Context(), []security.CVE{{ID: "CVE-2025-3000", State: "published", Hash: "c",
		CVSS: security.CVSS{Version: "3.1", Score: 7.5, Severity: "high"}, CVSSSource: "adp"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.WriteNVD(t.Context(), []security.NVDItem{{ID: "CVE-2025-3000", Status: "Analyzed",
		CVSS: security.CVSS{Version: "3.1", Score: 9.8, Severity: "critical"}, Hash: "n3"}}); err != nil {
		t.Fatal(err)
	}
	var adp struct {
		ScoreSource string          `json:"score_source"`
		Record      json.RawMessage `json:"record"`
	}
	get(t, e, c, "/api/vulnerabilities/CVE-2025-3000", &adp)
	if adp.ScoreSource != "nvd" || !strings.Contains(string(adp.Record), `"source":"adp"`) || !strings.Contains(string(adp.Record), `"score":7.5`) {
		t.Errorf("an ADP's score: %s record %s", adp.ScoreSource, adp.Record)
	}
	errCode(t, e.do("GET", "/api/vulnerabilities/CVE-1999-9999", "", "", c), 404, "not_found")
	errCode(t, e.do("GET", "/api/vulnerabilities/CVE-2024-6387", "", "", nil), 401, "unauthorized")
}

// A match row and an affected row say whether they were read since the last upgrade: an NVD
// row by its item's hash, an affected row by its record's.
func TestVulnerabilityAPISaysWhatIsPending(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	var d struct {
		Matches struct {
			Items []map[string]any `json:"items"`
		} `json:"matches"`
		Affected struct {
			Items []map[string]any `json:"items"`
		} `json:"affected"`
	}
	check := func(step string, match, affected bool) {
		t.Helper()
		get(t, e, c, "/api/vulnerabilities/CVE-2024-6387", &d)
		if len(d.Matches.Items) != 2 || len(d.Affected.Items) != 2 {
			t.Fatalf("%s: matches %+v affected %+v", step, d.Matches.Items, d.Affected.Items)
		}
		for _, m := range d.Matches.Items {
			if p, ok := m["pending"]; !ok || p != match {
				t.Errorf("%s: a match's pending %v (%v), want %v", step, p, ok, match)
			}
		}
		for _, a := range d.Affected.Items {
			if p, ok := a["pending"]; !ok || p != affected {
				t.Errorf("%s: an affected row's pending %v (%v), want %v", step, p, ok, affected)
			}
		}
	}
	check("read", false, false)
	if _, err := e.d.ExecContext(t.Context(), `UPDATE sec_cves SET record_hash = '' WHERE id = 'CVE-2024-6387'`); err != nil {
		t.Fatal(err)
	}
	check("record not read", false, true) // the two match rows are the NVD's
	if _, err := e.d.ExecContext(t.Context(), `UPDATE sec_nvd SET item_hash = '' WHERE cve_id = 'CVE-2024-6387'`); err != nil {
		t.Fatal(err)
	}
	check("neither read", true, true)
}

// The CVE's page says whether its record was read since the last upgrade, also for a CVE with no
// affected rows.
func TestVulnerabilityAPISaysTheRecordIsPending(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	for _, id := range []string{"CVE-2024-6387", "CVE-2025-1000"} { // the second has no affected rows
		var d map[string]any
		get(t, e, c, "/api/vulnerabilities/"+id, &d)
		if p, ok := d["record_pending"]; !ok || p != false {
			t.Errorf("%s read: record_pending %v (%v)", id, p, ok)
		}
		if _, err := e.d.ExecContext(t.Context(), `UPDATE sec_cves SET record_hash = '' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		d = nil
		get(t, e, c, "/api/vulnerabilities/"+id, &d)
		if p, ok := d["record_pending"]; !ok || p != true {
			t.Errorf("%s not read: record_pending %v (%v)", id, p, ok)
		}
	}
}

// The CVE's page lists the CPE names that could not be read: an empty list and 0 when none.
func TestVulnerabilityAPIListsTheRefusedNames(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	if body := e.do("GET", "/api/vulnerabilities/CVE-2024-6387", "", "", c).Body.String(); !strings.Contains(body, `"refused":{"items":[],"total":0}`) {
		t.Errorf("none: %s", body)
	}
	cfg := 1
	if _, err := e.st.WriteNVD(t.Context(), []security.NVDItem{{ID: "CVE-2024-6387", Status: "Analyzed", Hash: "n2",
		Refused: []security.RefusedName{{Source: "nvd", Ord: 0, Vulnerable: false, ConfigurationOrd: &cfg, Criteria: "cpe:2.3:x:<bad>"}}}}); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Refused struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		} `json:"refused"`
	}
	get(t, e, c, "/api/vulnerabilities/CVE-2024-6387", &d)
	want := []map[string]any{{"source": "nvd", "container": "", "vulnerable": false, "criteria": "cpe:2.3:x:<bad>"}}
	if d.Refused.Total != 1 || !reflect.DeepEqual(d.Refused.Items, want) {
		t.Errorf("refused %+v", d.Refused)
	}
}

// exploitPage is the exploit evidence of GET /api/vulnerabilities/{id}.
type exploitPage struct {
	ExploitLevel   int             `json:"exploit_level"`
	SSVC           json.RawMessage `json:"ssvc"`
	ExploitSources json.RawMessage `json:"exploit_sources"`
	Exploits       json.RawMessage `json:"exploits"`
	ListsRead      []struct {
		List      string  `json:"list"`
		CheckedAt *string `json:"checked_at"`
	} `json:"lists_read"`
	GitHub struct {
		Items   []map[string]json.RawMessage `json:"items"`
		Page    int                          `json:"page"`
		HasMore bool                         `json:"has_more"`
		Total   int                          `json:"total"`
	} `json:"github"`
}

func TestVulnerabilityAnswersItsExploits(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	ctx := t.Context()
	if _, err := e.d.ExecContext(ctx, `UPDATE sec_cves SET ssvc_exploitation = 'active', ssvc_automatable = 'yes',
		ssvc_technical_impact = 'total', ssvc_at = '2024-07-03T10:00:00Z' WHERE id = 'CVE-2024-6387'`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceExploits(ctx, security.Metasploit, "m1", []security.Exploit{{CVE: "CVE-2024-6387", SourceID: "exploit/linux/ssh/x",
		Level: security.LevelWeaponised, Title: "regreSSHion", URL: "https://example.org/x", Published: "2024-07-05",
		Details: json.RawMessage(`{"rank":"excellent"}`)}}, security.ExploitStats{Entries: 1}, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	pocs := []security.Exploit{}
	for i := range 55 {
		pocs = append(pocs, security.Exploit{CVE: "CVE-2024-6387", SourceID: fmt.Sprintf("o/r%02d", i), Level: security.LevelUnverified,
			URL: fmt.Sprintf("https://github.com/o/r%02d", i), Details: json.RawMessage(fmt.Sprintf(`{"stargazers_count":%d}`, i))})
	}
	if err := e.st.ReplaceExploits(ctx, security.PoCGitHub, "p1", pocs, security.ExploitStats{Entries: 55}, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.MarkSecFeedChecked(ctx, "metasploit", time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	var d exploitPage
	get(t, e, c, "/api/vulnerabilities/CVE-2024-6387", &d)
	if d.ExploitLevel != 4 || string(d.ExploitSources) != `["kev","metasploit","pocgithub","ssvc"]` ||
		string(d.SSVC) != `{"exploitation":"active","automatable":"yes","technical_impact":"total","at":"2024-07-03T10:00:00Z"}` {
		t.Errorf("level %d sources %s ssvc %s", d.ExploitLevel, d.ExploitSources, d.SSVC)
	}
	if want := `[{"source":"metasploit","source_id":"exploit/linux/ssh/x","level":3,"title":"regreSSHion","url":"https://example.org/x",` +
		`"published":"2024-07-05","details":{"rank":"excellent"}}]`; string(d.Exploits) != want {
		t.Errorf("exploits\n got %s\nwant %s", d.Exploits, want)
	}
	lists := []string{}
	for _, l := range d.ListsRead {
		lists = append(lists, l.List)
		if (l.CheckedAt != nil) != (l.List == "metasploit") || (l.CheckedAt != nil && *l.CheckedAt != "2026-12-13T08:00:00Z") {
			t.Errorf("%s checked at %v", l.List, l.CheckedAt)
		}
	}
	if want := []string{"kev", "cvelist", "metasploit", "exploitdb", "pocgithub"}; !reflect.DeepEqual(lists, want) {
		t.Errorf("lists read %v, want %v", lists, want)
	}
	if g := d.GitHub; len(g.Items) != 50 || g.Page != 1 || !g.HasMore || g.Total != 55 || string(g.Items[0]["source_id"]) != `"o/r54"` ||
		string(g.Items[0]["published"]) != "null" || string(g.Items[0]["details"]) != `{"stargazers_count":54}` {
		t.Fatalf("github page 1: %d items, page %d, more %v, total %d", len(g.Items), g.Page, g.HasMore, g.Total)
	}
	var two exploitPage
	get(t, e, c, "/api/vulnerabilities/CVE-2024-6387?gpage=2", &two)
	if g := two.GitHub; len(g.Items) != 5 || g.Page != 2 || g.HasMore || g.Total != 55 || string(g.Items[4]["source_id"]) != `"o/r00"` {
		t.Errorf("github page 2: %+v", g)
	}
	for _, q := range []string{"gpage=x", "gpage=0", "gpage=-3"} { // read as mpage and apage are: page 1
		var bad exploitPage
		get(t, e, c, "/api/vulnerabilities/CVE-2024-6387?"+q, &bad)
		if bad.GitHub.Page != 1 || len(bad.GitHub.Items) != 50 {
			t.Errorf("%s: page %d, %d items", q, bad.GitHub.Page, len(bad.GitHub.Items))
		}
	}
	// the list's rows carry the level
	var l struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	get(t, e, c, "/api/vulnerabilities", &l)
	levels := map[string]string{}
	for _, it := range l.Items {
		levels[string(it["id"])] = string(it["exploit_level"])
	}
	if want := map[string]string{`"CVE-2024-6387"`: "4", `"CVE-2025-1000"`: "0"}; !reflect.DeepEqual(levels, want) {
		t.Errorf("list levels %v, want %v", levels, want)
	}
	// a CVE without evidence: empty lists, never null
	body := e.do("GET", "/api/vulnerabilities/CVE-2025-1000", "", "", c).Body.String()
	for _, part := range []string{`"exploit_level":0`, `"ssvc":null`, `"exploit_sources":[]`, `"exploits":[]`,
		`"github":{"items":[],"page":1,"has_more":false,"total":0}`} {
		if !strings.Contains(body, part) {
			t.Errorf("no %s in %s", part, body)
		}
	}
}

func TestEntrySecurityAPI(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	var key string
	if err := e.d.QueryRowContext(t.Context(), `SELECT product_key FROM product_cpes WHERE cpe_vendor = 'openbsd'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	var got struct {
		CVEs     int64                        `json:"cves"`
		KEV      int64                        `json:"kev"`
		Exploits int64                        `json:"exploits"`
		Newest   []map[string]json.RawMessage `json:"newest"`
	}
	get(t, e, c, "/api/entries/"+key+"/security", &got)
	if got.CVEs != 1 || got.KEV != 1 || got.Exploits != 1 || len(got.Newest) != 1 || string(got.Newest[0]["id"]) != `"CVE-2024-6387"` {
		t.Fatalf("%+v", got)
	}
	if body := e.do("GET", "/api/entries/"+key+"/security", "", "", c).Body.String(); !strings.Contains(body, `"eol":[]`) {
		t.Errorf("no empty eol list: %s", body)
	}
	errCode(t, e.do("GET", "/api/entries/no-such/security", "", "", c), 404, "not_found")
	errCode(t, e.do("GET", "/api/entries/"+key+"/security", "", "", nil), 401, "unauthorized")
}

func TestEndOfLifeAPI(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	nginx := security.EOLProduct{Name: "nginx", Label: "nginx", Category: "server-app", Link: "https://endoflife.date/nginx",
		CPEs: []security.EOLCPE{{Part: "a", Vendor: "f5", Product: "nginx"}},
		Releases: []security.EOLRelease{
			{Cycle: "1.31", Label: "1.31", ReleaseDate: "2026-05-13", IsMaintained: true, Latest: "1.31.11", LatestDate: "2026-12-09"}}}
	// releases on both sides of today, one without a date, one flagged; and a product with none
	mixed := security.EOLProduct{Name: "mixed", Label: "Mixed", Releases: []security.EOLRelease{
		{Cycle: "1", Label: "1", EOLFrom: "2020-01-01"},
		{Cycle: "2", Label: "2", EOLFrom: "2999-06-01", IsMaintained: true},
		{Cycle: "3", Label: "3", EOLFrom: "2998-01-01", IsMaintained: true},
		{Cycle: "4", Label: "4", IsMaintained: true},
		{Cycle: "5", Label: "5", EOLFrom: "2997-01-01", IsEOL: true}}}
	none := security.EOLProduct{Name: "none", Label: "None"}
	if err := e.st.ReplaceEOL(t.Context(), "h", []security.EOLProduct{nginx, mixed, none}, 0, 0, e.clk.now()); err != nil {
		t.Fatal(err)
	}
	var l struct {
		Items []map[string]json.RawMessage `json:"items"`
		Total int                          `json:"total"`
	}
	// the old page's parameters are ignored, not an error
	get(t, e, c, "/api/end-of-life?q=NGI&linked=maybe&page=7", &l)
	if l.Total != 3 || len(l.Items) != 3 {
		t.Fatalf("%+v", l)
	}
	for i, name := range []string{`"mixed"`, `"nginx"`, `"none"`} {
		if string(l.Items[i]["name"]) != name {
			t.Errorf("item %d is %s", i, l.Items[i]["name"])
		}
	}
	it := l.Items[1]
	if string(it["name"]) != `"nginx"` || string(it["releases"]) != "1" || string(it["cpes"]) != `["a:f5:nginx"]` || string(it["products"]) != "[]" ||
		string(it["category"]) != `"server-app"` || string(it["label"]) != `"nginx"` || string(it["link"]) != `"https://endoflife.date/nginx"` ||
		string(it["supported"]) != "1" || string(it["unknown"]) != "0" || string(it["next_eol"]) != "null" {
		t.Errorf("%v", it)
	}
	if m := l.Items[0]; string(m["releases"]) != "5" || string(m["supported"]) != "3" || string(m["unknown"]) != "0" || string(m["next_eol"]) != `"2998-01-01"` {
		t.Errorf("mixed %v", m)
	}
	if n := l.Items[2]; string(n["releases"]) != "0" || string(n["supported"]) != "0" || string(n["next_eol"]) != "null" {
		t.Errorf("none %v", n)
	}
	t.Logf("item: %s", e.do("GET", "/api/end-of-life", "", "", c).Body.String())
	var d struct {
		Product  map[string]json.RawMessage   `json:"product"`
		Releases []map[string]json.RawMessage `json:"releases"`
	}
	get(t, e, c, "/api/end-of-life/nginx", &d)
	if string(d.Product["name"]) != `"nginx"` || len(d.Releases) != 1 {
		t.Fatalf("%+v", d)
	}
	r := d.Releases[0]
	for k, want := range map[string]string{"cycle": `"1.31"`, "release_date": `"2026-05-13"`, "eol_from": "null", "eoas_from": "null", "is_eol": "false",
		"is_maintained": "true", "is_lts": "false", "latest": `"1.31.11"`, "latest_date": `"2026-12-09"`, "label": `"1.31"`} {
		if string(r[k]) != want {
			t.Errorf("%s = %s, want %s", k, r[k], want)
		}
	}
	errCode(t, e.do("GET", "/api/end-of-life/nope", "", "", c), 404, "not_found")
	errCode(t, e.do("GET", "/api/end-of-life", "", "", nil), 401, "unauthorized")
}

// withNames adds CVE-2026-0001 (the publisher's "Fortinet, Inc." FortiOS) and CVE-2026-0002
// (the publisher's "Fortra, LLC" "GoAnywhere MFT") to withVulnerabilities and builds the names.
func (e *env) withNames() *http.Cookie {
	e.t.Helper()
	c := e.withVulnerabilities()
	if err := e.st.WriteCVEs(e.t.Context(), []security.CVE{
		{ID: "CVE-2026-0001", State: "published", Published: time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC), Hash: "f1",
			Affected: []security.NameAffected{{Vendor: "Fortinet, Inc.", Product: "FortiOS", Status: "affected"}}},
		{ID: "CVE-2026-0002", State: "published", Published: time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC), Hash: "f2",
			Affected: []security.NameAffected{{Vendor: "Fortra, LLC", Product: "GoAnywhere MFT", Status: "affected"}}},
	}); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.BuildSecNames(e.t.Context(), e.clk.now(), nil); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func TestVulnerabilitiesByName(t *testing.T) {
	e := newEnv(t)
	c := e.withNames()
	type label struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	type answer struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		Total int `json:"total"`
		Names struct {
			Vendors []label `json:"vendors"`
			Product *struct {
				VendorKey  string `json:"vendor_key"`
				Vendor     string `json:"vendor"`
				ProductKey string `json:"product_key"`
				Product    string `json:"product"`
			} `json:"product"`
		} `json:"names"`
	}
	ids := func(a answer) []string {
		out := []string{}
		for _, it := range a.Items {
			out = append(out, it.ID)
		}
		return out
	}
	var a answer
	get(t, e, c, "/api/vulnerabilities?vendor=fortinet&vendor=fortra", &a)
	if got := ids(a); !reflect.DeepEqual(got, []string{"CVE-2026-0002", "CVE-2026-0001"}) || a.Total != 2 {
		t.Errorf("two vendors: %v, total %d", got, a.Total)
	}
	if want := []label{{"fortinet", "Fortinet, Inc."}, {"fortra", "Fortra, LLC"}}; !reflect.DeepEqual(a.Names.Vendors, want) || a.Names.Product != nil {
		t.Errorf("two vendors' names: %+v, want %+v", a.Names, want)
	}

	var n answer
	get(t, e, c, "/api/vulnerabilities?vproduct=fortios&vendor=fortinet", &n)
	if got := ids(n); !reflect.DeepEqual(got, []string{"CVE-2026-0001"}) || n.Total != 1 {
		t.Errorf("a name: %v, total %d", got, n.Total)
	}
	if p := n.Names.Product; p == nil || p.VendorKey != "fortinet" || p.Vendor != "Fortinet, Inc." || p.ProductKey != "fortios" || p.Product != "FortiOS" {
		t.Errorf("a name's names: %+v", n.Names.Product)
	}

	// no name filter: an empty list of vendors and no product
	if body := e.do("GET", "/api/vulnerabilities?kev=1", "", "", c).Body.String(); !strings.Contains(body, `"names":{"built":true,"vendors":[],"product":null}`) {
		t.Errorf("no name filter: %s", body)
	}
	// the exact CPE filter is gone: its parameters are not read
	var all, cpe answer
	get(t, e, c, "/api/vulnerabilities", &all)
	get(t, e, c, "/api/vulnerabilities?cpe_vendor=x&cpe_product=y&cpe_part=a", &cpe)
	if all.Total != 4 || cpe.Total != all.Total || !reflect.DeepEqual(ids(cpe), ids(all)) {
		t.Errorf("cpe_*: %v (%d), unfiltered %v (%d)", ids(cpe), cpe.Total, ids(all), all.Total)
	}
	errCode(t, e.do("GET", "/api/vulnerabilities?vendor=", "", "", c), 400, "bad_request")
	errCode(t, e.do("GET", "/api/vulnerabilities?vendor=a&vendor=b&vproduct=x", "", "", c), 400, "bad_request")
	// a NUL character, which Postgres refuses in a text, is a bad filter
	for _, q := range []string{"vendor=%00", "vendor=fortinet&vproduct=%00", "vendor=a%00b", "product=%00"} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
	// the caps: a text over 200 bytes, more than 20 vendors
	for _, q := range []string{"q=" + strings.Repeat("1", 201), "product=" + strings.Repeat("a", 201), strings.Repeat("vendor=a&", 21)} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
	// bytes that are not UTF-8 are as bad: Postgres would refuse them (a 500)
	for _, q := range []string{"q=%ff", "vendor=%ff", "vendor=fortinet&vproduct=%c3%28", "product=%ff", "sort=%ff", "severity=%ff"} {
		errCode(t, e.do("GET", "/api/vulnerabilities?"+q, "", "", c), 400, "bad_request")
	}
	// in the CVE id it is a text no id starts with: nothing matches
	if w := e.do("GET", "/api/vulnerabilities?q=%00", "", "", c); w.Code != 200 || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("q=%%00: %d %s", w.Code, w.Body)
	}
}

// Before the names are built the list says so, with a name filter or without.
func TestVulnerabilitiesBeforeTheNamesAreBuilt(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	for _, q := range []string{"", "?vendor=fortinet", "?vproduct=widget"} {
		w := e.do("GET", "/api/vulnerabilities"+q, "", "", c)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"names":{"built":false,`) {
			t.Errorf("%q: %d %s", q, w.Code, w.Body)
		}
	}
}

// withoutKey is an answer's JSON as a map, a key left out.
func withoutKey(t *testing.T, body string, key string) map[string]json.RawMessage {
	t.Helper()
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	delete(m, key)
	return m
}

// A Nuclei template naming a CVE never counts as evidence of an exploit: the CVE's answer (but its
// nuclei part), the list with its exploit filter and the summary are the same before and after
// templates that name the CVE are imported, and the CVE's page lists the three.
func TestTemplatesDoNotMoveTheLevel(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities() // CVE-2024-6387 is in KEV (level 4); CVE-2025-1000 has no evidence
	paths := []string{"/api/vulnerabilities/CVE-2025-1000", "/api/vulnerabilities/CVE-2024-6387"}
	lists := []string{"/api/vulnerabilities", "/api/vulnerabilities?exploit=1", "/api/vulnerabilities?exploit=2",
		"/api/vulnerabilities?exploit=3", "/api/vulnerabilities?exploit=4"}
	read := func() (cves map[string]map[string]json.RawMessage, lists_ map[string]string) {
		cves, lists_ = map[string]map[string]json.RawMessage{}, map[string]string{}
		for _, p := range paths {
			cves[p] = withoutKey(t, e.do("GET", p, "", "", c).Body.String(), "nuclei")
		}
		for _, p := range lists {
			lists_[p] = e.do("GET", p, "", "", c).Body.String()
		}
		return
	}
	cvesBefore, listsBefore := read()
	if !strings.Contains(listsBefore["/api/vulnerabilities?exploit=2"], `"with_exploit":1`) {
		t.Fatalf("the summary before: %s", listsBefore["/api/vulnerabilities?exploit=2"])
	}

	name := func(tp *nuclei.Template) { tp.CVEs = []string{"CVE-2025-1000", "CVE-2024-6387"} }
	e.nucImport(1, nucCommit, []nuclei.Template{
		// a check that only reads a version, without the tag passive
		nucTmpl("http/version-only.yaml", "version-only", "id: version-only\n", func(tp *nuclei.Template) { name(tp); tp.Tags = []string{"tech"} }),
		nucTmpl("http/kev-check.yaml", "kev-check", "id: kev-check\n", func(tp *nuclei.Template) { name(tp); tp.Tags = []string{"KEV", "intrusive"} }),
	}, nil)
	// a source an administrator added, with markup in its name; it does not publish
	const privateName = "Private <b>set</b>"
	privID, err := e.st.AddNucleiSource(t.Context(), store.NucleiSource{Slug: "private-set", Name: privateName, RunsMode: "hold_listed",
		DefaultPublish: true, HelperFolders: []string{"helpers/"}, UpdatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	e.nucImport(privID, nucCommit, []nuclei.Template{
		nucTmpl("private/own-check.yaml", "own-check", "id: own-check\n", name),
	}, nil)
	e.nucImport(2, nucCommit, []nuclei.Template{
		nucTmpl("cves/2025/wp-check.yaml", "wp-check", "id: wp-check\n", func(tp *nuclei.Template) { name(tp); tp.Verified = false }),
	}, nil)

	// the stored level is rebuilt after the import: the templates must not feed it
	if err := e.st.RebuildExploitLevels(t.Context()); err != nil {
		t.Fatal(err)
	}
	cvesAfter, listsAfter := read()
	if !reflect.DeepEqual(cvesBefore, cvesAfter) {
		t.Errorf("a CVE's answer changed:\n before %v\n after  %v", cvesBefore, cvesAfter)
	}
	for _, p := range lists {
		if listsBefore[p] != listsAfter[p] {
			t.Errorf("%s changed:\n before %s\n after  %s", p, listsBefore[p], listsAfter[p])
		}
	}
	var d struct {
		ExploitLevel   int      `json:"exploit_level"`
		ExploitSources []string `json:"exploit_sources"`
		Nuclei         struct {
			Items []struct {
				Slug       string   `json:"slug"`
				SourceName string   `json:"source_name"`
				Publishing bool     `json:"publishing"`
				Path       string   `json:"path"`
				ID         string   `json:"id"`
				Tags       []string `json:"tags"`
				Verified   bool     `json:"verified"`
				State      string   `json:"state"`
			} `json:"items"`
			Page    int  `json:"page"`
			HasMore bool `json:"has_more"`
			Total   int  `json:"total"`
		} `json:"nuclei"`
	}
	get(t, e, c, "/api/vulnerabilities/CVE-2025-1000", &d)
	got := []string{}
	for _, it := range d.Nuclei.Items {
		got = append(got, it.Slug+":"+it.ID)
		if it.SourceName == "" || it.State == "" {
			t.Errorf("an item without its source's name or state: %+v", it)
		}
		if it.Slug == "private-set" && (it.SourceName != privateName || it.Publishing || it.State != "published") {
			t.Errorf("the added source's template: %+v", it)
		}
	}
	// by source (the order they were added), then template id
	if want := []string{"official:kev-check", "official:version-only", "wordpress:wp-check", "private-set:own-check"}; !reflect.DeepEqual(got, want) ||
		d.Nuclei.Total != 4 || d.Nuclei.Page != 1 || d.Nuclei.HasMore {
		t.Errorf("nuclei items %v (total %d, page %d, more %v), want %v", got, d.Nuclei.Total, d.Nuclei.Page, d.Nuclei.HasMore, want)
	}
	if d.ExploitLevel != 0 || len(d.ExploitSources) != 0 {
		t.Errorf("level %d, sources %v", d.ExploitLevel, d.ExploitSources)
	}
	// the second page of a CVE's templates is read from npage
	var two struct {
		Nuclei struct {
			Items []map[string]json.RawMessage `json:"items"`
			Page  int                          `json:"page"`
		} `json:"nuclei"`
	}
	get(t, e, c, "/api/vulnerabilities/CVE-2025-1000?npage=2", &two)
	if two.Nuclei.Page != 2 || len(two.Nuclei.Items) != 0 {
		t.Errorf("npage=2: %+v", two.Nuclei)
	}
}

func TestACVEWithoutTemplates(t *testing.T) {
	e := newEnv(t)
	c := e.withVulnerabilities()
	body := e.do("GET", "/api/vulnerabilities/CVE-2025-1000", "", "", c).Body.String()
	if want := `"nuclei":{"items":[],"page":1,"has_more":false,"total":0}`; !strings.Contains(body, want) {
		t.Errorf("no %s in %s", want, body)
	}
}
