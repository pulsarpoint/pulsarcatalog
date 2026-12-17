package api_test

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// listsFixture writes a few rows of every list table and signs in.
func (e *env) listsFixture() {
	e.t.Helper()
	ctx := e.t.Context()
	for _, q := range []string{
		`INSERT INTO sec_cves (id, state, published_at, updated_at, assigner, title, cvss_score, cvss_severity) VALUES
			('CVE-2024-0001', 'published', '2024-01-10T00:00:00Z', '2024-02-01T00:00:00Z', 'redhat', 'Alpha', 5.0, 'medium'),
			('CVE-2024-0010', 'published', '2024-03-10T00:00:00Z', NULL, 'acme', 'Ten', 9.8, 'critical'),
			('CVE-2025-0002', 'rejected', '2025-01-01T00:00:00Z', NULL, '', '', NULL, '')`,
		`INSERT INTO sec_nvd (cve_id, status, modified_at, cvss_version, cvss_score, cvss_severity) VALUES
			('CVE-2024-0001', 'Analyzed', '2024-06-01T00:00:00Z', '3.1', 9.0, 'critical'),
			('CVE-2024-0002', 'Awaiting Analysis', NULL, '', NULL, '')`,
		`INSERT INTO sec_kev (cve_id, vendor_project, product, name, date_added, due_date, ransomware) VALUES
			('CVE-2024-0001', 'Zed', 'alpha', 'N1 flaw', '2024-03-01', '2024-03-22', TRUE),
			('CVE-2023-0002', 'acme', 'Beta', 'Other', '2024-04-01', NULL, FALSE)`,
		`INSERT INTO sec_epss (cve_id, score, percentile) VALUES ('CVE-2024-0001', 0.61234, 0.98), ('CVE-2024-0002', 0.001, 0.21)`,
		`INSERT INTO sec_exploits (cve_id, source, source_id, level, title, url, published) VALUES
			('CVE-2024-0001', 'exploitdb', 'EDB-1', 2, 'Apache Struts RCE', 'https://www.exploit-db.com/exploits/1', '2024-02-01'),
			('CVE-2024-0001', 'exploitdb', 'EDB-2', 3, 'Struts second', '', NULL),
			('CVE-2024-0001', 'metasploit', 'msf-1', 3, 'Module', '', NULL)`,
	} {
		if _, err := e.d.ExecContext(ctx, q); err != nil {
			e.t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if err := e.st.ReplaceKEV(ctx, "2026.12.10", []security.KEVEntry{{CVE: "CVE-2024-0001", VendorProject: "Zed", Product: "alpha", Name: "N1 flaw", DateAdded: "2024-03-01", DueDate: "2024-03-22", Ransomware: true},
		{CVE: "CVE-2023-0002", VendorProject: "acme", Product: "Beta", Name: "Other", DateAdded: "2024-04-01"}}, 0, at); err != nil {
		e.t.Fatal(err)
	}
}

type listPage struct {
	Items    []map[string]any `json:"items"`
	Page     int              `json:"page"`
	PageSize int              `json:"page_size"`
	HasMore  bool             `json:"has_more"`
	Total    int              `json:"total"`
	Facets   map[string][]struct {
		Value string `json:"value"`
		Count int    `json:"count"`
	} `json:"facets"`
}

func (p listPage) ids() []string {
	out := []string{}
	for _, it := range p.Items {
		id := it["id"].(string)
		if s, ok := it["source_id"].(string); ok {
			id += "/" + s
		}
		out = append(out, id)
	}
	return out
}

func TestSecurityListsIndexNamesTheEightListsInOrder(t *testing.T) {
	e := newEnv(t)
	e.listsFixture()
	c := e.signedIn()
	var idx struct {
		Lists []struct {
			Key        string  `json:"key"`
			Rows       int     `json:"rows"`
			Version    string  `json:"version"`
			ImportedAt *string `json:"imported_at"`
		} `json:"lists"`
	}
	get(t, e, c, "/api/security-lists", &idx)
	var got []string
	for _, l := range idx.Lists {
		got = append(got, l.Key+":"+strings.TrimSpace(strings.Join([]string{itoa(l.Rows), l.Version}, ":")))
	}
	want := []string{"cvelist:3:", "nvd:2:", "kev:2:2026.12.10", "epss:2:", "exploitdb:2:", "metasploit:1:", "pocgithub:0:", "eol:0:"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("index %v, want %v", got, want)
	}
	for _, l := range idx.Lists {
		if (l.Key == "kev") != (l.ImportedAt != nil) {
			t.Errorf("%s imported_at %v", l.Key, l.ImportedAt)
		}
	}
	t.Logf("index: %s", e.do("GET", "/api/security-lists", "", "", c).Body.String())
	errCode(t, e.do("GET", "/api/security-lists", "", "", nil), 401, "unauthorized")
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestSecurityListAnswersEachList(t *testing.T) {
	e := newEnv(t)
	e.listsFixture()
	c := e.signedIn()
	for _, tc := range []struct {
		path string
		ids  []string
		more bool
	}{
		{"/api/security-lists/cvelist", []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001"}, false},
		{"/api/security-lists/cvelist?sort=score&dir=asc&then=id&thendir=desc", []string{"CVE-2024-0001", "CVE-2024-0010", "CVE-2025-0002"}, false},
		{"/api/security-lists/cvelist?state=published&severity=medium&severity=critical&sort=id", []string{"CVE-2024-0001", "CVE-2024-0010"}, false},
		{"/api/security-lists/cvelist?q=2025", []string{"CVE-2025-0002"}, false},
		{"/api/security-lists/cvelist?q=nothing", []string{}, false},
		{"/api/security-lists/nvd", []string{"CVE-2024-0001", "CVE-2024-0002"}, false},
		{"/api/security-lists/nvd?status=Awaiting+Analysis", []string{"CVE-2024-0002"}, false},
		// a status that is not present now is no error (it was 400): no row, the facets as usual
		{"/api/security-lists/nvd?status=Received", []string{}, false},
		{"/api/security-lists/kev", []string{"CVE-2023-0002", "CVE-2024-0001"}, false},
		{"/api/security-lists/kev?ransomware=known&q=ZED", []string{"CVE-2024-0001"}, false},
		{"/api/security-lists/epss", []string{"CVE-2024-0001", "CVE-2024-0002"}, false},
		{"/api/security-lists/epss?band=0", []string{"CVE-2024-0002"}, false},
		{"/api/security-lists/exploitdb?sort=level", []string{"CVE-2024-0001/EDB-2", "CVE-2024-0001/EDB-1"}, false},
		{"/api/security-lists/exploitdb?q=struts&level=3", []string{"CVE-2024-0001/EDB-2"}, false},
		{"/api/security-lists/exploitdb?q=cve-2024", []string{"CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2"}, false},
		{"/api/security-lists/metasploit", []string{"CVE-2024-0001/msf-1"}, false},
		{"/api/security-lists/pocgithub", []string{}, false},
		// a parameter the list does not know is ignored, as the other lists do
		{"/api/security-lists/kev?state=draft&extra=1&sort=id", []string{"CVE-2023-0002", "CVE-2024-0001"}, false},
	} {
		var p listPage
		get(t, e, c, tc.path, &p)
		if !reflect.DeepEqual(p.ids(), tc.ids) || p.HasMore != tc.more || p.Page != 1 || p.PageSize != 50 {
			t.Errorf("%s: %v total %d more %v page %d/%d, want %v", tc.path, p.ids(), p.Total, p.HasMore, p.Page, p.PageSize, tc.ids)
		}
		if p.Total != len(tc.ids) {
			t.Errorf("%s: total %d, want %d", tc.path, p.Total, len(tc.ids))
		}
		if p.Facets == nil {
			t.Errorf("%s: no facets object", tc.path)
		}
	}
	var p listPage
	get(t, e, c, "/api/security-lists/cvelist?state=rejected", &p)
	if got := p.Facets["state"]; len(got) != 2 || got[0].Value != "published" || got[0].Count != 2 || got[1].Count != 1 {
		t.Errorf("facets are of the whole list: %+v", p.Facets)
	}
	t.Logf("cvelist: %s", e.do("GET", "/api/security-lists/cvelist?sort=score&dir=desc", "", "", c).Body.String())
	t.Logf("exploitdb: %s", e.do("GET", "/api/security-lists/exploitdb", "", "", c).Body.String())
}

func TestSecurityListPagesOverTheWire(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	if _, err := e.d.ExecContext(t.Context(), `INSERT INTO sec_epss (cve_id, score, percentile) SELECT 'CVE-2025-' || lpad(i::text, 4, '0'), i / 1000.0, 0.5 FROM generate_series(1, 70) i`); err != nil {
		t.Fatal(err)
	}
	var p1, p2, p3 listPage
	get(t, e, c, "/api/security-lists/epss", &p1)
	get(t, e, c, "/api/security-lists/epss?page=2", &p2)
	get(t, e, c, "/api/security-lists/epss?page=abc", &p3)
	if len(p1.Items) != 50 || !p1.HasMore || p1.Total != 70 || len(p2.Items) != 20 || p2.HasMore || p2.Page != 2 || p2.Total != 70 {
		t.Errorf("pages: %d more %v total %d; %d more %v page %d", len(p1.Items), p1.HasMore, p1.Total, len(p2.Items), p2.HasMore, p2.Page)
	}
	if !reflect.DeepEqual(p3.ids(), p1.ids()) {
		t.Errorf("a page that is no number is the first")
	}
}

func TestSecurityListRefusals(t *testing.T) {
	e := newEnv(t)
	e.listsFixture()
	c := e.signedIn()
	for _, path := range []string{"/api/security-lists/nope", "/api/security-lists/eol", "/api/security-lists/CVELIST", "/api/security-lists/%20"} {
		errCode(t, e.do("GET", path, "", "", c), 404, "not_found")
	}
	for _, path := range []string{
		"/api/security-lists/cvelist?sort=vendor",
		"/api/security-lists/cvelist?sort=score&dir=sideways",
		"/api/security-lists/cvelist?sort=score&then=score",
		"/api/security-lists/cvelist?then=published_at",
		"/api/security-lists/cvelist?then=title",
		"/api/security-lists/cvelist?then=score&thendir=x",
		"/api/security-lists/cvelist?state=draft",
		"/api/security-lists/cvelist?severity=high&severity=extreme",
		"/api/security-lists/cvelist?q=" + url.QueryEscape("CVE-2024\x00"),
		"/api/security-lists/nvd?status=a%00b", // (status=Nope answered 400 before: it is a 200 with no rows now)
		"/api/security-lists/nvd?status=%ff",
		"/api/security-lists/kev?q=" + strings.Repeat("a", 201),
		"/api/security-lists/cvelist?state=" + strings.Repeat("published&state=", 20) + "published",
		"/api/security-lists/cvelist?q=%ff",
		"/api/security-lists/kev?q=%c3%28",
		"/api/security-lists/kev?sort=%ff",
		"/api/security-lists/exploitdb?level=%ff",
		"/api/security-lists/nvd?sort=published_at",
		"/api/security-lists/kev?ransomware=maybe",
		"/api/security-lists/kev?sort=score",
		"/api/security-lists/kev?q=a%00b",
		"/api/security-lists/epss?band=5",
		"/api/security-lists/epss?sort=modified_at",
		"/api/security-lists/exploitdb?level=4",
		"/api/security-lists/exploitdb?sort=title",
		"/api/security-lists/exploitdb?sort=level&then=level",
		"/api/security-lists/metasploit?q=%00",
		"/api/security-lists/pocgithub?dir=up",
	} {
		errCode(t, e.do("GET", path, "", "", c), 400, "bad_request")
	}
	errCode(t, e.do("GET", "/api/security-lists/cvelist", "", "", nil), 401, "unauthorized")
	errCode(t, e.do("GET", "/api/security-lists/nope", "", "", nil), 401, "unauthorized")
}
