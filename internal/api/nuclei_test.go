package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const nucCommit = "0123456789abcdef0123456789abcdef01234567"

func nucSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// nucTmpl is a template of the fixture: its id is the file's name, its check is body, its file content.
func nucTmpl(path, id, content string, change func(*nuclei.Template)) nuclei.Template {
	t := nuclei.Template{Path: path, ID: id, Name: "Name of " + id, Severity: "high", Authors: []string{"ann"},
		Tags: []string{"wp", "cve"}, CVEs: []string{"CVE-2026-0001"}, Verified: true, Runs: []string{"http"},
		UnknownKeys: []string{}, SHA256: nucSum(content), Body: nucSum("body of " + path), Helpers: []string{},
		Info: []byte(`{"name":"Name of ` + id + `","severity":"high"}`), Content: []byte(content)}
	if change != nil {
		change(&t)
	}
	return t
}

// nucImport writes a read of source id (the seeded ones: 1 official, 2 wordpress).
func (e *env) nucImport(id int32, commit string, tpls []nuclei.Template, files []nuclei.File) {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.st.WriteNucleiRead(e.t.Context(), store.NucleiWrite{Source: src, Commit: commit, At: e.clk.now()},
		func(sink nuclei.Sink) (nuclei.Report, error) {
			for i := 0; i < len(tpls); i += 50 {
				if err := sink.Templates(tpls[i:min(i+50, len(tpls))]); err != nil {
					return nuclei.Report{}, err
				}
			}
			for _, f := range files {
				if err := sink.File(f); err != nil {
					return nuclei.Report{}, err
				}
			}
			return nuclei.Report{Templates: len(tpls)}, nil
		})
	if err != nil {
		e.t.Fatal(err)
	}
}

// The fixture's templates of source 2 ("wordpress"; folder nuclei-templates/, runs http only,
// every new template published). Their ids sort as ab, CVE-2024-0001, CVE-2024-0002,
// needs-helper, pct-100, wf.
func nucFixture() []nuclei.Template {
	return []nuclei.Template{
		nucTmpl("cves/2024/CVE-2024-0001.yaml", "CVE-2024-0001", "id: CVE-2024-0001\n", func(t *nuclei.Template) {
			t.CVEs = []string{"CVE-2024-0001"}
		}),
		nucTmpl("cves/2024/CVE-2024-0002.yaml", "CVE-2024-0002", "id: CVE-2024-0002\n", func(t *nuclei.Template) {
			t.CVEs, t.Severity, t.Tags = []string{"CVE-2024-0002"}, "medium", []string{"cve", "xss"}
		}),
		nucTmpl("tech/a b.yaml", "ab", "id: ab\n", func(t *nuclei.Template) { t.Runs, t.Severity = []string{"code"}, "low" }),
		nucTmpl("workflows/wf.yaml", "wf", "id: wf\nworkflows: []\n", func(t *nuclei.Template) {
			t.Runs, t.Workflow, t.Severity = []string{"workflows"}, true, "info"
		}),
		nucTmpl("misc/100%.yaml", "pct-100", "id: pct-100\n", nil),
		nucTmpl("misc/needs.yaml", "needs-helper", "id: needs-helper\n", func(t *nuclei.Template) {
			t.Severity, t.Helpers = "critical", []string{"helpers/a.txt", "helpers/b.txt"}
		}),
	}
}

// withNuclei signs in an administrator and imports the fixture into "wordpress", whose
// publishing and default_publish are on. It returns the cookie.
func (e *env) withNuclei() *http.Cookie {
	e.t.Helper()
	ctx := e.t.Context()
	src, err := e.st.NucleiSource(ctx, 2)
	if err != nil {
		e.t.Fatal(err)
	}
	rev, err := e.st.NucleiRevision(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	src.Publishing, src.DefaultPublish, src.UpdatedBy = true, true, "setup"
	if err := e.st.SaveNucleiSource(ctx, src, true, rev); err != nil {
		e.t.Fatal(err)
	}
	e.nucImport(2, nucCommit, nucFixture(), []nuclei.File{{Path: "helpers/a.txt", Kind: "helper", SHA256: nucSum("a"), Content: []byte("a")}})
	return sessionCookie(e.t, e.login("owner", goodPassword, ""))
}

type nucRow struct {
	SourceID       int32     `json:"source_id"`
	Slug           string    `json:"slug"`
	Path           string    `json:"path"`
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Severity       string    `json:"severity"`
	Runs           []string  `json:"runs"`
	Tags           []string  `json:"tags"`
	State          string    `json:"state"`
	Reasons        []string  `json:"reasons"`
	CheckChangedAt time.Time `json:"check_changed_at"`
	ChangedInRead  bool      `json:"changed_in_read"`
	SignatureLine  bool      `json:"signature_line"`
	Verified       bool      `json:"verified"`
}

type nucListAnswer struct {
	Items    []nucRow          `json:"items"`
	Page     int64             `json:"page"`
	PageSize int64             `json:"page_size"`
	HasMore  bool              `json:"has_more"`
	Total    int64             `json:"total"`
	Counts   map[string]int64  `json:"counts"`
	Revision int64             `json:"revision"`
	Imports  int64             `json:"imports"`
	Reads    map[string]string `json:"reads"`
	Sources  []struct {
		ID         int32  `json:"id"`
		Slug       string `json:"slug"`
		Name       string `json:"name"`
		Publishing bool   `json:"publishing"`
	} `json:"sources"`
}

func (e *env) nucList(c *http.Cookie, query string) nucListAnswer {
	e.t.Helper()
	var a nucListAnswer
	get(e.t, e, c, "/api/nuclei/templates"+query, &a)
	return a
}

// ids is the template ids of a page, in order, joined by ",".
func (a nucListAnswer) ids() string {
	var out []string
	for _, r := range a.Items {
		out = append(out, r.ID)
	}
	return strings.Join(out, ",")
}

type nucPageAnswer struct {
	nucRow
	Fingerprint   string          `json:"fingerprint"`
	Info          json.RawMessage `json:"info"`
	Content       *string         `json:"content"`
	ContentBinary bool            `json:"content_binary"`
	Helpers       []struct {
		Path    string `json:"path"`
		Present bool   `json:"present"`
	} `json:"helpers"`
	Decision *struct {
		Kind string    `json:"kind"`
		By   string    `json:"by"`
		At   time.Time `json:"at"`
	} `json:"decision"`
	Kinds  []string `json:"kinds"`
	AlsoIn []struct {
		Slug string `json:"slug"`
		Path string `json:"path"`
	} `json:"also_in"`
	SourceURL string `json:"source_url"`
	Revision  int64  `json:"revision"`
}

func nucPagePath(slug, path string) string {
	return (&url.URL{Path: "/api/nuclei/templates/" + slug + "/" + path}).EscapedPath()
}

func (e *env) nucPage(c *http.Cookie, slug, path string) nucPageAnswer {
	e.t.Helper()
	var a nucPageAnswer
	get(e.t, e, c, nucPagePath(slug, path), &a)
	return a
}

func (e *env) nucDecide(c *http.Cookie, slug, path, action string) *httptest.ResponseRecorder {
	e.t.Helper()
	p := e.nucPage(c, slug, path)
	return e.nucDecideSeen(c, slug, path, action, p.Revision, p.Fingerprint, p.Kinds)
}

func (e *env) nucDecideSeen(c *http.Cookie, slug, path, action string, rev int64, fingerprint string, kinds []string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"slug": slug, "path": path, "action": action,
		"seen": map[string]any{"revision": rev, "fingerprint": fingerprint, "reasons": kinds}})
	return e.do("POST", "/api/nuclei/templates/decide", string(body), "", c)
}

func TestTheListOnAFreshInstall(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	w := e.do("GET", "/api/nuclei/templates", "", "", c)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a := e.nucList(c, "")
	if len(a.Items) != 0 || a.Total != 0 || a.HasMore || a.Page != 1 || a.PageSize != 50 {
		t.Fatalf("%+v", a)
	}
	for _, state := range []string{"published", "held", "disallowed", "workflow"} {
		if n, ok := a.Counts[state]; !ok || n != 0 {
			t.Errorf("counts[%s] = %d, %v", state, n, ok)
		}
	}
	if len(a.Sources) != 2 || a.Sources[0].Slug != "official" || a.Sources[1].Slug != "wordpress" || a.Sources[0].Publishing {
		t.Fatalf("sources %+v", a.Sources)
	}
	if len(a.Reads) != 2 || a.Reads["1"] != "" || a.Reads["2"] != "" {
		t.Errorf("reads %v: every source the list covers, a source without a read has the empty string", a.Reads)
	}
}

func TestTheTemplateList(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	all := e.nucList(c, "")
	if all.Total != 6 || all.ids() != "ab,CVE-2024-0001,CVE-2024-0002,needs-helper,pct-100,wf" {
		t.Fatalf("all: %d %s", all.Total, all.ids())
	}
	if c := all.Counts; c["published"] != 3 || c["held"] != 2 || c["disallowed"] != 0 || c["workflow"] != 1 {
		t.Errorf("counts %v", c)
	}
	if all.Reads["2"] != nucCommit || all.Reads["1"] != "" || all.Revision < 1 {
		t.Errorf("reads %v revision %d", all.Reads, all.Revision)
	}
	row := all.Items[1]
	if row.SourceID != 2 || row.Slug != "wordpress" || row.Path != "cves/2024/CVE-2024-0001.yaml" || row.Name != "Name of CVE-2024-0001" ||
		row.Severity != "high" || !row.Verified || row.State != "published" || !row.ChangedInRead || len(row.Tags) != 2 || row.Runs[0] != "http" {
		t.Errorf("a row: %+v", row)
	}

	for _, tc := range []struct{ query, ids string }{
		{"?source=wordpress", "ab,CVE-2024-0001,CVE-2024-0002,needs-helper,pct-100,wf"},
		{"?source=official", ""},
		{"?state=workflow", "wf"},
		{"?state=held", "ab,needs-helper"},
		{"?reason=runs", "ab,wf"},
		{"?reason=runs:code", "ab"},
		{"?reason=helper-missing", "needs-helper"},
		{"?severity=high", "CVE-2024-0001,pct-100"},
		{"?severity=critical", "needs-helper"},
		{"?runs=code", "ab"},
		{"?tag=xss", "CVE-2024-0002"},
		{"?tag=XSS", "CVE-2024-0002"},
		{"?folder=cves/", "CVE-2024-0001,CVE-2024-0002"},
		{"?cve=CVE-2024-0002", "CVE-2024-0002"},
		{"?cve=cve-2024-0002", "CVE-2024-0002"},
		{"?q=CVE-2024", "CVE-2024-0001,CVE-2024-0002"},
		{"?q=cve-2024-0002", "CVE-2024-0002"},
		{"?q=Name%20of%20wf", "wf"},
		{"?changed=1", "ab,CVE-2024-0001,CVE-2024-0002,needs-helper,pct-100,wf"},
		{"?sort=id&dir=desc", "wf,pct-100,needs-helper,CVE-2024-0002,CVE-2024-0001,ab"},
		{"?severity=high&tag=wp&folder=cves/", "CVE-2024-0001"},
	} {
		if got := e.nucList(c, tc.query).ids(); got != tc.ids {
			t.Errorf("%s: %q, want %q", tc.query, got, tc.ids)
		}
	}
	if got := e.nucList(c, "?source=official").Reads; len(got) != 1 || got["1"] != "" {
		t.Errorf("reads of a source filter: %v", got)
	}

	// the counts ignore the state filter and follow the others
	held := e.nucList(c, "?state=held")
	if held.Total != 2 || held.Counts["held"] != 2 || held.Counts["published"] != 3 || held.Counts["workflow"] != 1 {
		t.Errorf("held: total %d, counts %v", held.Total, held.Counts)
	}
	high := e.nucList(c, "?severity=high&state=workflow")
	if high.Total != 0 || high.Counts["published"] != 2 || high.Counts["held"] != 0 || high.Counts["workflow"] != 0 {
		t.Errorf("high: total %d, counts %v", high.Total, high.Counts)
	}
}

func TestTheListIsPaged(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	var tpls []nuclei.Template
	for i := range 51 {
		id := fmt.Sprintf("t%02d", i)
		tpls = append(tpls, nucTmpl("a/"+id+".yaml", id, "id: "+id+"\n", nil))
	}
	e.nucImport(1, nucCommit, tpls, nil)
	p1 := e.nucList(c, "")
	if len(p1.Items) != 50 || !p1.HasMore || p1.Total != 51 || p1.Page != 1 {
		t.Fatalf("page 1: %d items, more %v, total %d", len(p1.Items), p1.HasMore, p1.Total)
	}
	p2 := e.nucList(c, "?page=2")
	if len(p2.Items) != 1 || p2.HasMore || p2.Total != 51 || p2.Items[0].ID != "t50" {
		t.Fatalf("page 2: %d items, more %v, total %d", len(p2.Items), p2.HasMore, p2.Total)
	}
	if got := e.nucList(c, "?page=x"); got.Page != 1 || len(got.Items) != 50 {
		t.Errorf("page=x: %d", got.Page)
	}
}

func TestOnlyWhatChangedInTheLastRead(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	changed := nucFixture()
	changed[1] = nucTmpl(changed[1].Path, changed[1].ID, "id: CVE-2024-0002\n# changed\n", func(t *nuclei.Template) {
		t.CVEs, t.Severity, t.Tags, t.Body = []string{"CVE-2024-0002"}, "medium", []string{"cve", "xss"}, nucSum("another check")
	})
	e.clk.add(time.Hour)
	e.nucImport(2, nucCommit, changed, []nuclei.File{{Path: "helpers/a.txt", Kind: "helper", SHA256: nucSum("a"), Content: []byte("a")}})
	if got := e.nucList(c, "?changed=1").ids(); got != "CVE-2024-0002" {
		t.Errorf("changed: %q", got)
	}
}

func TestABadFilter(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	for _, q := range []string{"state=maybe", "severity=x", "sort=y", "dir=sideways", "runs=bogus", "cve=nope", "cve=CVE-24-1"} {
		errCode(t, e.do("GET", "/api/nuclei/templates?"+q, "", "", c), 400, "bad_request")
	}
	for _, q := range []string{"severity=unknown", "runs=workflows", "sort=changed&dir=asc", "cve=cve-2024-12345"} {
		if w := e.do("GET", "/api/nuclei/templates?"+q, "", "", c); w.Code != 200 {
			t.Errorf("%s: %d %s", q, w.Code, w.Body)
		}
	}
}

func TestATemplatePage(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	p := e.nucPage(c, "wordpress", "cves/2024/CVE-2024-0001.yaml")
	if p.Content == nil || *p.Content != "id: CVE-2024-0001\n" || p.ContentBinary {
		t.Fatalf("content %v %v", p.Content, p.ContentBinary)
	}
	if p.ID != "CVE-2024-0001" || p.Slug != "wordpress" || p.State != "published" || p.Fingerprint == "" || p.Revision < 1 ||
		p.Decision != nil || !strings.Contains(string(p.Info), `"severity":"high"`) || len(p.Kinds) != 0 || len(p.AlsoIn) != 0 {
		t.Errorf("page %+v", p)
	}
	if want := "https://github.com/topscoder/nuclei-wordfence-cve/blob/" + nucCommit + "/nuclei-templates/cves/2024/CVE-2024-0001.yaml"; p.SourceURL != want {
		t.Errorf("source_url %q, want %q", p.SourceURL, want)
	}

	// a path with a space and one with a percent sign resolve; each is escaped in the link
	sp := e.nucPage(c, "wordpress", "tech/a b.yaml")
	if sp.ID != "ab" || !strings.HasSuffix(sp.SourceURL, "/nuclei-templates/tech/a%20b.yaml") || len(sp.Kinds) != 1 || sp.Kinds[0] != "runs:code" || sp.State != "held" {
		t.Errorf("space: %+v", sp)
	}
	pc := e.nucPage(c, "wordpress", "misc/100%.yaml")
	if pc.ID != "pct-100" || !strings.HasSuffix(pc.SourceURL, "/misc/100%25.yaml") {
		t.Errorf("percent: %+v", pc)
	}

	// helpers say which are present; a missing one holds the template
	h := e.nucPage(c, "wordpress", "misc/needs.yaml")
	if len(h.Helpers) != 2 || h.Helpers[0].Path != "helpers/a.txt" || !h.Helpers[0].Present || h.Helpers[1].Path != "helpers/b.txt" || h.Helpers[1].Present {
		t.Errorf("helpers %+v", h.Helpers)
	}
	if h.State != "held" || len(h.Kinds) != 1 || h.Kinds[0] != "helper-missing:helpers/b.txt" {
		t.Errorf("needs: %s %v", h.State, h.Kinds)
	}

	for _, path := range []string{nucPagePath("wordpress", "nope.yaml"), nucPagePath("nowhere", "cves/2024/CVE-2024-0001.yaml"), nucPagePath("wordpress", "")} {
		errCode(t, e.do("GET", path, "", "", c), 404, "not_found")
	}
}

func TestATemplateInTwoSources(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.nucImport(1, nucCommit, []nuclei.Template{
		nucTmpl("http/CVE-2024-0001.yaml", "CVE-2024-0001", "id: CVE-2024-0001\nsame: no\n", nil),
		nucTmpl("old/CVE-2024-0001.yaml", "CVE-2024-0001", "id: CVE-2024-0001\nsame: no\n", nil),
	}, nil)
	p := e.nucPage(c, "wordpress", "cves/2024/CVE-2024-0001.yaml")
	if len(p.AlsoIn) != 2 || p.AlsoIn[0].Slug != "official" || p.AlsoIn[0].Path != "http/CVE-2024-0001.yaml" || p.AlsoIn[1].Path != "old/CVE-2024-0001.yaml" {
		t.Errorf("also_in %+v", p.AlsoIn)
	}
	q := e.nucPage(c, "official", "http/CVE-2024-0001.yaml")
	if len(q.AlsoIn) != 2 || q.AlsoIn[0].Slug != "official" || q.AlsoIn[0].Path != "old/CVE-2024-0001.yaml" || q.AlsoIn[1].Slug != "wordpress" {
		t.Errorf("also_in of the other: %+v", q.AlsoIn)
	}
}

func TestContentThatIsNotUTF8(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	for name, content := range map[string]string{"bin": "id: bin\n\xff\xfe\n", "nul": "id: nul\n\x00\n"} {
		e.nucImport(1, nucCommit, []nuclei.Template{nucTmpl("x/"+name+".yaml", name, content, nil)}, nil)
		w := e.do("GET", nucPagePath("official", "x/"+name+".yaml"), "", "", c)
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || w.Code != 200 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if _, has := raw["content"]; has || string(raw["content_binary"]) != "true" {
			t.Errorf("%s: content %s, binary %s", name, raw["content"], raw["content_binary"])
		}
	}
}

func TestDecideOne(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	const held, pub = "tech/a b.yaml", "cves/2024/CVE-2024-0001.yaml"
	revBefore := e.nucPage(c, "wordpress", held).Revision

	w := e.nucDecide(c, "wordpress", held, "allow")
	if w.Code != 200 || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("allow: %d %s", w.Code, w.Body)
	}
	p := e.nucPage(c, "wordpress", held)
	if p.State != "published" || p.Decision == nil || p.Decision.Kind != "allow" || p.Decision.By != "owner" || !p.Decision.At.Equal(e.clk.now().Truncate(time.Millisecond)) || p.Revision != revBefore+1 {
		t.Fatalf("after allow: %+v", p)
	}
	if got := e.nucList(c, "?state=published&runs=code").ids(); got != "ab" {
		t.Errorf("the list after the allow: %q", got)
	}

	if w := e.nucDecide(c, "wordpress", pub, "disallow"); w.Code != 200 {
		t.Fatalf("disallow: %d %s", w.Code, w.Body)
	}
	if got := e.nucList(c, "?state=disallowed").ids(); got != "CVE-2024-0001" {
		t.Errorf("disallowed: %q", got)
	}
	if p := e.nucPage(c, "wordpress", pub); p.Decision == nil || p.Decision.Kind != "disallow" || p.Decision.By != "owner" {
		t.Errorf("decision %+v", p.Decision)
	}

	if w := e.nucDecide(c, "wordpress", pub, "reset"); w.Code != 200 {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if p := e.nucPage(c, "wordpress", pub); p.State != "published" || p.Decision != nil {
		t.Errorf("after reset: %s %+v", p.State, p.Decision)
	}

	// a workflow is never allowed; an action that is none, a path or a source that is none
	errCode(t, e.nucDecide(c, "wordpress", "workflows/wf.yaml", "allow"), 400, "bad_request")
	errCode(t, e.nucDecide(c, "wordpress", pub, "approve"), 400, "bad_request")
	errCode(t, e.nucDecideSeen(c, "wordpress", "nope.yaml", "allow", e.nucPage(c, "wordpress", pub).Revision, "", nil), 404, "not_found")
	errCode(t, e.nucDecideSeen(c, "nowhere", pub, "allow", 1, "", nil), 404, "not_found")
	errCode(t, e.do("POST", "/api/nuclei/templates/decide", `{"slug":"wordpress"`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", "/api/nuclei/templates/decide", `{"slug":"wordpress","path":"x","action":"allow","seen":{},"extra":1}`, "", c), 400, "bad_request")
}

func TestAStaleDecisionIs409(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	const path = "tech/a b.yaml"
	p := e.nucPage(c, "wordpress", path)
	w := e.nucDecideSeen(c, "wordpress", path, "allow", p.Revision-1, p.Fingerprint, p.Kinds)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "This template changed since you opened it. Look again.") {
		t.Errorf("text: %s", w.Body)
	}
	if after := e.nucPage(c, "wordpress", path); after.State != "held" || after.Decision != nil || after.Revision != p.Revision {
		t.Errorf("something changed: %+v", after)
	}
	// the kinds or the fingerprint of another look are as stale
	errCode(t, e.nucDecideSeen(c, "wordpress", path, "allow", p.Revision, p.Fingerprint, nil), 409, "conflict")
	errCode(t, e.nucDecideSeen(c, "wordpress", path, "allow", p.Revision, "other", p.Kinds), 409, "conflict")
}

// seenOf is the body of a list action from a list's answer.
func seenOf(a nucListAnswer) map[string]any {
	return map[string]any{"revision": a.Revision, "imports": a.Imports, "count": a.Total, "reads": a.Reads}
}

func (e *env) nucDecideAll(c *http.Cookie, filter map[string]any, action string, seen map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"filter": filter, "action": action, "seen": seen})
	return e.do("POST", "/api/nuclei/templates/decide-all", string(body), "", c)
}

func TestDecideAll(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	if w := e.nucDecide(c, "wordpress", "cves/2024/CVE-2024-0001.yaml", "disallow"); w.Code != 200 {
		t.Fatal(w.Body)
	}
	filter := map[string]any{"source": "wordpress"}
	list := e.nucList(c, "?source=wordpress")

	// the wrong count, the wrong reads or the wrong revision: refused whole
	for name, seen := range map[string]map[string]any{
		"count":    {"revision": list.Revision, "imports": list.Imports, "count": list.Total + 1, "reads": list.Reads},
		"reads":    {"revision": list.Revision, "imports": list.Imports, "count": list.Total, "reads": map[string]string{"2": strings.Repeat("0", 40)}},
		"revision": {"revision": list.Revision - 1, "imports": list.Imports, "count": list.Total, "reads": list.Reads},
		"imports":  {"revision": list.Revision, "imports": list.Imports + 1, "count": list.Total, "reads": list.Reads},
	} {
		w := e.nucDecideAll(c, filter, "allow", seen)
		errCode(t, w, 409, "conflict")
		if !strings.Contains(w.Body.String(), "The list changed since you opened it. Look again.") {
			t.Errorf("%s: %s", name, w.Body)
		}
	}
	if got := e.nucList(c, "?state=held").ids(); got != "ab,needs-helper" {
		t.Errorf("a refused action changed something: held %q", got)
	}

	// an allow of the whole source leaves out the disallowed one and the workflow
	w := e.nucDecideAll(c, filter, "allow", seenOf(list))
	var done struct {
		Done    int64 `json:"done"`
		LeftOut int64 `json:"left_out"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Done != 4 || done.LeftOut != 2 {
		t.Fatalf("allow: %d %s", w.Code, w.Body)
	}
	if got := e.nucList(c, "?state=disallowed").ids(); got != "CVE-2024-0001" {
		t.Errorf("the disallowed one was undone: %q", got)
	}
	// an allow is of the kinds the person saw: the missing helper no longer holds it
	if got := e.nucList(c, "?state=held").ids(); got != "" {
		t.Errorf("held after the allow: %q", got)
	}
	if p := e.nucPage(c, "wordpress", "tech/a b.yaml"); p.State != "published" || p.Decision == nil || p.Decision.By != "owner" {
		t.Errorf("the allow: %+v", p)
	}

	// a disallow of a filtered list, with the filter's sort and dir ignored
	list = e.nucList(c, "?severity=low")
	w = e.nucDecideAll(c, map[string]any{"severity": "low", "sort": "id", "dir": "desc"}, "disallow", seenOf(list))
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Done != 1 || done.LeftOut != 0 {
		t.Fatalf("disallow: %d %s", w.Code, w.Body)
	}

	errCode(t, e.nucDecideAll(c, map[string]any{"state": "maybe"}, "allow", seenOf(list)), 400, "bad_request")
	errCode(t, e.nucDecideAll(c, filter, "approve", seenOf(list)), 400, "bad_request")
	errCode(t, e.do("POST", "/api/nuclei/templates/decide-all", `{"filter":{},"action":"allow","seen":{"reads":{"x":"y"}}}`, "", c), 400, "bad_request")
}

type nucSourceAnswer struct {
	ID             int32    `json:"id"`
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Repository     string   `json:"repository"`
	Branch         string   `json:"branch"`
	Folder         string   `json:"folder"`
	AutoImport     bool     `json:"auto_import"`
	Publishing     bool     `json:"publishing"`
	DefaultPublish bool     `json:"default_publish"`
	RunsMode       string   `json:"runs_mode"`
	Runs           []string `json:"runs"`
	HoldTags       []string `json:"hold_tags"`
	HoldFolders    []string `json:"hold_folders"`
	HelperFolders  []string `json:"helper_folders"`
	LicenceNote    string   `json:"licence_note"`
	Token          string   `json:"token"`
	ImportedCommit string   `json:"imported_commit"`
	HasData        bool     `json:"has_data"`
	Waiting        bool     `json:"waiting"`
	Read           *struct {
		Commit string `json:"commit"`
		Folder string `json:"folder"`
	} `json:"read"`
	Run *struct {
		Running bool   `json:"running"`
		Error   string `json:"error"`
		Result  string `json:"result"`
	} `json:"run"`
	Stopped *struct {
		Commit string          `json:"commit"`
		Report json.RawMessage `json:"report"`
	} `json:"stopped"`
	Counts map[string]int64 `json:"counts"`
}

type nucSourcesAnswer struct {
	Sources    []nucSourceAnswer `json:"sources"`
	MachineKey bool              `json:"machine_key"`
	Revision   int64             `json:"revision"`
}

func (e *env) nucSources(c *http.Cookie) (nucSourcesAnswer, string) {
	e.t.Helper()
	w := e.do("GET", "/api/nuclei/sources", "", "", c)
	if w.Code != 200 {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a nucSourcesAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		e.t.Fatal(err)
	}
	return a, w.Body.String()
}

// nucSourceBody is the settings of a new source as a JSON object; edit changes it.
func nucSourceBody(edit map[string]any) string {
	m := map[string]any{"slug": "mine", "name": "Mine", "repository": "owner/repo", "branch": "main", "folder": "",
		"auto_import": false, "publishing": false, "default_publish": false, "runs_mode": "hold_listed", "runs": []string{"code", "headless"},
		"hold_tags": []string{"intrusive"}, "hold_folders": []string{"dast/"}, "helper_folders": []string{"helpers/"}, "licence_note": "MIT"}
	for k, v := range edit {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestSources(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	a, _ := e.nucSources(c)
	if len(a.Sources) != 2 || !a.MachineKey || a.Revision < 1 {
		t.Fatalf("%+v", a)
	}
	off, wp := a.Sources[0], a.Sources[1]
	if off.Slug != "official" || off.Repository != "projectdiscovery/nuclei-templates" || off.Token != "none" || off.HasData || off.Waiting || off.Read != nil ||
		off.Run != nil || off.Stopped != nil || off.RunsMode != "hold_listed" || len(off.Runs) == 0 || off.Counts["published"] != 0 {
		t.Errorf("official: %+v", off)
	}
	if wp.Slug != "wordpress" || !wp.HasData || wp.Read == nil || wp.Read.Commit != nucCommit || wp.Read.Folder != "nuclei-templates/" ||
		wp.Counts["published"] != 3 || wp.Counts["held"] != 2 || wp.Counts["workflow"] != 1 || !wp.Publishing {
		t.Errorf("wordpress: %+v", wp)
	}

	// a source added with a token: the token is sealed and never answered
	w := e.do("POST", "/api/nuclei/sources", nucSourceBody(map[string]any{"github_token": "ghp_secret_value"}), "", c)
	if w.Code != 201 || strings.Contains(w.Body.String(), "ghp_secret") {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	var added struct {
		OK bool  `json:"ok"`
		ID int32 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &added); err != nil || !added.OK || added.ID < 3 {
		t.Fatalf("added: %s", w.Body)
	}
	a, body := e.nucSources(c)
	if strings.Contains(body, "ghp_secret") || strings.Contains(body, "github_token") {
		t.Fatalf("the token is in an answer: %s", body)
	}
	mine := a.Sources[2]
	if mine.Slug != "mine" || mine.Token != "set" || mine.Name != "Mine" || mine.Branch != "main" || mine.LicenceNote != "MIT" || a.Revision < 2 {
		t.Errorf("mine: %+v", mine)
	}
	var sealed []byte
	if err := e.d.QueryRowContext(t.Context(), `SELECT github_token FROM nuclei_sources WHERE slug = 'mine'`).Scan(&sealed); err != nil ||
		len(sealed) == 0 || bytes.Contains(sealed, []byte("ghp_secret")) {
		t.Fatalf("the table holds %q (%v)", sealed, err)
	}

	// a save with an empty token keeps it; remove_token removes it; a new one replaces it
	save := func(edit map[string]any) *httptest.ResponseRecorder {
		a, _ := e.nucSources(c)
		edit["seen_revision"] = a.Revision
		return e.do("PUT", fmt.Sprintf("/api/nuclei/sources/%d", added.ID), nucSourceBody(edit), "", c)
	}
	token := func() string { a, _ := e.nucSources(c); return a.Sources[2].Token }
	if w := save(map[string]any{"github_token": "", "name": "Mine too", "runs": []string{"headless", "code", "code"}, "hold_tags": []string{" b", "a", "b "}}); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	a, _ = e.nucSources(c)
	if mine = a.Sources[2]; mine.Token != "set" || mine.Name != "Mine too" || strings.Join(mine.Runs, ",") != "code,headless" || strings.Join(mine.HoldTags, ",") != "a,b" || mine.Counts == nil {
		t.Errorf("after the save: %+v", mine)
	}
	var again []byte
	_ = e.d.QueryRowContext(t.Context(), `SELECT github_token FROM nuclei_sources WHERE slug = 'mine'`).Scan(&again)
	if !bytes.Equal(again, sealed) {
		t.Error("an empty token replaced the stored one")
	}
	if w := save(map[string]any{"remove_token": true}); w.Code != 200 || token() != "none" {
		t.Fatalf("remove: %d %s (%s)", w.Code, w.Body, token())
	}
	if w := save(map[string]any{"github_token": "ghp_other"}); w.Code != 200 || token() != "set" {
		t.Fatalf("replace: %d %s", w.Code, w.Body)
	}

	// a stale revision, an unknown source, a changed slug
	stale := nucSourceBody(map[string]any{"seen_revision": 0})
	errCode(t, e.do("PUT", fmt.Sprintf("/api/nuclei/sources/%d", added.ID), stale, "", c), 409, "conflict")
	a, _ = e.nucSources(c)
	errCode(t, e.do("PUT", "/api/nuclei/sources/999", nucSourceBody(map[string]any{"seen_revision": a.Revision}), "", c), 404, "not_found")
	errCode(t, e.do("PUT", "/api/nuclei/sources/x", nucSourceBody(map[string]any{"seen_revision": a.Revision}), "", c), 404, "not_found")
	w = e.do("PUT", fmt.Sprintf("/api/nuclei/sources/%d", added.ID), nucSourceBody(map[string]any{"seen_revision": a.Revision, "slug": "renamed"}), "", c)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "slug") {
		t.Errorf("the refusal does not say why: %s", w.Body)
	}

	// a token sealed with another key reads "unreadable"
	other, err := secret.ParseKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Seal("nuclei_sources.github_token", "ghp_foreign")
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE nuclei_sources SET github_token = $1 WHERE id = $2`, foreign, added.ID)
	if token() != "unreadable" {
		t.Errorf("a token of another key: %s", token())
	}
}

func TestATokenOfAnotherKeyFailsTheImportWithoutARequest(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "no", 500)
	}))
	t.Cleanup(srv.Close)
	e.withNucleiRemote(srv.URL)
	other, _ := secret.ParseKey(strings.Repeat("ab", 32))
	foreign, _ := other.Seal("nuclei_sources.github_token", "ghp_foreign")
	e.exec(`UPDATE nuclei_sources SET github_token = $1 WHERE id = 2`, foreign)
	if w := e.do("POST", "/api/nuclei/sources/2/import", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.srv.Wait()
	a, _ := e.nucSources(c)
	if run := a.Sources[1].Run; run == nil || run.Running || !strings.Contains(run.Error, "token") || requests.Load() != 0 {
		t.Errorf("run %+v, %d requests", run, requests.Load())
	}
}

// withNucleiRemote sets the jobs up with the remote of the API's own service, whose endpoints
// are base (a source with a token is refused at once: a token goes to GitHub only).
func (e *env) withNucleiRemote(base string) {
	e.t.Helper()
	e.srv.SetSchedules(schedule.New(schedule.Config{Store: e.st, Catalog: e.cat, Clock: e.clk.now, Logf: func(string, ...any) {},
		NucleiRemote: func(src store.NucleiSource) (github.Remote, error) {
			r, err := e.cat.ResolveNucleiRemote(src)
			if err != nil {
				return github.Remote{}, err
			}
			return r.WithEndpoints(base, base)
		}}))
}

func TestWithoutTheMachinesKeyATokenCannotBeSaved(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	keyless := api.New(e.st, catalog.New(e.st, e.clk.now), e.clk.now)
	e.h = keyless.Handler()
	a, _ := e.nucSources(c)
	if a.MachineKey {
		t.Error("machine_key without a key")
	}
	w := e.do("POST", "/api/nuclei/sources", nucSourceBody(map[string]any{"github_token": "ghp_x"}), "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), catalog.ErrNoSecretKey.Error()) {
		t.Errorf("text: %s", w.Body)
	}
	if w := e.do("POST", "/api/nuclei/sources", nucSourceBody(nil), "", c); w.Code != 201 {
		t.Errorf("a source without a token: %d %s", w.Code, w.Body)
	}
}

func TestASourceIsRefused(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	for name, edit := range map[string]map[string]any{
		"slug in use":         {"slug": "official"},
		"name in use":         {"name": "Official"},
		"bad slug":            {"slug": "Not A Slug"},
		"no slug":             {"slug": nil},
		"no name":             {"name": " "},
		"repository":          {"repository": "https://github.com/a/b"},
		"no repository":       {"repository": ""},
		"branch":              {"branch": "../main"},
		"folder with ..":      {"folder": "a/../b/"},
		"folder with /":       {"folder": "/abs/"},
		"folder no slash":     {"folder": "templates"},
		"folder with empty":   {"folder": "a//b/"},
		"helper with ..":      {"helper_folders": []string{"../x/"}},
		"helper with /":       {"helper_folders": []string{"/x/"}},
		"helper no slash":     {"helper_folders": []string{"helpers"}},
		"hold folder with ..": {"hold_folders": []string{"a/../b/"}},
		"runs":                {"runs": []string{"http", "bogus"}},
		"runs mode":           {"runs_mode": "hold_some"},
		"tag with a space":    {"hold_tags": []string{"a b"}},
		"tag with a control":  {"hold_tags": []string{"a\tb"}},
		"empty tag":           {"hold_tags": []string{"  "}},
		"both token actions":  {"github_token": "x", "remove_token": true},
		"token with space":    {"github_token": "a b"},
		"licence with NUL":    {"licence_note": "a\u0000b"},
	} {
		w := e.do("POST", "/api/nuclei/sources", nucSourceBody(edit), "", c)
		if w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
			continue
		}
		errCode(t, w, 400, "bad_request")
		if strings.Contains(w.Body.String(), "x\"") && name == "token with space" {
			t.Errorf("%s: the token is in the answer", name)
		}
	}
	errCode(t, e.do("POST", "/api/nuclei/sources", `{"slug":"x"`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", "/api/nuclei/sources", nucSourceBody(map[string]any{"surprise": 1}), "", c), 400, "bad_request")
	if a, _ := e.nucSources(c); len(a.Sources) != 2 {
		t.Errorf("a refused source was added: %d", len(a.Sources))
	}
	// the refusals of a save are the refusals of an add
	a, _ := e.nucSources(c)
	for _, edit := range []map[string]any{{"folder": "../x/"}, {"name": "Official"}, {"runs": []string{"bogus"}}} {
		edit["seen_revision"], edit["slug"] = a.Revision, "wordpress"
		errCode(t, e.do("PUT", "/api/nuclei/sources/2", nucSourceBody(edit), "", c), 400, "bad_request")
	}
}

func TestPreview(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	before, _ := e.nucSources(c)
	// the held template runs code: allowing code publishes it, so one more than now
	body := nucSourceBody(map[string]any{"slug": "wordpress", "runs_mode": "hold_unlisted", "runs": []string{"http", "code"}, "default_publish": true,
		"publishing": true})
	w := e.do("POST", "/api/nuclei/sources/2/preview", body, "", c)
	var got struct {
		Now  int64 `json:"published_now"`
		Then int64 `json:"published_then"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Now != 3 || got.Then != 4 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// and nothing was written
	after, _ := e.nucSources(c)
	if after.Revision != before.Revision || strings.Join(after.Sources[1].Runs, ",") != strings.Join(before.Sources[1].Runs, ",") || after.Sources[1].Name != before.Sources[1].Name ||
		after.Sources[1].Counts["published"] != 3 {
		t.Errorf("the preview changed something: %+v", after.Sources[1])
	}
	// rules are checked, the rest of the body is not needed
	errCode(t, e.do("POST", "/api/nuclei/sources/2/preview", `{"runs_mode":"hold_unlisted","runs":["bogus"]}`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", "/api/nuclei/sources/999/preview", body, "", c), 404, "not_found")
	if w := e.do("POST", "/api/nuclei/sources/2/preview", `{"runs_mode":"hold_unlisted","runs":["http"],"default_publish":true}`, "", c); w.Code != 200 {
		t.Errorf("a body of rules only: %d %s", w.Code, w.Body)
	}
}

// F5 of the final review: the preview takes the publishing switch of the body: switched off, the
// source's published templates all stop being published.
func TestPreviewTakesThePublishingSwitch(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	var got struct {
		Now  int64 `json:"published_now"`
		Then int64 `json:"published_then"`
	}
	rules := map[string]any{"slug": "wordpress", "runs_mode": "hold_listed", "runs": []string{"code", "headless"}, "default_publish": true}
	rules["publishing"] = false
	w := e.do("POST", "/api/nuclei/sources/2/preview", nucSourceBody(rules), "", c)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Now != 3 || got.Then != 0 {
		t.Fatalf("switched off: %d %s", w.Code, w.Body)
	}
}

func TestRemovingASource(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	if w := e.nucDecide(c, "wordpress", "tech/a b.yaml", "allow"); w.Code != 200 {
		t.Fatal(w.Body)
	}
	// while it is imported, it stays
	l, ok, err := e.st.TryLockNucleiSource(t.Context(), 2)
	if err != nil || !ok {
		t.Fatal(err)
	}
	errCode(t, e.do("DELETE", "/api/nuclei/sources/2", "", "", c), 409, "conflict")
	l.Release()
	if w := e.do("DELETE", "/api/nuclei/sources/2", "", "", c); w.Code != 200 || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var n int
	if err := e.d.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM sec_nuclei_templates) + (SELECT count(*) FROM nuclei_decisions)`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows left: %d (%v)", n, err)
	}
	if a := e.nucList(c, ""); len(a.Sources) != 1 || a.Total != 0 {
		t.Errorf("%+v", a.Sources)
	}
	errCode(t, e.do("DELETE", "/api/nuclei/sources/2", "", "", c), 404, "not_found")
}

func TestImportNow(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()

	// the jobs are off in this process: the same refusal as the security lists
	errCode(t, e.do("POST", "/api/nuclei/sources/2/import", "", "", c), 409, "conflict")

	reached, release := make(chan struct{}, 4), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached <- struct{}{}
		<-release
		http.Error(w, "gone", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	e.withNucleiRemote(srv.URL)

	if w := e.do("POST", "/api/nuclei/sources/2/import", `{"newest":true}`, "", c); w.Code != http.StatusAccepted || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	<-reached // the first one is running
	errCode(t, e.do("POST", "/api/nuclei/sources/2/import", "", "", c), 409, "conflict")
	a, _ := e.nucSources(c)
	if run := a.Sources[1].Run; run == nil || !run.Running {
		t.Errorf("the run: %+v", run)
	}
	close(release)
	e.srv.Wait()
	a, _ = e.nucSources(c)
	if run := a.Sources[1].Run; run == nil || run.Running || run.Error == "" {
		t.Errorf("after: %+v", run)
	}

	// a commit that is not the one waiting for a person; a source that is none; a bad body
	w := e.do("POST", "/api/nuclei/sources/2/import", `{"confirm_commit":"`+nucCommit+`"}`, "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "Look again") {
		t.Errorf("text: %s", w.Body)
	}
	errCode(t, e.do("POST", "/api/nuclei/sources/999/import", "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/nuclei/sources/2/import", `{"nope":1}`, "", c), 400, "bad_request")
}

func TestAStoppedImportIsShown(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.exec(`UPDATE nuclei_sources SET stopped_commit = $1, stopped_report = '{"gone":3}' WHERE id = 2`, nucCommit)
	a, _ := e.nucSources(c)
	if s := a.Sources[1].Stopped; s == nil || s.Commit != nucCommit || string(s.Report) != `{"gone": 3}` && string(s.Report) != `{"gone":3}` {
		t.Errorf("stopped: %+v", s)
	}
	e.exec(`UPDATE nuclei_sources SET imported_commit = $1 WHERE id = 1`, nucCommit)
	if a, _ = e.nucSources(c); !a.Sources[0].Waiting || a.Sources[0].HasData {
		t.Errorf("waiting: %+v", a.Sources[0])
	}
}

func TestNucleiRoutesNeedAnAdmin(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	for name, role := range map[string]string{"c1": "client", "a1": "agent"} {
		if err := e.st.AddKey(t.Context(), name, role, httpx.TokenHash("key-of-"+name), e.clk.now()); err != nil {
			t.Fatal(err)
		}
	}
	routes := []struct{ method, path, body string }{
		{"GET", "/api/nuclei/templates", ""},
		{"GET", "/api/nuclei/templates/wordpress/cves/2024/CVE-2024-0001.yaml", ""},
		{"POST", "/api/nuclei/templates/decide", "{}"},
		{"POST", "/api/nuclei/templates/decide-all", "{}"},
		{"GET", "/api/nuclei/sources", ""},
		{"POST", "/api/nuclei/sources", nucSourceBody(map[string]any{"slug": "other", "name": "Other"})},
		{"PUT", "/api/nuclei/sources/2", nucSourceBody(map[string]any{"slug": "wordpress"})},
		{"POST", "/api/nuclei/sources/2/preview", "{}"},
		{"DELETE", "/api/nuclei/sources/2", ""},
		{"POST", "/api/nuclei/sources/2/import", "{}"},
	}
	for _, r := range routes {
		errCode(t, e.do(r.method, r.path, r.body, "", nil), 401, "unauthorized")
		for _, k := range []string{"c1", "a1"} {
			errCode(t, e.do(r.method, r.path, r.body, "", nil, "Authorization", "Bearer key-of-"+k), 401, "unauthorized")
		}
		if r.method != "GET" {
			errCode(t, e.do(r.method, r.path, r.body, "", c, "Origin", "https://evil.test"), 403, "forbidden")
		}
	}
	// nothing was written by any of them
	if a, _ := e.nucSources(c); len(a.Sources) != 2 || a.Sources[1].Counts["published"] != 3 {
		t.Errorf("%+v", a.Sources)
	}
}

// While an import is being written (it holds the templates' lock past the store's wait), every
// route that writes a decision, a source or "Publish anyway" answers 409 with the code busy, not
// conflict (the page shows the text and does not load again what it saw), and writes nothing.
func TestAnImportBeingWrittenIs409(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	takes := e.addWith(c, nucTargetBody("takes"), "catalogue", "nuclei")
	e.cat.Wait()
	ctx := t.Context()
	rev, err := e.st.NucleiRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.ExecContext(ctx, `UPDATE publish_targets SET nuclei_ahead = $1 WHERE id = $2`, rev+5, takes); err != nil {
		t.Fatal(err)
	}
	const path = "tech/a b.yaml"
	p := e.nucPage(c, "wordpress", path)
	list := e.nucList(c, "?source=wordpress")
	a, _ := e.nucSources(c)
	e.st.SetNucleiWait(50 * time.Millisecond)
	conn, err := e.d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(7050241)`); err != nil { // as an import being written holds it
		t.Fatal(err)
	}
	for _, rt := range []struct {
		name string
		do   func() *httptest.ResponseRecorder
	}{
		{"decide", func() *httptest.ResponseRecorder {
			return e.nucDecideSeen(c, "wordpress", path, "allow", p.Revision, p.Fingerprint, p.Kinds)
		}},
		{"decide-all", func() *httptest.ResponseRecorder {
			return e.nucDecideAll(c, map[string]any{"source": "wordpress"}, "allow", seenOf(list))
		}},
		{"add", func() *httptest.ResponseRecorder {
			return e.do("POST", "/api/nuclei/sources", nucSourceBody(nil), "", c)
		}},
		{"save", func() *httptest.ResponseRecorder {
			return e.do("PUT", "/api/nuclei/sources/2", nucSourceBody(map[string]any{"slug": nil, "name": "Renamed", "seen_revision": a.Revision}), "", c)
		}},
		{"remove", func() *httptest.ResponseRecorder { return e.do("DELETE", "/api/nuclei/sources/2", "", "", c) }},
		{"publish anyway", func() *httptest.ResponseRecorder {
			return e.do("POST", fmt.Sprintf("/api/publish-targets/%d/nuclei/publish-anyway", takes), "", "", c)
		}},
	} {
		w := rt.do()
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"busy"`) ||
			!strings.Contains(w.Body.String(), "An import is being written. Try again in a moment.") {
			t.Errorf("%s: %d %s", rt.name, w.Code, w.Body)
		}
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(7050241)`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM nuclei_decisions) * 100 + (SELECT count(*) FROM nuclei_sources) * 10
		+ (SELECT count(*) FROM nuclei_sources WHERE name = 'Renamed')`).Scan(&n); err != nil || n != 20 {
		t.Errorf("written: %d (%v)", n, err)
	}
	if now, _ := e.st.NucleiRevision(ctx); now != rev {
		t.Errorf("revision %d, want %d", now, rev)
	}
	// once the import is written, the same decision goes through
	if w := e.nucDecideSeen(c, "wordpress", path, "allow", p.Revision, p.Fingerprint, p.Kinds); w.Code != 200 {
		t.Errorf("after: %d %s", w.Code, w.Body)
	}
}
