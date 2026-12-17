package schedule_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const (
	archiveName = "2026-12-10_all_CVEs_at_midnight.zip.zip"
	epssCSV     = "#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\n" +
		"CVE-2024-6387,0.61234,0.98765\nCVE-2021-44228,0.97000,0.99990\n"
	latestPath = "/github/repos/" + cvelist.Repo + "/releases/latest"
)

// lastYear is the newest NVD yearly file the tests serve: two years, nvd.FirstYear and the next.
const lastYear = nvd.FirstYear + 1

func nvdPath(year int, ext string) string { return fmt.Sprintf("/nvd/nvdcve-2.0-%d.%s", year, ext) }

// feedServer serves the eight feeds from the readers' fixtures and counts the requests per path.
// status answers a path with that status instead; hook, when it returns true, has answered.
type feedServer struct {
	t   *testing.T
	srv *httptest.Server

	mu              sync.Mutex
	hits            map[string]int
	status          map[string]int
	hook            func(w http.ResponseWriter, r *http.Request) bool
	kev, eol        []byte
	epss            []byte            // gzipped
	exploits        map[string][]byte // the exploit lists' files, by path
	nvd             map[int][]byte
	nvdYearDate     map[int]string
	nvdModified     []byte
	nvdModifiedDate string
	archiveName     string
	archive         []byte
	deltaName       string
	delta           []byte
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "security", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// zipOf is a zip of the named files.
func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pocArchive is PoC-in-GitHub's archive (a gzipped tar) of two CVE files: three repositories
// for two CVEs.
func pocArchive(t *testing.T) []byte {
	t.Helper()
	return pocArchiveOf(t, []pocFile{
		{"PoC-in-GitHub-master/2021/CVE-2021-44228.json", `[{"id":1,"full_name":"a/log4j-poc","html_url":"https://github.com/a/log4j-poc","created_at":"2021-12-09T15:27:38Z"},` +
			`{"id":2,"full_name":"b/other","html_url":"https://github.com/b/other","created_at":"2021-12-10T01:00:00Z"}]`},
		{"PoC-in-GitHub-master/2024/CVE-2024-6387.json", `[{"id":3,"full_name":"c/regresshion","html_url":"https://github.com/c/regresshion","created_at":"2024-07-01T10:00:00Z"}]`},
	})
}

// pocFile is one file of a PoC-in-GitHub archive.
type pocFile struct{ name, body string }

// pocArchiveOf is a PoC-in-GitHub archive (a gzipped tar) of files.
func pocArchiveOf(t *testing.T, files []pocFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// cveArchive is the CVE list's archive (a zip holding a zip) of the three record fixtures;
// edit changes a record's bytes.
func cveArchive(t *testing.T, edit func(id string, b []byte) []byte) []byte {
	t.Helper()
	inner := map[string][]byte{}
	for _, id := range []string{"CVE-2024-6387", "CVE-2024-0002", "CVE-2025-1000"} {
		b := fixture(t, "cve/"+id+".json")
		if edit != nil {
			b = edit(id, b)
		}
		year := strings.Split(id, "-")[1]
		inner["cves/"+year+"/xxxx/"+id+".json"] = b
	}
	return zipOf(t, map[string][]byte{"cves.zip": zipOf(t, inner)})
}

func newFeedServer(t *testing.T) *feedServer {
	t.Helper()
	f := &feedServer{t: t, hits: map[string]int{}, status: map[string]int{},
		kev: fixture(t, "kev.json"), eol: fixture(t, "eol.json"), epss: gzipped(t, []byte(epssCSV)),
		nvd:         map[int][]byte{nvd.FirstYear: fixture(t, "nvd-2024.json"), lastYear: []byte(`{"vulnerabilities":[]}`)},
		archiveName: archiveName, archive: cveArchive(t, nil),
		exploits: map[string][]byte{"/exploitdb": fixture(t, "exploitdb.csv"), "/metasploit": fixture(t, "metasploit.json"), "/pocgithub": pocArchive(t)}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *feedServer) serve(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	f.hits[p]++
	status, hook := f.status[p], f.hook
	kev, eol, epss, name, archive, deltaName, delta := f.kev, f.eol, f.epss, f.archiveName, f.archive, f.deltaName, f.delta
	years, yearDates := f.nvd, f.nvdYearDate
	nvdMod, nvdModDate := f.nvdModified, f.nvdModifiedDate
	exploits, isExploits := f.exploits[p]
	f.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	if status != 0 {
		http.Error(w, "test", status)
		return
	}
	switch {
	case p == "/kev":
		_, _ = w.Write(kev)
	case p == "/eol":
		_, _ = w.Write(eol)
	case p == "/epss":
		_, _ = w.Write(epss)
	case isExploits:
		_, _ = w.Write(exploits)
	case p == latestPath:
		assets := []map[string]any{
			{"name": "other.zip", "browser_download_url": f.srv.URL + "/other", "size": 1},
			{"name": name, "browser_download_url": f.srv.URL + "/archive/" + name, "size": len(archive)},
		}
		if deltaName != "" {
			assets = append(assets, map[string]any{"name": deltaName, "browser_download_url": f.srv.URL + "/archive/" + deltaName, "size": len(delta)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"assets": assets})
	case p == "/archive/"+name:
		_, _ = w.Write(archive)
	case deltaName != "" && p == "/archive/"+deltaName:
		_, _ = w.Write(delta)
	case strings.HasPrefix(p, "/nvd/nvdcve-2.0-"):
		feedText, ext, _ := strings.Cut(strings.TrimPrefix(p, "/nvd/nvdcve-2.0-"), ".")
		var body []byte
		var ok bool
		lastMod := "2026-12-10T03:00:01-05:00"
		if feedText == nvd.ModifiedFeed {
			body, ok = nvdMod, nvdMod != nil
			if nvdModDate != "" {
				lastMod = nvdModDate
			}
		} else if year, err := strconv.Atoi(feedText); err == nil {
			body, ok = years[year]
			if d := yearDates[year]; d != "" {
				lastMod = d
			}
		}
		switch {
		case !ok:
			http.NotFound(w, r)
		case ext == "meta":
			sum := sha256.Sum256(body)
			fmt.Fprintf(w, "lastModifiedDate:%s\nsize:%d\nsha256:%s\n", lastMod, len(body), strings.ToUpper(hex.EncodeToString(sum[:])))
		case ext == "json.gz":
			_, _ = w.Write(gzipped(f.t, body))
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *feedServer) hit(path string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.hits[path] }

func (f *feedServer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.hits {
		n += c
	}
	return n
}

func (f *feedServer) set(fn func()) { f.mu.Lock(); defer f.mu.Unlock(); fn() }

// sha256 is the sha256 (hex) of the exploit list's file served at path: the feed's version.
func (f *feedServer) sha256(path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256(f.exploits[path])
	return hex.EncodeToString(sum[:])
}

// sources points the jobs at the server, through the production client's stall guard.
func (f *feedServer) sources(stall time.Duration) *schedule.SecuritySources {
	u := f.srv.URL
	return &schedule.SecuritySources{Client: schedule.NewSecurityClient(f.srv.Client().Transport, stall),
		GitHubAPI: u + "/github", CVEListDownloads: u + "/archive/", NVDBase: u + "/nvd", KEVURL: u + "/kev", EPSSURL: u + "/epss", EOLURL: u + "/eol",
		ExploitDBURL: u + "/exploitdb", MetasploitURL: u + "/metasploit", PoCGitHubURL: u + "/pocgithub",
		NVDLastYear: func() int { return lastYear }}
}

type secRig struct {
	*rig
	f   *feedServer
	cfg schedule.Config
	s   *schedule.Schedules
}

func newSecRig(t *testing.T) *secRig {
	t.Helper()
	return secRigOn(t, newRig(t))
}

// secRigOn is a secRig on the rig r (newRigOn: a database the test prepared).
func secRigOn(t *testing.T, r *rig) *secRig {
	t.Helper()
	f := newFeedServer(t)
	cfg := r.config(r.st)
	cfg.TempDir = t.TempDir()
	cfg.Security = f.sources(10 * time.Second) // never reached here; the stall test has its own
	return &secRig{rig: r, f: f, cfg: cfg, s: schedule.New(cfg)}
}

func (sr *secRig) runs() map[security.Feed]schedule.SecurityRun {
	sr.t.Helper()
	list, err := sr.s.SecurityRuns(sr.t.Context())
	if err != nil {
		sr.t.Fatal(err)
	}
	out := map[security.Feed]schedule.SecurityRun{}
	for _, r := range list {
		out[r.Feed] = r
	}
	return out
}

// importNow is "Import now" of one feed, run to its end.
func (sr *secRig) importNow(feed security.Feed) schedule.SecurityRun {
	sr.t.Helper()
	run, err := sr.s.StartSecurity(sr.t.Context(), feed, "goran")
	if err != nil {
		sr.t.Fatal(err)
	}
	run()
	return sr.runs()[feed]
}

func (sr *secRig) lockFree(name string) bool {
	sr.t.Helper()
	held, err := sr.st.ScheduleLockHeld(sr.t.Context(), name)
	if err != nil {
		sr.t.Fatal(err)
	}
	return !held
}

func TestEveryFeedImportsOnTheFirstTick(t *testing.T) {
	sr := newSecRig(t)
	sr.s.Security(t.Context())
	for table, want := range map[string]int{"sec_kev": 2, "sec_epss": 2, "sec_eol_products": 2, "sec_nvd": 3, "sec_cves": 3,
		"sec_exploits WHERE source = 'exploitdb'": 3, "sec_exploits WHERE source = 'metasploit'": 4, "sec_exploits WHERE source = 'pocgithub'": 3} {
		if n := sr.count(`SELECT count(*) FROM ` + table); n != want {
			t.Errorf("%s has %d rows, want %d", table, n, want)
		}
	}
	list, err := sr.s.SecurityRuns(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	results := map[security.Feed]string{
		security.CVEList: "3 records, 3 changed, 0 not read (" + archiveName + ")" + wait("0"),
		security.NVD:     "2 of 2 years read, 3 CVEs changed" + wait("0"),
		security.KEV:     "2 entries (2026.12.10)" + wait("0"),
		security.EPSS:    "2 scores (2026-12-10T12:00:21Z)" + wait("0"),
		security.EOL:     "2 products, 3 releases, 1 CPE identifier not read" + wait("0"),
		security.ExploitDB: "3 rows for 3 CVEs, 2 entries without a CVE, 1 not read (" +
			sr.f.sha256("/exploitdb")[:12] + ")" + wait("0"),
		security.Metasploit: "4 rows for 4 CVEs, 1 entry without a CVE (" + sr.f.sha256("/metasploit")[:12] + ")" + wait("0"),
		security.PoCGitHub:  "3 rows for 2 CVEs, 0 entries without a CVE (" + sr.f.sha256("/pocgithub")[:12] + ")" + wait("0"),
	}
	if len(list) != len(security.Feeds) {
		t.Fatalf("%d runs", len(list))
	}
	for i, r := range list {
		if r.Feed != security.Feeds[i] {
			t.Errorf("run %d is %s, want %s", i, r.Feed, security.Feeds[i])
		}
		if !r.Run.Ran || r.Run.Finished.IsZero() || r.Run.Running || r.Run.Error != "" || r.Version == "" || r.ImportedAt.IsZero() {
			t.Errorf("%s: %+v", r.Feed, r)
		}
		if r.Run.Result != results[r.Feed] {
			t.Errorf("%s: result %q, want %q", r.Feed, r.Run.Result, results[r.Feed])
		}
	}
	runs := sr.runs()
	if runs[security.CVEList].Version != archiveName || runs[security.KEV].Version != "2026.12.10" {
		t.Errorf("versions %q %q", runs[security.CVEList].Version, runs[security.KEV].Version)
	}
	var nvdCounts struct {
		YearsRead    int `json:"years_read"`
		ItemsChanged int `json:"items_changed"`
		WithCPE      int `json:"with_cpe"`
	}
	if err := json.Unmarshal(runs[security.NVD].Counts, &nvdCounts); err != nil || nvdCounts.YearsRead != 2 || nvdCounts.ItemsChanged != 3 || nvdCounts.WithCPE != 1 {
		t.Errorf("nvd counts %s %v", runs[security.NVD].Counts, err)
	}
	var cveCounts struct {
		Records   int `json:"records"`
		Changed   int `json:"changed"`
		Published int `json:"published"`
	}
	if err := json.Unmarshal(runs[security.CVEList].Counts, &cveCounts); err != nil || cveCounts.Records != 3 || cveCounts.Changed != 3 || cveCounts.Published != 2 {
		t.Errorf("cvelist counts %s %v", runs[security.CVEList].Counts, err)
	}
	for _, f := range security.Feeds {
		if !sr.lockFree("security-" + string(f)) {
			t.Errorf("the lock of %s is held after the tick", f)
		}
	}
}

func TestAFeedIsNotAskedAgainBeforeItsIntervalHasPassed(t *testing.T) {
	sr := newSecRig(t)
	sr.s.Security(t.Context())
	before := sr.f.total()
	sr.clk.add(5 * time.Minute)
	sr.s.Security(t.Context())
	if n := sr.f.total(); n != before {
		t.Fatalf("%d requests 5 minutes later", n-before)
	}
	// After 1 hour, only cvelist and nvd are polled again; the six daily lists wait 24 hours.
	sr.clk.add(55 * time.Minute)
	sr.s.Security(t.Context())
	for _, p := range []string{latestPath, nvdPath(nvd.FirstYear, "meta")} {
		if sr.f.hit(p) != 2 {
			t.Errorf("%s asked %d times after 1h, want 2", p, sr.f.hit(p))
		}
	}
	for _, p := range []string{"/kev", "/epss", "/eol", "/exploitdb", "/metasploit", "/pocgithub"} {
		if sr.f.hit(p) != 1 {
			t.Errorf("%s asked %d times after 1h, want 1", p, sr.f.hit(p))
		}
	}
	// After 24 hours, the six daily lists are polled again too (and cvelist/nvd a third time).
	sr.clk.add(23 * time.Hour)
	sr.s.Security(t.Context())
	for _, p := range []string{latestPath, nvdPath(nvd.FirstYear, "meta")} {
		if sr.f.hit(p) != 3 {
			t.Errorf("%s asked %d times after 24h, want 3", p, sr.f.hit(p))
		}
	}
	for _, p := range []string{"/kev", "/epss", "/eol", "/exploitdb", "/metasploit", "/pocgithub"} {
		if sr.f.hit(p) != 2 {
			t.Errorf("%s asked %d times after 24h, want 2", p, sr.f.hit(p))
		}
	}
	runs := sr.runs()
	if len(runs) != len(security.Feeds) {
		t.Fatalf("%d runs", len(runs))
	}
	for f, r := range runs {
		if !strings.HasPrefix(r.Run.Result, "no change") || r.Run.Error != "" {
			t.Errorf("%s on the second day: %+v", f, r.Run)
		}
	}
}

func TestAnUnchangedNVDYearIsNotDownloaded(t *testing.T) {
	sr := newSecRig(t)
	sr.s.Security(t.Context())
	sr.clk.add(24 * time.Hour)
	sr.s.Security(t.Context())
	for _, y := range []int{nvd.FirstYear, lastYear} {
		if sr.f.hit(nvdPath(y, "meta")) != 2 || sr.f.hit(nvdPath(y, "json.gz")) != 1 {
			t.Errorf("%d: .meta asked %d times, .json.gz %d", y, sr.f.hit(nvdPath(y, "meta")), sr.f.hit(nvdPath(y, "json.gz")))
		}
	}
	if r := sr.runs()[security.NVD].Run; r.Result != "no change"+wait("0") || r.Error != "" {
		t.Errorf("second day %+v", r)
	}
}

func TestAFailedFeedDoesNotStopTheOthers(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() { sr.f.status["/kev"] = http.StatusServiceUnavailable })
	sr.s.Security(t.Context())
	runs := sr.runs()
	if r := runs[security.KEV]; !strings.Contains(r.Run.Error, "503") || r.Run.Finished.IsZero() {
		t.Errorf("kev %+v", r.Run)
	}
	for _, f := range []security.Feed{security.CVEList, security.NVD, security.EPSS, security.EOL} {
		if r := runs[f]; r.Run.Error != "" || r.Version == "" {
			t.Errorf("%s did not import: %+v", f, r)
		}
	}
	sr.f.set(func() { delete(sr.f.status, "/kev") })
	sr.clk.add(5 * time.Minute)
	sr.s.Security(t.Context())
	if n := sr.f.hit("/kev"); n != 1 {
		t.Fatalf("kev asked %d times 5 minutes after it failed", n)
	}
	sr.clk.add(55 * time.Minute)
	sr.s.Security(t.Context())
	if n := sr.f.hit("/kev"); n != 2 {
		t.Fatalf("kev asked %d times an hour after it failed", n)
	}
	if r := sr.runs()[security.KEV]; r.Run.Error != "" || r.Version != "2026.12.10" || sr.count(`SELECT count(*) FROM sec_kev`) != 2 {
		t.Errorf("kev after the retry %+v", r)
	}
}

// A run that has not ended carries no error: the one recorded is the run's before.
func TestARunCutOffAfterAFailedRunShowsNoError(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() { sr.f.status["/kev"] = http.StatusServiceUnavailable })
	if r := sr.importNow(security.KEV); !strings.Contains(r.Run.Error, "503") {
		t.Fatalf("the failed run %+v", r.Run)
	}
	// the next run starts and is cut off by a stop: its end is never recorded
	sr.clk.add(time.Hour)
	if err := sr.st.ScheduleStarted(t.Context(), "security-kev", sr.clk.now()); err != nil {
		t.Fatal(err)
	}
	if r := sr.runs()[security.KEV].Run; r.Error != "" || !r.Finished.IsZero() || r.Running {
		t.Errorf("the cut-off run %+v", r)
	}
}

func TestAMissingSecFeedImportsImmediatelyAfterRestore(t *testing.T) {
	sr := newSecRig(t)
	now := sr.clk.now()
	// a pg_restore by hand: the run's record came back, the list did not
	if err := sr.st.SetScheduleRun(t.Context(), store.ScheduleRun{Name: "security-kev", LastStarted: now.Add(-10 * time.Minute),
		LastFinished: now.Add(-9 * time.Minute), LastResult: "2 entries (2026.12.10)"}); err != nil {
		t.Fatal(err)
	}
	sr.s.Security(t.Context())
	if n := sr.f.hit("/kev"); n != 1 || sr.count(`SELECT count(*) FROM sec_kev`) != 2 {
		t.Fatalf("kev asked %d times; rows %d", n, sr.count(`SELECT count(*) FROM sec_kev`))
	}
}

func TestNVDCurrentYear404IsSkipped(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() { delete(sr.f.nvd, lastYear) }) // January 1: the new year's file is not there yet
	if r := sr.importNow(security.NVD); r.Run.Error != "" || r.Run.Result != "1 of 1 year read, 3 CVEs changed"+wait("0") {
		t.Fatalf("%+v", r.Run)
	}
	// an older year missing is a failure
	sr.f.set(func() { sr.f.nvd[lastYear] = []byte(`{"vulnerabilities":[]}`); delete(sr.f.nvd, nvd.FirstYear) })
	if r := sr.importNow(security.NVD); !strings.Contains(r.Run.Error, "not found") {
		t.Fatalf("an older year missing: %+v", r.Run)
	}
}

// One NVD item the database would refuse (U+0000 in a text) is left out and said so; its year is
// done and every later year is still read, so the item never stops the list.
func TestAnNVDItemWithUPlus0000IsSkippedAndTheYearsGoOn(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() {
		sr.f.nvd[nvd.FirstYear] = []byte(`{"vulnerabilities":[` +
			`{"cve":{"id":"CVE-2002-0001","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed"}},` +
			`{"cve":{"id":"CVE-2002-0002","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N\u0000","baseScore":9.3}}]}}}]}`)
		sr.f.nvd[lastYear] = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2003-0001","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`)
	})
	r := sr.importNow(security.NVD)
	if r.Run.Error != "" || r.Run.Result != "2 of 2 years read, 2 CVEs changed, 1 not read"+wait("0") {
		t.Fatalf("%+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id IN ('CVE-2002-0001', 'CVE-2003-0001')`); n != 2 {
		t.Errorf("%d of the two good items stored", n)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2002-0002'`); n != 0 {
		t.Error("the refused item was stored")
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd_files`); n != 2 {
		t.Errorf("%d years recorded as read, want 2: the item must not hold its year back", n)
	}
	if n := sr.count(`SELECT (counts->>'items_skipped')::int FROM sec_feeds WHERE name = 'nvd'`); n != 1 {
		t.Errorf("counts.items_skipped = %d, want 1", n)
	}
	// the next run finds nothing to do: the year is not downloaded again for that item
	if r := sr.importNow(security.NVD); r.Run.Error != "" || !strings.HasPrefix(r.Run.Result, "no change") {
		t.Fatalf("second run: %+v", r.Run)
	}
}

// A run that reads no year but finds a new version (here the newest year's file is gone, as on
// January 1) keeps the figures of the last run that read something; only the version, with_cpe
// and the import time change.
func TestAnNVDRunThatReadsNoYearKeepsTheLastFigures(t *testing.T) {
	sr := newSecRig(t)
	first := sr.importNow(security.NVD)
	if first.Run.Error != "" {
		t.Fatalf("%+v", first.Run)
	}
	sr.f.set(func() { delete(sr.f.nvd, lastYear) })
	sr.clk.add(24 * time.Hour)
	r := sr.importNow(security.NVD)
	if r.Run.Error != "" || r.Version == first.Version || !r.ImportedAt.After(first.ImportedAt) {
		t.Fatalf("%+v", r)
	}
	if counted(t, first, "years_read") != 2 || counted(t, first, "items_changed") != 3 || counted(t, first, "cpe_refused") != 1 {
		t.Fatalf("the first run's counts %s", first.Counts)
	}
	for _, key := range []string{"years_read", "items_changed", "cpe_refused", "items_skipped", "with_cpe"} {
		if got, want := counted(t, r, key), counted(t, first, key); got != want {
			t.Errorf("counts.%s = %d, want %d (%s)", key, got, want, r.Counts)
		}
	}
}

// A year's file that is not the one its .meta describes (a stale .json.gz beside a new .meta)
// fails the run naming it; its hash is not saved, so the next run reads it again.
func TestAnNVDYearNotMatchingItsMetaIsReadAgain(t *testing.T) {
	sr := newSecRig(t)
	old := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2003-0001","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`)
	sr.f.set(func() {
		sr.f.nvd[lastYear] = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2003-0001","lastModified":"2026-01-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`)
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != nvdPath(lastYear, "json.gz") {
				return false
			}
			_, _ = w.Write(gzipped(t, old)) // the file before the .meta's
			return true
		}
	})
	r := sr.importNow(security.NVD)
	if !strings.Contains(r.Run.Error, fmt.Sprintf("nvd %d: the file's sha256 is not the one its .meta gives", lastYear)) {
		t.Fatalf("%+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd_files WHERE year = $1`, lastYear); n != 0 {
		t.Errorf("the year's hash was saved")
	}
	sr.f.set(func() { sr.f.hook = nil })
	sr.clk.add(time.Hour)
	// the NVD's import is not whole (amendment 12): the next run reads every year again
	if r := sr.importNow(security.NVD); r.Run.Error != "" || r.Run.Result != "2 of 2 years read, 1 CVE changed"+wait("0") {
		t.Fatalf("the next run %+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2003-0001' AND modified_at = '2026-01-01T00:00:00Z'`); n != 1 {
		t.Errorf("the year's new item is not stored")
	}
}

// A KEV entry or an end-of-life product with U+0000 in a text is left out and counted, as an NVD
// item is: the rest of the list is imported.
func TestKEVAndEOLLeaveOutAnEntryWithUPlus0000(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() {
		sr.f.kev = []byte(`{"catalogVersion":"2026.12.10","vulnerabilities":[{"cveID":"CVE-2024-6387","dateAdded":"2024-07-02"},` +
			`{"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","notes":"a\u0000b"}]}`)
		sr.f.eol = []byte(`{"result":[{"name":"nginx","label":"nginx","releases":[{"name":"1.31"}]},` +
			`{"name":"almalinux","label":"AlmaLinux\u0000OS"}]}`)
	})
	k := sr.importNow(security.KEV)
	if k.Run.Error != "" || k.Run.Result != "1 entry, 1 not read (2026.12.10)"+wait("0") || counted(t, k, "items_skipped") != 1 ||
		sr.count(`SELECT count(*) FROM sec_kev`) != 1 {
		t.Errorf("kev %+v %s", k.Run, k.Counts)
	}
	e := sr.importNow(security.EOL)
	if e.Run.Error != "" || e.Run.Result != "1 product, 1 release, 0 CPE identifiers not read, 1 product not read"+wait("0") ||
		counted(t, e, "items_skipped") != 1 || sr.count(`SELECT count(*) FROM sec_eol_products`) != 1 {
		t.Errorf("eol %+v %s", e.Run, e.Counts)
	}
}

func TestACancelledRunKeepsWhatItCommitted(t *testing.T) {
	sr := newSecRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	second := nvdPath(lastYear, "json.gz")
	sr.f.set(func() {
		sr.f.nvd[lastYear] = []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2003-0001","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`)
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != second || sr.f.hit(second) > 1 {
				return false
			}
			cancel()
			<-r.Context().Done() // the client has given up
			return true
		}
	})
	sr.s.Security(ctx)
	if n := sr.count(`SELECT count(*) FROM sec_nvd`); n != 3 {
		t.Errorf("sec_nvd has %d rows; the first year's 3 were committed", n)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd_files WHERE year = $1`, nvd.FirstYear); n != 1 {
		t.Errorf("the first year's file row: %d", n)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd_files WHERE year = $1`, lastYear); n != 0 {
		t.Errorf("the second year's file row: %d", n)
	}
	if r := sr.runs()[security.NVD]; r.Run.Error == "" || r.Run.Finished.IsZero() {
		t.Errorf("the cancelled run %+v", r.Run)
	}
	if !sr.lockFree("security-nvd") {
		t.Error("the lock is held after the cancelled run")
	}
	sr.clk.add(time.Hour)
	sr.s.Security(t.Context())
	// the NVD's import is not whole (amendment 12): the next run reads the finished year again too
	if a, b := sr.f.hit(nvdPath(nvd.FirstYear, "json.gz")), sr.f.hit(second); a != 2 || b != 2 {
		t.Errorf("downloads: first year %d, second year %d; want 2 and 2", a, b)
	}
	if r := sr.runs()[security.NVD]; r.Run.Error != "" || r.Run.Result != "2 of 2 years read, 1 CVE changed"+wait("0") || sr.count(`SELECT count(*) FROM sec_nvd`) != 4 {
		t.Errorf("the next run %+v", r.Run)
	}
}

// A stop during the CVE list's walk keeps the records written, fails the run, frees the lock and
// keeps the archive (with no inner zip beside it): the next run downloads nothing.
func TestACancelledCVEListRunKeepsWhatItCommittedAndTheArchive(t *testing.T) {
	t.Cleanup(schedule.SetSecBatch(1, 10000)) // every record is a write of its own
	sr := newSecRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// the second write waits on a lock the test holds; the stop comes while it waits
	const hold = 7059901
	conn, err := sr.d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), `SELECT pg_advisory_lock($1)`, hold); err != nil {
		t.Fatal(err)
	}
	if _, err := sr.d.ExecContext(t.Context(), fmt.Sprintf(`CREATE FUNCTION test_hold_cve() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF EXISTS (SELECT 1 FROM sec_cves) THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$;
		CREATE TRIGGER test_hold_cve BEFORE INSERT ON sec_cves FOR EACH ROW EXECUTE FUNCTION test_hold_cve()`, hold)); err != nil {
		t.Fatal(err)
	}
	run, err := sr.s.StartSecurity(ctx, security.CVEList, "goran")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	for waiting := false; !waiting; {
		select {
		case <-done:
			t.Fatal("the run ended before its second write")
		default:
		}
		if err := sr.d.QueryRowContext(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND objid::bigint = $1)`, hold).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	<-done
	if _, err := conn.ExecContext(t.Context(), `SELECT pg_advisory_unlock($1)`, hold); err != nil {
		t.Fatal(err)
	}
	if _, err := sr.d.ExecContext(t.Context(), `DROP TRIGGER test_hold_cve ON sec_cves`); err != nil {
		t.Fatal(err)
	}

	if n := sr.count(`SELECT count(*) FROM sec_cves`); n != 1 {
		t.Errorf("sec_cves has %d rows; the first write's 1 was committed", n)
	}
	if r := sr.runs()[security.CVEList]; r.Run.Error == "" || r.Run.Finished.IsZero() || r.Version != "" {
		t.Errorf("the cancelled run %+v", r)
	}
	if !sr.lockFree("security-cvelist") {
		t.Error("the lock is held after the cancelled run")
	}
	entries, err := os.ReadDir(filepath.Join(sr.cfg.TempDir, "cvelist"))
	if err != nil || len(entries) != 1 || entries[0].Name() != archiveName {
		t.Fatalf("after the stop the archive's folder holds %v (%v); want the archive alone", entries, err)
	}

	sr.clk.add(time.Hour)
	sr.s.Security(t.Context())
	if n := sr.f.hit("/archive/" + archiveName); n != 1 {
		t.Errorf("the kept archive was downloaded again: %d requests", n)
	}
	if r := sr.runs()[security.CVEList]; r.Run.Error != "" || r.Run.Result != "3 records, 2 changed, 0 not read ("+archiveName+")"+wait("0") ||
		sr.count(`SELECT count(*) FROM sec_cves`) != 3 {
		t.Errorf("the next run %+v", r.Run)
	}
}

// wait is the text a run's result ends with: its longest wait for data.
func wait(ms string) string { return "; longest wait for data " + ms + " ms" }

// counted reads one number of a feed's counts.
func counted(t *testing.T, r schedule.SecurityRun, key string) int64 {
	t.Helper()
	var counts map[string]int64
	if err := json.Unmarshal(r.Counts, &counts); err != nil {
		t.Fatalf("counts %s: %v", r.Counts, err)
	}
	return counts[key]
}

// Each run measures its longest wait for data: in its result and in the feed's counts. The
// server's delay is the clock moving while the request waits for its answer.
func TestEachRunRecordsItsLongestWaitForData(t *testing.T) {
	sr := newSecRig(t)
	delay := 300 * time.Millisecond
	sr.f.set(func() {
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/kev" {
				sr.clk.add(delay)
			}
			return false
		}
	})
	r := sr.importNow(security.KEV)
	if r.Run.Error != "" || r.Run.Result != "2 entries (2026.12.10)"+wait("300") || counted(t, r, "longest_wait_ms") != 300 || counted(t, r, "entries") != 2 {
		t.Fatalf("first run %+v %s", r.Run, r.Counts)
	}
	sr.clk.add(24 * time.Hour)
	delay = 1250 * time.Millisecond
	r = sr.importNow(security.KEV)
	if r.Run.Error != "" || r.Run.Result != "no change (2026.12.10)"+wait("1,250") || counted(t, r, "longest_wait_ms") != 1250 {
		t.Fatalf("second run %+v %s", r.Run, r.Counts)
	}

	// a run that failed before any request has no wait to tell
	cfg := sr.cfg
	src := *cfg.Security
	src.KEVURL = "http://[::1"
	cfg.Security = &src
	run, err := schedule.New(cfg).StartSecurity(t.Context(), security.KEV, "goran")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if r := sr.runs()[security.KEV]; r.Run.Error == "" || r.Run.Result != "" || counted(t, r, "longest_wait_ms") != 1250 {
		t.Fatalf("a run with no request %+v %s", r.Run, r.Counts)
	}
}

// The wait figure is saved after the import has committed: a failure to save it is logged and
// leaves the import a success (it would otherwise run again an hour later).
func TestAFailedSaveOfTheWaitLeavesTheImportASuccess(t *testing.T) {
	sr := newSecRig(t)
	if _, err := sr.d.ExecContext(t.Context(), `CREATE FUNCTION test_refuse_wait() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'wait refused by the test'; END $$;
		CREATE TRIGGER test_refuse_wait BEFORE UPDATE ON sec_feeds FOR EACH ROW
		WHEN (NEW.counts ? 'longest_wait_ms') EXECUTE FUNCTION test_refuse_wait()`); err != nil {
		t.Fatal(err)
	}
	r := sr.importNow(security.KEV)
	if r.Run.Error != "" || r.Run.Result != "2 entries (2026.12.10)"+wait("0") || r.Version != "2026.12.10" ||
		sr.count(`SELECT count(*) FROM sec_kev`) != 2 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(sr.log.String(), "wait refused by the test") {
		t.Errorf("the failed save is not logged: %s", sr.log.String())
	}
}

// Two lists run at the same time on the one client: each run's figure is its own. The KEV's
// answer is held until the EPSS run has ended; each Schedules has its own clock, which its
// list's server moves.
func TestARunsLongestWaitIsNotAnotherRunsAtTheSameTime(t *testing.T) {
	sr := newSecRig(t)
	other := &clock{t: sr.clk.now()}
	cfg := sr.cfg
	cfg.Clock = other.now // the same sources: the same client
	s2 := schedule.New(cfg)
	kevAsked, epssDone := make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(epssDone) }) })
	sr.f.set(func() {
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/kev":
				sr.clk.add(300 * time.Millisecond)
				close(kevAsked)
				<-epssDone
			case "/epss":
				other.add(900 * time.Millisecond)
			}
			return false
		}
	})
	runKEV, err := sr.s.StartSecurity(t.Context(), security.KEV, "goran")
	if err != nil {
		t.Fatal(err)
	}
	kevDone := make(chan struct{})
	go func() { runKEV(); close(kevDone) }()
	<-kevAsked
	runEPSS, err := s2.StartSecurity(t.Context(), security.EPSS, "goran")
	if err != nil {
		t.Fatal(err)
	}
	runEPSS()
	release.Do(func() { close(epssDone) })
	<-kevDone
	runs := sr.runs()
	if r := runs[security.KEV]; r.Run.Result != "2 entries (2026.12.10)"+wait("300") || counted(t, r, "longest_wait_ms") != 300 {
		t.Errorf("kev %+v %s", r.Run, r.Counts)
	}
	if r := runs[security.EPSS]; r.Run.Result != "2 scores (2026-12-10T12:00:21Z)"+wait("900") || counted(t, r, "longest_wait_ms") != 900 {
		t.Errorf("epss %+v %s", r.Run, r.Counts)
	}
}

func TestImportNowRunsOneFeed(t *testing.T) {
	sr := newSecRig(t)
	ctx := t.Context()
	run, err := sr.s.StartSecurity(ctx, security.KEV, "goran")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sr.s.StartSecurity(ctx, security.KEV, "goran"); !errors.Is(err, schedule.ErrSecurityBusy) {
		t.Errorf("a second start: %v", err)
	}
	runEPSS, err := sr.s.StartSecurity(ctx, security.EPSS, "goran")
	if err != nil {
		t.Errorf("another feed: %v", err)
	} else {
		runEPSS()
	}
	if r := sr.runs()[security.KEV]; !r.Run.Ran || !r.Run.Running || !r.Run.Finished.IsZero() {
		t.Errorf("kev before its work ran: %+v", r.Run)
	}
	run()
	if r := sr.runs()[security.KEV]; !r.Run.Ran || r.Run.Running || r.Run.Finished.IsZero() || r.Run.Error != "" ||
		r.Run.Result != "2 entries (2026.12.10)"+wait("0") || r.Version != "2026.12.10" {
		t.Errorf("kev after its work ran: %+v", r)
	}
	if sr.count(`SELECT count(*) FROM sec_kev`) != 2 {
		t.Error("kev not imported")
	}
	if !strings.Contains(sr.log.String(), "goran") {
		t.Errorf("who started it is not logged: %s", sr.log.String())
	}
	if sr.f.hit(latestPath) != 0 || sr.f.hit("/eol") != 0 {
		t.Error("Import now of one feed asked another")
	}

	off := sr.cfg
	off.Security = nil
	s := schedule.New(off)
	if _, err := s.StartSecurity(ctx, security.KEV, "goran"); !errors.Is(err, schedule.ErrSecurityOff) {
		t.Errorf("off: %v", err)
	}
	before := sr.f.total()
	sr.clk.add(48 * time.Hour)
	s.Security(ctx)
	if sr.f.total() != before {
		t.Error("Security asked a feed while off")
	}
}

// With the daily schedule off (PC_SECURITY_SCHEDULE=off) the tick starts no list and asks no
// feed; the lists are still set up, so "Import now" imports.
func TestWithTheDailyScheduleOffOnlyImportNowImports(t *testing.T) {
	sr := newSecRig(t)
	cfg := sr.cfg
	cfg.SecurityScheduleOff = true
	s := schedule.New(cfg)
	if !s.SecurityConfigured() || s.SecurityScheduled() {
		t.Fatalf("configured %v, scheduled %v", s.SecurityConfigured(), s.SecurityScheduled())
	}
	if !sr.s.SecurityScheduled() {
		t.Fatal("the schedule is off by default")
	}
	s.Security(t.Context())
	sr.clk.add(48 * time.Hour)
	s.Security(t.Context())
	if n := sr.f.total(); n != 0 {
		t.Fatalf("the tick asked the feeds %d times", n)
	}
	for f, r := range sr.runs() {
		if r.Run.Ran {
			t.Errorf("%s ran by itself: %+v", f, r.Run)
		}
	}
	run, err := s.StartSecurity(t.Context(), security.KEV, "goran")
	if err != nil {
		t.Fatal(err)
	}
	run()
	if r := sr.runs()[security.KEV]; r.Run.Error != "" || r.Version != "2026.12.10" || sr.count(`SELECT count(*) FROM sec_kev`) != 2 {
		t.Errorf("Import now: %+v", r)
	}
}

func TestTheArchiveIsRemovedAfterAnImportOrBadArchiveAndKeptAfterDownstreamFailure(t *testing.T) {
	sr := newSecRig(t)
	ctx := t.Context()
	files := func() []string {
		t.Helper()
		var out []string
		err := filepath.WalkDir(sr.cfg.TempDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && p != sr.cfg.TempDir {
				out = append(out, strings.TrimPrefix(p, sr.cfg.TempDir+string(filepath.Separator)))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := sr.importNow(security.CVEList); r.Run.Error != "" {
		t.Fatalf("good run %+v", r.Run)
	}
	if left := files(); len(left) != 0 {
		t.Errorf("after a good run the temporary directory holds %v", left)
	}

	// a corrupt archive (its inner file is not a zip) is removed: the next run downloads again
	const bad = "2026-12-11_all_CVEs_at_midnight.zip.zip"
	sr.f.set(func() {
		sr.f.archiveName, sr.f.archive = bad, zipOf(t, map[string][]byte{"cves.zip": []byte("not a zip")})
	})
	for i := 1; i <= 2; i++ {
		r := sr.importNow(security.CVEList)
		if !strings.Contains(r.Run.Error, "unreadable archive") {
			t.Fatalf("bad archive, run %d: %+v", i, r.Run)
		}
		if n := sr.f.hit("/archive/" + bad); n != i {
			t.Fatalf("bad archive downloaded %d times after run %d", n, i)
		}
		for _, p := range files() {
			if strings.HasSuffix(p, ".zip") {
				t.Errorf("the corrupt archive is kept: %v", files())
			}
		}
	}

	// a failure in the database keeps the archive, which the next run uses without a download
	const good = "2026-12-12_all_CVEs_at_midnight.zip.zip"
	sr.f.set(func() {
		sr.f.archiveName = good
		sr.f.archive = cveArchive(t, func(id string, b []byte) []byte {
			if id == "CVE-2025-1000" {
				return append(b, '\n') // changed bytes: the record is written again
			}
			return b
		})
	})
	if _, err := sr.d.ExecContext(ctx, `CREATE FUNCTION test_refuse_cve() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
		CREATE TRIGGER test_refuse_cve BEFORE INSERT ON sec_cves FOR EACH ROW EXECUTE FUNCTION test_refuse_cve()`); err != nil {
		t.Fatal(err)
	}
	if r := sr.importNow(security.CVEList); r.Run.Error == "" {
		t.Fatalf("the refused write did not fail the run: %+v", r.Run)
	}
	if _, err := os.Stat(filepath.Join(sr.cfg.TempDir, "cvelist", good)); err != nil {
		t.Fatalf("the archive is not kept after the database failed: %v (%v)", err, files())
	}
	if _, err := sr.d.ExecContext(ctx, `DROP TRIGGER test_refuse_cve ON sec_cves`); err != nil {
		t.Fatal(err)
	}
	if r := sr.importNow(security.CVEList); r.Run.Error != "" || r.Run.Result != "3 records, 1 changed, 0 not read ("+good+")"+wait("0") {
		t.Fatalf("after the trigger is dropped: %+v", r.Run)
	}
	if n := sr.f.hit("/archive/" + good); n != 1 {
		t.Errorf("the kept archive was downloaded again: %d requests", n)
	}
	if left := files(); len(left) != 0 {
		t.Errorf("after the import the temporary directory holds %v", left)
	}
}

func TestAStalledDownloadFailsWithoutHoldingTheLock(t *testing.T) {
	sr := newSecRig(t)
	const stall = 30 * time.Millisecond
	cfg := sr.cfg
	cfg.Security = sr.f.sources(stall)
	s := schedule.New(cfg)
	sr.f.set(func() {
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			switch r.URL.Path {
			case "/kev", latestPath, nvdPath(nvd.FirstYear, "meta"), "/metasploit": // no answer at all
			case "/epss", "/eol", "/exploitdb", "/pocgithub": // the headers, a first byte, and then nothing
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0x1f})
				w.(http.Flusher).Flush()
			default:
				return false
			}
			<-r.Context().Done()
			return true
		}
	})
	for _, f := range security.Feeds {
		run, err := s.StartSecurity(t.Context(), f, "goran")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { run(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second): // only when the guard does not fire
			t.Fatalf("%s: the stalled download holds the run", f)
		}
		// one guard, one text: for the answer's headers and for the body alike
		r := sr.runs()[f]
		if !strings.HasSuffix(r.Run.Error, "no bytes came for 30ms: the download stalled") || r.Run.Finished.IsZero() {
			t.Errorf("%s: %+v", f, r.Run)
		}
		if !sr.lockFree("security-" + string(f)) {
			t.Errorf("%s: the lock is held after the stall", f)
		}
	}
}

// The guard's timer alone times the wait for an answer's headers: the transport it sends through
// has no ResponseHeaderTimeout of its own, so a stall has one error text.
func TestTheGuardAloneTimesTheWaitForHeaders(t *testing.T) {
	for _, base := range []http.RoundTripper{nil, &http.Transport{}} {
		c := schedule.NewSecurityClient(base, time.Second)
		if tr, ok := schedule.GuardBase(c).(*http.Transport); ok && tr.ResponseHeaderTimeout != 0 {
			t.Errorf("the transport under the guard has its own wait for headers: %v", tr.ResponseHeaderTimeout)
		}
	}
}

// The guard changes no transport it is given: the default transport is shared with the publish
// and backup clients, and a transport handed in is the caller's.
func TestTheSecurityClientChangesNoTransportItIsGiven(t *testing.T) {
	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Skip("the default transport is not an *http.Transport here")
	}
	before := def.ResponseHeaderTimeout
	own := &http.Transport{}
	for _, base := range []http.RoundTripper{nil, own} {
		schedule.NewSecurityClient(base, time.Second)
	}
	if def.ResponseHeaderTimeout != before || own.ResponseHeaderTimeout != 0 {
		t.Errorf("a given transport was changed: %v %v", def.ResponseHeaderTimeout, own.ResponseHeaderTimeout)
	}
}

// A batch is written when it reaches secBatch records or secBatchRows child rows, mid-file too.
func TestSmallBatchesImportTheSame(t *testing.T) {
	for _, c := range []struct{ records, rows int }{{1, 10000}, {1000, 1}} {
		t.Run(fmt.Sprintf("%d records, %d rows", c.records, c.rows), func(t *testing.T) {
			t.Cleanup(schedule.SetSecBatch(c.records, c.rows))
			sr := newSecRig(t)
			nvdRun, cveRun := sr.importNow(security.NVD), sr.importNow(security.CVEList)
			if nvdRun.Run.Result != "2 of 2 years read, 3 CVEs changed"+wait("0") || cveRun.Run.Result != "3 records, 3 changed, 0 not read ("+archiveName+")"+wait("0") {
				t.Errorf("nvd %+v; cvelist %+v", nvdRun.Run, cveRun.Run)
			}
			if a, b, m := sr.count(`SELECT count(*) FROM sec_nvd`), sr.count(`SELECT count(*) FROM sec_cves`), sr.count(`SELECT count(*) FROM sec_cpe_matches`); a != 3 || b != 3 || m != 6 {
				t.Errorf("sec_nvd %d, sec_cves %d, sec_cpe_matches %d", a, b, m)
			}
			// the sixth row is a negated node's vulnerable name, of a CVE that had rows already
			if n := sr.count(`SELECT count(DISTINCT cve_id) FROM sec_cpe_matches`); n != 2 {
				t.Errorf("%d CVEs with match rows", n)
			}
			// and what a person sees did not move: the NVD's count of CVEs with a CPE name
			if n := counted(t, nvdRun, "with_cpe"); n != 1 {
				t.Errorf("counts.with_cpe = %d, want 1 (%s)", n, nvdRun.Counts)
			}
		})
	}
}

// exploitPaths are the exploit lists' paths on the feed server.
var exploitPaths = map[security.Feed]string{security.ExploitDB: "/exploitdb", security.Metasploit: "/metasploit", security.PoCGitHub: "/pocgithub"}

// Each exploit list's "Import now" stores its rows, the whole sha256 as its version, and says
// what it read with the hash's first 12 characters; the same file again changes nothing.
func TestTheExploitFeedsImport(t *testing.T) {
	results := map[security.Feed]string{
		security.ExploitDB:  "3 rows for 3 CVEs, 2 entries without a CVE, 1 not read",
		security.Metasploit: "4 rows for 4 CVEs, 1 entry without a CVE",
		security.PoCGitHub:  "3 rows for 2 CVEs, 0 entries without a CVE",
	}
	rows := map[security.Feed]int{security.ExploitDB: 3, security.Metasploit: 4, security.PoCGitHub: 3}
	for _, feed := range []security.Feed{security.ExploitDB, security.Metasploit, security.PoCGitHub} {
		t.Run(string(feed), func(t *testing.T) {
			sr := newSecRig(t)
			sum := sr.f.sha256(exploitPaths[feed])
			first := sr.importNow(feed)
			if first.Run.Error != "" || first.Run.Result != results[feed]+" ("+sum[:12]+")"+wait("0") || first.Version != sum {
				t.Fatalf("first run %+v", first)
			}
			if n := sr.count(`SELECT count(*) FROM sec_exploits WHERE source = $1`, string(feed)); n != rows[feed] {
				t.Errorf("%d rows, want %d", n, rows[feed])
			}
			if n := sr.count(`SELECT count(*) FROM sec_exploits WHERE source <> $1`, string(feed)); n != 0 {
				t.Errorf("%d rows of other sources", n)
			}
			if n := sr.count(`SELECT count(*) FROM sec_exploit_levels`); n == 0 {
				t.Error("the levels were not rebuilt")
			}
			for _, other := range []string{latestPath, "/kev", "/epss", "/eol"} {
				if sr.f.hit(other) != 0 {
					t.Errorf("Import now of %s asked %s", feed, other)
				}
			}

			sr.clk.add(time.Hour)
			second := sr.importNow(feed)
			if second.Run.Error != "" || second.Run.Result != "no change ("+sum[:12]+")"+wait("0") || second.Version != sum {
				t.Fatalf("second run %+v", second)
			}
			if !second.ImportedAt.Equal(first.ImportedAt) {
				t.Errorf("the rows were written again: imported at %v, then %v", first.ImportedAt, second.ImportedAt)
			}
			if n := sr.count(`SELECT count(*) FROM sec_exploits WHERE source = $1`, string(feed)); n != rows[feed] {
				t.Errorf("after the second run %d rows, want %d", n, rows[feed])
			}
		})
	}
}

// Every list's run that ends well, whether it changed anything or not, records the clock as the
// list's check time.
func TestARunThatEndsWellRecordsTheCheckTime(t *testing.T) {
	sr := newSecRig(t)
	t0 := sr.clk.now()
	sr.s.Security(t.Context())
	runs := sr.runs()
	if len(runs) != len(security.Feeds) {
		t.Fatalf("%d runs", len(runs))
	}
	for f, r := range runs {
		if r.Run.Error != "" || !r.CheckedAt.Equal(t0) {
			t.Errorf("%s after a changed run: checked at %v, want %v (%+v)", f, r.CheckedAt, t0, r.Run)
		}
	}
	sr.clk.add(24 * time.Hour)
	t1 := sr.clk.now()
	sr.s.Security(t.Context())
	for f, r := range sr.runs() {
		if !strings.HasPrefix(r.Run.Result, "no change") || !r.CheckedAt.Equal(t1) || !r.ImportedAt.Equal(t0) {
			t.Errorf("%s after a run with no change: checked at %v, imported at %v; want %v and %v (%+v)", f, r.CheckedAt, r.ImportedAt, t1, t0, r.Run)
		}
	}
}

// A run that fails changes nothing of the list: its rows, its version and its check time stay
// those of the run before.
func TestAFailedRunKeepsTheRowsAndTheCheckTime(t *testing.T) {
	paths := map[security.Feed]string{security.KEV: "/kev"}
	for f, p := range exploitPaths {
		paths[f] = p
	}
	tables := map[security.Feed]string{security.KEV: `SELECT count(*) FROM sec_kev`,
		security.ExploitDB:  `SELECT count(*) FROM sec_exploits WHERE source = 'exploitdb'`,
		security.Metasploit: `SELECT count(*) FROM sec_exploits WHERE source = 'metasploit'`,
		security.PoCGitHub:  `SELECT count(*) FROM sec_exploits WHERE source = 'pocgithub'`}
	for feed, path := range paths {
		t.Run(string(feed), func(t *testing.T) {
			sr := newSecRig(t)
			first := sr.importNow(feed)
			rows := sr.count(tables[feed])
			if first.Run.Error != "" || rows == 0 || first.CheckedAt.IsZero() {
				t.Fatalf("first run %+v, %d rows", first, rows)
			}
			sr.clk.add(24 * time.Hour)
			sr.f.set(func() { sr.f.status[path] = http.StatusInternalServerError })
			r := sr.importNow(feed)
			if !strings.Contains(r.Run.Error, "500") {
				t.Fatalf("the failed run %+v", r.Run)
			}
			if r.Version != first.Version || !r.ImportedAt.Equal(first.ImportedAt) || !r.CheckedAt.Equal(first.CheckedAt) {
				t.Errorf("after the failed run %+v; before %+v", r, first)
			}
			if n := sr.count(tables[feed]); n != rows {
				t.Errorf("%d rows after the failed run, %d before", n, rows)
			}
		})
	}
}

// A list whose file is well formed but yields no row (its shape changed: a column or key
// renamed, codes written another way) fails its run, naming the list and its counts: the rows,
// the version and the check time of the run before stay, so no CVE loses the level that list
// gave it behind a run that looks well.
func TestAListThatYieldsNoRowFailsItsRun(t *testing.T) {
	header := strings.SplitN(string(fixture(t, "exploitdb.csv")), "\n", 2)[0]
	empty := map[security.Feed][]byte{
		security.ExploitDB: []byte(header + "\n50003,exploits/php/webapps/50003.txt,Other CMS - XSS,2005-01-03,Someone,webapps,php,,2005-01-03,2005-01-03,0,CVE 2020 1;OSVDB-1,,,,,\n"),
		security.Metasploit: []byte(`{"exploit_x/y":{"name":"Y","fullname":"exploit/x/y","type":"exploit","refs":["CVE-2020-0001"]},` +
			`"post_x/z":{"name":"Z","full_name":"post/x/z","type":"post","references":["CVE-2020-0002"]}}`),
		security.PoCGitHub: pocArchiveOf(t, []pocFile{{"PoC-in-GitHub-master/2021/CVE-2021-44228.json",
			`[{"id":1,"name":"a/log4j-poc","html_url":"https://github.com/a/log4j-poc"}]`}}),
	}
	counts := map[security.Feed]string{
		security.ExploitDB:  "1 entry, 1 without a CVE, 0 not read",
		security.Metasploit: "2 entries, 1 without a CVE, 1 not read",
		security.PoCGitHub:  "1 entry, 0 without a CVE, 1 not read",
	}
	for feed, path := range exploitPaths {
		t.Run(string(feed), func(t *testing.T) {
			sr := newSecRig(t)
			first := sr.importNow(feed)
			rows := sr.count(`SELECT count(*) FROM sec_exploits WHERE source = $1`, string(feed))
			if first.Run.Error != "" || rows == 0 {
				t.Fatalf("first run %+v, %d rows", first, rows)
			}
			sr.clk.add(24 * time.Hour)
			sr.f.set(func() { sr.f.exploits[path] = empty[feed] })
			r := sr.importNow(feed)
			if want := string(feed) + ": the list yields no row (" + counts[feed] + ")"; !strings.Contains(r.Run.Error, want) {
				t.Fatalf("the run %+v; want the error %q", r.Run, want)
			}
			if r.Version != first.Version || !r.ImportedAt.Equal(first.ImportedAt) || !r.CheckedAt.Equal(first.CheckedAt) {
				t.Errorf("after the failed run %+v; before %+v", r, first)
			}
			if n := sr.count(`SELECT count(*) FROM sec_exploits WHERE source = $1`, string(feed)); n != rows {
				t.Errorf("%d rows after the failed run, %d before", n, rows)
			}
		})
	}
}

// The details of a list's rows together have a cap (an entry is stored once per CVE it names,
// each row with the whole entry): a list over it fails its run, naming the cap, and its rows of
// the run before stay.
func TestAListWhoseDetailsPassTheCapFailsItsRun(t *testing.T) {
	sr := newSecRig(t)
	first := sr.importNow(security.Metasploit)
	if first.Run.Error != "" {
		t.Fatalf("first run %+v", first)
	}
	defer schedule.SetExploitDetailsCap(100)()
	sr.clk.add(24 * time.Hour)
	sr.f.set(func() {
		sr.f.exploits["/metasploit"] = []byte(`{"exploit_x/y":{"name":"Y","fullname":"exploit/x/y","type":"exploit","references":["CVE-2020-0001","CVE-2020-0002"],"description":"` +
			strings.Repeat("x", 40) + `"}}`)
	})
	r := sr.importNow(security.Metasploit)
	if !strings.Contains(r.Run.Error, "metasploit:") || !strings.Contains(r.Run.Error, "over the cap of 100 bytes") {
		t.Fatalf("the run %+v", r.Run)
	}
	if r.Version != first.Version || !r.CheckedAt.Equal(first.CheckedAt) || sr.count(`SELECT count(*) FROM sec_exploits WHERE source = 'metasploit'`) != 4 {
		t.Errorf("after the failed run %+v; before %+v", r, first)
	}
}

// Every row passes security.TidyExploits before the replace: rows of one key are stored once,
// the others counted as not read, and a date Postgres refuses is no date.
func TestRowsTheStoreWouldRefuseAreTidiedBeforeTheReplace(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() {
		sr.f.exploits["/metasploit"] = []byte(`{"exploit_x/y":{"name":"Y","fullname":"exploit/x/y","type":"exploit","references":["CVE-2020-0001"],"disclosure_date":"0000-01-01"},` +
			`"exploit_x/y2":{"name":"Y again","fullname":"exploit/x/y","type":"exploit","references":["CVE-2020-0001"]}}`)
	})
	r := sr.importNow(security.Metasploit)
	if r.Run.Error != "" || !strings.HasPrefix(r.Run.Result, "1 row for 1 CVE, 0 entries without a CVE, 1 not read") {
		t.Fatalf("the run %+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_exploits WHERE source = 'metasploit' AND title = 'Y' AND published IS NULL`); n != 1 {
		t.Errorf("%d rows as the first entry with no date", n)
	}
}

// The check time is saved after the import has committed: a failure to save it is logged and
// leaves the import a success.
func TestAFailedSaveOfTheCheckTimeLeavesTheImportASuccess(t *testing.T) {
	sr := newSecRig(t)
	if _, err := sr.d.ExecContext(t.Context(), `CREATE FUNCTION test_refuse_check() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'check time refused by the test'; END $$;
		CREATE TRIGGER test_refuse_check BEFORE UPDATE ON sec_feeds FOR EACH ROW
		WHEN (NEW.checked_at IS DISTINCT FROM OLD.checked_at) EXECUTE FUNCTION test_refuse_check()`); err != nil {
		t.Fatal(err)
	}
	r := sr.importNow(security.ExploitDB)
	if r.Run.Error != "" || r.Version != sr.f.sha256("/exploitdb") || !r.CheckedAt.IsZero() || sr.count(`SELECT count(*) FROM sec_exploits`) != 3 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(sr.log.String(), "check time refused by the test") {
		t.Errorf("the failed save is not logged: %s", sr.log.String())
	}
}

// The CVE list's import ends with the levels rebuilt: a record whose CISA SSVC says poc puts its
// CVE at level 2. The counts say how many records had an assessment and how many a value
// outside the allowed ones.
func TestTheCVEListRebuildsTheLevels(t *testing.T) {
	sr := newSecRig(t)
	sr.f.set(func() {
		sr.f.archive = cveArchive(t, func(id string, b []byte) []byte {
			if id != "CVE-2025-1000" {
				return b
			}
			return bytes.Replace(b, []byte(`"type":"ssvc","content":{}`),
				[]byte(`"type":"ssvc","content":{"options":[{"Exploitation":"poc"},{"Automatable":"maybe"}],"timestamp":"2025-01-02T00:00:00Z"}`), 1)
		})
	})
	r := sr.importNow(security.CVEList)
	if r.Run.Error != "" {
		t.Fatalf("%+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_exploit_levels WHERE cve_id = 'CVE-2025-1000' AND level = 2 AND sources = '{ssvc}'`); n != 1 {
		t.Errorf("CVE-2025-1000 is not at level 2 from its SSVC: %d rows", n)
	}
	if n := sr.count(`SELECT count(*) FROM sec_exploit_levels`); n != 1 {
		t.Errorf("%d levels, want 1", n)
	}
	if counted(t, r, "ssvc") != 1 || counted(t, r, "ssvc_refused") != 1 {
		t.Errorf("counts %s", r.Counts)
	}
}

// conditionsRecords are the CVE records of testdata/cve-conditions.
var conditionsRecords = []string{"CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1003", "CVE-2099-1004", "CVE-2099-1005", "CVE-2099-1006"}

// serveConditions makes the feed server serve only the conditions fixtures: the NVD's first year
// is nvd-conditions.json (the other year still has no item) and the CVE list's archive holds the
// six records of testdata/cve-conditions.
func (sr *secRig) serveConditions() {
	sr.t.Helper()
	inner := map[string][]byte{}
	for _, id := range conditionsRecords {
		inner["cves/2099/1xxx/"+id+".json"] = fixture(sr.t, "cve-conditions/"+id+".json")
	}
	archive := zipOf(sr.t, map[string][]byte{"cves.zip": zipOf(sr.t, inner)})
	file := fixture(sr.t, "nvd-conditions.json")
	sr.f.set(func() {
		sr.f.nvd[nvd.FirstYear] = file
		sr.f.archive = archive
	})
}

// Each feed's counts say how many configurations the run read and how many of them were stored
// as unreadable: for the NVD, every item of each year read, items the store then skips as
// unchanged included; for the CVE list, the records the run writes. The NVD's stay those of the
// last run that read something when no year is read.
func TestTheImportsCountTheirConfigurations(t *testing.T) {
	sr := newSecRig(t)
	sr.serveConditions()
	nvdRun, cveRun := sr.importNow(security.NVD), sr.importNow(security.CVEList)
	if nvdRun.Run.Error != "" || cveRun.Run.Error != "" {
		t.Fatalf("nvd %+v; cvelist %+v", nvdRun.Run, cveRun.Run)
	}
	// nvd-conditions.json: 0001 keeps 1, 0002 2, 0003 none, 0004 2 (one of them unreadable),
	// 0005 (rejected) none; the CVE list's records: 1004's one, readable
	for _, c := range []struct {
		run                 schedule.SecurityRun
		configs, unreadable int64
	}{{nvdRun, 5, 1}, {cveRun, 1, 0}} {
		if got := counted(t, c.run, "configurations"); got != c.configs {
			t.Errorf("%s: counts.configurations = %d, want %d (%s)", c.run.Feed, got, c.configs, c.run.Counts)
		}
		if got := counted(t, c.run, "configurations_unreadable"); got != c.unreadable {
			t.Errorf("%s: counts.configurations_unreadable = %d, want %d (%s)", c.run.Feed, got, c.unreadable, c.run.Counts)
		}
	}
	// every name a run refused is a row of sec_cpe_refused
	for _, c := range []struct {
		run   schedule.SecurityRun
		where string
	}{{nvdRun, `source = 'nvd'`}, {cveRun, `source IN ('cna', 'adp')`}} {
		if rows, figure := int64(sr.count(`SELECT count(*) FROM sec_cpe_refused WHERE `+c.where)), counted(t, c.run, "cpe_refused"); rows != figure {
			t.Errorf("%s: %d rows of sec_cpe_refused, cpe_refused = %d (%s)", c.run.Feed, rows, figure, c.run.Counts)
		}
	}
	// a new version with no year read (the newest year's file gone) carries the figures over
	sr.f.set(func() { delete(sr.f.nvd, lastYear) })
	sr.clk.add(24 * time.Hour)
	r := sr.importNow(security.NVD)
	if r.Run.Error != "" || r.Version == nvdRun.Version || counted(t, r, "years_read") != 2 {
		t.Fatalf("%+v", r)
	}
	if counted(t, r, "configurations") != 5 || counted(t, r, "configurations_unreadable") != 1 {
		t.Errorf("no year read: counts %s", r.Counts)
	}
}

// On the default fixtures (the NVD's year files refuse one name) every name a run refuses is a
// row of sec_cpe_refused too.
func TestEveryNameARunRefusesIsARow(t *testing.T) {
	sr := newSecRig(t)
	nvdRun, cveRun := sr.importNow(security.NVD), sr.importNow(security.CVEList)
	if nvdRun.Run.Error != "" || cveRun.Run.Error != "" {
		t.Fatalf("nvd %+v; cvelist %+v", nvdRun.Run, cveRun.Run)
	}
	if counted(t, nvdRun, "cpe_refused") != 1 {
		t.Fatalf("the fixture's figure changed: %s", nvdRun.Counts)
	}
	for _, c := range []struct {
		run   schedule.SecurityRun
		where string
	}{{nvdRun, `source = 'nvd'`}, {cveRun, `source IN ('cna', 'adp')`}} {
		if rows, figure := int64(sr.count(`SELECT count(*) FROM sec_cpe_refused WHERE `+c.where)), counted(t, c.run, "cpe_refused"); rows != figure {
			t.Errorf("%s: %d rows of sec_cpe_refused, cpe_refused = %d (%s)", c.run.Feed, rows, figure, c.run.Counts)
		}
	}
}

// Migration 31 clears the four marks again so the next runs fill sec_cpe_refused, but only where
// a mark is set: a database at 30 that already imported has them all cleared, and one whose marks
// are clear (0030 applied in the same run) has no row rewritten.
func TestMigration31ReadsEveryRecordAgainAtNoCostAfter30(t *testing.T) {
	ctx := t.Context()
	for _, marked := range []bool{true, false} {
		dsn := dbtest.NewEmpty(t)
		if err := db.MigrateTo(ctx, dsn, 30); err != nil {
			t.Fatal(err)
		}
		d, err := db.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		hash, version := "", ""
		if marked {
			hash, version = "h", "v"
		}
		for _, q := range []string{
			`INSERT INTO sec_cves (id, state, record_hash) VALUES ('CVE-2099-0001', 'published', $1)`,
			`INSERT INTO sec_nvd (cve_id, item_hash) VALUES ('CVE-2099-0001', $1)`,
		} {
			if _, err := d.ExecContext(ctx, q, hash); err != nil {
				t.Fatal(err)
			}
		}
		if marked {
			if _, err := d.ExecContext(ctx, `INSERT INTO sec_nvd_files (year, sha256, imported_at) VALUES (2099, 's', now())`); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.ExecContext(ctx, `INSERT INTO sec_feeds (name, version, imported_at) VALUES ('cvelist', $1, now()), ('nvd', $1, now())`, version); err != nil {
			t.Fatal(err)
		}
		xmin := func() string {
			t.Helper()
			var x string
			if err := d.QueryRowContext(ctx, `SELECT (SELECT xmin::text FROM sec_cves) || ',' || (SELECT xmin::text FROM sec_nvd) || ',' ||
				(SELECT string_agg(xmin::text, ',' ORDER BY name) FROM sec_feeds)`).Scan(&x); err != nil {
				t.Fatal(err)
			}
			return x
		}
		before := xmin()
		if err := db.Migrate(ctx, dsn); err != nil {
			t.Fatal(err)
		}
		var left int
		if err := d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sec_cves WHERE record_hash <> '') + (SELECT count(*) FROM sec_nvd WHERE item_hash <> '') +
			(SELECT count(*) FROM sec_nvd_files) + (SELECT count(*) FROM sec_feeds WHERE name IN ('cvelist', 'nvd') AND version <> '')`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left != 0 {
			t.Errorf("marked %v: %d marks left", marked, left)
		}
		if after := xmin(); !marked && after != before {
			t.Errorf("marks already clear: rows rewritten (xmin %s, then %s)", before, after)
		} else if marked && after == before {
			t.Errorf("marked: no row rewritten (xmin %s)", after)
		}
	}
}

// A record stored before the upgrade (migration 30), whose source did not change, gets its
// conditions at the next run: the migration clears all four marks that would each skip it (a
// CVE record's hash, an NVD item's hash, an NVD year file's hash, a feed's version).
func TestRecordsImportedBeforeTheUpgradeGetTheirConditions(t *testing.T) {
	ctx := t.Context()
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(ctx, dsn, 29); err != nil {
		t.Fatal(err)
	}
	sr := secRigOn(t, newRigOn(t, dsn))
	sr.serveConditions()
	text := func(query string) string {
		t.Helper()
		var s string
		if err := sr.d.QueryRowContext(ctx, query).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// the state the old code left, by SQL at migration 29, with the hashes today's readers give
	// for the files the server serves (the hashes did not change with the upgrade)
	earlier := sr.clk.now().Add(-24 * time.Hour)
	var items []security.NVDItem
	if _, _, err := nvd.Read(bytes.NewReader(fixture(t, "nvd-conditions.json")), func(it security.NVDItem) error {
		items = append(items, it)
		return nil
	}); err != nil || len(items) != 5 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	for _, it := range items {
		sr.exec(`INSERT INTO sec_nvd (cve_id, item_hash) VALUES ($1, $2)`, it.ID, it.Hash)
	}
	src := sr.cfg.Security
	for _, year := range []int{nvd.FirstYear, lastYear} {
		sum, err := nvd.Meta(ctx, src.Client, src.NVDBase, year)
		if err != nil {
			t.Fatal(err)
		}
		sr.exec(`INSERT INTO sec_nvd_files (year, sha256, imported_at) VALUES ($1, $2, $3)`, year, sum, earlier)
	}
	for _, id := range conditionsRecords {
		c, _, err := cvelist.Parse(fixture(t, "cve-conditions/"+id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		sr.exec(`INSERT INTO sec_cves (id, state, record_hash) VALUES ($1, $2, $3)`, c.ID, c.State, c.Hash)
	}
	// rows of the old shape (only the columns of migration 29), each with a product today's
	// readers never write: the re-read replaces a record's or an item's rows, so none is left
	sr.exec(`INSERT INTO sec_cna_affected (cve_id, ord, vendor, product, status) VALUES ('CVE-2099-1001', 0, 'Acme', 'old-shape-row', 'affected')`)
	sr.exec(`INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product) VALUES
		('CVE-2099-1001', 'cna', 0, 'a', 'acme', 'old-shape-row'), ('CVE-2099-0001', 'nvd', 0, 'a', 'acme', 'old-shape-row')`)
	sr.exec(`INSERT INTO sec_feeds (name, version, imported_at) VALUES ('cvelist', $1, $2), ('nvd', 'the version before the upgrade', $2)`,
		archiveName, earlier)

	// each of the four marks is set: on its own, each would make an import skip these records
	const (
		cveHashes  = `SELECT count(*) FROM sec_cves WHERE record_hash <> ''`
		nvdHashes  = `SELECT count(*) FROM sec_nvd WHERE item_hash <> ''`
		years      = `SELECT count(*) FROM sec_nvd_files`
		versions   = `SELECT count(*) FROM sec_feeds WHERE name IN ('cvelist', 'nvd') AND version <> ''`
		hashesText = `SELECT (SELECT string_agg(id || ' ' || record_hash, ',' ORDER BY id) FROM sec_cves) || ';' ||
			(SELECT string_agg(cve_id || ' ' || item_hash, ',' ORDER BY cve_id) FROM sec_nvd)`
	)
	if a, b, c, d := sr.count(cveHashes), sr.count(nvdHashes), sr.count(years), sr.count(versions); a != 6 || b != 5 || c != 2 || d != 2 {
		t.Fatalf("before the upgrade: %d record hashes, %d item hashes, %d years, %d versions", a, b, c, d)
	}
	oldHashes := text(hashesText)

	if err := db.Migrate(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	// Errorf, not Fatalf: a mark left set must also show what the imports then skip
	for q, what := range map[string]string{cveHashes: "record hashes", nvdHashes: "item hashes", years: "NVD years", versions: "versions"} {
		if n := sr.count(q); n != 0 {
			t.Errorf("after the upgrade: %d %s left", n, what)
		}
	}

	nvdRun, cveRun := sr.importNow(security.NVD), sr.importNow(security.CVEList)
	if nvdRun.Run.Error != "" || cveRun.Run.Error != "" {
		t.Fatalf("nvd %+v; cvelist %+v", nvdRun.Run, cveRun.Run)
	}
	if n := counted(t, nvdRun, "items_changed"); n != int64(len(items)) {
		t.Errorf("nvd: items_changed = %d, want %d (%s; %s)", n, len(items), nvdRun.Counts, nvdRun.Run.Result)
	}
	if n, u := counted(t, cveRun, "changed"), counted(t, cveRun, "unchanged"); n != int64(len(conditionsRecords)) || u != 0 {
		t.Errorf("cvelist: changed = %d, unchanged = %d, want %d and 0 (%s; %s)", n, u, len(conditionsRecords), cveRun.Counts, cveRun.Run.Result)
	}
	for _, q := range []string{
		`SELECT count(*) FROM sec_cpe_configurations WHERE cve_id = 'CVE-2099-0001' AND source = 'nvd'`,
		`SELECT count(*) FROM sec_cpe_configurations WHERE cve_id = 'CVE-2099-1004' AND source = 'cna'`,
		`SELECT count(*) FROM sec_cna_affected WHERE cve_id = 'CVE-2099-1001' AND platforms = '["Windows","Linux"]'`,
	} {
		if n := sr.count(q); n != 1 {
			t.Errorf("%d rows: %s", n, q)
		}
	}
	for _, q := range []string{
		`SELECT count(*) FROM sec_cna_affected WHERE product = 'old-shape-row'`,
		`SELECT count(*) FROM sec_cpe_matches WHERE product = 'old-shape-row'`,
	} {
		if n := sr.count(q); n != 0 {
			t.Errorf("%d rows of the old shape left: %s", n, q)
		}
	}
	if h := text(hashesText); h != oldHashes {
		t.Errorf("the stored hashes are not the files' again:\n%s\nwant\n%s", h, oldHashes)
	}

	// a second run of each right after answers "no change" and writes nothing
	configs := sr.count(`SELECT count(*) FROM sec_cpe_configurations`)
	sr.clk.add(time.Hour)
	if r := sr.importNow(security.NVD); r.Run.Error != "" || r.Run.Result != "no change"+wait("0") {
		t.Errorf("nvd again: %+v", r.Run)
	}
	if r := sr.importNow(security.CVEList); r.Run.Error != "" || r.Run.Result != "no change ("+archiveName+")"+wait("0") {
		t.Errorf("cvelist again: %+v", r.Run)
	}
	if n := sr.count(`SELECT count(*) FROM sec_cpe_configurations`); n != configs {
		t.Errorf("sec_cpe_configurations has %d rows after the second runs, %d before", n, configs)
	}
	if h := text(hashesText); h != oldHashes {
		t.Errorf("the second runs changed the stored hashes:\n%s\nwant\n%s", h, oldHashes)
	}
}

// The NVD's newest year in the set's tests: nvdOld is a file whose item of CVE-2025-1000 (a
// record of the CVE list's archive) has no match; nvdTwoMatches is the same item with two.
const (
	nvdOld        = `{"vulnerabilities":[{"cve":{"id":"CVE-2025-1000","lastModified":"2026-01-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`
	nvdOther      = `{"vulnerabilities":[{"cve":{"id":"CVE-2025-1000","lastModified":"2026-01-15T00:00:00.000","vulnStatus":"Modified"}}]}`
	nvdTwoMatches = `{"vulnerabilities":[{"cve":{"id":"CVE-2025-1000","lastModified":"2026-02-01T00:00:00.000","vulnStatus":"Analyzed",` +
		`"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*","matchCriteriaId":"A"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0","matchCriteriaId":"B"}]}]}]}}]}`
	releaseB = "2026-12-11_all_CVEs_at_midnight.zip.zip"
	notWhole = "an import of the list %s is running or did not finish"
)

// buildNames builds the names, as their schedule does after an import of either big list.
func (sr *secRig) buildNames() {
	sr.t.Helper()
	if _, err := sr.st.BuildSecNames(sr.t.Context(), sr.clk.now(), nil); err != nil {
		sr.t.Fatal(err)
	}
}

// notReady is what a make would wait for now ("" when it could go on).
func (sr *secRig) notReady() string {
	sr.t.Helper()
	in, err := sr.st.SecuritySetInputs(sr.t.Context(), namekey.Version)
	if err != nil {
		sr.t.Fatal(err)
	}
	return in.NotReady
}

// readSet reads the set: what it waits for and its rows by part.
func (sr *secRig) readSet() (string, map[string][]secset.Row) {
	sr.t.Helper()
	parts := map[string][]secset.Row{}
	in, err := sr.st.ReadSecuritySet(sr.t.Context(), namekey.Version, func(r secset.Row) error {
		parts[r.PartName()] = append(parts[r.PartName()], r)
		return nil
	})
	if err != nil {
		sr.t.Fatal(err)
	}
	return in.NotReady, parts
}

// open is the lists with a sec_imports_open row.
func (sr *secRig) open() string {
	sr.t.Helper()
	var s string
	if err := sr.d.QueryRowContext(sr.t.Context(), `SELECT COALESCE(string_agg(feed, ',' ORDER BY feed), '') FROM sec_imports_open`).Scan(&s); err != nil {
		sr.t.Fatal(err)
	}
	return s
}

// ready imports every list on the first tick and builds the names: a set could be made.
func (sr *secRig) ready() {
	sr.t.Helper()
	sr.s.Security(sr.t.Context())
	for feed, r := range sr.runs() {
		if r.Run.Error != "" {
			sr.t.Fatalf("%s: %+v", feed, r.Run)
		}
	}
	sr.buildNames()
	if nr := sr.notReady(); nr != "" || sr.open() != "" {
		sr.t.Fatalf("after every list's import: not ready (%s), open %q", nr, sr.open())
	}
}

// failNVD makes the next NVD run fail as the owner saw it: the newest year's .meta describes
// another file than the one served, which holds CVE-2025-1000 with two matches; the run writes
// the items, then fails on the file's sha256 (with batches of one item: a batch is written as
// soon as it is full, the sha256 is checked at the file's end).
func (sr *secRig) failNVD() {
	sr.t.Helper()
	sr.f.set(func() {
		sr.f.nvd[lastYear] = []byte(nvdOther)
		sr.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != nvdPath(lastYear, "json.gz") {
				return false
			}
			_, _ = w.Write(gzipped(sr.t, []byte(nvdTwoMatches)))
			return true
		}
	})
	sr.clk.add(time.Hour)
	if r := sr.importNow(security.NVD); !strings.Contains(r.Run.Error, fmt.Sprintf("nvd %d: the file's sha256 is not the one its .meta gives", lastYear)) {
		sr.t.Fatalf("the NVD run that should fail: %+v", r.Run)
	}
	sr.f.set(func() { sr.f.hook = nil })
}

// nvdMatches is how many of the NVD's match rows CVE-2025-1000 has.
func (sr *secRig) nvdMatches() int {
	return sr.count(`SELECT count(*) FROM sec_cpe_matches WHERE cve_id = 'CVE-2025-1000' AND source = 'nvd'`)
}

// holdWrite makes the nth statement that inserts into table (a batch of an import) wait, inside
// its transaction, on a lock the test holds: the batches before it are committed, it is not.
// waiting says the run is there; release lets it go on and removes the hold.
func (sr *secRig) holdWrite(table string, nth int) (waiting func() bool, release func()) {
	sr.t.Helper()
	ctx := sr.t.Context()
	const hold = 7059902
	conn, err := sr.d.Conn(ctx)
	if err != nil {
		sr.t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, hold); err != nil {
		sr.t.Fatal(err)
	}
	sr.exec(fmt.Sprintf(`CREATE SEQUENCE test_writes;
		CREATE FUNCTION test_hold() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF nextval('test_writes') = %d THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NULL; END $$;
		CREATE TRIGGER test_hold BEFORE INSERT ON %s FOR EACH STATEMENT EXECUTE FUNCTION test_hold()`, nth, hold, table))
	waiting = func() bool {
		var w bool
		if err := sr.d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND objid::bigint = $1)`, hold).Scan(&w); err != nil {
			sr.t.Fatal(err)
		}
		return w
	}
	release = func() {
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, hold); err != nil {
			sr.t.Fatal(err)
		}
		conn.Close()
		sr.exec(`DROP TRIGGER test_hold ON ` + table + `; DROP FUNCTION test_hold(); DROP SEQUENCE test_writes`)
	}
	return waiting, release
}

// serveReleaseB makes the CVE list's newest release B, in which two records changed.
func (sr *secRig) serveReleaseB() {
	sr.t.Helper()
	archive := cveArchive(sr.t, func(id string, b []byte) []byte {
		if id == "CVE-2024-0002" {
			return b
		}
		return append([]byte(" "), b...) // another file, the same record
	})
	sr.f.set(func() { sr.f.archiveName, sr.f.archive = releaseB, archive })
}

// cutCVEListRun runs the CVE list's import until its second batch is being written, calls
// during (when not nil) there, and then cuts the run off (cut) or lets it end.
func (sr *secRig) cutCVEListRun(cut bool, during func()) schedule.SecurityRun {
	sr.t.Helper()
	return sr.heldRun(security.CVEList, "sec_cves", 2, cut, during)
}

// heldRun runs the list's import until its nth write into table, calls during (when not nil)
// there, and then cuts the run off (cut) or lets it end.
func (sr *secRig) heldRun(feed security.Feed, table string, nth int, cut bool, during func()) schedule.SecurityRun {
	sr.t.Helper()
	ctx, cancel := context.WithCancel(sr.t.Context())
	defer cancel()
	waiting, release := sr.holdWrite(table, nth)
	run, err := sr.s.StartSecurity(ctx, feed, "goran")
	if err != nil {
		sr.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	for !waiting() {
		select {
		case <-done:
			release()
			sr.t.Fatalf("the run ended before its write %d", nth)
		default:
		}
	}
	if during != nil {
		during()
	}
	if cut {
		cancel()
		<-done
		release()
	} else {
		release()
		<-done
	}
	return sr.runs()[feed]
}

// The owner's reproduction: every list imported and the names built; an NVD run writes two new
// matches and fails on its file's checksum, so the NVD's version stays the old one; EPSS moves on.
// No set may be made from that; the next whole run of the NVD lets it go on.
func TestAnImportThatDidNotFinishStopsTheSet(t *testing.T) {
	t.Run("nvd", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000)) // each item is written as it is read, before the file's end
		sr := newSecRig(t)
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
		sr.ready()
		old := sr.runs()[security.NVD].Version
		sr.failNVD()
		sr.f.set(func() {
			sr.f.epss = gzipped(t, []byte(strings.Replace(epssCSV, "score_date:2026-12-10", "score_date:2026-12-11", 1)))
		})
		if r := sr.importNow(security.EPSS); r.Run.Error != "" || r.Version != "2026-12-11T12:00:21Z" {
			t.Fatalf("EPSS: %+v", r)
		}

		if v := sr.runs()[security.NVD].Version; v != old {
			t.Errorf("the NVD's version is %s, want the old %s", v, old)
		}
		if n := sr.nvdMatches(); n != 2 {
			t.Errorf("%d of the failed run's matches are stored, want 2", n)
		}
		want := fmt.Sprintf(notWhole, "nvd")
		if nr := sr.notReady(); nr != want {
			t.Errorf("SecuritySetInputs: %q, want %q", nr, want)
		}
		if nr, parts := sr.readSet(); nr != want || len(parts) != 0 {
			t.Errorf("ReadSecuritySet: %q and %d parts, want %q and none", nr, len(parts), want)
		}

		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdTwoMatches) })
		sr.clk.add(time.Hour)
		if r := sr.importNow(security.NVD); r.Run.Error != "" {
			t.Fatalf("the good run: %+v", r.Run)
		}
		if o := sr.open(); o != "" {
			t.Errorf("after the good run open: %q", o)
		}
		sr.buildNames()
		nr, parts := sr.readSet()
		if nr != "" {
			t.Fatalf("after the good run: %s", nr)
		}
		n := 0
		for _, r := range parts["matches-2025"] {
			if m := r.(secset.Match); m.CVEID == "CVE-2025-1000" && m.Source == "nvd" {
				n++
			}
		}
		if n != 2 {
			t.Errorf("matches-2025 holds %d of the NVD's matches of CVE-2025-1000, want 2", n)
		}
	})
	t.Run("cvelist", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000)) // every record is a write of its own
		sr := newSecRig(t)
		sr.ready()
		sr.serveReleaseB()
		if r := sr.cutCVEListRun(true, nil); r.Run.Error == "" || r.Version != archiveName {
			t.Fatalf("the cut-off run %+v", r)
		}
		want := fmt.Sprintf(notWhole, "cvelist")
		if o := sr.open(); o != "cvelist" {
			t.Errorf("after the cut-off run open: %q", o)
		}
		if nr := sr.notReady(); nr != want {
			t.Errorf("SecuritySetInputs: %q, want %q", nr, want)
		}
		if nr, parts := sr.readSet(); nr != want || len(parts) != 0 {
			t.Errorf("ReadSecuritySet: %q and %d parts, want %q and none", nr, len(parts), want)
		}
		sr.clk.add(time.Hour)
		if r := sr.importNow(security.CVEList); r.Run.Error != "" || r.Version != releaseB {
			t.Fatalf("the next run %+v", r)
		}
		if o := sr.open(); o != "" {
			t.Errorf("after the next run open: %q", o)
		}
		sr.buildNames()
		if nr := sr.notReady(); nr != "" {
			t.Errorf("after the next run: %s", nr)
		}
	})
}

// While a list's mark is open its next run reads everything, even what its version says is
// already stored, so the rows the failed run left are written over.
func TestARunAfterAFailedOneTakesNoShortcut(t *testing.T) {
	t.Run("nvd", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000)) // each item is written as it is read, before the file's end
		sr := newSecRig(t)
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
		sr.ready()
		sr.failNVD()
		if n := sr.nvdMatches(); n != 2 {
			t.Fatalf("the failed run left %d matches", n)
		}
		// the source serves the year's old file again: the hash sec_nvd_files has
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
		before := sr.f.hit(nvdPath(lastYear, "json.gz"))
		sr.clk.add(time.Hour)
		r := sr.importNow(security.NVD)
		if r.Run.Error != "" || strings.HasPrefix(r.Run.Result, "no change") {
			t.Fatalf("the run after the failed one: %+v", r.Run)
		}
		if n := sr.f.hit(nvdPath(lastYear, "json.gz")) - before; n != 1 {
			t.Errorf("the year was downloaded %d times, want 1", n)
		}
		if n := sr.nvdMatches(); n != 0 {
			t.Errorf("%d of the failed run's matches are left", n)
		}
		if o := sr.open(); o != "" {
			t.Errorf("open: %q", o)
		}
		if r.Version == "" || !r.ImportedAt.Equal(sr.clk.now()) {
			t.Errorf("the version was not recorded: %+v", r)
		}
	})
	t.Run("cvelist", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000))
		sr := newSecRig(t)
		sr.ready()
		recorded := sr.runs()[security.CVEList]
		sr.serveReleaseB()
		sr.cutCVEListRun(true, nil)
		// the source names release A again, the one recorded
		sr.f.set(func() { sr.f.archiveName, sr.f.archive = archiveName, cveArchive(t, nil) })
		sr.clk.add(time.Hour)
		r := sr.importNow(security.CVEList)
		if r.Run.Error != "" || strings.HasPrefix(r.Run.Result, "no change") ||
			r.Run.Result != "3 records, 1 changed, 0 not read ("+archiveName+")"+wait("0") {
			t.Fatalf("the run after the cut-off one: %+v", r.Run)
		}
		if o := sr.open(); o != "" {
			t.Errorf("open: %q", o)
		}
		if r.Version != recorded.Version || !r.ImportedAt.After(recorded.ImportedAt) {
			t.Errorf("the version: %+v, before %+v", r, recorded)
		}
	})
}

// A run that writes nothing takes no mark: an NVD run in which no year's file changed and a CVE
// list run on the recorded release end as "no change", as they always have.
func TestARunThatWritesNothingOpensNothing(t *testing.T) {
	sr := newSecRig(t)
	sr.ready()
	sr.clk.add(time.Hour)
	if r := sr.importNow(security.NVD); r.Run.Error != "" || r.Run.Result != "no change"+wait("0") {
		t.Errorf("nvd: %+v", r.Run)
	}
	if r := sr.importNow(security.CVEList); r.Run.Error != "" || r.Run.Result != "no change ("+archiveName+")"+wait("0") {
		t.Errorf("cvelist: %+v", r.Run)
	}
	if o := sr.open(); o != "" {
		t.Errorf("open: %q", o)
	}
}

// Between two batches of one run of the CVE list, a make sees the run and waits.
func TestAMakeDuringARunSeesNoHalf(t *testing.T) {
	t.Cleanup(schedule.SetSecBatch(1, 10000))
	sr := newSecRig(t)
	sr.ready()
	sr.serveReleaseB()
	var during string
	r := sr.cutCVEListRun(false, func() { during = sr.notReady() })
	if want := fmt.Sprintf(notWhole, "cvelist"); during != want {
		t.Errorf("between two batches: %q, want %q", during, want)
	}
	if r.Run.Error != "" || r.Version != releaseB {
		t.Fatalf("the run %+v", r)
	}
	if o := sr.open(); o != "" {
		t.Errorf("after the run open: %q", o)
	}
}

// Each big list's mark is committed before its run's first write: while the first batch is
// being written, the mark is there.
func TestTheMarkComesBeforeTheFirstWrite(t *testing.T) {
	t.Cleanup(schedule.SetSecBatch(1, 10000))
	sr := newSecRig(t)
	sr.ready()
	sr.serveReleaseB()
	sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdTwoMatches) })
	for _, c := range []struct {
		feed  security.Feed
		table string
	}{{security.CVEList, "sec_cves"}, {security.NVD, "sec_nvd"}} {
		var open, notReady string
		r := sr.heldRun(c.feed, c.table, 1, false, func() { open, notReady = sr.open(), sr.notReady() })
		if open != string(c.feed) || notReady != fmt.Sprintf(notWhole, c.feed) {
			t.Errorf("%s: during the first write open %q, not ready %q", c.feed, open, notReady)
		}
		if r.Run.Error != "" || sr.open() != "" {
			t.Errorf("%s: the run %+v, then open %q", c.feed, r.Run, sr.open())
		}
	}
}

// gate makes the nth statement that inserts into table wait, inside its transaction, on the
// advisory lock key, which the test holds until it calls open; name tells the gate's objects apart.
func (sr *secRig) gate(name, table string, nth int, key int64) (waiting func() bool, open func()) {
	sr.t.Helper()
	ctx := sr.t.Context()
	conn, err := sr.d.Conn(ctx)
	if err != nil {
		sr.t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		sr.t.Fatal(err)
	}
	sr.exec(fmt.Sprintf(`CREATE SEQUENCE test_gate_%[1]s;
		CREATE FUNCTION test_gate_%[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF nextval('test_gate_%[1]s') = %[2]d THEN PERFORM pg_advisory_xact_lock(%[3]d); END IF; RETURN NULL; END $$;
		CREATE TRIGGER test_gate_%[1]s BEFORE INSERT ON %[4]s FOR EACH STATEMENT EXECUTE FUNCTION test_gate_%[1]s()`, name, nth, key, table))
	waiting = func() bool {
		var w bool
		if err := sr.d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND objid::bigint = $1)`, key).Scan(&w); err != nil {
			sr.t.Fatal(err)
		}
		return w
	}
	opened := false
	open = func() {
		if opened {
			return
		}
		opened = true
		// WithoutCancel: also from the test's clean-up, after its context ended
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, key); err != nil {
			sr.t.Fatal(err)
		}
		conn.Close()
	}
	sr.t.Cleanup(open)
	return waiting, open
}

// The reviewer's sequence: run A of a big list writes under its mark; another run (here the
// test, as run B would) records the list's version, which waits for A's batch in progress and
// then ends the mark; A's next batch opens the mark again before it writes; A is then cut off.
// The mark is there and no set is made.
func TestABatchAfterItsMarkWasEndedOpensItAgain(t *testing.T) {
	t.Cleanup(schedule.SetSecBatch(1, 10000))
	sr := newSecRig(t)
	sr.ready()
	archive := cveArchive(t, func(_ string, b []byte) []byte { return append([]byte(" "), b...) }) // three batches
	sr.f.set(func() { sr.f.archiveName, sr.f.archive = releaseB, archive })
	sr.markEndedMidRun(security.CVEList, "sec_cves", 2, archiveName)
}

// The NVD's twin: a year of two items, so two batches; the first is held.
func TestAnNVDBatchAfterItsMarkWasEndedOpensItAgain(t *testing.T) {
	t.Cleanup(schedule.SetSecBatch(1, 10000))
	sr := newSecRig(t)
	sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
	sr.ready()
	version := sr.runs()[security.NVD].Version
	sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdTwoItems) })
	sr.markEndedMidRun(security.NVD, "sec_nvd", 1, version)
}

// markEndedMidRun runs the sequence on feed, whose batches insert into table once each: the run
// is held at its batch held; the test records version for the list, which must wait on a lock
// until that batch commits; the next batch must open the mark again (the run's open number
// held+1) before it is written; the run is then cut off while that batch is held.
func (sr *secRig) markEndedMidRun(feed security.Feed, table string, held int, version string) {
	t := sr.t
	t.Helper()
	first, openFirst := sr.gate("held", table, held, 7059931)
	reopen, openReopen := sr.gate("reopen", "sec_imports_open", held+1, 7059932)
	next, openNext := sr.gate("next", table, held+1, 7059933)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run, err := sr.s.StartSecurity(ctx, feed, "goran")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	gates := []func() bool{first, reopen, next}
	// waitFor waits until the run is at the gate waiting; at another gate, or ended, it fails
	waitFor := func(what string, waiting func() bool) {
		t.Helper()
		for !waiting() {
			select {
			case <-done:
				t.Fatalf("the run ended before %s: %+v", what, sr.runs()[feed].Run)
			default:
			}
			for i, g := range gates {
				if g() && !waiting() {
					cancel()
					openFirst()
					openReopen()
					openNext()
					<-done
					t.Fatalf("the run is held at gate %d before %s", i, what)
				}
			}
		}
	}

	waitFor("its held batch", first)
	ended := make(chan error, 1)
	go func() {
		ended <- sr.st.SaveSecFeed(t.Context(), store.SecFeed{Name: string(feed), Version: version, ImportedAt: sr.clk.now()})
	}()
	// the version waits for the batch, which holds the mark
	for waits := false; !waits; {
		select {
		case err := <-ended:
			openFirst()
			cancel()
			<-done
			t.Fatalf("the version was recorded while the batch under the mark was held (%v)", err)
		default:
		}
		if err := sr.d.QueryRowContext(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple') AND query LIKE '%DELETE FROM sec_imports_open%')`).Scan(&waits); err != nil {
			t.Fatal(err)
		}
	}
	openFirst()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	waitFor("it opens its mark again", reopen)
	if o := sr.open(); o != "" {
		t.Errorf("after the other run recorded the version: open %q", o)
	}
	openReopen()
	waitFor("its next batch", next)
	if o := sr.open(); o != string(feed) {
		t.Errorf("while the next batch is written: open %q, want %s", o, feed)
	}
	cancel()
	openNext()
	<-done
	if r := sr.runs()[feed]; r.Run.Error == "" {
		t.Errorf("the cut-off run %+v", r.Run)
	}
	if o := sr.open(); o != string(feed) {
		t.Errorf("after the cut-off run: open %q, want %s", o, feed)
	}
	if nr := sr.notReady(); nr != fmt.Sprintf(notWhole, feed) {
		t.Errorf("not ready: %q", nr)
	}
}

// loseLock ends the session that holds the schedule lock of feed's runs, as a lost connection
// would: the run's lock is gone with it.
func (sr *secRig) loseLock(feed security.Feed) {
	sr.t.Helper()
	key := map[security.Feed]int64{security.CVEList: 7050231, security.NVD: 7050232}[feed] // store.scheduleLocks
	if n := sr.count(fmt.Sprintf(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND classid = 0 AND objid::bigint = %d AND objsubid = 1) x`, key)); n != 1 {
		sr.t.Fatalf("%d lock sessions ended", n)
	}
}

// lockLostRun runs feed with its writes to table held at the nth; while held the run's lock is
// lost; the run then goes on. It returns the run's record.
func (sr *secRig) lockLostRun(feed security.Feed, table string, nth int) schedule.SecurityRun {
	t := sr.t
	t.Helper()
	waiting, open := sr.gate("lost", table, nth, 7059934)
	run, err := sr.s.StartSecurity(t.Context(), feed, "goran")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	for !waiting() {
		select {
		case <-done:
			t.Fatalf("the run ended before its write %d to %s: %+v", nth, table, sr.runs()[feed].Run)
		default:
		}
	}
	sr.loseLock(feed)
	open()
	<-done
	return sr.runs()[feed]
}

const (
	nvdTwoItems = `{"vulnerabilities":[{"cve":{"id":"CVE-2025-1000","lastModified":"2026-03-01T00:00:00.000","vulnStatus":"Analyzed"}},` +
		`{"cve":{"id":"CVE-2025-1001","lastModified":"2026-03-01T00:00:00.000","vulnStatus":"Analyzed"}}]}`
	lockLost = "the import no longer holds its lock: another run may have started"
)

// A run that lost its lock between two batches writes no further batch and records no version;
// its mark stays.
func TestARunThatLostItsLockWritesNoFurtherBatch(t *testing.T) {
	t.Run("cvelist", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000))
		sr := newSecRig(t)
		sr.ready()
		before, err := sr.st.CVEHashes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		archive := cveArchive(t, func(_ string, b []byte) []byte { return append([]byte(" "), b...) }) // three batches
		sr.f.set(func() { sr.f.archiveName, sr.f.archive = releaseB, archive })
		r := sr.lockLostRun(security.CVEList, "sec_cves", 1)
		if !strings.Contains(r.Run.Error, lockLost) || r.Version != archiveName {
			t.Errorf("the run %+v, version %s", r.Run, r.Version)
		}
		after, err := sr.st.CVEHashes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		changed := 0
		for id, h := range after {
			if before[id] != h {
				changed++
			}
		}
		if changed != 1 {
			t.Errorf("%d records written, want the first batch's 1", changed)
		}
		if o := sr.open(); o != "cvelist" {
			t.Errorf("open %q, want cvelist", o)
		}
	})
	t.Run("nvd", func(t *testing.T) {
		t.Cleanup(schedule.SetSecBatch(1, 10000))
		sr := newSecRig(t)
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
		sr.ready()
		old := sr.runs()[security.NVD].Version
		oldFile, err := sr.st.NVDFileHash(t.Context(), lastYear)
		if err != nil {
			t.Fatal(err)
		}
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdTwoItems) })
		r := sr.lockLostRun(security.NVD, "sec_nvd", 1)
		if !strings.Contains(r.Run.Error, lockLost) || r.Version != old {
			t.Errorf("the run %+v, version %s (old %s)", r.Run, r.Version, old)
		}
		if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2025-1001'`); n != 0 {
			t.Error("the second batch was written")
		}
		if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2025-1000' AND modified_at::text LIKE '2026-03-01%'`); n != 1 {
			t.Error("the first batch is not there")
		}
		if h, err := sr.st.NVDFileHash(t.Context(), lastYear); err != nil || h != oldFile {
			t.Errorf("the year's file hash %q (%v), want the old one", h, err)
		}
		if o := sr.open(); o != "nvd" {
			t.Errorf("open %q, want nvd", o)
		}
	})
}

// A run that lost its lock after its last batch, while it wrote the step before the version
// (the CVE list's exploit levels, the NVD's year file), records no version; its mark stays.
func TestARunThatLostItsLockRecordsNoVersion(t *testing.T) {
	t.Run("cvelist", func(t *testing.T) {
		sr := newSecRig(t)
		sr.ready()
		sr.serveReleaseB()
		r := sr.lockLostRun(security.CVEList, "sec_exploit_levels", 1)
		if !strings.Contains(r.Run.Error, lockLost) || r.Version != archiveName {
			t.Errorf("the run %+v, version %s", r.Run, r.Version)
		}
		if o := sr.open(); o != "cvelist" {
			t.Errorf("open %q, want cvelist", o)
		}
	})
	t.Run("nvd", func(t *testing.T) {
		sr := newSecRig(t)
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdOld) })
		sr.ready()
		old := sr.runs()[security.NVD].Version
		sr.f.set(func() { sr.f.nvd[lastYear] = []byte(nvdTwoItems) })
		r := sr.lockLostRun(security.NVD, "sec_nvd_files", 1)
		if !strings.Contains(r.Run.Error, lockLost) || r.Version != old {
			t.Errorf("the run %+v, version %s (old %s)", r.Run, r.Version, old)
		}
		if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2025-1001'`); n != 1 {
			t.Error("the batches before the loss are not there")
		}
		if o := sr.open(); o != "nvd" {
			t.Errorf("open %q, want nvd", o)
		}
	})
}

// TestCVEListImportsHourlyDeltaWithoutRedownloadingBaseline covers:
//  1. Upgrading from an already-imported baseline-only version fetches only the delta.
//  2. Subsequent hourly deltas on the same day fetch only the new delta, never the baseline.
//  3. Re-running the same release does nothing ("no change").
//  4. A new midnight baseline on the next day downloads both the new baseline and its delta.
func TestCVEListImportsHourlyDeltaWithoutRedownloadingBaseline(t *testing.T) {
	sr := newSecRig(t)
	// First import: baseline only (as an existing database before delta support).
	if r := sr.importNow(security.CVEList); r.Run.Error != "" || r.Version != archiveName {
		t.Fatalf("initial baseline import: %+v", r)
	}
	if sr.f.hit("/archive/"+archiveName) != 1 {
		t.Fatalf("baseline downloads %d, want 1", sr.f.hit("/archive/"+archiveName))
	}

	// Same day, 1900Z delta adds a brand-new 6-digit CVE published after midnight.
	delta1Name := "2026-12-10_delta_CVEs_at_1900Z.zip"
	cveNew := `{"cveMetadata":{"cveId":"CVE-2026-143945","state":"PUBLISHED","datePublished":"2026-12-10T18:44:42.236Z","dateUpdated":"2026-12-10T18:54:09.018Z"},"containers":{"cna":{"title":"Node.js JSON.parse UAF","descriptions":[{"lang":"en","value":"Use-after-free in V8 JSON parser."}]}}}`
	sr.f.set(func() {
		sr.f.deltaName = delta1Name
		sr.f.delta = zipOf(t, map[string][]byte{"deltaCves/CVE-2026-143945.json": []byte(cveNew)})
	})
	r1 := sr.importNow(security.CVEList)
	if r1.Run.Error != "" || r1.Version != archiveName+"+"+delta1Name {
		t.Fatalf("delta 1: %+v", r1)
	}
	if !strings.HasPrefix(r1.Run.Result, "delta: 1 record, 1 changed, 0 not read ("+delta1Name+")") {
		t.Errorf("delta 1 result: %q", r1.Run.Result)
	}
	if sr.f.hit("/archive/"+archiveName) != 1 || sr.f.hit("/archive/"+delta1Name) != 1 {
		t.Fatalf("downloads after delta 1: baseline=%d delta=%d", sr.f.hit("/archive/"+archiveName), sr.f.hit("/archive/"+delta1Name))
	}
	if n := sr.count(`SELECT count(*) FROM sec_cves WHERE id = 'CVE-2026-143945' AND title = 'Node.js JSON.parse UAF'`); n != 1 {
		t.Fatalf("CVE-2026-143945 missing after delta 1: %d", n)
	}
	if counted(t, r1, "published") != 3 {
		t.Errorf("published count = %d, want 3", counted(t, r1, "published"))
	}

	// Same release again -> no change, no downloads.
	rSame := sr.importNow(security.CVEList)
	if rSame.Run.Error != "" || rSame.Run.Result != "no change ("+delta1Name+")"+wait("0") {
		t.Fatalf("same release: %+v", rSame)
	}
	if sr.f.hit("/archive/"+archiveName) != 1 || sr.f.hit("/archive/"+delta1Name) != 1 {
		t.Fatalf("unexpected download on unchanged release")
	}

	// Next hour (2000Z): cumulative delta still has CVE-2026-143945 (unchanged) + updated title on CVE-2025-1000.
	delta2Name := "2026-12-10_delta_CVEs_at_2000Z.zip"
	updated1000 := bytes.Replace(fixture(t, "cve/CVE-2025-1000.json"), []byte(`"A flaw in Widget."`), []byte(`"Updated flaw in Widget."`), 1)
	sr.f.set(func() {
		sr.f.deltaName = delta2Name
		sr.f.delta = zipOf(t, map[string][]byte{
			"deltaCves/CVE-2026-143945.json": []byte(cveNew),
			"deltaCves/CVE-2025-1000.json":   updated1000,
		})
	})
	r2 := sr.importNow(security.CVEList)
	if r2.Run.Error != "" || r2.Version != archiveName+"+"+delta2Name {
		t.Fatalf("delta 2: %+v", r2)
	}
	if !strings.HasPrefix(r2.Run.Result, "delta: 2 records, 1 changed, 0 not read ("+delta2Name+")") {
		t.Errorf("delta 2 result: %q", r2.Run.Result)
	}
	if sr.f.hit("/archive/"+archiveName) != 1 || sr.f.hit("/archive/"+delta2Name) != 1 {
		t.Fatalf("downloads after delta 2: baseline=%d delta2=%d", sr.f.hit("/archive/"+archiveName), sr.f.hit("/archive/"+delta2Name))
	}

	// Next day: new midnight baseline + new delta -> both are downloaded.
	day2Base := "2026-12-11_all_CVEs_at_midnight.zip.zip"
	day2Delta := "2026-12-11_delta_CVEs_at_0100Z.zip"
	sr.f.set(func() {
		sr.f.archiveName = day2Base
		sr.f.deltaName = day2Delta
		sr.f.delta = zipOf(t, nil) // empty delta
	})
	r3 := sr.importNow(security.CVEList)
	if r3.Run.Error != "" || r3.Version != day2Base+"+"+day2Delta {
		t.Fatalf("day 2: %+v", r3)
	}
	if sr.f.hit("/archive/"+day2Base) != 1 || sr.f.hit("/archive/"+day2Delta) != 1 {
		t.Fatalf("day 2 downloads: base=%d delta=%d", sr.f.hit("/archive/"+day2Base), sr.f.hit("/archive/"+day2Delta))
	}
}

// TestNVDImportsModifiedFeedAndPreservesFreshness covers:
//  1. Initial import reads yearly files and the rolling modified feed.
//  2. When only the modified feed changes, yearly .json.gz files are not downloaded again.
//  3. When a yearly file changes with an older lastModifiedDate than the modified feed, the
//     modified feed is re-read afterwards so fresher items are not overwritten by older yearly data.
func TestNVDImportsModifiedFeedAndPreservesFreshness(t *testing.T) {
	sr := newSecRig(t)
	modV1 := `{"vulnerabilities":[{"cve":{"id":"CVE-2026-143945","lastModified":"2026-12-10T19:18:16.647","vulnStatus":"Received","metrics":{"cvssMetricV30":[{"type":"Secondary","cvssData":{"version":"3.0","vectorString":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`
	sr.f.set(func() {
		sr.f.nvdModified = []byte(modV1)
		sr.f.nvdModifiedDate = "2026-12-10T16:00:06-05:00"
	})
	r1 := sr.importNow(security.NVD)
	if r1.Run.Error != "" || !strings.HasPrefix(r1.Run.Result, "2 of 2 years read + modified feed, 4 CVEs changed") {
		t.Fatalf("initial nvd + modified: %+v", r1)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2026-143945' AND cvss_score = 9.8 AND status = 'Received'`); n != 1 {
		t.Fatalf("CVE-2026-143945 missing from sec_nvd: %d", n)
	}

	// Only modified feed updates -> yearly .json.gz files stay at 1 hit.
	modV2 := `{"vulnerabilities":[{"cve":{"id":"CVE-2026-143945","lastModified":"2026-12-10T21:00:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV30":[{"type":"Primary","cvssData":{"version":"3.0","vectorString":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`
	sr.f.set(func() {
		sr.f.nvdModified = []byte(modV2)
		sr.f.nvdModifiedDate = "2026-12-10T18:00:06-05:00"
	})
	r2 := sr.importNow(security.NVD)
	if r2.Run.Error != "" || !strings.HasPrefix(r2.Run.Result, "modified feed read, 1 CVE changed") {
		t.Fatalf("modified-only update: %+v", r2)
	}
	if sr.f.hit(nvdPath(nvd.FirstYear, "json.gz")) != 1 || sr.f.hit(nvdPath(lastYear, "json.gz")) != 1 || sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz") != 2 {
		t.Fatalf("downloads: y1=%d y2=%d mod=%d", sr.f.hit(nvdPath(nvd.FirstYear, "json.gz")), sr.f.hit(nvdPath(lastYear, "json.gz")), sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz"))
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2026-143945' AND status = 'Analyzed'`); n != 1 {
		t.Fatalf("CVE-2026-143945 not updated to Analyzed: %d", n)
	}

	// Yearly file updates with an older snapshot (status=Received, earlier lastModifiedDate than modified feed).
	// The modified feed must be re-applied after it so status stays Analyzed.
	sr.f.set(func() {
		sr.f.nvd[lastYear] = []byte(modV1)
		sr.f.nvdYearDate = map[int]string{lastYear: "2026-12-10T15:00:00-05:00"}
	})
	r3 := sr.importNow(security.NVD)
	if r3.Run.Error != "" {
		t.Fatalf("yearly + modified replay: %+v", r3)
	}
	if sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz") != 3 {
		t.Fatalf("modified feed not re-read after older yearly file: hits=%d", sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz"))
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2026-143945' AND status = 'Analyzed'`); n != 1 {
		t.Fatalf("older yearly file overwrote newer modified record: %d", n)
	}

	// Nothing changed -> no change, no json.gz download.
	r4 := sr.importNow(security.NVD)
	if r4.Run.Error != "" || r4.Run.Result != "no change"+wait("0") {
		t.Fatalf("unchanged: %+v", r4)
	}
	if sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz") != 3 {
		t.Fatalf("unexpected modified download on no change: hits=%d", sr.f.hit("/nvd/nvdcve-2.0-modified.json.gz"))
	}

	// Regression: when a yearly file is strictly NEWER than a changed modified feed, the newer
	// yearly file must win over the older modified feed.
	modOlder := `{"vulnerabilities":[{"cve":{"id":"CVE-2026-143945","lastModified":"2026-12-11T07:50:00.000","vulnStatus":"Modified","metrics":{"cvssMetricV30":[{"type":"Primary","cvssData":{"version":"3.0","vectorString":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}`
	yearNewer := `{"vulnerabilities":[{"cve":{"id":"CVE-2026-143945","lastModified":"2026-12-11T08:04:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV30":[{"type":"Primary","cvssData":{"version":"3.0","vectorString":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.9,"baseSeverity":"CRITICAL"}}]}}}]}`
	sr.f.set(func() {
		sr.f.nvdModified = []byte(modOlder)
		sr.f.nvdModifiedDate = "2026-12-11T08:00:00Z"
		sr.f.nvd[lastYear] = []byte(yearNewer)
		sr.f.nvdYearDate = map[int]string{lastYear: "2026-12-11T08:05:00Z"}
	})
	r5 := sr.importNow(security.NVD)
	if r5.Run.Error != "" {
		t.Fatalf("newer yearly + older modified: %+v", r5)
	}
	if n := sr.count(`SELECT count(*) FROM sec_nvd WHERE cve_id = 'CVE-2026-143945' AND cvss_score = 9.9 AND status = 'Analyzed'`); n != 1 {
		t.Fatalf("older modified feed overwrote newer yearly file: %d", n)
	}

	// Regression: a transient 404 on nvdcve-2.0-modified.meta after it was previously imported
	// must keep sec_feeds.version stable and return "no change".
	versionBefore404 := r5.Version
	sr.f.set(func() { sr.f.nvdModified = nil })
	r6 := sr.importNow(security.NVD)
	if r6.Run.Error != "" || r6.Run.Result != "no change"+wait("0") || r6.Version != versionBefore404 {
		t.Fatalf("transient modified 404: result=%q version=%q (want %q) err=%q", r6.Run.Result, r6.Version, versionBefore404, r6.Run.Error)
	}
}

// TestCVEListDeltaEdgeCases covers:
//  1. Baseline + delta in the same run where delta updates a CVE just written by baseline.
//  2. Corrupt delta zip removes the corrupt delta file without updating sec_feeds.version.
//  3. An open import (sec_imports_open) with a delta release re-reads both baseline and delta.
func TestCVEListDeltaEdgeCases(t *testing.T) {
	sr := newSecRig(t)
	deltaName := "2026-12-10_delta_CVEs_at_1200Z.zip"
	updated1000 := bytes.Replace(fixture(t, "cve/CVE-2025-1000.json"), []byte(`"A flaw in Widget."`), []byte(`"Delta-updated flaw in Widget."`), 1)
	sr.f.set(func() {
		sr.f.deltaName = deltaName
		sr.f.delta = zipOf(t, map[string][]byte{
			"deltaCves/CVE-2025-1000.json": updated1000,
			// Unchanged copy of CVE-2024-6387 already in baseline must be skipped by updated known map.
			"deltaCves/CVE-2024-6387.json": fixture(t, "cve/CVE-2024-6387.json"),
		})
	})
	r1 := sr.importNow(security.CVEList)
	if r1.Run.Error != "" || r1.Version != archiveName+"+"+deltaName {
		t.Fatalf("baseline + delta in one run: %+v", r1)
	}
	if n := sr.count(`SELECT count(*) FROM sec_cves WHERE id = 'CVE-2025-1000' AND summary = 'Delta-updated flaw in Widget.'`); n != 1 {
		t.Fatalf("delta did not overwrite baseline record in same run: %d", n)
	}
	if counted(t, r1, "changed") != 4 || counted(t, r1, "unchanged") != 1 {
		t.Errorf("counts = %s, want changed=4 unchanged=1", r1.Counts)
	}

	// Corrupt delta zip fails, removes the bad file from cvelist-delta/, and keeps the old version.
	badDelta := "2026-12-10_delta_CVEs_at_1300Z.zip"
	sr.f.set(func() {
		sr.f.deltaName = badDelta
		sr.f.delta = []byte("not a zip")
	})
	rBad := sr.importNow(security.CVEList)
	if !strings.Contains(rBad.Run.Error, "unreadable archive") || rBad.Version != archiveName+"+"+deltaName {
		t.Fatalf("corrupt delta: %+v", rBad)
	}
	if entries, _ := os.ReadDir(filepath.Join(sr.cfg.TempDir, "cvelist-delta")); len(entries) != 0 {
		t.Fatalf("corrupt delta not removed: %v", entries)
	}

	// Open import on the same baseline+delta release re-reads both baseline and delta.
	sr.f.set(func() {
		sr.f.deltaName = deltaName
		sr.f.delta = zipOf(t, map[string][]byte{"deltaCves/CVE-2025-1000.json": updated1000})
	})
	if err := sr.st.OpenSecImport(t.Context(), string(security.CVEList), sr.clk.now()); err != nil {
		t.Fatal(err)
	}
	rRecover := sr.importNow(security.CVEList)
	if rRecover.Run.Error != "" || rRecover.Version != archiveName+"+"+deltaName {
		t.Fatalf("open recovery: %+v", rRecover)
	}
	if sr.f.hit("/archive/"+archiveName) != 2 || sr.f.hit("/archive/"+deltaName) != 2 {
		t.Fatalf("open recovery downloads: baseline=%d delta=%d, want 2 each", sr.f.hit("/archive/"+archiveName), sr.f.hit("/archive/"+deltaName))
	}
}
