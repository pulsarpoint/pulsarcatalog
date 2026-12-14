package cvelist

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

func fixture(t *testing.T, id string) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/cve/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAPublishedRecord(t *testing.T) {
	c, refused, err := Parse(fixture(t, "CVE-2024-6387"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "CVE-2024-6387" || c.State != "published" || c.Assigner != "redhat" ||
		c.Title != "Openssh: regresshion" || c.Summary != "A race condition in sshd." {
		t.Fatalf("record %+v", c)
	}
	if want := time.Date(2024, 7, 1, 12, 37, 25, 431_000_000, time.UTC); !c.Published.Equal(want) {
		t.Fatalf("published %v", c.Published)
	}
	if want := time.Date(2025, 9, 25, 3, 55, 18, 0, time.UTC); !c.Updated.Equal(want) {
		t.Fatalf("updated %v", c.Updated)
	}
	if !reflect.DeepEqual(c.CWEs, []string{"CWE-364"}) {
		t.Fatalf("cwes %v", c.CWEs)
	}
	if want := (security.CVSS{Version: "3.1", Score: 8.1, Severity: "high", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}); c.CVSS != want || c.CVSSSource != "cna" {
		t.Fatalf("cvss %+v %q", c.CVSS, c.CVSSSource)
	}
	wantAff := []security.NameAffected{
		{Vendor: "OpenBSD", Product: "OpenSSH", DefaultStatus: "unaffected", Version: "8.5p1", LessThan: "9.8p1", VersionType: "custom", Status: "affected"},
		{Vendor: "OpenBSD", Product: "OpenSSH", DefaultStatus: "unaffected", Version: "4.4p1", LessThanOrEqual: "4.4p1", VersionType: "custom", Status: "affected"},
		{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 9", DefaultStatus: "affected"},
	}
	if !reflect.DeepEqual(c.Affected, wantAff) {
		t.Fatalf("affected %+v", c.Affected)
	}
	wantCPE := []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "openbsd", Product: "openssh"}}
	if !reflect.DeepEqual(c.CPEs, wantCPE) || refused != 1 {
		t.Fatalf("cpes %+v refused %d", c.CPEs, refused)
	}
	sum := sha256.Sum256(fixture(t, "CVE-2024-6387"))
	if c.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash %q", c.Hash)
	}
}

func TestParseARejectedRecord(t *testing.T) {
	c, _, err := Parse(fixture(t, "CVE-2024-0002"))
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "rejected" || len(c.Affected) != 0 || len(c.CPEs) != 0 || c.Summary != "Not a vulnerability." {
		t.Fatalf("record %+v", c)
	}
}

func TestParseTakesAnADPScoreWhenThePublisherGivesNone(t *testing.T) {
	c, refused, err := Parse(fixture(t, "CVE-2025-1000"))
	if err != nil || refused != 0 {
		t.Fatalf("%v %d", err, refused)
	}
	if c.Title != "" || c.CVSSSource != "adp" || c.CVSS.Version != "3.1" || c.CVSS.Score != 9.8 || c.CVSS.Severity != "critical" {
		t.Fatalf("record %+v", c)
	}
	want := []security.CPEMatch{
		{Source: "cna", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0.1"},
		{Source: "adp", Part: "a", Vendor: "acme", Product: "widget_pro"},
	}
	if !reflect.DeepEqual(c.CPEs, want) {
		t.Fatalf("cpes %+v", c.CPEs)
	}
}

func TestParseHandlesZonelessDatesCVSSv2AndMultipleADPs(t *testing.T) {
	raw := `{"cveMetadata":{"cveId":"CVE-2019-1234","state":"PUBLISHED","datePublished":"2019-11-14T18:15:00"},
	"containers":{"cna":{"affected":[{"vendor":"x","product":"N/A","cpes":["cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"]}],
	  "metrics":[{"cvssV2_0":{"version":"2.0","baseScore":7.5,"vectorString":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}}]},
	 "adp":[{"affected":[{"cpes":["cpe:2.3:a:p:q:*:*:*:*:*:*:*:*"]}]},{"affected":[{"cpes":["cpe:2.3:a:r:s:*:*:*:*:*:*:*:*"]}]}]}}`
	c, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2019, 11, 14, 18, 15, 0, 0, time.UTC); !c.Published.Equal(want) || !c.Updated.IsZero() {
		t.Fatalf("dates %v %v", c.Published, c.Updated)
	}
	if c.CVSS.Version != "2.0" || c.CVSS.Severity != "high" || c.CVSSSource != "cna" {
		t.Fatalf("cvss %+v", c.CVSS)
	}
	if len(c.Affected) != 0 {
		t.Fatalf("affected %+v", c.Affected)
	}
	if len(c.CPEs) != 3 || c.CPEs[0].Source != "cna" || c.CPEs[1].Vendor != "p" || c.CPEs[2].Vendor != "r" {
		t.Fatalf("cpes %+v", c.CPEs)
	}
}

func TestParseRefusesWhatIsNotARecord(t *testing.T) {
	for _, raw := range []string{`{}`, `{"cveMetadata":{"state":"PUBLISHED"}}`, `{"cveMetadata":{"cveId":"CVE-1-2","state":"PUBLISHED"}}`, `{"cveMetadata":{"cveId":"CVE-2024-123","state":"PUBLISHED"}}`, `not json`} {
		if _, _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%q: no error", raw)
		}
	}
}

// The database refuses U+0000 in a text: a record holding one in a text it stores is refused.
func TestParseRefusesARecordWithUPlus0000InAText(t *testing.T) {
	for _, raw := range []string{
		`{"cveMetadata":{"cveId":"CVE-2024-5557","state":"PUBLISHED"},"containers":{"cna":{"title":"a\u0000b"}}}`,
		`{"cveMetadata":{"cveId":"CVE-2024-5557","state":"REJECTED"},"containers":{"cna":{"rejectedReasons":[{"lang":"en","value":"\u0000"}]}}}`,
		`{"cveMetadata":{"cveId":"CVE-2024-5557","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"v","product":"p\u0000"}]}}}`,
	} {
		if _, _, err := Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "CVE-2024-5557") {
			t.Errorf("%s: %v", raw, err)
		}
	}
	// a text that only reads "\u0000" is no U+0000
	if c, _, err := Parse([]byte(`{"cveMetadata":{"cveId":"CVE-2024-5557","state":"PUBLISHED"},"containers":{"cna":{"title":"\\u0000"}}}`)); err != nil || c.Title != `\u0000` {
		t.Errorf("an escaped backslash: %q %v", c.Title, err)
	}
	dir := t.TempDir()
	path := buildArchive(t, dir, map[string]string{"cves/2024/5xxx/CVE-2024-5557.json": `{"cveMetadata":{"cveId":"CVE-2024-5557","state":"PUBLISHED"},"containers":{"cna":{"title":"\u0000"}}}`})
	st, err := ReadArchive(t.Context(), path, nil, func(security.CVE) error { t.Error("passed on"); return nil })
	if err != nil || st != (Stats{Records: 1, Refused: 1}) {
		t.Fatalf("%+v %v", st, err)
	}
}

func buildArchive(t *testing.T, dir string, inner map[string]string) string {
	t.Helper()
	var innerBuf bytes.Buffer
	iw := zip.NewWriter(&innerBuf)
	for name, body := range inner {
		w, err := iw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := iw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "2026-12-10_all_CVEs_at_midnight.zip.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ow := zip.NewWriter(f)
	w, err := ow.Create("cves.zip")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(innerBuf.Bytes())
	if err := ow.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return path
}

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestReadArchive(t *testing.T) {
	dir := t.TempDir()
	rejected := fixture(t, "CVE-2024-0002")
	path := buildArchive(t, dir, map[string]string{
		"cves/2024/6xxx/CVE-2024-6387.json": string(fixture(t, "CVE-2024-6387")),
		"cves/2024/0xxx/CVE-2024-0002.json": string(rejected),
		"cves/2025/1xxx/CVE-2025-1000.json": string(fixture(t, "CVE-2025-1000")),
		"cves/delta.json":                   `{}`,
		"cves/deltaLog.json":                `[]`,
		"cves/2025/1xxx/CVE-2025-1001.json": "not json",
	})
	known := map[string]string{"CVE-2024-0002": hashOf(rejected), "CVE-2025-1000": "another hash"}
	got := map[string]security.CVE{}
	st, err := ReadArchive(t.Context(), path, known, func(c security.CVE) error { got[c.ID] = c; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if want := (Stats{Records: 4, Unchanged: 1, Refused: 1, CPERefused: 1}); st != want {
		t.Fatalf("stats %+v", st)
	}
	if len(got) != 2 || got["CVE-2024-6387"].Hash == "" || got["CVE-2025-1000"].Hash == "" {
		t.Fatalf("got %+v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("files left: %v", entries)
	}
}

func TestReadArchiveErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.zip.zip")
	os.WriteFile(bad, []byte("not a zip"), 0o644)
	if _, err := ReadArchive(t.Context(), bad, nil, func(security.CVE) error { return nil }); !errors.Is(err, ErrBadArchive) {
		t.Fatalf("bad outer: %v", err)
	}
	path := buildArchive(t, dir, map[string]string{"cves/2024/6xxx/CVE-2024-6387.json": string(fixture(t, "CVE-2024-6387"))})
	boom := errors.New("boom")
	if _, err := ReadArchive(t.Context(), path, nil, func(security.CVE) error { return boom }); !errors.Is(err, boom) || errors.Is(err, ErrBadArchive) {
		t.Fatalf("fn error: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("files left: %v", entries)
	}
	old := maxArchiveBytes
	maxArchiveBytes = 100
	defer func() { maxArchiveBytes = old }()
	if _, err := ReadArchive(t.Context(), path, nil, func(security.CVE) error { return nil }); !errors.Is(err, ErrBadArchive) || !strings.Contains(err.Error(), "100") {
		t.Fatalf("over cap: %v", err)
	}
}

// A stop ends the walk: before it (in the unpack) and between two entries, among records passed
// on or only hashed, with the context's error (the archive is not called unreadable, so it is
// kept) and no inner zip left beside it.
func TestACancelledWalkStopsWithTheContextsError(t *testing.T) {
	dir := t.TempDir()
	ids := []string{"CVE-2024-6387", "CVE-2024-0002", "CVE-2025-1000"}
	var entries [][2]string
	for _, id := range ids {
		entries = append(entries, [2]string{"cves/" + id + ".json", string(fixture(t, id))})
	}
	path := buildArchiveInOrder(t, dir, entries)
	left := func(what string) {
		t.Helper()
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("%s: files left: %v", what, entries)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	st, err := ReadArchive(ctx, path, nil, func(security.CVE) error { calls++; return nil })
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrBadArchive) || calls != 0 || st.Records != 0 {
		t.Fatalf("cancelled before: %v, %d calls, %+v", err, calls, st)
	}
	left("cancelled before")

	// the first record is passed on and the stop comes; the next two are unchanged (only hashed)
	known := map[string]string{ids[1]: hashOf(fixture(t, ids[1])), ids[2]: hashOf(fixture(t, ids[2]))}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	calls = 0
	st, err = ReadArchive(ctx, path, known, func(security.CVE) error { calls++; cancel(); return nil })
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrBadArchive) || calls != 1 || st != (Stats{Records: 1, CPERefused: 1}) {
		t.Fatalf("cancelled during: %v, %d calls, %+v", err, calls, st)
	}
	left("cancelled during")
}

// A record over maxRecordBytes is refused (counted as not read), one at it is read.
func TestARecordOverTheCapIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := buildArchive(t, dir, map[string]string{
		"cves/2024/6xxx/CVE-2024-6387.json": string(fixture(t, "CVE-2024-6387")), // 1,199 bytes
		"cves/2025/1xxx/CVE-2025-1000.json": string(fixture(t, "CVE-2025-1000")), // 976 bytes
	})
	old := maxRecordBytes
	maxRecordBytes = int64(len(fixture(t, "CVE-2025-1000")))
	t.Cleanup(func() { maxRecordBytes = old })
	var got []string
	st, err := ReadArchive(t.Context(), path, nil, func(c security.CVE) error { got = append(got, c.ID); return nil })
	if err != nil || st.Records != 2 || st.Refused != 1 || len(got) != 1 || got[0] != "CVE-2025-1000" {
		t.Fatalf("%v %+v %v", err, st, got)
	}
}

// buildArchiveInOrder is buildArchive with the inner zip's entries in the order given.
func buildArchiveInOrder(t *testing.T, dir string, entries [][2]string) string {
	t.Helper()
	var innerBuf bytes.Buffer
	iw := zip.NewWriter(&innerBuf)
	for _, e := range entries {
		w, err := iw.Create(e[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := iw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "2026-12-10_all_CVEs_at_midnight.zip.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ow := zip.NewWriter(f)
	w, err := ow.Create("cves.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(innerBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(ow.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLatestFindsTheMidnightAsset(t *testing.T) {
	var path, accept, ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, accept, ua = r.URL.Path, r.Header.Get("Accept"), r.Header.Get("User-Agent")
		fmt.Fprint(w, `{"assets":[{"name":"2026-12-10_delta_CVEs_at_midnight.zip","browser_download_url":"http://x/1","size":1},
		{"name":"2026-12-10_all_CVEs_at_midnight.zip.zip","browser_download_url":"http://x/2","size":694939266},
		{"name":"notes.txt","browser_download_url":"http://x/3","size":3}]}`)
	}))
	defer srv.Close()
	rel, err := Latest(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if rel != (Release{Name: "2026-12-10_all_CVEs_at_midnight.zip.zip", URL: "http://x/2", Size: 694939266}) {
		t.Fatalf("release %+v", rel)
	}
	if path != "/repos/CVEProject/cvelistV5/releases/latest" || accept != "application/vnd.github+json" || ua != "pulsarcatalog" {
		t.Fatalf("%q %q %q", path, accept, ua)
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"assets":[{"name":"a.zip","browser_download_url":"u","size":1}]}`)
	}))
	defer srv2.Close()
	if _, err := Latest(t.Context(), srv2.Client(), srv2.URL); err == nil {
		t.Fatal("no asset: no error")
	}
}

// An answer over the cap fails with an error that names the cap; one at the cap is read.
func TestAReleaseAnswerOverTheCapIsRefused(t *testing.T) {
	answer := func(size int) string {
		head := `{"assets":[{"name":"` + relName + `","browser_download_url":"https://github.com/CVEProject/cvelistV5/releases/download/x/` + relName + `","size":1}],"body":"`
		return head + strings.Repeat("x", size-len(head)-2) + `"}`
	}
	for _, c := range []struct {
		size int
		ok   bool
	}{{maxAPIAnswer, true}, {maxAPIAnswer + 1, false}} {
		body := answer(c.size)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		_, err := Latest(t.Context(), srv.Client(), srv.URL)
		srv.Close()
		if c.ok && err != nil {
			t.Errorf("%d bytes: %v", c.size, err)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), fmt.Sprintf("cap of %d bytes", maxAPIAnswer))) {
			t.Errorf("%d bytes: %v", c.size, err)
		}
	}
}

func downloadServer(t *testing.T, body []byte, hits *atomic.Int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("User-Agent") != "pulsarcatalog" {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const relName = "2026-12-10_all_CVEs_at_midnight.zip.zip"

func TestDownloadUsesAFileOfTheRightSize(t *testing.T) {
	var hits atomic.Int32
	srv := downloadServer(t, []byte("hello"), &hits)
	dir := t.TempDir()
	rel := Release{Name: relName, URL: srv.URL, Size: 5}
	p1, err := Download(t.Context(), srv.Client(), srv.URL, rel, dir)
	if err != nil || hits.Load() != 1 {
		t.Fatalf("first: %v hits %d", err, hits.Load())
	}
	p2, err := Download(t.Context(), srv.Client(), srv.URL, rel, dir)
	if err != nil || hits.Load() != 1 || p1 != p2 {
		t.Fatalf("second: %v hits %d %q %q", err, hits.Load(), p1, p2)
	}
	if b, _ := os.ReadFile(p2); string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
}

func TestAnArchiveOfTheWrongSizeIsDownloadedAgain(t *testing.T) {
	var hits atomic.Int32
	srv := downloadServer(t, []byte("hello"), &hits)
	dir := t.TempDir()
	rel := Release{Name: relName, URL: srv.URL, Size: 5}
	p, err := Download(t.Context(), srv.Client(), srv.URL, rel, dir)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte("hel"), 0o644)
	if _, err := Download(t.Context(), srv.Client(), srv.URL, rel, dir); err != nil || hits.Load() != 2 {
		t.Fatalf("%v hits %d", err, hits.Load())
	}
	if b, _ := os.ReadFile(p); string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
}

func TestADownloadCutShortIsAnErrorAndLeavesNoFile(t *testing.T) {
	for name, size := range map[string]int64{"short": 10, "long": 3} {
		var hits atomic.Int32
		srv := downloadServer(t, []byte("hello"), &hits)
		dir := t.TempDir()
		p, err := Download(t.Context(), srv.Client(), srv.URL, Release{Name: relName, URL: srv.URL, Size: size}, dir)
		if err == nil {
			t.Fatalf("%s: no error (%s)", name, p)
		}
		if entries, _ := os.ReadDir(filepath.Join(dir, "cvelist")); len(entries) != 0 {
			t.Fatalf("%s: files left %v", name, entries)
		}
	}
}

func TestDownloadRefusesOverCapOrBadNameAndCleansStaleFiles(t *testing.T) {
	var hits atomic.Int32
	srv := downloadServer(t, []byte("hello"), &hits)
	dir := t.TempDir()
	_, err := Download(t.Context(), srv.Client(), srv.URL, Release{Name: relName, URL: srv.URL, Size: maxArchiveBytes + 1}, dir)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprint(maxArchiveBytes)) {
		t.Fatalf("over cap: %v", err)
	}
	if _, err := Download(t.Context(), srv.Client(), srv.URL, Release{Name: "../x", URL: srv.URL, Size: 5}, dir); err == nil {
		t.Fatal("bad name: no error")
	}
	if hits.Load() != 0 {
		t.Fatal("a request was made")
	}
	// stale files of the same prefix go; the same name and size stays; unrelated files stay.
	old := filepath.Join(dir, "cvelist", "2026-12-09_all_CVEs_at_midnight.zip.zip")
	part := filepath.Join(dir, "cvelist", "x.part")
	inner := filepath.Join(dir, "cvelist", "2026-12-09_all_CVEs_at_midnight.zip.zip.inner")
	other := filepath.Join(dir, "unrelated.txt")
	os.MkdirAll(filepath.Join(dir, "cvelist"), 0o755)
	for _, p := range []string{old, part, inner, other} {
		os.WriteFile(p, []byte("x"), 0o644)
	}
	p, err := Download(t.Context(), srv.Client(), srv.URL, Release{Name: relName, URL: srv.URL, Size: 5}, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{old, part, inner} {
		if _, err := os.Stat(gone); err == nil {
			t.Errorf("%s still there", gone)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("unrelated file removed")
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("archive missing")
	}
}

// The archive is downloaded only from the CVE list's release downloads on GitHub.
func TestAnArchiveOutsideTheReleaseDownloadsIsRefused(t *testing.T) {
	var hits atomic.Int32
	srv := downloadServer(t, []byte("hello"), &hits)
	for _, url := range []string{srv.URL + "/x", "https://github.com.evil.example/CVEProject/cvelistV5/releases/download/x",
		"http://github.com/CVEProject/cvelistV5/releases/download/x", "https://github.com/someone/else/releases/download/x"} {
		_, err := Download(t.Context(), srv.Client(), Downloads, Release{Name: relName, URL: url, Size: 5}, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), Downloads) {
			t.Errorf("%s: %v", url, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests made", hits.Load())
	}
	if Downloads != "https://github.com/CVEProject/cvelistV5/releases/download/" {
		t.Errorf("Downloads %q", Downloads)
	}
}

// Sources built without the downloads prefix fail before any request: an empty prefix would
// let every address through.
func TestAnEmptyDownloadsPrefixIsAnError(t *testing.T) {
	var hits atomic.Int32
	srv := downloadServer(t, []byte("hello"), &hits)
	_, err := Download(t.Context(), srv.Client(), "", Release{Name: relName, URL: srv.URL, Size: 5}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "the download address prefix is not set") {
		t.Errorf("empty prefix: %v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests made", hits.Load())
	}
}

func TestParseSkipsAScoreWithoutAVersion(t *testing.T) {
	raw := `{"cveMetadata":{"cveId":"CVE-2024-5555","state":"PUBLISHED"},
	"containers":{"cna":{"metrics":[{"cvssV3_1":{"baseScore":5.0,"baseSeverity":"MEDIUM"}},{"cvssV2_0":{"version":"2.0","baseScore":7.5,"vectorString":"AV:N"}}]}}}`
	c, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.CVSS.Version != "2.0" || c.CVSS.Score != 7.5 || c.CVSSSource != "cna" {
		t.Fatalf("cvss %+v %q", c.CVSS, c.CVSSSource)
	}
	raw = `{"cveMetadata":{"cveId":"CVE-2024-5556","state":"PUBLISHED"},
	"containers":{"cna":{"metrics":[{"cvssV3_1":{"baseScore":5.0}}]}}}`
	c, _, err = Parse([]byte(raw))
	if err != nil || c.CVSS != (security.CVSS{}) || c.CVSSSource != "" {
		t.Fatalf("%+v %q %v", c.CVSS, c.CVSSSource, err)
	}
}

func TestReadArchiveRefusesARecordUnderAnotherFileName(t *testing.T) {
	dir := t.TempDir()
	path := buildArchive(t, dir, map[string]string{"cves/2024/6xxx/CVE-2024-6387.json": string(fixture(t, "CVE-2025-1000"))})
	n := 0
	st, err := ReadArchive(t.Context(), path, nil, func(security.CVE) error { n++; return nil })
	if err != nil || n != 0 || st.Records != 1 || st.Refused != 1 {
		t.Fatalf("%+v %d %v", st, n, err)
	}
}

func TestTheRecordsSSVCIsRead(t *testing.T) {
	c, _, err := Parse(fixture(t, "CVE-2024-3400"))
	if err != nil {
		t.Fatal(err)
	}
	want := security.SSVC{Exploitation: "active", Automatable: "yes", TechnicalImpact: "total",
		At: time.Date(2024, 4, 17, 4, 0, 13, 543_064_000, time.UTC)}
	if c.SSVC != want {
		t.Fatalf("ssvc %+v", c.SSVC)
	}
	if c.CVSSSource != "" {
		t.Fatalf("the SSVC metric changed the score: %q", c.CVSSSource)
	}
}

func TestSSVCIsReadOnlyFromCISA(t *testing.T) {
	raw := strings.Replace(string(fixture(t, "CVE-2024-3400")), `"shortName": "CISA-ADP"`, `"shortName": "SomeoneElse"`, 1)
	c, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.SSVC != (security.SSVC{}) {
		t.Fatalf("ssvc %+v", c.SSVC)
	}
}

func TestAnSSVCValueOutsideTheListIsDropped(t *testing.T) {
	raw := strings.Replace(string(fixture(t, "CVE-2024-3400")), `{"Exploitation": "active"}`, `{"Exploitation": "maybe"}`, 1)
	dir := t.TempDir()
	path := buildArchive(t, dir, map[string]string{"cves/2024/3xxx/CVE-2024-3400.json": raw})
	var got security.CVE
	st, err := ReadArchive(t.Context(), path, nil, func(c security.CVE) error { got = c; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.SSVC.Exploitation != "" || got.SSVC.Automatable != "yes" || got.SSVC.TechnicalImpact != "total" {
		t.Fatalf("ssvc %+v", got.SSVC)
	}
	if st.SSVC != 1 || st.SSVCRefused != 1 {
		t.Fatalf("stats %+v", st)
	}
	// Values are compared lower-cased.
	c, _, err := Parse([]byte(strings.Replace(string(fixture(t, "CVE-2024-3400")), `"active"`, `"Active"`, 1)))
	if err != nil || c.SSVC.Exploitation != "active" {
		t.Fatalf("%+v %v", c.SSVC, err)
	}
}

func TestARejectedRecordHasNoSSVC(t *testing.T) {
	raw := strings.Replace(string(fixture(t, "CVE-2024-3400")), `"PUBLISHED"`, `"REJECTED"`, 1)
	c, _, err := Parse([]byte(raw))
	if err != nil || c.State != "rejected" {
		t.Fatalf("%+v %v", c, err)
	}
	if c.SSVC != (security.SSVC{}) {
		t.Fatalf("ssvc %+v", c.SSVC)
	}
}

// An odd shape in a container's providerMetadata or in a metric's other costs the SSVC
// assessment at most: the record is still read, with its score.
func TestAnOddSSVCShapeNeverCostsTheRecord(t *testing.T) {
	base := string(fixture(t, "CVE-2025-1000"))
	for name, adp := range map[string]string{
		"other is a string":          `{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":"x"}]}`,
		"other's type is a number":   `{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":7}}]}`,
		"providerMetadata is a list": `{"providerMetadata":["CISA-ADP"],"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"}]}}}]}`,
		"shortName is a number":      `{"providerMetadata":{"shortName":7}}`,
		"content is a string":        `{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":"x"}}]}`,
	} {
		raw := strings.Replace(base, `"adp":[`, `"adp":[`+adp+`,`, 1)
		if raw == base {
			t.Fatal("the fixture has no adp list")
		}
		c, _, err := Parse([]byte(raw))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.CVSSSource != "adp" || c.CVSS.Score != 9.8 {
			t.Errorf("%s: score %+v %q", name, c.CVSS, c.CVSSSource)
		}
		if c.SSVC != (security.SSVC{}) {
			t.Errorf("%s: ssvc %+v", name, c.SSVC)
		}
	}
}

// A value that is not a string is a refused value; the metric's other values are kept, and a
// later ssvc metric is not read in its place.
func TestAnSSVCValueThatIsNotAStringIsRefused(t *testing.T) {
	raw := strings.Replace(string(fixture(t, "CVE-2024-3400")), `{"Automatable": "yes"}`, `{"Automatable": true}`, 1)
	raw = strings.Replace(raw, `{"other": {"type": "kev"`,
		`{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}, {"Automatable": "no"}]}}},
          {"other": {"type": "kev"`, 1)
	dir := t.TempDir()
	path := buildArchive(t, dir, map[string]string{"cves/2024/3xxx/CVE-2024-3400.json": raw})
	var got security.CVE
	st, err := ReadArchive(t.Context(), path, nil, func(c security.CVE) error { got = c; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got.SSVC.Exploitation != "active" || got.SSVC.Automatable != "" || got.SSVC.TechnicalImpact != "total" || got.SSVC.At.IsZero() {
		t.Fatalf("ssvc %+v", got.SSVC)
	}
	if st.Records != 1 || st.Refused != 0 || st.SSVC != 1 || st.SSVCRefused != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Postgres refuses a time before year 1, and one such time would fail the whole batch: in the
// SSVC metric it is no time, in the record's own dates it refuses the record.
func TestAYearBeforeOneIsNeverATime(t *testing.T) {
	fx := string(fixture(t, "CVE-2024-3400"))
	c, _, err := Parse([]byte(strings.Replace(fx, `"timestamp": "2024-04-17T04:00:13.543064Z"`, `"timestamp": "0000-01-01T00:00:00Z"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.SSVC.At.IsZero() || c.SSVC.Exploitation != "active" {
		t.Fatalf("ssvc %+v", c.SSVC)
	}
	// Year 1 in a zone east of UTC is year 0 in UTC.
	c, _, err = Parse([]byte(strings.Replace(fx, `"timestamp": "2024-04-17T04:00:13.543064Z"`, `"timestamp": "0001-01-01T00:30:00+01:00"`, 1)))
	if err != nil || !c.SSVC.At.IsZero() {
		t.Fatalf("%+v %v", c.SSVC, err)
	}
	for _, field := range []string{`"datePublished": "2024-04-12T08:22:41.682Z"`, `"dateUpdated": "2024-08-14T19:22:33.000Z"`} {
		name := field[:strings.Index(field, ":")]
		for _, year0 := range []string{name + `: "0000-04-12T08:22:41.682Z"`, name + `: "0000-04-12T08:22:41"`} {
			if _, _, err := Parse([]byte(strings.Replace(fx, field, year0, 1))); err == nil {
				t.Errorf("%s: no error", year0)
			}
		}
	}
	// Year 1 itself is a time Postgres stores.
	c, _, err = Parse([]byte(strings.Replace(fx, `"2024-04-12T08:22:41.682Z"`, `"0001-01-01T00:00:00Z"`, 1)))
	if err != nil || c.Published.Year() != 1 {
		t.Fatalf("%v %v", c.Published, err)
	}
}
