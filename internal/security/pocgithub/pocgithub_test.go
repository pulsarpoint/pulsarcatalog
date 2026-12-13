package pocgithub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

type member struct {
	name     string
	body     string
	typeflag byte
}

func archive(t *testing.T, members ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: m.typeflag, Mode: 0o644}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(m.body))
		}
		if h.Typeflag == tar.TypeSymlink {
			h.Linkname = "target"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(m.body)); err != nil {
				t.Fatal(err)
			}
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

func serve(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "pulsarcatalog" {
			t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fetch(t *testing.T, body []byte) ([]security.Exploit, security.ExploitStats, error) {
	t.Helper()
	srv := serve(t, body)
	_, rows, stats, err := Fetch(context.Background(), srv.Client(), srv.URL)
	return rows, stats, err
}

const log4j = `[
 {"id":1,"full_name":"a/log4j-poc","html_url":"https://github.com/a/log4j-poc","description":"d","created_at":"2021-12-09T15:27:38Z","stargazers_count":90},
 {"id":2,"full_name":"b/other","html_url":"https://github.com/b/other","description":null,"created_at":"2021-12-10T01:00:00Z","stargazers_count":3}
]`

func TestFetchReadsTheArchive(t *testing.T) {
	data := archive(t, member{name: "PoC-in-GitHub-master/2021/CVE-2021-44228.json", body: log4j})
	srv := serve(t, data)
	version, rows, stats, err := Fetch(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || stats.Entries != 2 || stats.Skipped != 0 {
		t.Fatalf("rows %d, stats %+v", len(rows), stats)
	}
	r := rows[0]
	if r.CVE != "CVE-2021-44228" || r.Level != security.LevelUnverified || r.SourceID != "a/log4j-poc" ||
		r.Title != "a/log4j-poc" || r.URL != "https://github.com/a/log4j-poc" || r.Published != "2021-12-09" {
		t.Fatalf("row %+v", r)
	}
	if !strings.Contains(string(r.Details), `"stargazers_count":90`) || !strings.Contains(string(r.Details), `"full_name":"a/log4j-poc"`) {
		t.Fatalf("details %s", r.Details)
	}
	if len(version) != 64 {
		t.Fatalf("version %q", version)
	}
	v2, _, _, _ := Fetch(context.Background(), srv.Client(), srv.URL)
	if v2 != version {
		t.Fatal("version is not stable")
	}
}

func TestOnlyCVEFilesAreRead(t *testing.T) {
	one := `[{"full_name":"a/b"}]`
	data := archive(t,
		member{name: "root/README.md", body: one},
		member{name: "root/2021/notes.json", body: one},
		member{name: "root/2021/../x/CVE-2021-1000.json", body: one},
		member{name: "root/2021/CVE-2021-2000.json", typeflag: tar.TypeSymlink},
		member{name: "root/2021/CVE-2021-3000.json/", typeflag: tar.TypeDir},
		member{name: "root/2021/CVE-2021-4000.json", body: one},
	)
	rows, stats, err := fetch(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].CVE != "CVE-2021-4000" || stats.Entries != 1 {
		t.Fatalf("rows %+v, stats %+v", rows, stats)
	}
}

func TestTheCVEIsTheOneInTheFileName(t *testing.T) {
	data := archive(t, member{name: "root/2024/CVE-2024-3400.json", body: `[{"full_name":"x/y","cve":"CVE-1999-0001"}]`})
	rows, _, err := fetch(t, data)
	if err != nil || len(rows) != 1 || rows[0].CVE != "CVE-2024-3400" {
		t.Fatalf("rows %+v, err %v", rows, err)
	}
}

func TestOnlyGitHubLinksAreKept(t *testing.T) {
	data := archive(t, member{name: "root/2024/CVE-2024-1000.json", body: `[
	 {"full_name":"a/1","html_url":"javascript:alert(1)","created_at":"yesterday"},
	 {"full_name":"a/2","html_url":"http://github.com/a/b"},
	 {"full_name":"a/3","html_url":"https://github.com.evil.example/a/b"},
	 {"full_name":"a/4","html_url":"https://github.com/a/4"}]`})
	rows, stats, err := fetch(t, data)
	if err != nil || len(rows) != 4 || stats.Skipped != 0 {
		t.Fatalf("rows %d, stats %+v, err %v", len(rows), stats, err)
	}
	for i, want := range []string{"", "", "", "https://github.com/a/4"} {
		if rows[i].URL != want {
			t.Errorf("row %d URL %q", i, rows[i].URL)
		}
	}
	if rows[0].Published != "" {
		t.Errorf("Published %q", rows[0].Published)
	}
}

func TestAFileThatIsNotAListIsCounted(t *testing.T) {
	data := archive(t,
		member{name: "root/2024/CVE-2024-1000.json", body: `{}`},
		member{name: "root/2024/CVE-2024-2000.json", body: `[{"description":"no name"},{"full_name":"a/b"},"text"]`},
	)
	rows, stats, err := fetch(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || stats.Skipped != 3 || stats.Entries != 3 {
		t.Fatalf("rows %d, stats %+v", len(rows), stats)
	}
}

func TestARepositoryListedTwiceGivesOneRow(t *testing.T) {
	data := archive(t, member{name: "root/2024/CVE-2024-1000.json",
		body: `[{"full_name":"a/b","description":"first"},{"full_name":"a/b","description":"second"}]`})
	rows, _, err := fetch(t, data)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Details), "first") {
		t.Fatalf("rows %+v, err %v", rows, err)
	}
}

func TestARepositoryWithANULIsSkipped(t *testing.T) {
	data := archive(t, member{name: "root/2024/CVE-2024-1000.json",
		body: `[{"full_name":"a/b","description":"a\u0000b"},{"full_name":"a/c"},{"full_name":"a/d","n":1e999999}]`})
	rows, stats, err := fetch(t, data)
	if err != nil || len(rows) != 1 || stats.Skipped != 2 {
		t.Fatalf("rows %d, stats %+v, err %v", len(rows), stats, err)
	}
}

func TestTheCapsAreEnforced(t *testing.T) {
	one := `[{"full_name":"a/b"}]`
	data := archive(t,
		member{name: "root/2024/CVE-2024-1000.json", body: one},
		member{name: "root/2024/CVE-2024-2000.json", body: one},
	)
	for name, tc := range map[string]struct {
		lower func() func()
		want  string
	}{
		"unpacked": {func() func() { o := maxUnpacked; maxUnpacked = 30; return func() { maxUnpacked = o } }, "unpacked"},
		"files":    {func() func() { o := maxFiles; maxFiles = 1; return func() { maxFiles = o } }, "CVE files"},
		"bytes":    {func() func() { o := maxBytes; maxBytes = 50; return func() { maxBytes = o } }, "cap of 50"},
	} {
		restore := tc.lower()
		_, _, err := fetch(t, data)
		restore()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestMembersNotReadDoNotCountAgainstTheCaps(t *testing.T) {
	big := strings.Repeat("x", 5000)
	data := archive(t,
		member{name: "root/README.md", body: big},
		member{name: "root/2024/CVE-2024-1000.json", body: `[{"full_name":"a/b"}]`},
	)
	o := maxUnpacked
	maxUnpacked = 100
	defer func() { maxUnpacked = o }()
	if rows, _, err := fetch(t, data); err != nil || len(rows) != 1 {
		t.Fatalf("rows %d, err %v", len(rows), err)
	}
}

func TestAnArchiveWithoutCVEFilesIsRefused(t *testing.T) {
	if _, _, err := fetch(t, archive(t, member{name: "root/README.md", body: "x"})); err == nil || !strings.Contains(err.Error(), "no CVE files") {
		t.Errorf("readme only: %v", err)
	}
	if _, _, err := fetch(t, []byte("this is not gzip")); err == nil {
		t.Error("not gzip: accepted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if _, _, _, err := Fetch(context.Background(), srv.Client(), srv.URL); err == nil || !strings.Contains(err.Error(), "503") {
		t.Errorf("503: %v", err)
	}
}

// lyingArchive is a small CVE member followed by a CVE member whose header (base-256 size field)
// declares size bytes and has no body, so a reader that trusts the size fails at once instead of
// running away.
func lyingArchive(t *testing.T, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	one := `[{"full_name":"a/b"}]`
	if err := tw.WriteHeader(&tar.Header{Name: "root/2024/CVE-2024-1000.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(one))}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(one))
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	blk := make([]byte, 512)
	copy(blk, "root/2024/CVE-2024-2000.json")
	copy(blk[100:], "0000644\x00")
	copy(blk[108:], "0000000\x00")
	copy(blk[116:], "0000000\x00")
	blk[124] = 0x80
	for i := 0; i < 8; i++ {
		blk[135-i] = byte(size >> (8 * i))
	}
	copy(blk[136:], "00000000000\x00")
	blk[156] = '0'
	copy(blk[257:], "ustar\x0000")
	for i := 148; i < 156; i++ {
		blk[i] = ' '
	}
	sum := 0
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[148:], fmt.Sprintf("%06o\x00 ", sum))
	gz.Write(blk)
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestALyingSizeIsRefusedBeforeItIsAdded(t *testing.T) {
	_, _, err := fetch(t, lyingArchive(t, math.MaxInt64))
	if err == nil || !strings.Contains(err.Error(), "unpacked bytes") {
		t.Fatalf("err %v", err)
	}
}

func TestTheRowsCapIsEnforced(t *testing.T) {
	data := archive(t, member{name: "root/2024/CVE-2024-1000.json", body: `[{"full_name":"a/1"},{"x":1},{"full_name":"a/2"}]`})
	o := maxRows
	maxRows = 2
	defer func() { maxRows = o }()
	if _, _, err := fetch(t, data); err == nil || !strings.Contains(err.Error(), "more than 2 repositories") {
		t.Fatalf("err %v", err)
	}
}
