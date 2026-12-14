package wappalyzer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const goodRef = "0123456789abcdef0123456789abcdef01234567"

type ent struct {
	name, body, link string
	typ              byte
}

func makeTarGz(t *testing.T, ents []ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func serve(t *testing.T, data []byte, path *string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path != nil {
			*path = r.URL.Path
		}
		w.Write(data)
	}))
	t.Cleanup(s.Close)
	return s
}

func goodEnts() []ent {
	p := "webappanalyzer-" + goodRef + "/"
	return []ent{
		{name: p, typ: tar.TypeDir},
		{name: p + "README.md", body: "hi"},
		{name: p + "src/", typ: tar.TypeDir},
		{name: p + "src/categories.json", body: `{"22":{"groups":[],"name":"Web servers","priority":8}}`},
		{name: p + "src/technologies/n.json", body: `{"Nginx":{"cats":[22]}}`},
		{name: p + "other/evil", typ: tar.TypeSymlink, link: "/etc/passwd"},
	}
}

func TestFetchUnpacksSrc(t *testing.T) {
	var path string
	s := serve(t, makeTarGz(t, goodEnts()), &path)
	dir := t.TempDir()
	fsys, err := testRemote(s.URL).Fetch(context.Background(), goodRef, dir)
	if err != nil {
		t.Fatal(err)
	}
	if path != "/enthec/webappanalyzer/tar.gz/"+goodRef {
		t.Fatalf("path %q", path)
	}
	got, err := fs.ReadFile(fsys, "technologies/n.json")
	if err != nil || string(got) != `{"Nginx":{"cats":[22]}}` {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err == nil {
		t.Fatal("non-src file extracted")
	}
}

func TestFetchRefusesRef(t *testing.T) {
	called := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer s.Close()
	for _, ref := range []string{"main", strings.Repeat("a", 39), strings.Repeat("g", 40), ""} {
		if _, err := testRemote(s.URL).Fetch(context.Background(), ref, t.TempDir()); err == nil {
			t.Errorf("ref %q accepted", ref)
		}
	}
	if called {
		t.Fatal("request made")
	}
}

func TestFetchRefusesUnsafeEntries(t *testing.T) {
	p := "webappanalyzer-" + goodRef + "/src/"
	cases := map[string]ent{
		"dotdot":   {name: p + "../x", body: "x"},
		"abs":      {name: p + "/etc/x", body: "x"},
		"symlink":  {name: p + "a", typ: tar.TypeSymlink, link: "/etc/passwd"},
		"hardlink": {name: p + "a", typ: tar.TypeLink, link: "b"},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "out")
			s := serve(t, makeTarGz(t, []ent{e}), nil)
			if _, err := testRemote(s.URL).Fetch(context.Background(), goodRef, dir); err == nil {
				t.Fatal("unsafe entry accepted")
			}
			if _, err := os.Stat(filepath.Join(parent, "x")); err == nil {
				t.Fatal("file escaped dir")
			}
		})
	}
}

func TestFetchSizeCap(t *testing.T) {
	old := maxUnpacked
	maxUnpacked = 10
	defer func() { maxUnpacked = old }()
	s := serve(t, makeTarGz(t, goodEnts()), nil)
	if _, err := testRemote(s.URL).Fetch(context.Background(), goodRef, t.TempDir()); err == nil {
		t.Fatal("size cap not enforced")
	}
}

// A header may claim any size. One so large that the sum of the sizes would overflow is over
// the cap like any other, and nothing of the entry is read.
func TestFetchSizeCapWithAHeaderThatOverflows(t *testing.T) {
	var raw bytes.Buffer
	gz := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gz)
	p := "webappanalyzer-" + goodRef + "/src/"
	if err := tw.WriteHeader(&tar.Header{Name: p + "a.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: p + "b.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: math.MaxInt64 - 1, Format: tar.FormatPAX}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err == nil { // the entry's bytes are not there: the stream ends here
		t.Fatal("the test's stream is whole")
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	s := serve(t, raw.Bytes(), nil)
	_, err := testRemote(s.URL).Fetch(context.Background(), goodRef, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "unpacked size is over") {
		t.Fatalf("%v, want the error of the size cap", err)
	}
}

func TestFetchHTTPError(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	if _, err := testRemote(s.URL).Fetch(context.Background(), goodRef, t.TempDir()); err == nil {
		t.Fatal("404 accepted")
	}
}

func TestFetchTruncatedGzip(t *testing.T) {
	data := makeTarGz(t, goodEnts())
	s := serve(t, data[:len(data)-8], nil) // the CRC and length trailer is cut off
	if _, err := testRemote(s.URL).Fetch(context.Background(), goodRef, t.TempDir()); err == nil {
		t.Fatal("truncated gzip accepted")
	}
}

// newestPath and newestQuery are where Newest asks: the commit list, not the
// single-commit answer that carries every file's patch.
const newestPath = "/repos/enthec/webappanalyzer/commits"

var newestQuery = url.Values{"sha": {"main"}, "per_page": {"1"}}

func githubServer(t *testing.T, wantPath string, wantQuery url.Values, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath {
			t.Errorf("path = %q, want %q", r.URL.Path, wantPath)
		}
		if got := r.URL.Query(); !(len(got) == 0 && len(wantQuery) == 0) && !reflect.DeepEqual(got, wantQuery) {
			t.Errorf("query = %v, want %v", got, wantQuery)
		}
		if got := r.Header.Get("User-Agent"); got != "pulsarcatalog" {
			t.Errorf("User-Agent = %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
			t.Errorf("Accept = %q", got)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestNewest(t *testing.T) {
	srv := githubServer(t, newestPath, newestQuery,
		`[{"sha":"7dba000000000000000000000000000000000000","commit":{"message":"Update x\n\nbody","committer":{"date":"2026-11-24T10:00:00Z"}}}]`, 200)
	got, err := testRemote(srv.URL).Newest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Commit{
		SHA:     "7dba000000000000000000000000000000000000",
		Message: "Update x",
		Date:    time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC),
	}
	if got.SHA != want.SHA || got.Message != want.Message || !got.Date.Equal(want.Date) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestNewestEmptyList(t *testing.T) {
	srv := githubServer(t, newestPath, newestQuery, `[]`, 200)
	if _, err := testRemote(srv.URL).Newest(context.Background()); err == nil {
		t.Fatal("err = nil, want one for an empty commit list")
	}
}

func TestNewestStatus(t *testing.T) {
	srv := githubServer(t, newestPath, newestQuery, `{}`, 403)
	_, err := testRemote(srv.URL).Newest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want one naming 403", err)
	}
}

func testRemote(base string) Remote {
	r, err := NewRemote(ForkRepo, ForkBranch, "")
	if err != nil {
		panic(err)
	}
	if r, err = r.WithEndpoints(base, base); err != nil {
		panic(err)
	}
	return r
}
