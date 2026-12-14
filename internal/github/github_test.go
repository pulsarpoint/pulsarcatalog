package github

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const goodRef = "0123456789abcdef0123456789abcdef01234567"

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// swapTransport replaces the default transport for one test.
func swapTransport(t *testing.T, f transport) {
	t.Helper()
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = f
}

func reply(req *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

func offline(t *testing.T, base string) Remote {
	t.Helper()
	r, err := NewRemote("owner/name", "main", "")
	if err != nil {
		t.Fatal(err)
	}
	if r, err = r.WithEndpoints(base, base); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNewRemoteChecksTheRepository(t *testing.T) {
	for _, repo := range []string{"", "name", "a/b/c", "-a/b", "a/b c", "a/.", "a/..", "a/b?x", "https://github.com/a/b"} {
		if _, err := NewRemote(repo, "main", ""); err == nil {
			t.Errorf("repository %q accepted", repo)
		}
	}
	for _, repo := range []string{"projectdiscovery/nuclei-templates", "a/b.c_d", "A1-b/x"} {
		if _, err := NewRemote(repo, "main", ""); err != nil {
			t.Errorf("repository %q refused: %v", repo, err)
		}
	}
}

func TestNewRemoteChecksTheBranch(t *testing.T) {
	for _, b := range []string{"", "-x", "a b", "a~b", "a^b", "a:b", "a?b", "a*b", "a[b", `a\b`, "a..b", "a@{b", "a.", "a/", "/a", "a//b", ".a", "a/.b", "a.lock", "a/b.lock", "a\x00b", "a\nb"} {
		if _, err := NewRemote("o/n", b, ""); err == nil {
			t.Errorf("branch %q accepted", b)
		}
	}
	for _, b := range []string{"main", "feature/new", "v1.2.3", "release-2026"} {
		if _, err := NewRemote("o/n", b, ""); err != nil {
			t.Errorf("branch %q refused: %v", b, err)
		}
	}
}

func TestNewRemoteChecksTheToken(t *testing.T) {
	for _, tok := range []string{"a b", "a\nb", "a\tb", "a\x00b"} {
		if _, err := NewRemote("o/n", "main", tok); err == nil {
			t.Errorf("token %q accepted", tok)
		}
	}
	r, err := NewRemote("o/n", "main", "example-token")
	if err != nil || !r.HasToken() {
		t.Fatalf("HasToken = %v, err = %v", r.HasToken(), err)
	}
	if r, _ = NewRemote("o/n", "main", ""); r.HasToken() {
		t.Fatal("HasToken for no token")
	}
}

func TestATokenRefusesOtherEndpoints(t *testing.T) {
	r, _ := NewRemote("o/n", "main", "example-token")
	for _, c := range [][2]string{{"https://other.example", Codeload}, {API, "https://other.example"}, {"http://127.0.0.1", "http://127.0.0.1"}} {
		if _, err := r.WithEndpoints(c[0], c[1]); err == nil {
			t.Errorf("token accepted with endpoints %v", c)
		}
	}
	if _, err := r.WithEndpoints(API, Codeload); err != nil {
		t.Fatalf("the production endpoints refused: %v", err)
	}
	r, _ = NewRemote("o/n", "main", "")
	if _, err := r.WithEndpoints("http://127.0.0.1", "http://127.0.0.1"); err != nil {
		t.Fatalf("no token, other endpoints refused: %v", err)
	}
}

func TestValidRef(t *testing.T) {
	for s, want := range map[string]bool{
		goodRef: true, "": false, "main": false, strings.Repeat("a", 39): false, strings.Repeat("a", 41): false,
		strings.Repeat("g", 40): false, strings.ToUpper(goodRef): false, goodRef + "\n": false,
	} {
		if ValidRef(s) != want {
			t.Errorf("ValidRef(%q) = %v", s, !want)
		}
	}
}

func TestArchiveRefusesARefThatIsNotFortyHex(t *testing.T) {
	called := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer s.Close()
	for _, ref := range []string{"main", strings.Repeat("a", 39), strings.Repeat("g", 40), ""} {
		if _, err := offline(t, s.URL).Archive(t.Context(), ref); err == nil {
			t.Errorf("ref %q accepted", ref)
		}
	}
	if called {
		t.Fatal("request made")
	}
}

func TestArchiveWithoutATokenAsksCodeload(t *testing.T) {
	var path string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		_, _ = w.Write([]byte("archive"))
	}))
	defer s.Close()
	resp, err := offline(t, s.URL).Archive(t.Context(), goodRef)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); string(body) != "archive" || path != "/owner/name/tar.gz/"+goodRef {
		t.Fatalf("body %q, path %q", body, path)
	}
}

func TestArchiveStatus(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	if _, err := offline(t, s.URL).Archive(t.Context(), goodRef); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want one naming 404", err)
	}
}

func TestATokenGoesToTheAPIAndIsDroppedOnRedirect(t *testing.T) {
	r, _ := NewRemote("o/n", "feature/new", "example-token")
	redirect := "https://codeload.github.com/test?private=signed-url"
	var seen []string
	swapTransport(t, func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.Host+req.URL.Path)
		switch req.URL.Host + req.URL.Path {
		case "api.github.com/repos/o/n/tarball/" + goodRef:
			if req.Header.Get("Authorization") != "Bearer example-token" {
				t.Error("missing token")
			}
			res := reply(req, 302, "")
			res.Header.Set("Location", redirect)
			return res, nil
		case "codeload.github.com/test":
			if req.Header.Get("Authorization") != "" {
				t.Error("token sent on the redirect")
			}
			return reply(req, 200, "archive"), nil
		}
		t.Errorf("unexpected request %s", req.URL)
		return reply(req, 500, ""), nil
	})
	resp, err := r.Archive(t.Context(), goodRef)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(seen) != 2 {
		t.Fatalf("requests %v", seen)
	}
}

func TestATokenFollowsARedirectOnlyToCodeload(t *testing.T) {
	r, _ := NewRemote("o/n", "main", "example-token")
	for _, loc := range []string{
		"https://other.example/test?secret=signed-url",
		"http://codeload.github.com/test?secret=signed-url",
		"https://user:pw@codeload.github.com/test?secret=signed-url",
		"https://codeload.github.com.evil.example/test?secret=signed-url",
	} {
		swapTransport(t, func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/repos/o/n/tarball/"+goodRef {
				t.Errorf("followed to %s", req.URL)
				return reply(req, 200, ""), nil
			}
			res := reply(req, 302, "")
			res.Header.Set("Location", loc)
			return res, nil
		})
		_, err := r.Archive(t.Context(), goodRef)
		if err == nil || strings.Contains(err.Error(), "signed-url") {
			t.Errorf("redirect to %q: err = %v", loc, err)
		}
	}
}

func TestAtMostFourRedirects(t *testing.T) {
	for _, c := range []struct {
		hops int
		ok   bool
	}{{4, true}, {5, false}} {
		hops := 0
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hops < c.hops {
				hops++
				http.Redirect(w, r, "/next", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("archive"))
		}))
		resp, err := offline(t, s.URL).Archive(t.Context(), goodRef)
		if (err == nil) != c.ok {
			t.Errorf("%d redirects: err = %v", c.hops, err)
		}
		if err == nil {
			resp.Body.Close()
		}
		s.Close()
	}
}

func TestATokenIsNeverSentToAnotherHost(t *testing.T) {
	// Only reachable by a Remote built inside the package, as a mistake would be.
	r := Remote{Repository: "o/n", Branch: "main", token: "example-token", api: "https://other.example", codeload: "https://other.example"}
	swapTransport(t, func(req *http.Request) (*http.Response, error) {
		t.Errorf("request sent to %s", req.URL)
		return reply(req, 200, "[]"), nil
	})
	if _, err := r.Newest(t.Context()); err == nil || !strings.Contains(err.Error(), "refusing credentials") {
		t.Fatalf("Newest: %v", err)
	}
	if _, err := r.Archive(t.Context(), goodRef); err == nil || !strings.Contains(err.Error(), "refusing credentials") {
		t.Fatalf("Archive: %v", err)
	}
}

func TestTheUserAgentIsSent(t *testing.T) {
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("User-Agent"))
		if strings.HasSuffix(r.URL.Path, "/commits") {
			_, _ = w.Write([]byte(`[{"sha":"` + goodRef + `"}]`))
		}
	}))
	defer s.Close()
	r := offline(t, s.URL)
	if _, err := r.Newest(t.Context()); err != nil {
		t.Fatal(err)
	}
	resp, err := r.Archive(t.Context(), goodRef)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !reflect.DeepEqual(got, []string{"pulsarcatalog", "pulsarcatalog"}) {
		t.Fatalf("User-Agent of the requests: %q", got)
	}
}

// newestPath and newestQuery are where Newest asks: the commit list, not the
// single-commit answer that carries every file's patch.
const newestPath = "/repos/owner/name/commits"

var newestQuery = url.Values{"sha": {"main"}, "per_page": {"1"}}

func githubServer(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != newestPath {
			t.Errorf("path = %q, want %q", r.URL.Path, newestPath)
		}
		if got := r.URL.Query(); !reflect.DeepEqual(got, newestQuery) {
			t.Errorf("query = %v, want %v", got, newestQuery)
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
	srv := githubServer(t, `[{"sha":"7dba000000000000000000000000000000000000","commit":{"message":"Update x\n\nbody","committer":{"date":"2026-11-24T10:00:00Z"}}}]`, 200)
	got, err := offline(t, srv.URL).Newest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.SHA != "7dba000000000000000000000000000000000000" || got.Message != "Update x" || got.Date.Format("2006-01-02T15:04:05Z") != "2026-11-24T10:00:00Z" {
		t.Errorf("got %+v", got)
	}
}

func TestNewestEmptyList(t *testing.T) {
	srv := githubServer(t, `[]`, 200)
	if _, err := offline(t, srv.URL).Newest(t.Context()); err == nil {
		t.Fatal("err = nil, want one for an empty commit list")
	}
}

func TestNewestChecksTheSHA(t *testing.T) {
	for _, sha := range []string{"main", strings.Repeat("a", 39), strings.Repeat("A", 40), ""} {
		srv := githubServer(t, `[{"sha":"`+sha+`"}]`, 200)
		if _, err := offline(t, srv.URL).Newest(t.Context()); err == nil {
			t.Errorf("sha %q accepted", sha)
		}
	}
}

func TestNewestStatus(t *testing.T) {
	srv := githubServer(t, `{}`, 403)
	_, err := offline(t, srv.URL).Newest(t.Context())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want one naming 403", err)
	}
}

func TestNewestAnswerIsCapped(t *testing.T) {
	// A valid answer whose message pushes it past 1 MiB is cut off mid-read and fails to decode.
	big := `[{"sha":"` + goodRef + `","commit":{"message":"` + strings.Repeat("x", maxAPIAnswer) + `"}}]`
	srv := githubServer(t, big, 200)
	if _, err := offline(t, srv.URL).Newest(t.Context()); err == nil {
		t.Fatal("an answer over the cap accepted")
	}
	small := `[{"sha":"` + goodRef + `","commit":{"message":"` + strings.Repeat("x", 1000) + `"}}]`
	srv = githubServer(t, small, 200)
	if _, err := offline(t, srv.URL).Newest(t.Context()); err != nil {
		t.Fatalf("a small answer refused: %v", err)
	}
}
