package api_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const goodPassword = "correct horse battery"

type env struct {
	t   *testing.T
	dsn string
	d   *sql.DB
	st  *store.Store
	srv *api.Server
	h   http.Handler
	clk *fakeClock
	cat *catalog.Service
	bg  context.Context // the background pushes' context, ended at the test's end

	mu      sync.Mutex
	buckets map[string]*blob.Bucket // the targets' stores, by bucket name
	hang    map[string]bool         // buckets that never answer
	refuse  map[string]bool         // buckets that refuse every write under v1/nuclei/
}

// testKey is the machine's key of the tests.
const testKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// backupEndpoint and backupBucket are the tests' backup bucket, which no target may be.
const (
	backupEndpoint = "https://backup.example"
	backupBucket   = "pc-backups"
)

// bucket is the store of the target bucket named name (made on first use).
func (e *env) bucket(name string) *blob.Bucket {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.buckets[name]
	if !ok {
		b = memblob.OpenBucket(nil)
		e.t.Cleanup(func() { b.Close() })
		e.buckets[name] = b
	}
	return b
}

// open opens a target's bucket: a view of its store (closing it leaves the store open), one
// that refuses the templates' writes, or one that never answers.
func (e *env) open(s3 publish.S3) (*blob.Bucket, error) {
	e.mu.Lock()
	hang, refuse := e.hang[s3.Bucket], e.refuse[s3.Bucket]
	e.mu.Unlock()
	if hang {
		return blob.NewBucket(hangingBucket{}), nil
	}
	return blob.NewBucket(viewOf{inner: e.bucket(s3.Bucket), refuse: refuse}), nil
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dsn := dbtest.New(t)
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	clk := &fakeClock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	hash, err := httpx.HashPassword(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddUser(t.Context(), "owner", hash, clk.now()); err != nil {
		t.Fatal(err)
	}
	key, err := secret.ParseKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dsn: dsn, d: d, st: st, clk: clk, buckets: map[string]*blob.Bucket{}, hang: map[string]bool{},
		refuse: map[string]bool{}}
	e.cat = catalog.New(st, clk.now, catalog.WithKey(key), catalog.WithOpener(e.open), catalog.WithBackupBucket(backupEndpoint, backupBucket),
		catalog.WithLog(func(string, ...any) {}))
	bg, stop := context.WithCancel(context.Background())
	e.bg = bg
	e.cat.Background(bg)
	t.Cleanup(func() { stop(); e.cat.Wait() })
	e.srv = api.New(st, e.cat, clk.now)
	e.h = e.srv.Handler()
	return e
}

func (e *env) do(method, path, body, remote string, cookie *http.Cookie, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if remote != "" {
		r.RemoteAddr = remote
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) login(user, pw, remote string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	return e.do("POST", "/api/login", string(b), remote, nil)
}

func sessionCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == "pc_session" {
			return c
		}
	}
	t.Fatalf("no pc_session cookie in %v", w.Result().Header)
	return nil
}

func errCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d (%s)", w.Code, status, w.Body)
	}
	var b struct{ Error, Code string }
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Code != code || b.Error == "" {
		t.Fatalf("body %q, want code %q", w.Body, code)
	}
}

func TestLoginSetsSessionCookie(t *testing.T) {
	e := newEnv(t)
	w := e.login("owner", goodPassword, "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"username":"owner"}` {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	c := sessionCookie(t, w)
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 12*3600 || c.Secure {
		t.Errorf("cookie attributes: %+v", c)
	}
	if len(c.Value) != 43 { // 32 bytes, base64url without padding
		t.Errorf("token %q is not 32 bytes of base64url", c.Value)
	}
	// over TLS the cookie is Secure
	r := httptest.NewRequest("POST", "https://x.test/api/login", strings.NewReader(`{"username":"owner","password":"`+goodPassword+`"}`))
	w2 := httptest.NewRecorder()
	e.h.ServeHTTP(w2, r)
	if c2 := sessionCookie(t, w2); !c2.Secure {
		t.Errorf("cookie over TLS is not Secure: %+v", c2)
	}
}

func TestWrongPasswordAndUnknownUserLookAlike(t *testing.T) {
	e := newEnv(t)
	a := e.login("owner", "wrong password here", "")
	b := e.login("nobody", "wrong password here", "")
	errCode(t, a, 401, "unauthorized")
	errCode(t, b, 401, "unauthorized")
	if a.Body.String() != b.Body.String() {
		t.Errorf("bodies differ: %q vs %q", a.Body, b.Body)
	}
	for _, w := range []*httptest.ResponseRecorder{a, b} {
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("a failed sign-in set a cookie")
		}
	}
}

func TestLoginBadBody(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("POST", "/api/login", "{not json", "", nil), 400, "bad_request")
	// valid JSON larger than the 1 MiB limit: without MaxBytesReader it would decode and
	// answer 401
	big := `{"username":"owner","password":"` + strings.Repeat("x", 2<<20) + `"}`
	errCode(t, e.do("POST", "/api/login", big, "", nil), 400, "bad_request")
}

func TestUsernameOutsideTheRuleIsRefusedWithoutLookup(t *testing.T) {
	e := newEnv(t)
	wrong := e.login("owner", "wrong password here", "")
	errCode(t, wrong, 401, "unauthorized")
	lookups := 0
	e.srv.CountLookupsForTest(&lookups)
	for i, name := range []string{strings.Repeat("a", 41), "Owner", "", "-owner", "a b", strings.Repeat("a", 1<<19)} {
		w := e.login(name, goodPassword, fmt.Sprintf("198.51.100.%d:1", i+10)) // one address each: the limit is not the subject
		errCode(t, w, 401, "unauthorized")
		if w.Body.String() != wrong.Body.String() {
			t.Errorf("name %.20q: body %q differs from a wrong password's %q", name, w.Body, wrong.Body)
		}
	}
	if lookups != 0 {
		t.Errorf("%d user lookups for names outside the rule", lookups)
	}
	if w := e.login("owner", goodPassword, ""); w.Code != 200 || lookups != 1 {
		t.Errorf("a valid name: %d, lookups %d", w.Code, lookups)
	}
}

func TestAuthedRefusals(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("GET", "/api/me", "", "", &http.Cookie{Name: "pc_session", Value: ""}), 401, "unauthorized")
	errCode(t, e.do("GET", "/api/me", "", "", &http.Cookie{Name: "pc_session", Value: "garbage!!"}), 401, "unauthorized")
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	if _, err := e.d.ExecContext(t.Context(), `DELETE FROM users WHERE username='owner'`); err != nil {
		t.Fatal(err)
	}
	errCode(t, e.do("GET", "/api/me", "", "", c), 401, "unauthorized")
}

func TestMe(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("GET", "/api/me", "", "", nil), 401, "unauthorized")
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	w := e.do("GET", "/api/me", "", "", c)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"prefs":{"vuln_sort":null},"username":"owner"}` {
		t.Fatalf("me: %d %s", w.Code, w.Body)
	}
}

func TestExpiredSessionIsRefusedAndDeleted(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	e.clk.add(12*time.Hour - time.Second)
	if w := e.do("GET", "/api/me", "", "", c); w.Code != 200 {
		t.Fatalf("just before expiry: %d", w.Code)
	}
	e.clk.add(2 * time.Second)
	errCode(t, e.do("GET", "/api/me", "", "", c), 401, "unauthorized")
	if n := countSessions(t, e); n != 0 {
		t.Errorf("%d sessions left, the expired one must be deleted when seen", n)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	w := e.do("POST", "/api/logout", "", "", c)
	if w.Code != 200 {
		t.Fatalf("logout: %d", w.Code)
	}
	if cleared := sessionCookie(t, w); cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Errorf("cookie not cleared: %+v", cleared)
	}
	errCode(t, e.do("GET", "/api/me", "", "", c), 401, "unauthorized")
	if w := e.do("POST", "/api/logout", "", "", nil); w.Code != 200 {
		t.Errorf("logout without a session: %d", w.Code)
	}
}

func countSessions(t *testing.T, e *env) int {
	t.Helper()
	var n int
	if err := e.d.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDatabaseHoldsTheTokenHash(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	sum := sha256.Sum256([]byte(c.Value))
	want := hex.EncodeToString(sum[:])
	var hashes []string
	rows, err := e.d.QueryContext(t.Context(), `SELECT token_hash FROM sessions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, h)
	}
	if len(hashes) != 1 || hashes[0] != want || hashes[0] == c.Value {
		t.Errorf("stored %v, want the SHA-256 %s", hashes, want)
	}
}

func TestFailedLoginsAreLimitedPerAddress(t *testing.T) {
	e := newEnv(t)
	const bad = "198.51.100.7:4000"
	for i := range 5 {
		errCode(t, e.login("owner", "wrong password here", bad), 401, "unauthorized")
		_ = i
	}
	errCode(t, e.login("owner", goodPassword, bad), 429, "rate_limited")
	// another port is the same address
	errCode(t, e.login("owner", goodPassword, "198.51.100.7:4001"), 429, "rate_limited")
	// another address is not limited
	if w := e.login("owner", goodPassword, "198.51.100.8:4000"); w.Code != 200 {
		t.Fatalf("other address: %d %s", w.Code, w.Body)
	}
	// a header does not change the address
	b, _ := json.Marshal(map[string]string{"username": "owner", "password": goodPassword})
	errCode(t, e.do("POST", "/api/login", string(b), bad, nil, "X-Forwarded-For", "203.0.113.1"), 429, "rate_limited")
	// 10 an hour: after 6 minutes one token is back
	e.clk.add(6 * time.Minute)
	if w := e.login("owner", goodPassword, bad); w.Code != 200 {
		t.Fatalf("after a refill: %d %s", w.Code, w.Body)
	}
}

func TestLimiterFailsClosed(t *testing.T) {
	e := newEnv(t)
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	d.Close() // every query on this store fails
	h := api.New(store.New(d), catalog.New(store.New(d), e.clk.now), e.clk.now).Handler()
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"owner","password":"`+goodPassword+`"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatalf("with the store down the sign-in must be refused: %d %s", w.Code, w.Body)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("cookie set")
	}
}

func TestOriginOfAnotherHostIsForbidden(t *testing.T) {
	e := newEnv(t)
	b, _ := json.Marshal(map[string]string{"username": "owner", "password": goodPassword})
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		w := e.do(m, "/api/login", string(b), "", nil, "Origin", "https://evil.test")
		errCode(t, w, 403, "forbidden")
	}
	errCode(t, e.do("POST", "/api/login", string(b), "", nil, "Origin", "null"), 403, "forbidden")
	// the same host, no Origin, and GET all pass
	if w := e.do("POST", "/api/login", string(b), "", nil, "Origin", "http://example.com"); w.Code != 200 {
		t.Errorf("same host: %d", w.Code)
	}
	if w := e.do("POST", "/api/login", string(b), "", nil); w.Code != 200 {
		t.Errorf("no Origin: %d", w.Code)
	}
	if w := e.do("GET", "/api/me", "", "", nil, "Origin", "https://evil.test"); w.Code != 401 {
		t.Errorf("GET with a foreign Origin: %d", w.Code)
	}
}

func TestUnknownAPIPathIsJSON404(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("GET", "/api/nope", "", "", nil), 404, "not_found")
	errCode(t, e.do("GET", "/api/login", "", "", nil), 404, "not_found")
}

func TestUsernameInContext(t *testing.T) {
	e := newEnv(t)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	s := api.New(e.st, catalog.New(e.st, e.clk.now), e.clk.now)
	var got string
	h := s.AuthedForTest(func(w http.ResponseWriter, r *http.Request) { got = api.Username(r.Context()) })
	r := httptest.NewRequest("GET", "/x", nil)
	r.AddCookie(c)
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "owner" {
		t.Errorf("username %q", got)
	}
	if api.Username(context.Background()) != "" {
		t.Error("username in an empty context")
	}
}
