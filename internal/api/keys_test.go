package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
)

func TestKeysAreCheckedForTheirRole(t *testing.T) {
	e := newEnv(t)
	for name, role := range map[string]string{"c1": "client", "a1": "agent"} {
		if err := e.st.AddKey(t.Context(), name, role, httpx.TokenHash("key-of-"+name), e.clk.now()); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /client", e.srv.KeyedForTest("client", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(api.KeyName(r.Context())))
	}))
	mux.Handle("GET /agent", e.srv.KeyedForTest("agent", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(api.KeyName(r.Context())))
	}))
	e.h = mux
	bearer := func(k string) []string { return []string{"Authorization", "Bearer " + k} }

	if w := e.do("GET", "/client", "", "", nil, bearer("key-of-c1")...); w.Code != 200 || w.Body.String() != "c1" {
		t.Errorf("client on client route: %d %q", w.Code, w.Body)
	}
	if w := e.do("GET", "/agent", "", "", nil, bearer("key-of-a1")...); w.Code != 200 || w.Body.String() != "a1" {
		t.Errorf("agent on agent route: %d %q", w.Code, w.Body)
	}
	errCode(t, e.do("GET", "/agent", "", "", nil, bearer("key-of-c1")...), 403, "forbidden")
	errCode(t, e.do("GET", "/client", "", "", nil, bearer("key-of-a1")...), 403, "forbidden")
	errCode(t, e.do("GET", "/client", "", "", nil), 401, "unauthorized")
	errCode(t, e.do("GET", "/client", "", "", nil, bearer("wrong")...), 401, "unauthorized")
	errCode(t, e.do("GET", "/client", "", "", nil, "Authorization", "Basic key-of-c1"), 401, "unauthorized")

	if err := e.st.RemoveKey(t.Context(), "c1"); err != nil {
		t.Fatal(err)
	}
	errCode(t, e.do("GET", "/client", "", "", nil, bearer("key-of-c1")...), 401, "unauthorized")

	// a session alone does not open a keyed route
	login := e.srv.Handler()
	e.h = login
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	e.h = mux
	errCode(t, e.do("GET", "/client", "", "", c), 401, "unauthorized")
}

type keyAnswer struct {
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	Key       string    `json:"key"`
}

func (e *env) keys(c *http.Cookie) ([]keyAnswer, string) {
	e.t.Helper()
	w := e.do("GET", "/api/keys", "", "", c)
	if w.Code != 200 {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a struct {
		Items []keyAnswer `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || a.Items == nil {
		e.t.Fatalf("%v %s", err, w.Body)
	}
	return a.Items, w.Body.String()
}

func (e *env) addKey(c *http.Cookie, name, role string) keyAnswer {
	e.t.Helper()
	w := e.do("POST", "/api/keys", fmt.Sprintf(`{"name":%q,"role":%q}`, name, role), "", c)
	var a keyAnswer
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &a) != nil {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	return a
}

// A signed-in admin makes, lists and removes keys. The key is in the answer of its POST and
// nowhere else, the hash in no answer and no log; a removed key is refused at once.
func TestKeysAreManagedFromTheAdmin(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	e := newEnv(t)
	c := e.owner()
	if ks, raw := e.keys(c); len(ks) != 0 || raw != `{"items":[]}`+"\n" {
		t.Fatalf("before any key: %s", raw)
	}
	e.clk.add(123456789 * time.Nanosecond) // the answer is the time as stored (milliseconds), not the clock's
	pp := e.addKey(c, "pp-prod", "client")
	if pp.Name != "pp-prod" || pp.Role != "client" || len(pp.Key) != 43 || !pp.CreatedAt.Equal(e.clk.now().Truncate(time.Millisecond)) {
		t.Fatalf("made: %+v", pp)
	}
	bot := e.addKey(c, "bot", "agent")
	ks, raw := e.keys(c)
	if len(ks) != 2 || ks[0].Name != "bot" || ks[0].Role != "agent" || ks[1].Name != "pp-prod" || ks[1].Role != "client" ||
		!ks[1].CreatedAt.Equal(pp.CreatedAt) || ks[0].Key != "" || ks[1].Key != "" {
		t.Fatalf("list: %s", raw)
	}
	secrets := []string{pp.Key, bot.Key, httpx.TokenHash(pp.Key), httpx.TokenHash(bot.Key)}
	for _, s := range append(secrets, "hash") {
		if strings.Contains(raw, s) {
			t.Fatalf("%q is in the list: %s", s, raw)
		}
	}

	// the key made here is the key the client routes take
	names := `{"names":[` + okEntry + `]}`
	if w := e.do("POST", "/api/v1/unknown-names", names, "", nil, "Authorization", "Bearer "+pp.Key); w.Code != 200 {
		t.Fatalf("the new client key: %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/api/mcp", "{}", "", nil, "Authorization", "Bearer "+bot.Key); w.Code == 401 || w.Code == 403 {
		t.Fatalf("the new agent key: %d %s", w.Code, w.Body)
	}

	// a removal ends the key at once
	if w := e.do("DELETE", "/api/keys/pp-prod", "", "", c); w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	errCode(t, e.do("POST", "/api/v1/unknown-names", names, "", nil, "Authorization", "Bearer "+pp.Key), 401, "unauthorized")
	if w := e.do("DELETE", "/api/keys/bot", "", "", c); w.Code != 200 {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	errCode(t, e.do("POST", "/api/mcp", "{}", "", nil, "Authorization", "Bearer "+bot.Key), 401, "unauthorized")
	errCode(t, e.do("DELETE", "/api/keys/pp-prod", "", "", c), 404, "not_found")
	if ks, _ := e.keys(c); len(ks) != 0 {
		t.Fatalf("left: %+v", ks)
	}
	for _, s := range secrets {
		if strings.Contains(logs.String(), s) {
			t.Fatalf("a key or its hash is in the log: %s", logs.String())
		}
	}
}

// A key is made only with the CLI's checks; a taken name is a 409 with a plain message.
func TestKeyRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.addKey(c, "pp-prod", "client")
	w := e.do("POST", "/api/keys", `{"name":"pp-prod","role":"agent"}`, "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "A key named pp-prod exists") {
		t.Errorf("taken name: %s", w.Body)
	}
	for _, body := range []string{`{"name":"Bad Name","role":"client"}`, `{"name":"","role":"client"}`, `{"name":"x","role":"admin"}`,
		`{"name":"x"}`, `not json`, `{"name":"x","role":"client","key":"mine"}`} {
		errCode(t, e.do("POST", "/api/keys", body, "", c), 400, "bad_request")
	}
	if ks, _ := e.keys(c); len(ks) != 1 {
		t.Fatalf("a refused key was stored: %+v", ks)
	}
	errCode(t, e.do("DELETE", "/api/keys/nobody", "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/keys", `{"name":"x","role":"client"}`, "", c, "Origin", "https://evil.example"), 403, "forbidden")
}

// No key manages keys: a client or an agent key is refused on every key route, like a
// request with nothing.
func TestAKeyCannotManageKeys(t *testing.T) {
	e := newEnv(t)
	_, client, err := e.st.MakeKey(t.Context(), "pp-prod", "client", e.clk.now())
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := e.st.MakeKey(t.Context(), "bot", "agent", e.clk.now())
	if err != nil {
		t.Fatal(err)
	}
	for _, hdr := range [][]string{nil, {"Authorization", "Bearer " + client}, {"Authorization", "Bearer " + agent}} {
		errCode(t, e.do("GET", "/api/keys", "", "", nil, hdr...), 401, "unauthorized")
		errCode(t, e.do("POST", "/api/keys", `{"name":"mine","role":"agent"}`, "", nil, hdr...), 401, "unauthorized")
		errCode(t, e.do("DELETE", "/api/keys/pp-prod", "", "", nil, hdr...), 401, "unauthorized")
		errCode(t, e.do("DELETE", "/api/keys/bot", "", "", nil, hdr...), 401, "unauthorized")
	}
	ks, err := e.st.Keys(t.Context())
	if err != nil || len(ks) != 2 {
		t.Fatalf("keys after the refusals: %+v %v", ks, err)
	}
}
