package api_test

import (
	"net/http"
	"testing"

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
