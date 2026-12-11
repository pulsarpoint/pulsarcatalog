package api_test

import (
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func (e *env) unknownKeys() {
	e.t.Helper()
	for name, role := range map[string]string{"c1": "client", "c2": "client", "a1": "agent"} {
		if err := e.st.AddKey(e.t.Context(), name, role, httpx.TokenHash("key-"+name), e.clk.now()); err != nil {
			e.t.Fatal(err)
		}
	}
}

func bearer(name string) []string { return []string{"Authorization", "Bearer key-" + name} }

const okEntry = `{"name":"FooBar","normalized":"foobar","places":["server_header"],"domains":3,"first_seen":"2026-12-01T00:00:00Z","last_seen":"2026-12-06T00:00:00Z","sample":"Server: FooBar"}`

func TestAnAgentKeyCannotSendNames(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	body := `{"names":[` + okEntry + `]}`
	errCode(t, e.do("POST", "/api/v1/unknown-names", body, "", nil, bearer("a1")...), 403, "forbidden")
	errCode(t, e.do("POST", "/api/v1/unknown-names", body, "", nil), 401, "unauthorized")
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	errCode(t, e.do("POST", "/api/v1/unknown-names", body, "", c), 401, "unauthorized")
	for _, p := range []string{"/api/unknown-names", "/api/unknown-names/foobar"} {
		errCode(t, e.do("GET", p, "", "", nil), 401, "unauthorized")
		errCode(t, e.do("GET", p, "", "", nil, bearer("c1")...), 401, "unauthorized")
	}
}

func TestAnUnknownPlaceIsRefused(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	bad := strings.Replace(okEntry, `"server_header"`, `"cookie"`, 1)
	w := e.do("POST", "/api/v1/unknown-names", `{"names":[`+okEntry+`,`+bad+`]}`, "", nil, bearer("c1")...)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "names[1]") {
		t.Errorf("the error does not name entry 1: %s", w.Body)
	}
	if n, _ := e.st.CountUnknownNames(t.Context(), store.UnknownFilter{}); n != 0 {
		t.Errorf("a refused list stored %d names", n)
	}
	for _, p := range []string{"server_header", "powered_by", "generator", "mail_greeting", "browser_page", "nmap_sv", "protocol_banner"} {
		ok := strings.Replace(okEntry, `"server_header"`, `"`+p+`"`, 1)
		if w := e.do("POST", "/api/v1/unknown-names", `{"names":[`+ok+`]}`, "", nil, bearer("c1")...); w.Code != 200 {
			t.Errorf("place %s: %d %s", p, w.Code, w.Body)
		}
	}
}

func TestAWrongNormalizedIsRefused(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	bad := strings.Replace(okEntry, `"normalized":"foobar"`, `"normalized":"FooBar"`, 1)
	w := e.do("POST", "/api/v1/unknown-names", `{"names":[`+bad+`]}`, "", nil, bearer("c1")...)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "names[0]") {
		t.Errorf("the error does not name entry 0: %s", w.Body)
	}
}

func TestUnknownNamesBodyIsStrict(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	cases := map[string]string{
		"unknown field in an entry": `{"names":[` + strings.Replace(okEntry, `"sample"`, `"extra":1,"sample"`, 1) + `]}`,
		"unknown top-level field":   `{"names":[],"other":1}`,
		"not an object":             `[]`,
		"negative domains":          `{"names":[` + strings.Replace(okEntry, `"domains":3`, `"domains":-1`, 1) + `]}`,
		"empty name":                `{"names":[` + strings.Replace(okEntry, `"name":"FooBar"`, `"name":""`, 1) + `]}`,
		"long sample":               `{"names":[` + strings.Replace(okEntry, `"Server: FooBar"`, `"`+strings.Repeat("x", 501)+`"`, 1) + `]}`,
		"repeated name":             `{"names":[` + okEntry + `,` + okEntry + `]}`,
		"missing times":             `{"names":[{"name":"x","normalized":"x","places":[],"domains":1,"sample":""}]}`,
		"trailing data":             `{"names":[]} {}`,
		"truncated":                 `{"names":[` + okEntry,
	}
	for _, body := range cases {
		errCode(t, e.do("POST", "/api/v1/unknown-names", body, "", nil, bearer("c1")...), 400, "bad_request")
	}
	if w := e.do("POST", "/api/v1/unknown-names", `{"names":[]}`, "", nil, bearer("c1")...); w.Code != 200 {
		t.Errorf("empty list: %d %s", w.Code, w.Body)
	}
}

func TestUnknownNamesEndpoints(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	e.do("POST", "/api/v1/unknown-names", `{"names":[`+okEntry+`]}`, "", nil, bearer("c1")...)
	other := strings.Replace(okEntry, `"domains":3`, `"domains":4`, 1)
	e.do("POST", "/api/v1/unknown-names", `{"names":[`+other+`]}`, "", nil, bearer("c2")...)
	c := sessionCookie(t, e.login("owner", goodPassword, ""))
	var l struct {
		Items []struct {
			Normalized string   `json:"normalized"`
			Clients    []string `json:"clients"`
			Domains    int      `json:"domains"`
		} `json:"items"`
		Total int `json:"total"`
	}
	get(t, e, c, "/api/unknown-names?q=foo&place=server_header&sort=domains", &l)
	if l.Total != 1 || len(l.Items) != 1 || l.Items[0].Domains != 7 || len(l.Items[0].Clients) != 2 {
		t.Fatalf("list: %+v", l)
	}
	errCode(t, e.do("GET", "/api/unknown-names?sort=x", "", "", c), 400, "bad_request")
	errCode(t, e.do("GET", "/api/unknown-names?place=x", "", "", c), 400, "bad_request")
	var d struct {
		Normalized string `json:"normalized"`
		Clients    []struct {
			Client string `json:"client"`
			Sample string `json:"sample"`
		} `json:"clients"`
	}
	get(t, e, c, "/api/unknown-names/foobar", &d)
	if d.Normalized != "foobar" || len(d.Clients) != 2 || d.Clients[0].Client != "c1" || d.Clients[0].Sample != "Server: FooBar" {
		t.Fatalf("detail: %+v", d)
	}
	errCode(t, e.do("GET", "/api/unknown-names/none", "", "", c), 404, "not_found")
}
