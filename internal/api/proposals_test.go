package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// proposed signs the owner in over a catalogue of the `local` product exim and returns an
// open proposal for it.
func (e *env) proposed() (*http.Cookie, int64) {
	e.t.Helper()
	ctx := e.t.Context()
	b := source.Batch{Source: source.Local, Version: "x", Records: []source.Record{
		{Kind: "product", Key: "exim", Document: json.RawMessage(`{"name":"Exim"}`)}}}
	res, err := e.st.ApplyLocal(ctx, b, nil, "f1", e.clk.now())
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, res.ImportID, e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.st.Propose(ctx, store.NewProposal{Kind: store.ProposalDefinition, ProductKey: "exim",
		Definition: json.RawMessage(`{"name":"Exim","website":"https://exim.org"}`), Reason: "the site says so",
		SourceURL: "https://exim.org"}, "agent1", e.clk.now())
	if err != nil {
		e.t.Fatal(err)
	}
	return sessionCookie(e.t, e.login("owner", goodPassword, "")), id
}

func TestProposalRoutesNeedASession(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	for _, r := range [][2]string{{"GET", "/api/proposals"}, {"GET", "/api/proposals/1"}, {"POST", "/api/proposals/1/accept"},
		{"POST", "/api/proposals/1/reject"}} {
		errCode(t, e.do(r[0], r[1], `{}`, "", nil), 401, "unauthorized")
		errCode(t, e.do(r[0], r[1], `{}`, "", nil, bearer("a1")...), 401, "unauthorized")
	}
	errCode(t, e.do("POST", "/api/v1/proposals/import", `{"proposals":[]}`, "", nil), 401, "unauthorized")
	errCode(t, e.do("POST", "/api/v1/proposals/import", `{"proposals":[]}`, "", nil, bearer("a1")...), 403, "forbidden")
}

func TestProposalsListAndDetail(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	var l struct {
		Items []struct {
			ID         int64  `json:"id"`
			Kind       string `json:"kind"`
			ProductKey string `json:"product_key"`
			Name       string `json:"name"`
			State      string `json:"state"`
			ProposedBy string `json:"proposed_by"`
		} `json:"items"`
		Page     int  `json:"page"`
		PageSize int  `json:"page_size"`
		HasMore  bool `json:"has_more"`
		Total    int  `json:"total"`
	}
	get(t, e, c, "/api/proposals?state=open&q=EXI", &l)
	if l.Total != 1 || len(l.Items) != 1 || l.Items[0].ID != id || l.Items[0].Kind != "definition" || l.Items[0].ProductKey != "exim" ||
		l.Items[0].Name != "Exim" || l.Items[0].State != "open" || l.Items[0].ProposedBy != "agent1" || l.PageSize != 50 || l.Page != 1 {
		t.Fatalf("list %+v", l)
	}
	get(t, e, c, "/api/proposals?state=rejected", &l)
	if l.Total != 0 || len(l.Items) != 0 {
		t.Fatalf("rejected %+v", l)
	}
	errCode(t, e.do("GET", "/api/proposals?state=maybe", "", "", c), 400, "bad_request")

	var d struct {
		ID             int64   `json:"id"`
		Definition     string  `json:"definition"`
		SeenDefinition string  `json:"seen_definition"`
		Stale          bool    `json:"stale"`
		DecidedAt      *string `json:"decided_at"`
		Reason         string  `json:"reason"`
		SourceURL      string  `json:"source_url"`
	}
	get(t, e, c, fmt.Sprintf("/api/proposals/%d", id), &d)
	if d.ID != id || !strings.Contains(d.Definition, "https://exim.org") || d.SeenDefinition != `{"name": "Exim"}` || d.Stale ||
		d.DecidedAt != nil || d.Reason != "the site says so" || d.SourceURL != "https://exim.org" {
		t.Fatalf("detail %+v", d)
	}
	errCode(t, e.do("GET", "/api/proposals/9999", "", "", c), 404, "not_found")
	errCode(t, e.do("GET", "/api/proposals/x", "", "", c), 404, "not_found")
}

func TestProposalAcceptRoute(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	path := fmt.Sprintf("/api/proposals/%d/accept", id)
	errCode(t, e.do("POST", path, "", "", c, "Origin", "http://evil.example"), 403, "forbidden")
	w := e.do("POST", path, "", "", c)
	var b struct {
		OK        bool   `json:"ok"`
		Published int64  `json:"published"`
		Note      string `json:"note"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || !b.OK || b.Published == 0 || b.Note != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var d struct {
		State     string `json:"state"`
		DecidedBy string `json:"decided_by"`
	}
	get(t, e, c, fmt.Sprintf("/api/proposals/%d", id), &d)
	if d.State != "accepted" || d.DecidedBy != "owner" {
		t.Fatalf("%+v", d)
	}
	errCode(t, e.do("POST", path, "", "", c), 409, "conflict")
	errCode(t, e.do("POST", "/api/proposals/9999/accept", "", "", c), 404, "not_found")
}

func TestProposalAcceptRouteRefusesAStaleOne(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	if _, err := e.d.ExecContext(t.Context(), `INSERT INTO local_marks (key, edit_mark, edited_by, edited_at) VALUES ('exim', 'm', 'x', now())`); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Stale bool `json:"stale"`
	}
	get(t, e, c, fmt.Sprintf("/api/proposals/%d", id), &d)
	if !d.Stale {
		t.Fatal("the detail does not say stale")
	}
	w := e.do("POST", fmt.Sprintf("/api/proposals/%d/accept", id), "", "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "changed since") {
		t.Fatalf("%s", w.Body)
	}
}

func TestAnAcceptAnswersWhenPublishingFails(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	down := memblob.OpenBucket(nil)
	down.Close()
	h := api.New(e.st, catalog.New(e.st, down, e.clk.now), e.clk.now).Handler()
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/proposals/%d/accept", id), nil)
	req.AddCookie(c) // the session is in the same database
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var b struct {
		OK        bool   `json:"ok"`
		Published int64  `json:"published"`
		Note      string `json:"note"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || !b.OK || b.Published != 0 || b.Note != "accepted; publishing will be retried" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if p, _, _ := e.st.PublishState(t.Context()); !p {
		t.Fatal("pending is false")
	}
}

func TestProposalRejectRoute(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	path := fmt.Sprintf("/api/proposals/%d/reject", id)
	errCode(t, e.do("POST", path, `{"reason":"  "}`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", path, `{}`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", path, `not json`, "", c), 400, "bad_request")
	if w := e.do("POST", path, `{"reason":"a reseller's page"}`, "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var d struct {
		State        string `json:"state"`
		RejectReason string `json:"reject_reason"`
		DecidedBy    string `json:"decided_by"`
	}
	get(t, e, c, fmt.Sprintf("/api/proposals/%d", id), &d)
	if d.State != "rejected" || d.RejectReason != "a reseller's page" || d.DecidedBy != "owner" {
		t.Fatalf("%+v", d)
	}
	errCode(t, e.do("POST", path, `{"reason":"again"}`, "", c), 409, "conflict")
	errCode(t, e.do("POST", "/api/proposals/9999/reject", `{"reason":"x"}`, "", c), 404, "not_found")
}

func TestProposalsImportRoute(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	body := `{"proposals":[
		{"id":1,"kind":"definition","product_key":"exim","definition":{"name":"Exim"},"reason":"r","source_url":"https://exim.org",
		 "proposed_by":"agent-pp","created_at":"2026-12-01T10:00:00Z","state":"rejected","decided_by":"goran",
		 "decided_at":"2026-12-02T10:00:00Z","reject_reason":"no"},
		{"id":2,"product_key":"","definition":{"name":"New"},"reason":"r","source_url":"https://new.example",
		 "proposed_by":"agent-pp","created_at":"2026-12-01T10:00:00Z","state":"open"}]}`
	var b struct {
		Imported int `json:"imported"`
		Skipped  int `json:"skipped"`
	}
	w := e.do("POST", "/api/v1/proposals/import", body, "", nil, bearer("c1")...)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || b.Imported != 2 || b.Skipped != 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = e.do("POST", "/api/v1/proposals/import", body, "", nil, bearer("c1")...)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || b.Imported != 0 || b.Skipped != 2 {
		t.Fatalf("again: %d %s", w.Code, w.Body)
	}
	rows, _, err := e.st.Proposals(t.Context(), store.ProposalFilter{}, 1)
	if err != nil || len(rows) != 2 || rows[0].ImportedFrom != "c1" {
		t.Fatalf("%+v %v", rows, err)
	}
	for name, bad := range map[string]string{
		"not an object":  `[]`,
		"unknown field":  `{"proposals":[],"x":1}`,
		"unknown in row": `{"proposals":[{"id":3,"extra":1}]}`,
		"bad state":      strings.Replace(body, `"state":"open"`, `"state":"maybe"`, 1),
	} {
		w := e.do("POST", "/api/v1/proposals/import", bad, "", nil, bearer("c1")...)
		if w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}
