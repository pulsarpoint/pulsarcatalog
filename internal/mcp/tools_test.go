package mcp_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var now = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

type env struct {
	t  *testing.T
	st *store.Store
	h  http.Handler
}

// newEnv serves the real API over a catalogue of the products exim, caddy and old (old retired
// and replaced by caddy), two unknown names, and the keys agent1 (agent), a1 (agent) and c1 (client).
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	st := store.New(d)
	b := source.Batch{Source: source.Local, Version: "x", Records: []source.Record{
		{Kind: "product", Key: "exim", Document: json.RawMessage(`{"name":"Exim"}`)},
		{Kind: "product", Key: "caddy", Document: json.RawMessage(`{"name":"Caddy"}`)},
		{Kind: "product", Key: "old", Document: json.RawMessage(`{"name":"Old"}`)}}}
	res, err := st.ApplyLocal(ctx, b, local.Pulled{}, "f1", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, res.ImportID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE products SET retired_at = $1 WHERE key = 'old'`, now); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeReplacedBy(ctx, "old", "caddy", "owner", now); err != nil {
		t.Fatal(err)
	}
	for name, role := range map[string]string{"agent1": "agent", "client1": "client"} {
		if err := st.AddKey(ctx, name, role, httpx.TokenHash("key-"+name), now); err != nil {
			t.Fatal(err)
		}
	}
	var names []store.UnknownName
	for i := range 51 { // 51 so that the list has a second page
		n := fmt.Sprintf("Thing%02d", i)
		names = append(names, store.UnknownName{Name: n, Normalized: strings.ToLower(n), Places: []string{"server_header"},
			Domains: 100 - i, FirstSeen: now, LastSeen: now, Sample: "Server: " + n})
	}
	if err := st.ReplaceUnknownNames(ctx, "client1", names, now); err != nil {
		t.Fatal(err)
	}
	srv := api.New(st, catalog.New(st, func() time.Time { return now }), func() time.Time { return now })
	return &env{t: t, st: st, h: srv.Handler()}
}

type rpcResult struct {
	IsError           bool            `json:"isError"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	Content           []struct {
		Text string `json:"text"`
	} `json:"content"`
	Tools []struct {
		Name string `json:"name"`
	} `json:"tools"`
}

// rpc posts one JSON-RPC request to /api/mcp as the key and returns the HTTP status and result.
func (e *env) rpc(key, method string, params any) (int, rpcResult) {
	e.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	r := httptest.NewRequest("POST", "/api/mcp", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	if key != "" {
		r.Header.Set("Authorization", "Bearer key-"+key)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out struct {
		Result rpcResult `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("answer %q: %v", w.Body, err)
		}
		if out.Error != nil {
			e.t.Fatalf("rpc error %q", out.Error.Message)
		}
	}
	return w.Code, out.Result
}

// call runs a tool as agent1 and decodes its structured result into v (when it did not fail).
func (e *env) call(tool string, args map[string]any, v any) rpcResult {
	e.t.Helper()
	code, res := e.rpc("agent1", "tools/call", map[string]any{"name": tool, "arguments": args})
	if code != 200 {
		e.t.Fatalf("%s: status %d", tool, code)
	}
	if v != nil && !res.IsError {
		if err := json.Unmarshal(res.StructuredContent, v); err != nil {
			e.t.Fatalf("%s: %v in %s", tool, err, res.StructuredContent)
		}
	}
	return res
}

func (res rpcResult) text() string {
	if len(res.Content) == 0 {
		return ""
	}
	return res.Content[0].Text
}

func TestNoToolDecides(t *testing.T) {
	e := newEnv(t)
	code, res := e.rpc("agent1", "tools/list", map[string]any{})
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	var got []string
	for _, tl := range res.Tools {
		got = append(got, tl.Name)
	}
	slices.Sort(got)
	want := []string{"get_entry", "get_nmap_entry", "get_unknown_name", "list_nmap_entries", "list_proposals", "list_unknown_names", "propose_definition", "propose_replacement", "search_entries"}
	if !slices.Equal(got, want) {
		t.Fatalf("tools %v, want %v", got, want)
	}
}

func TestMCPNeedsAnAgentKey(t *testing.T) {
	e := newEnv(t)
	call := map[string]any{"name": "search_entries", "arguments": map[string]any{}}
	if code, _ := e.rpc("", "tools/call", call); code != 401 {
		t.Errorf("no key: %d", code)
	}
	if code, _ := e.rpc("nobody", "tools/call", call); code != 401 {
		t.Errorf("unknown key: %d", code)
	}
	if code, _ := e.rpc("client1", "tools/call", call); code != 403 {
		t.Errorf("a client key: %d", code)
	}
}

func TestListUnknownNames(t *testing.T) {
	e := newEnv(t)
	var l struct {
		Items []struct {
			Name       string   `json:"name"`
			Normalized string   `json:"normalized"`
			Places     []string `json:"places"`
			Domains    int      `json:"domains"`
		} `json:"items"`
		Page     int  `json:"page"`
		PageSize int  `json:"page_size"`
		HasMore  bool `json:"has_more"`
		Total    int  `json:"total"`
	}
	e.call("list_unknown_names", map[string]any{}, &l)
	if len(l.Items) != 50 || !l.HasMore || l.Total != 51 || l.Page != 1 || l.PageSize != 50 || l.Items[0].Normalized != "thing00" || l.Items[0].Domains != 100 {
		t.Fatalf("page 1: %d items, %+v", len(l.Items), l)
	}
	e.call("list_unknown_names", map[string]any{"page": 2}, &l)
	if len(l.Items) != 1 || l.HasMore || l.Page != 2 {
		t.Fatalf("page 2: %+v", l)
	}
	e.call("list_unknown_names", map[string]any{"q": "thing07", "place": "server_header"}, &l)
	if len(l.Items) != 1 || l.Items[0].Name != "Thing07" || l.Total != 1 {
		t.Fatalf("search: %+v", l)
	}
	if res := e.call("list_unknown_names", map[string]any{"place": "nowhere"}, nil); !res.IsError {
		t.Fatalf("a bad place was taken: %s", res.text())
	}
}

func TestGetUnknownName(t *testing.T) {
	e := newEnv(t)
	var d struct {
		Normalized string `json:"normalized"`
		Clients    []struct {
			Name    string `json:"name"`
			Domains int    `json:"domains"`
			Sample  string `json:"sample"`
		} `json:"clients"`
	}
	e.call("get_unknown_name", map[string]any{"normalized": "thing03"}, &d)
	if d.Normalized != "thing03" || len(d.Clients) != 1 || d.Clients[0].Name != "Thing03" || d.Clients[0].Sample != "Server: Thing03" {
		t.Fatalf("%+v", d)
	}
	if res := e.call("get_unknown_name", map[string]any{"normalized": "nothing"}, nil); !res.IsError || !strings.Contains(res.text(), "not_found") {
		t.Fatalf("%v %q", res.IsError, res.text())
	}
}

func TestSearchEntries(t *testing.T) {
	e := newEnv(t)
	var l struct {
		Items []struct {
			Key        string `json:"key"`
			Retired    bool   `json:"retired"`
			ReplacedBy *struct {
				Key string `json:"key"`
			} `json:"replaced_by"`
		} `json:"items"`
		PageSize int  `json:"page_size"`
		HasMore  bool `json:"has_more"`
		Total    int  `json:"total"`
	}
	e.call("search_entries", map[string]any{"q": "ca"}, &l)
	if len(l.Items) != 1 || l.Items[0].Key != "caddy" || l.Items[0].Retired || l.PageSize != 50 || l.Total != 1 {
		t.Fatalf("living: %+v", l)
	}
	e.call("search_entries", map[string]any{"q": "old", "retired": true}, &l)
	if len(l.Items) != 1 || l.Items[0].Key != "old" || !l.Items[0].Retired || l.Items[0].ReplacedBy == nil || l.Items[0].ReplacedBy.Key != "caddy" {
		t.Fatalf("retired: %+v", l)
	}
}

func TestGetEntry(t *testing.T) {
	e := newEnv(t)
	var d struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		Retired    bool   `json:"retired"`
		ReplacedBy *struct {
			Key string `json:"key"`
		} `json:"replaced_by"`
		Names      []struct{ Name, Source string } `json:"names"`
		Aliases    []any                           `json:"aliases"`
		Services   []any                           `json:"services"`
		Detections struct {
			Evaluated []any `json:"evaluated"`
		} `json:"detections"`
	}
	e.call("get_entry", map[string]any{"key": "old"}, &d)
	if d.Key != "old" || d.Name != "Old" || !d.Retired || d.ReplacedBy == nil || d.ReplacedBy.Key != "caddy" || len(d.Names) != 1 || d.Names[0].Source != "local" {
		t.Fatalf("%+v", d)
	}
	if res := e.call("get_entry", map[string]any{"key": "nope"}, nil); !res.IsError || !strings.Contains(res.text(), "not_found") {
		t.Fatalf("%v %q", res.IsError, res.text())
	}
}

type proposed struct {
	ID    int64  `json:"id"`
	State string `json:"state"`
}

func TestProposeDefinition(t *testing.T) {
	e := newEnv(t)
	var p proposed
	res := e.call("propose_definition", map[string]any{"product_key": "exim", "definition": map[string]any{"name": "Exim", "website": "https://exim.org"},
		"reason": "the site says so", "source_url": "https://exim.org"}, &p)
	if res.IsError || p.ID == 0 || p.State != "open" {
		t.Fatalf("%v %q %+v", res.IsError, res.text(), p)
	}
	// a second open proposal for the product is refused with the store's text
	res = e.call("propose_definition", map[string]any{"product_key": "exim", "definition": map[string]any{"name": "Exim"},
		"reason": "again", "source_url": "https://exim.org"}, nil)
	if !res.IsError || !strings.Contains(res.text(), "open proposal") {
		t.Fatalf("%v %q", res.IsError, res.text())
	}
	// a new product: the name sets the definition's name
	res = e.call("propose_definition", map[string]any{"name": "Postfix", "definition": map[string]any{"website": "https://postfix.org"},
		"reason": "missing", "source_url": "https://postfix.org"}, &p)
	if res.IsError {
		t.Fatal(res.text())
	}
	rows, _, err := e.st.Proposals(t.Context(), store.ProposalFilter{Search: "postfix"}, 1)
	if err != nil || len(rows) != 1 || rows[0].Name != "Postfix" || rows[0].ProductKey != "" || rows[0].Kind != "definition" {
		t.Fatalf("%+v %v", rows, err)
	}
	// a name that differs from the definition's name, and neither key nor name, are refused
	for _, args := range []map[string]any{
		{"name": "A", "definition": map[string]any{"name": "B"}, "reason": "r", "source_url": "https://a.org"},
		{"definition": map[string]any{"name": "B"}, "reason": "r", "source_url": "https://a.org"},
		{"product_key": "exim", "name": "Exim", "definition": map[string]any{"name": "Exim"}, "reason": "r", "source_url": "https://a.org"},
	} {
		if res := e.call("propose_definition", args, nil); !res.IsError {
			t.Errorf("%v was taken", args)
		}
	}
}

func TestProposeReplacement(t *testing.T) {
	e := newEnv(t)
	var p proposed
	res := e.call("propose_replacement", map[string]any{"retired_key": "old", "replaced_by": "exim", "reason": "it took over", "source_url": "https://exim.org"}, &p)
	if res.IsError || p.State != "open" {
		t.Fatalf("%v %q", res.IsError, res.text())
	}
	rows, _, _ := e.st.Proposals(t.Context(), store.ProposalFilter{State: "open"}, 1)
	if len(rows) != 1 || rows[0].Kind != "replacement" || rows[0].ProductKey != "old" || rows[0].ReplacedBy != "exim" {
		t.Fatalf("%+v", rows)
	}
	res = e.call("propose_replacement", map[string]any{"retired_key": "exim", "replaced_by": "caddy", "reason": "r", "source_url": "https://exim.org"}, nil)
	if !res.IsError || res.text() == "" {
		t.Fatalf("a living entry was retired: %q", res.text())
	}
}

func TestProposedByIsTheKeyName(t *testing.T) {
	e := newEnv(t)
	if err := e.st.AddKey(t.Context(), "a1", "agent", httpx.TokenHash("key-a1"), now); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"agent1", "a1"} {
		args := map[string]any{"name": "P-" + key, "definition": map[string]any{}, "reason": "r", "source_url": "https://a.org"}
		code, res := e.rpc(key, "tools/call", map[string]any{"name": "propose_definition", "arguments": args})
		if code != 200 || res.IsError {
			t.Fatalf("%s: %d %q", key, code, res.text())
		}
		rows, _, err := e.st.Proposals(t.Context(), store.ProposalFilter{Search: "P-" + key}, 1)
		if err != nil || len(rows) != 1 || rows[0].ProposedBy != key {
			t.Fatalf("%s: %+v %v", key, rows, err)
		}
	}
}

func TestListProposals(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	id, err := e.st.Propose(ctx, store.NewProposal{Kind: store.ProposalDefinition, ProductKey: "exim",
		Definition: json.RawMessage(`{"name":"Exim"}`), Reason: "r", SourceURL: "https://exim.org"}, "agent1", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Reject(ctx, id, "owner", "wrong website", now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Propose(ctx, store.NewProposal{Kind: store.ProposalReplacement, ProductKey: "old", ReplacedBy: "exim",
		Reason: "r", SourceURL: "https://exim.org"}, "agent1", now); err != nil {
		t.Fatal(err)
	}
	var l struct {
		Items []struct {
			ID           int64   `json:"id"`
			Kind         string  `json:"kind"`
			State        string  `json:"state"`
			ProposedBy   string  `json:"proposed_by"`
			RejectReason string  `json:"reject_reason"`
			ImportedFrom *string `json:"imported_from"`
		} `json:"items"`
		PageSize int  `json:"page_size"`
		HasMore  bool `json:"has_more"`
		Total    int  `json:"total"`
	}
	e.call("list_proposals", map[string]any{}, &l)
	if len(l.Items) != 2 || l.Total != 2 || l.PageSize != 50 || l.Items[0].State != "open" {
		t.Fatalf("%+v", l)
	}
	e.call("list_proposals", map[string]any{"state": "rejected", "product_key": "exim"}, &l)
	if len(l.Items) != 1 || l.Items[0].ID != id || l.Items[0].RejectReason != "wrong website" || l.Items[0].ProposedBy != "agent1" {
		t.Fatalf("%+v", l)
	}
	if res := e.call("list_proposals", map[string]any{"state": "maybe"}, nil); !res.IsError {
		t.Fatal("a bad state was taken")
	}
}

func TestNothingLeaksAKeyOrAnInternalError(t *testing.T) {
	e := newEnv(t)
	res := e.call("get_entry", map[string]any{"key": "nope"}, nil)
	if strings.Contains(res.text(), "key-agent1") || strings.Contains(res.text(), "sql") {
		t.Fatalf("%q", res.text())
	}
}

func TestListAndGetNmapEntriesMCP(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	probes := `
Probe TCP NULL q||
match smtp m|^220.*Exim| p/Exim smtpd/ cpe:/a:exim:exim:$1/
`
	b, err := nmap.Parse([]byte(probes), strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Import(ctx, b, nil, "cli", now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, now); err != nil {
		t.Fatal(err)
	}

	var list store.NmapEntryList
	e.call("list_nmap_entries", map[string]any{"kind": "cpe"}, &list)
	if list.Total != 1 || len(list.Items) != 1 || list.Items[0].Key != "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*" {
		t.Fatalf("list_nmap_entries = %+v", list)
	}
	if list.Items[0].ApprovedProductKey != "" || list.Items[0].Resolution != "inferred_name" || list.Items[0].InferredProductKey != "exim" {
		t.Fatalf("expected inferred_name -> exim, got %+v", list.Items[0])
	}

	var entry store.NmapEntry
	e.call("get_nmap_entry", map[string]any{"kind": "cpe", "key": "cpe:2.3:a:exim:exim:*:*:*:*:*:*:*:*"}, &entry)
	if len(entry.EvidenceLines) != 1 || entry.EvidenceLines[0].Service != "smtp" {
		t.Fatalf("get_nmap_entry = %+v", entry)
	}
}
