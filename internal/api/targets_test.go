package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

type targetAnswer struct {
	ID            int32      `json:"id"`
	Name          string     `json:"name"`
	Endpoint      string     `json:"endpoint"`
	Region        string     `json:"region"`
	Bucket        string     `json:"bucket"`
	Prefix        string     `json:"prefix"`
	Credentials   string     `json:"credentials"`
	PushedVersion int64      `json:"pushed_version"`
	PushedAt      *time.Time `json:"pushed_at"`
	LastError     string     `json:"last_error"`
	Running       bool       `json:"running"`
	IconsPushed   *int64     `json:"icons_pushed"`
}

type targetsAnswer struct {
	MachineKey bool `json:"machine_key"`
	Newest     *struct {
		Version   int64     `json:"version"`
		CreatedAt time.Time `json:"created_at"`
		Bytes     int64     `json:"bytes"`
		SHA256    string    `json:"sha256"`
		Icons     *int64    `json:"icon_objects"`
	} `json:"newest"`
	Items    []targetAnswer `json:"items"`
	Page     int64          `json:"page"`
	PageSize int64          `json:"page_size"`
	HasMore  bool           `json:"has_more"`
	Total    int64          `json:"total"`
}

func targetBody(name, bucket, access, secretKey string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "endpoint": "https://s3.example", "region": "auto", "bucket": bucket, "prefix": "",
		"access_key": access, "secret_key": secretKey})
	return string(b)
}

func (e *env) targets(c *http.Cookie) (targetsAnswer, string) {
	e.t.Helper()
	w := e.do("GET", "/api/publish-targets", "", "", c)
	if w.Code != 200 {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a targetsAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		e.t.Fatal(err)
	}
	return a, w.Body.String()
}

func (e *env) addTarget(c *http.Cookie, body string) int32 {
	e.t.Helper()
	w := e.do("POST", "/api/publish-targets", body, "", c)
	var b struct {
		OK bool  `json:"ok"`
		ID int32 `json:"id"`
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &b) != nil || !b.OK || b.ID == 0 {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	return b.ID
}

// The targets are set up, listed, edited and removed by a signed-in admin; no answer ever
// holds a key, and the list shows the newest version and each target's state.
func TestPublishTargetsAreManagedAndNeverShowAKey(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	a, _ := e.targets(c)
	if !a.MachineKey || a.Newest != nil || a.Items == nil || len(a.Items) != 0 || a.Total != 0 {
		t.Fatalf("before anything: %+v", a)
	}
	id := e.addTarget(c, targetBody("r2", "catalog", "access-key-value", "secret-key-value"))
	if _, err := e.cat.Make(t.Context()); err != nil { // the version's pushes run in the background
		t.Fatal(err)
	}
	waitFor(t, "the target to be pushed", func() bool { a, _ := e.targets(c); return len(a.Items) == 1 && a.Items[0].PushedVersion == 1 })
	a, raw := e.targets(c)
	got := a.Items[0]
	if a.Newest == nil || a.Newest.Version != 1 || a.Newest.Bytes == 0 || len(a.Newest.SHA256) != 64 || a.Total != 1 ||
		got.ID != id || got.Name != "r2" || got.Endpoint != "https://s3.example" || got.Region != "auto" || got.Bucket != "catalog" ||
		got.Credentials != "set" || got.PushedAt == nil || got.LastError != "" {
		t.Fatalf("%s", raw)
	}
	for _, s := range []string{"access-key-value", "secret-key-value", "access_key", "secret_key"} {
		if strings.Contains(raw, s) {
			t.Fatalf("%q is in the answer: %s", s, raw)
		}
	}
	// an edit with the keys left empty keeps them
	w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), targetBody("r2-renamed", "catalog", "", ""), "", c)
	if w.Code != 200 || strings.Contains(w.Body.String(), "key-value") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a, _ = e.targets(c)
	if a.Items[0].Name != "r2-renamed" || a.Items[0].Credentials != "set" {
		t.Fatalf("%+v", a.Items[0])
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/push", id), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("push now: %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", "/api/publish-targets/push", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("push to all: %d %s", w.Code, w.Body)
	}
	// removed from the list; nothing in the bucket is deleted
	if w := e.do("DELETE", fmt.Sprintf("/api/publish-targets/%d", id), "", "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	errCode(t, e.do("DELETE", fmt.Sprintf("/api/publish-targets/%d", id), "", "", c), 404, "not_found")
	if ok, _ := e.bucket("catalog").Exists(t.Context(), publish.LatestKey); !ok {
		t.Fatal("the bucket lost latest.json")
	}
	errCode(t, e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), targetBody("x", "x", "", ""), "", c), 404, "not_found")
	errCode(t, e.do("POST", fmt.Sprintf("/api/publish-targets/%d/push", id), "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/publish-targets/x/push", "", "", c), 404, "not_found")
}

func TestPublishTargetRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.addTarget(c, targetBody("r2", "catalog", "a", "s"))
	e.addTarget(c, targetBody("second", "second-bucket", "a", "s"))
	errCode(t, e.do("POST", "/api/publish-targets", targetBody("r2", "other", "a", "s"), "", c), 409, "conflict")
	errCode(t, e.do("POST", "/api/publish-targets", targetBody("r2b", "catalog", "a", "s"), "", c), 409, "conflict")
	backup, _ := json.Marshal(map[string]any{"name": "b", "endpoint": backupEndpoint + "/", "bucket": backupBucket,
		"access_key": "a", "secret_key": "s"})
	w := e.do("POST", "/api/publish-targets", string(backup), "", c)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "backup bucket") || strings.Contains(w.Body.String(), backupBucket) {
		t.Fatalf("%s", w.Body)
	}
	errCode(t, e.do("POST", "/api/publish-targets", targetBody("new", "new", "a", ""), "", c), 400, "bad_request")
	errCode(t, e.do("POST", "/api/publish-targets", `not json`, "", c), 400, "bad_request")
	errCode(t, e.do("POST", "/api/publish-targets", `{"name":"x"}`, "", c), 400, "bad_request")
	// without the machine's key: a plain text, and no save
	h := api.New(e.st, catalog.New(e.st, e.clk.now), e.clk.now).Handler()
	r := httptest.NewRequest("POST", "/api/publish-targets", strings.NewReader(targetBody("k", "k", "a", "s")))
	r.AddCookie(c)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	errCode(t, rw, 409, "conflict")
	if !strings.Contains(rw.Body.String(), "PC_SECRET_KEY") {
		t.Fatalf("%s", rw.Body)
	}
	r = httptest.NewRequest("GET", "/api/publish-targets", nil)
	r.AddCookie(c)
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	var a targetsAnswer
	if rw.Code != 200 || json.Unmarshal(rw.Body.Bytes(), &a) != nil || a.MachineKey || len(a.Items) != 2 || a.Items[0].Credentials != "unreadable" {
		t.Fatalf("%d %s", rw.Code, rw.Body)
	}
}

// Only a signed-in admin session reaches the targets: no session, a client key or an agent
// key is refused on every route, and a write from another origin is forbidden.
func TestPublishTargetRoutesNeedASession(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	c := e.owner()
	id := e.addTarget(c, targetBody("r2", "catalog", "a", "s"))
	routes := []struct{ method, path, body string }{
		{"GET", "/api/publish-targets", ""},
		{"POST", "/api/publish-targets", targetBody("x", "x", "a", "s")},
		{"PUT", fmt.Sprintf("/api/publish-targets/%d", id), targetBody("x", "x", "", "")},
		{"DELETE", fmt.Sprintf("/api/publish-targets/%d", id), ""},
		{"POST", fmt.Sprintf("/api/publish-targets/%d/push", id), ""},
		{"POST", "/api/publish-targets/push", ""},
		{"POST", fmt.Sprintf("/api/publish-targets/%d/security/push", id), ""},
		{"POST", "/api/publish-targets/security/push", ""},
	}
	for _, rt := range routes {
		errCode(t, e.do(rt.method, rt.path, rt.body, "", nil), 401, "unauthorized")
		for _, k := range []string{"c1", "a1"} {
			if w := e.do(rt.method, rt.path, rt.body, "", nil, bearer(k)...); w.Code != 401 && w.Code != 403 {
				t.Errorf("%s %s with key %s: %d %s", rt.method, rt.path, k, w.Code, w.Body)
			}
		}
		if rt.method != "GET" {
			errCode(t, e.do(rt.method, rt.path, rt.body, "", c, "Origin", "http://evil.example"), 403, "forbidden")
		}
	}
	if a, _ := e.targets(c); len(a.Items) != 1 || a.Items[0].Name != "r2" {
		t.Fatalf("a refused request changed the targets: %+v", a.Items)
	}
}

// An accept answers while a target's bucket never answers: the make is the request's, the
// push is not.
func TestAnAcceptReturnsWhileATargetHangs(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	e.mu.Lock()
	e.hang["slow"] = true
	e.mu.Unlock()
	e.addTarget(c, targetBody("slow", "slow", "a", "s"))
	// the deadline is the test's: an accept that waited for the bucket would end with it
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/proposals/%d/accept", id), nil).WithContext(ctx)
	r.AddCookie(c)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var b struct {
		OK        bool  `json:"ok"`
		Published int64 `json:"published"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &b) != nil || !b.OK || b.Published == 0 || ctx.Err() != nil {
		t.Fatalf("%d %s (%v)", w.Code, w.Body, ctx.Err())
	}
	waitFor(t, "the hanging push to show as running", func() bool { a, _ := e.targets(c); return len(a.Items) == 1 && a.Items[0].Running })
}

// waitFor polls cond until it holds; the bound only keeps a broken test from hanging.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !cond(); {
		if time.Now().After(end) {
			t.Fatalf("waited 30 s for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// While the first make after the start waits for a target's first check, the page names it
// and a request's make answers busy.
func TestThePageNamesTheTargetTheFirstMakeWaitsFor(t *testing.T) {
	e := newEnv(t)
	c, id := e.proposed()
	e.mu.Lock()
	e.hang["slow"] = true
	e.mu.Unlock()
	e.addTarget(c, targetBody("slow", "slow", "a", "s"))
	e.cat.CheckFirst(e.bg)
	w := e.do("GET", "/api/publish-targets", "", "", c)
	var a struct {
		WaitingFor []string `json:"waiting_for"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil || len(a.WaitingFor) != 1 || a.WaitingFor[0] != "slow" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = e.do("POST", fmt.Sprintf("/api/proposals/%d/accept", id), "", "", c)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"busy":true`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// The page shows, per target, how many of the newest version's icon objects it holds, and the
// newest version's number of objects.
func TestThePageShowsTheIconsPushedOfTheIconsTotal(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	id := e.addTarget(c, targetBody("r2", "catalog", "access-key-value", "secret-key-value"))
	b := source.Batch{Source: source.Wappalyzer, Version: "a", Records: []source.Record{
		{Kind: "technology", Key: "A", Document: json.RawMessage(`{"icon":"A.svg"}`)},
		{Kind: "technology", Key: "B", Document: json.RawMessage(`{"icon":"B.svg"}`)},
		{Kind: "technology", Key: "C", Document: json.RawMessage(`{"icon":"C.svg"}`)}},
		Icons: []source.Icon{{Kind: "product", Name: "A.svg", Data: []byte("<svg>a</svg>")}, {Kind: "product", Name: "B.svg", Data: []byte("<svg>b</svg>")},
			{Kind: "product", Name: "C.svg", Data: []byte("<svg>a</svg>")}}}
	if _, _, v, err := e.cat.Import(t.Context(), b, nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	waitFor(t, "the target to be pushed", func() bool { a, _ := e.targets(c); return len(a.Items) == 1 && a.Items[0].PushedVersion == 1 })
	a, raw := e.targets(c)
	if a.Newest == nil || a.Newest.Icons == nil || *a.Newest.Icons != 2 || a.Items[0].IconsPushed == nil || *a.Items[0].IconsPushed != 2 {
		t.Fatalf("%s", raw)
	}
	// moved to another bucket: it holds none there yet
	e.mu.Lock()
	e.hang["other"] = true
	e.mu.Unlock()
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), targetBody("r2", "other", "", ""), "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	a, raw = e.targets(c)
	if a.Items[0].IconsPushed == nil || *a.Items[0].IconsPushed != 0 || *a.Newest.Icons != 2 {
		t.Fatalf("%s", raw)
	}
}

// Every button that publishes records who pressed it: the three of a location and the three "to
// all".
func TestThePublishButtonsRecordWhoPressed(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.storeSecuritySet()
	id := e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	routes := []struct{ path, kind string }{
		{fmt.Sprintf("/api/publish-targets/%d/push", id), "publish-catalogue"},
		{fmt.Sprintf("/api/publish-targets/%d/nuclei/push", id), "publish-templates"},
		{fmt.Sprintf("/api/publish-targets/%d/security/push", id), "publish-security"},
		{"/api/publish-targets/push", "publish-catalogue"},
		{"/api/publish-targets/nuclei/push", "publish-templates"},
		{"/api/publish-targets/security/push", "publish-security"},
	}
	for _, rt := range routes {
		var before int64
		if rows, _, err := e.st.Tasks(t.Context(), store.TaskFilter{}, 1); err == nil && len(rows) > 0 {
			before = rows[0].ID
			for _, r := range rows {
				before = max(before, r.ID)
			}
		}
		if w := e.do("POST", rt.path, "", "", c); w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", rt.path, w.Code, w.Body)
		}
		e.cat.Wait()
		rows, _, err := e.st.Tasks(t.Context(), store.TaskFilter{Kind: store.TaskKind(rt.kind)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range rows {
			if r.ID > before {
				found = true
				if r.StartedBy != "owner" || r.TargetID != id {
					t.Errorf("%s: %+v", rt.path, r)
				}
			}
		}
		if !found {
			t.Errorf("%s recorded no %s task", rt.path, rt.kind)
		}
	}
}
