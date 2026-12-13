package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

type startAnswer struct {
	ID int64 `json:"id"`
}

func (e *env) importRow(id int64) (status, errText, ver string) {
	e.t.Helper()
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT status, error, version FROM imports WHERE id = $1`, id).Scan(&status, &errText, &ver); err != nil {
		e.t.Fatal(err)
	}
	return
}

func (e *env) waitNotRunning(id int64) string {
	e.t.Helper()
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if st, _, _ := e.importRow(id); st != "running" {
			return st
		}
		if time.Now().After(end) {
			e.t.Fatal("the import is still running")
		}
	}
}

func TestAFailedWappalyzerDownloadIsAFailedImport(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.srv.WappalyzerForTest(func(context.Context, string) (source.Batch, []string, error) {
		return source.Batch{}, nil, errors.New("download: connection refused")
	})
	w := e.do("POST", "/api/imports/wappalyzer", `{"ref":""}`, "", c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a startAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || a.ID == 0 {
		t.Fatalf("%v %s", err, w.Body)
	}
	if st := e.waitNotRunning(a.ID); st != "failed" {
		t.Fatalf("status %q, want failed", st)
	}
	_, errText, _ := e.importRow(a.ID)
	if !strings.Contains(errText, "connection refused") {
		t.Errorf("the failure is not on the row: %q", errText)
	}
	var d map[string]any
	get(t, e, c, "/api/imports/"+jsonNum(float64(a.ID)), &d)
	if d["status"] != "failed" || d["error"] == "" {
		t.Errorf("the Imports page cannot see the failure: %v", d)
	}
	// a failed one does not block the next
	e.srv.Wait()
	e.srv.WappalyzerForTest(func(context.Context, string) (source.Batch, []string, error) {
		return source.Batch{}, nil, errors.New("again")
	})
	if w := e.do("POST", "/api/imports/wappalyzer", `{}`, "", c); w.Code != http.StatusAccepted {
		t.Fatalf("after a failure: %d %s", w.Code, w.Body)
	}
	e.srv.Wait()
}

func TestTheWappalyzerButtonRefusesASecondRun(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	release := make(chan struct{})
	e.srv.WappalyzerForTest(func(ctx context.Context, ref string) (source.Batch, []string, error) {
		<-release
		return source.Batch{Source: source.Wappalyzer, Version: "abc", Records: []source.Record{
			{Kind: "technology", Key: "Apache", Document: json.RawMessage(`{"headers":{"Server":"Apache"}}`)}}}, nil, nil
	})
	w := e.do("POST", "/api/imports/wappalyzer", `{"ref":"abc"}`, "", c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a startAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	errCode(t, e.do("POST", "/api/imports/wappalyzer", `{"ref":""}`, "", c), http.StatusConflict, "conflict")
	if st, _, _ := e.importRow(a.ID); st != "running" {
		t.Errorf("status %q while the download runs", st)
	}
	close(release)
	e.srv.Wait()
	st, _, ver := e.importRow(a.ID)
	if st != "merged" || ver != "abc" {
		t.Errorf("the import did not use its running row: status %q version %q", st, ver)
	}
	var n int
	if err := e.d.QueryRowContext(t.Context(), `SELECT count(*) FROM imports WHERE source = 'wappalyzer' AND id >= $1`, a.ID).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d wappalyzer rows from the button's (%v), want only its running row", n, err)
	}
}

func TestTheWappalyzerButtonNeedsASession(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("POST", "/api/imports/wappalyzer", `{}`, "", nil), http.StatusUnauthorized, "unauthorized")
}

func TestPublishedVersionsAreListed(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn() // its import and merge publish version 1
	var l struct {
		Items []struct {
			Version   int64  `json:"version"`
			CreatedAt string `json:"created_at"`
			Bytes     int64  `json:"bytes"`
			LeftOut   int64  `json:"left_out"`
		} `json:"items"`
		Total int `json:"total"`
	}
	get(t, e, c, "/api/published-versions", &l)
	if l.Total != 0 || len(l.Items) != 0 {
		t.Fatalf("before any publish: %+v", l)
	}
	if _, err := e.cat.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	get(t, e, c, "/api/published-versions", &l)
	if l.Total != 1 || len(l.Items) != 1 || l.Items[0].Version != 1 || l.Items[0].Bytes == 0 || l.Items[0].CreatedAt == "" {
		t.Fatalf("%+v", l)
	}
	errCode(t, e.do("GET", "/api/published-versions", "", "", nil), http.StatusUnauthorized, "unauthorized")
}

// The Imports answer's security lists are the eight feeds in security.Feeds order, each with
// when its import last ended well (checked_at, null before).
func TestTheImportsAnswerNamesEightLists(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.withSecurity(nil)
	lists := func() []map[string]json.RawMessage {
		t.Helper()
		var p struct {
			Security []map[string]json.RawMessage `json:"security"`
		}
		get(t, e, c, "/api/imports", &p)
		return p.Security
	}
	got := lists()
	if len(got) != 8 || len(security.Feeds) != 8 {
		t.Fatalf("%d lists, %d feeds", len(got), len(security.Feeds))
	}
	for i, l := range got {
		if string(l["feed"]) != `"`+string(security.Feeds[i])+`"` || string(l["checked_at"]) != "null" {
			t.Errorf("%d: feed %s checked_at %s", i, l["feed"], l["checked_at"])
		}
	}
	if w := e.do("POST", "/api/imports/security/kev", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("kev: %d %s", w.Code, w.Body)
	}
	e.srv.Wait()
	want := `"` + e.clk.now().UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano) + `"`
	for _, l := range lists() {
		if string(l["feed"]) == `"kev"` && string(l["checked_at"]) != want {
			t.Errorf("kev checked_at %s, want %s", l["checked_at"], want)
		}
		if string(l["feed"]) != `"kev"` && string(l["checked_at"]) != "null" {
			t.Errorf("%s checked_at %s", l["feed"], l["checked_at"])
		}
	}
	if w := e.do("POST", "/api/imports/security/exploitdb", "", "", c); w.Code != http.StatusAccepted || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("exploitdb: %d %s", w.Code, w.Body)
	}
	e.srv.Wait()
}
