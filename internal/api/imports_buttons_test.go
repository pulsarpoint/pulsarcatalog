package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"gocloud.dev/blob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
)

// importsPage is the part of GET /api/imports the buttons need.
type importsPage struct {
	Registry struct {
		Configured bool `json:"configured"`
		Check      *struct {
			Started  string  `json:"started_at"`
			Finished *string `json:"finished_at"`
			Result   string  `json:"result"`
			Error    string  `json:"error"`
			Running  bool    `json:"running"`
		} `json:"check"`
	} `json:"registry"`
}

// withRegistry gives the server a registry poll on bk.
func (e *env) withRegistry(bk *blob.Bucket) {
	e.t.Helper()
	e.srv.SetSchedules(schedule.New(schedule.Config{Store: e.st, Catalog: e.cat, Clock: e.clk.now, Logf: func(string, ...any) {},
		RegistryBucket: bk}))
}

func registryBucket(t *testing.T) *blob.Bucket {
	t.Helper()
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	for k, v := range map[string]string{
		"changes/index.json":         `{"runs":[{"run_id":"r1","published_at":"2026-12-02T00:00:00Z"}],"providers":["acme"]}`,
		"providers/acme/latest.json": `{"version":"provider-recon/v1","slug":"acme","display_name":"acme","category":"x","aliases":[],"provider_keys":[],"services":[],"candidates":[]}`,
	} {
		if err := bk.WriteAll(t.Context(), k, []byte(v), nil); err != nil {
			t.Fatal(err)
		}
	}
	return bk
}

// "Import now" runs the registry poll's work at once: the new run is imported as the person
// who pressed it, and the page shows the check's result.
func TestTheRegistryButtonRunsThePoll(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.withRegistry(registryBucket(t))
	var p importsPage
	get(t, e, c, "/api/imports", &p)
	if !p.Registry.Configured || p.Registry.Check != nil {
		t.Fatalf("before: %+v", p.Registry)
	}
	if w := e.do("POST", "/api/imports/registry", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.srv.Wait()
	var n int
	if err := e.d.QueryRowContext(t.Context(), `SELECT count(*) FROM imports WHERE source = 'registry' AND imported_by = 'owner' AND status = 'merged'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d registry imports by owner (%v)", n, err)
	}
	get(t, e, c, "/api/imports", &p)
	if p.Registry.Check == nil || p.Registry.Check.Running || !strings.HasPrefix(p.Registry.Check.Result, "imported r1") ||
		p.Registry.Check.Error != "" || p.Registry.Check.Finished == nil {
		t.Fatalf("after: %+v", p.Registry.Check)
	}
}

// Without a registry bucket the button is refused with a plain reason and the page says it is
// not set up; while the poll runs it is refused too; it needs a session.
func TestTheRegistryButtonRefusals(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	var p importsPage
	get(t, e, c, "/api/imports", &p)
	if p.Registry.Configured {
		t.Fatal("no bucket: configured")
	}
	w := e.do("POST", "/api/imports/registry", "", "", c)
	errCode(t, w, http.StatusConflict, "conflict")
	if !strings.Contains(w.Body.String(), "registry bucket is not set up") {
		t.Errorf("reason %s", w.Body)
	}
	e.withRegistry(registryBucket(t))
	l, taken, err := e.st.TryLockSchedule(t.Context(), "registry")
	if err != nil || !taken {
		t.Fatal(err)
	}
	errCode(t, e.do("POST", "/api/imports/registry", "", "", c), http.StatusConflict, "conflict")
	l.Release()
	errCode(t, e.do("POST", "/api/imports/registry", "", "", nil), http.StatusUnauthorized, "unauthorized")
}

// "Merge now" runs the merge in a row of its own, as the person who pressed it; a second one
// while it runs is a 409; it needs a session.
func TestTheMergeButtonRunsTheMerge(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	w := e.do("POST", "/api/imports/merge", "", "", c)
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a startAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || a.ID == 0 {
		t.Fatalf("%v %s", err, w.Body)
	}
	e.srv.Wait()
	var src, status, by string
	if err := e.d.QueryRowContext(t.Context(), `SELECT source, status, imported_by FROM imports WHERE id = $1 AND finished_at IS NOT NULL`, a.ID).
		Scan(&src, &status, &by); err != nil || src != "merge" || status != "merged" || by != "owner" {
		t.Fatalf("row %q %q %q (%v)", src, status, by, err)
	}
	if _, err := e.d.ExecContext(t.Context(), `INSERT INTO imports (source, version, started_at, imported_by, status) VALUES ('merge', '', now(), 'other', 'running')`); err != nil {
		t.Fatal(err)
	}
	errCode(t, e.do("POST", "/api/imports/merge", "", "", c), http.StatusConflict, "conflict")
	errCode(t, e.do("POST", "/api/imports/merge", "", "", nil), http.StatusUnauthorized, "unauthorized")
}

// The internal definitions (local, custom) are no import: the Imports answer has no source and
// no history row of them, its total does not count them, and a row of theirs is not found.
func TestTheInternalDefinitionsAreNoImport(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn() // one wappalyzer import and one merge
	var ids []int64
	for _, src := range []string{"local", "custom"} {
		var id int64
		if err := e.d.QueryRowContext(t.Context(), `INSERT INTO imports (source, version, started_at, finished_at, imported_by, status)
			VALUES ($1, 'v', now(), now(), 'start', 'merged') RETURNING id`, src).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	var l struct {
		Sources []struct {
			Source string `json:"source"`
		} `json:"sources"`
		Items []struct {
			Source string `json:"source"`
		} `json:"items"`
		Total int `json:"total"`
	}
	get(t, e, c, "/api/imports", &l)
	var names []string
	for _, s := range l.Sources {
		names = append(names, s.Source)
	}
	if strings.Join(names, ",") != "wappalyzer,registry,nmap,merge" {
		t.Errorf("sources %v", names)
	}
	for _, i := range l.Items {
		if i.Source == "local" || i.Source == "custom" {
			t.Errorf("the history lists %s", i.Source)
		}
	}
	if l.Total != 2 || len(l.Items) != 2 {
		t.Errorf("total %d, %d rows; want the wappalyzer import and the merge", l.Total, len(l.Items))
	}
	for _, id := range ids {
		errCode(t, e.do("GET", "/api/imports/"+jsonNum(float64(id)), "", "", c), http.StatusNotFound, "not_found")
	}
}
