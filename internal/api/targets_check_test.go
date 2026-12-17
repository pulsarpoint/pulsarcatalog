package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// listJSON is GET /api/publish-targets as the page reads it: the envelope and its first item, as
// generic JSON, so that a name or a null that differs from the page's is seen.
func (e *env) listJSON(c *http.Cookie) (env map[string]any, item map[string]any, raw string) {
	e.t.Helper()
	w := e.do("GET", "/api/publish-targets", "", "", c)
	if w.Code != 200 {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		e.t.Fatal(err)
	}
	items, _ := env["items"].([]any)
	if len(items) > 0 {
		item, _ = items[0].(map[string]any)
	}
	return env, item, w.Body.String()
}

func obj(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	o, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("%q is not an object: %#v", key, m[key])
	}
	return o
}

// published is a location that took the three kinds: a version, a template set and a security set.
func (e *env) published() (*http.Cookie, int32) {
	e.t.Helper()
	c := e.withNuclei()
	e.storeSecuritySet()
	if _, err := e.cat.Make(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
	e.cat.Wait()
	id := e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	return c, id
}

func TestTheTargetsListCarriesStateRemoteAndTask(t *testing.T) {
	e := newEnv(t)
	c, id := e.published()
	env, item, raw := e.listJSON(c)
	feedNames := []string{"cvelist", "nvd", "kev", "epss", "exploitdb", "metasploit", "pocgithub", "eol"}
	want := map[string][]string{
		"catalogue": {"version", "sha256", "bytes", "created_at"},
		"nuclei":    {"revision", "made_at", "archives", "templates", "bytes"},
		"security":  {"format", "made_at", "parts", "bytes", "rows", "feeds"},
	}
	for kind, fields := range want {
		k := obj(t, item, kind)
		if k["state"] != "in_sync" || k["reason"] != "" || k["checked_at"] == nil || k["files"].(float64) < 1 || k["missing"].(float64) != 0 {
			t.Errorf("%s: %s", kind, raw)
		}
		remote := obj(t, k, "remote")
		var got []string
		for f := range remote {
			got = append(got, f)
		}
		for _, f := range fields {
			if _, ok := remote[f]; !ok {
				t.Errorf("%s.remote lacks %q: %v", kind, f, got)
			}
		}
		if len(remote) != len(fields) {
			t.Errorf("%s.remote has %v, want %v", kind, got, fields)
		}
		task := obj(t, k, "task")
		if task["status"] != "done" || task["started_by"] != "owner" || task["target_id"].(float64) != float64(id) {
			t.Errorf("%s.task: %v", kind, task)
		}
		for _, f := range []string{"id", "kind", "target_id", "target_name", "started_by", "status", "step", "done", "total", "result", "error", "repeats", "started_at", "finished_at"} {
			if _, ok := task[f]; !ok {
				t.Errorf("%s.task lacks %q", kind, f)
			}
		}
	}
	feeds, _ := obj(t, obj(t, item, "security"), "remote")["feeds"].([]any)
	if len(feeds) != 8 {
		t.Fatalf("%d feeds in %s", len(feeds), raw)
	}
	for i, f := range feeds {
		m := f.(map[string]any)
		if m["feed"] != feedNames[i] || m["version"] != "v1" || m["imported_at"] != "2026-12-06T08:00:00.000Z" || len(m) != 3 {
			t.Errorf("feed %d: %v", i, m)
		}
	}
	if set := obj(t, env, "security_set"); !reflect.DeepEqual(set["feeds"], obj(t, obj(t, item, "security"), "remote")["feeds"]) {
		t.Errorf("security_set.feeds %v is not the target's %v", set["feeds"], obj(t, obj(t, item, "security"), "remote")["feeds"])
	}
	if item["check_task"] != nil {
		t.Errorf("check_task %v: the check of a publish is a step of it", item["check_task"])
	}
	local := obj(t, env, "templates_local")
	if local["archives"].(float64) < 1 || local["templates"].(float64) < 1 || local["bytes"].(float64) < 1 || len(local) != 4 ||
		local["revision"] != obj(t, obj(t, item, "nuclei"), "remote")["revision"] {
		t.Errorf("templates_local %v", local)
	}
	if makes := obj(t, env, "makes"); makes["security"] != nil || makes["templates"] != nil || len(makes) != 2 {
		t.Errorf("makes %v", makes)
	}
	for _, f := range []string{"running", "pushed_version", "waiting_for", "nuclei_revision", "newest"} {
		if _, ok := env[f]; !ok {
			if _, ok := item[f]; !ok {
				t.Errorf("the list lost %q", f)
			}
		}
	}
	for _, f := range []string{"ahead", "pending", "running", "revision"} {
		if _, ok := obj(t, item, "nuclei")[f]; !ok {
			t.Errorf("nuclei lost %q", f)
		}
	}

	// before any check: unchecked, nothing read, no time
	e.exec(`DELETE FROM target_checks`)
	_, item, _ = e.listJSON(c)
	for kind := range want {
		k := obj(t, item, kind)
		if k["state"] != "unchecked" || k["remote"] != nil || k["checked_at"] != nil || k["files"].(float64) != 0 || obj(t, k, "task")["status"] != "done" {
			t.Errorf("%s before a check: %v", kind, k)
		}
	}
}

// The page shows a failure only through the state failed and its reason: the kind's error text;
// and for check_failed, the check's.
func TestTheStateCarriesTheReasonOfAFailure(t *testing.T) {
	e := newEnv(t)
	c, id := e.published()
	e.exec(`UPDATE publish_targets SET last_error = 'the catalogue broke', nuclei_error = 'the templates broke', security_error = 'the set broke'`)
	_, item, raw := e.listJSON(c)
	for kind, reason := range map[string]string{"catalogue": "the catalogue broke", "nuclei": "the templates broke", "security": "the set broke"} {
		if k := obj(t, item, kind); k["state"] != "failed" || k["reason"] != reason {
			t.Errorf("%s: %s", kind, raw)
		}
	}
	e.exec(`UPDATE publish_targets SET last_error = '', nuclei_error = '', security_error = ''`)
	target, err := e.st.PublishTarget(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.st.SaveTargetCheck(t.Context(), target, store.TargetCheck{TargetID: id, Kind: store.CheckCatalogue, CheckedAt: e.clk.now(),
		Found: store.FoundError, Error: "listing v1/icons/ was refused"}); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	_, item, raw = e.listJSON(c)
	if k := obj(t, item, "catalogue"); k["state"] != "check_failed" || k["reason"] != "listing v1/icons/ was refused" || k["remote"] != nil {
		t.Errorf("%s", raw)
	}
	if k := obj(t, item, "nuclei"); k["state"] != "in_sync" {
		t.Errorf("%s", raw)
	}
}

func TestTheCheckRoute(t *testing.T) {
	e := newEnv(t)
	c, id := e.published()
	w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/check", id), "", "", c)
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	tasks, _, err := e.st.Tasks(t.Context(), store.TaskFilter{Kind: store.TaskCheck}, 1)
	if err != nil || len(tasks) != 1 || tasks[0].StartedBy != "owner" || tasks[0].TargetID != id || tasks[0].Status != store.TaskDone {
		t.Fatalf("%+v %v", tasks, err)
	}
	_, item, raw := e.listJSON(c)
	ct := obj(t, item, "check_task")
	if ct["kind"] != "check" || ct["status"] != "done" || ct["started_by"] != "owner" || ct["result"] == "" {
		t.Fatalf("%s", raw)
	}
	errCode(t, e.do("POST", "/api/publish-targets/999/check", "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/publish-targets/x/check", "", "", c), 404, "not_found")
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/check", id), "", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", w.Code)
	}
	// a machine without its key cannot read a location: 409 with the text the saves give
	keyless := api.New(e.st, catalog.New(e.st, e.clk.now), e.clk.now)
	e.h = keyless.Handler()
	w = e.do("POST", fmt.Sprintf("/api/publish-targets/%d/check", id), "", "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "PC_SECRET_KEY") {
		t.Errorf("%s", w.Body)
	}
}

func TestTheListNamesARunningMake(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	for _, kind := range []store.TaskKind{store.TaskMakeSecuritySet, store.TaskMakeTemplates} {
		key := map[store.TaskKind]string{store.TaskMakeSecuritySet: "security", store.TaskMakeTemplates: "templates"}[kind]
		env, _, _ := e.listJSON(c)
		if makes := obj(t, env, "makes"); makes[key] != nil {
			t.Fatalf("%s before: %v", key, makes)
		}
		id, err := e.st.StartTask(t.Context(), kind, 0, "", "owner", e.clk.now())
		if err != nil {
			t.Fatal(err)
		}
		if err := e.st.TaskStep(t.Context(), id, "Parts", 2, 9); err != nil {
			t.Fatal(err)
		}
		env, _, _ = e.listJSON(c)
		m := obj(t, obj(t, env, "makes"), key)
		if m["status"] != "running" || m["step"] != "Parts" || m["done"].(float64) != 2 || m["total"].(float64) != 9 || m["kind"] != string(kind) {
			t.Fatalf("%s while it runs: %v", key, m)
		}
		if err := e.st.FinishTask(t.Context(), id, store.TaskDone, "made", "", e.clk.now()); err != nil {
			t.Fatal(err)
		}
		env, _, _ = e.listJSON(c)
		if makes := obj(t, env, "makes"); makes[key] != nil {
			t.Fatalf("%s after: %v", key, makes)
		}
	}
}

func TestTemplatesLocalIsNullWhenThereIsNothingToPublish(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	env, _, raw := e.listJSON(c)
	if v, ok := env["templates_local"]; !ok || v != nil {
		t.Fatalf("%s", raw)
	}
}
