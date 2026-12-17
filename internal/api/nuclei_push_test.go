package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

type nucDelivery struct {
	On            bool       `json:"on"`
	Revision      int64      `json:"revision"`
	PushedAt      *time.Time `json:"pushed_at"`
	Error         string     `json:"error"`
	Ahead         int64      `json:"ahead"`
	CleanupFailed int        `json:"cleanup_failed"`
	Pending       bool       `json:"pending"`
	Running       bool       `json:"running"`
}

type nucTargetsAnswer struct {
	NucleiRevision *int64 `json:"nuclei_revision"`
	Items          []struct {
		Name   string       `json:"name"`
		Nuclei *nucDelivery `json:"nuclei"`
	} `json:"items"`
}

func (e *env) nucTargets(c *http.Cookie) (nucTargetsAnswer, map[string]nucDelivery) {
	e.t.Helper()
	w := e.do("GET", "/api/publish-targets", "", "", c)
	var a nucTargetsAnswer
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil || a.NucleiRevision == nil {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	by := map[string]nucDelivery{}
	for _, it := range a.Items {
		if it.Nuclei == nil {
			e.t.Fatalf("no nuclei in %s", w.Body)
		}
		by[it.Name] = *it.Nuclei
	}
	return a, by
}

// nucTargetBody is the body of a save of the location name (on the bucket of the same name); a
// save carries no switch.
func nucTargetBody(name string) string { return locationBody(name) }

// tick is the templates' part of the five-minute tick: make what is pending, push to every
// target that takes them, and wait for the pushes.
func (e *env) tick() {
	e.t.Helper()
	e.cat.Wait() // the pushes a save started
	if _, err := e.cat.MakeNucleiIfPending(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
	e.cat.StartNucleiPushAll()
	e.cat.Wait()
}

func TestTheTargetsAnswerHasTemplates(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.addWith(c, nucTargetBody("takes"), "catalogue", "nuclei")
	plain := e.addOn(c, nucTargetBody("plain"))
	e.tick()
	a, by := e.nucTargets(c)
	rev, err := e.st.NucleiRevision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if *a.NucleiRevision != rev || !by["takes"].On || by["takes"].Revision != rev || by["takes"].PushedAt == nil || by["takes"].Pending ||
		by["takes"].Error != "" || by["takes"].Ahead != 0 || by["takes"].CleanupFailed != 0 || by["takes"].Running {
		t.Fatalf("%+v %+v", *a.NucleiRevision, by)
	}
	if by["plain"] != (nucDelivery{}) {
		t.Fatalf("%+v", by["plain"])
	}
	if ok, _ := e.bucket("plain").Exists(t.Context(), "v1/nuclei/latest.json"); ok {
		t.Fatal("a target that does not take the templates holds a pointer")
	}
	// its switch switches it on
	if w := e.switchKind(c, plain, "nuclei", true); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, by = e.nucTargets(c); !by["plain"].On || !by["plain"].Pending && by["plain"].Revision == 0 {
		t.Fatalf("%+v", by["plain"])
	}
	e.tick()
	if _, by = e.nucTargets(c); by["plain"].Revision != rev || by["plain"].Pending {
		t.Fatalf("%+v", by["plain"])
	}
}

func TestDeliveryIsShownPerTarget(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.addWith(c, nucTargetBody("first"), "catalogue", "nuclei")
	e.addWith(c, nucTargetBody("second"), "catalogue", "nuclei")
	e.tick()
	_, by := e.nucTargets(c)
	older := by["first"].Revision
	if older == 0 || by["second"].Revision != older || by["first"].Pending || by["second"].Pending {
		t.Fatalf("%+v", by)
	}
	e.mu.Lock()
	e.refuse["second"] = true
	e.mu.Unlock()
	if w := e.nucDecide(c, "wordpress", "cves/2024/CVE-2024-0001.yaml", "disallow"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.tick()
	a, by := e.nucTargets(c)
	if by["first"].Revision != *a.NucleiRevision || by["first"].Revision <= older || by["first"].Pending || by["first"].Error != "" {
		t.Fatalf("first: %+v", by["first"])
	}
	if by["second"].Revision != older || !by["second"].Pending || by["second"].Error == "" || strings.Contains(by["second"].Error, "s3.example") {
		t.Fatalf("second: %+v", by["second"])
	}
	// an import does not raise the revision, and this one names the same commit (a branch
	// rewritten): what waits to be made is pending all the same
	fixture := nucFixture()
	fixture[4].Content, fixture[4].SHA256 = []byte("id: pct-100\n# changed\n"), nucSum("id: pct-100\n# changed\n")
	e.nucImport(2, nucCommit, fixture,
		[]nuclei.File{{Path: "helpers/a.txt", Kind: "helper", SHA256: nucSum("a"), Content: []byte("a")}})
	if a, by = e.nucTargets(c); by["first"].Revision != *a.NucleiRevision || !by["first"].Pending {
		t.Fatalf("after an import: %+v", by["first"])
	}
	e.mu.Lock()
	e.refuse["second"] = false
	e.mu.Unlock()
	e.tick()
	if _, by = e.nucTargets(c); by["first"].Pending || by["second"].Pending || by["second"].Error != "" {
		t.Fatalf("after the tick: %+v", by)
	}
}

// A save never changes the templates' switch, whatever the body says (a page made before sends
// "nuclei"); a new location takes none.
func TestTheFormKeepsTheTemplatesSwitch(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	old := func(name string, nuclei bool) string {
		b, _ := json.Marshal(map[string]any{"name": name, "endpoint": "https://s3.example", "region": "auto", "bucket": name, "prefix": "",
			"enabled": true, "nuclei": nuclei, "access_key": "a", "secret_key": "s"})
		return string(b)
	}
	id := e.addTarget(c, old("r2", true))
	if _, by := e.nucTargets(c); by["r2"].On {
		t.Fatalf("a new location takes templates: %+v", by["r2"])
	}
	path := fmt.Sprintf("/api/publish-targets/%d", id)
	for _, step := range []struct {
		body string
		on   bool
	}{{nucTargetBody("r2"), false}, {old("r2", true), false}, {"", true}, {nucTargetBody("r2"), true}, {old("r2", false), true}} {
		if step.body == "" { // the switch
			if w := e.switchKind(c, id, "nuclei", true); w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			e.cat.Wait()
		} else if w := e.do("PUT", path, step.body, "", c); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if _, by := e.nucTargets(c); by["r2"].On != step.on {
			t.Fatalf("after %s: %+v", step.body, by["r2"])
		}
	}
}

func TestNucleiPushRoutes(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	c := e.withNuclei()
	takes := e.addWith(c, nucTargetBody("takes"), "catalogue", "nuclei")
	plain := e.addOn(c, nucTargetBody("plain"))
	catalogueOff := e.addWith(c, nucTargetBody("catalogue-off"), "nuclei") // takes the templates, whatever its catalogue says
	e.cat.Wait()
	for _, path := range []string{fmt.Sprintf("/api/publish-targets/%d/nuclei/push", takes), "/api/publish-targets/nuclei/push"} {
		if w := e.do("POST", path, "", "", c); w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/nuclei/push", catalogueOff), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("a target whose catalogue is off: %d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/nuclei/push", plain), "", "", c)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), "The Nuclei templates are switched off for this target") {
		t.Fatalf("%s", w.Body)
	}
	errCode(t, e.do("POST", "/api/publish-targets/999/nuclei/push", "", "", c), 404, "not_found")
	e.cat.Wait()
	// Publish anyway: only for a target marked ahead
	anyway := fmt.Sprintf("/api/publish-targets/%d/nuclei/publish-anyway", takes)
	errCode(t, e.do("POST", anyway, "", "", c), 409, "conflict")
	errCode(t, e.do("POST", "/api/publish-targets/999/nuclei/publish-anyway", "", "", c), 404, "not_found")
	rev, _ := e.st.NucleiRevision(t.Context())
	if _, err := e.d.ExecContext(t.Context(), `UPDATE publish_targets SET nuclei_ahead = $1 WHERE id = $2`, rev+5, takes); err != nil {
		t.Fatal(err)
	}
	if w := e.do("POST", anyway, "", "", c); w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if now, _ := e.st.NucleiRevision(t.Context()); now != rev+6 {
		t.Fatalf("revision %d, want %d", now, rev+6)
	}
	e.cat.Wait()
	for _, rt := range []string{fmt.Sprintf("/api/publish-targets/%d/nuclei/push", takes), "/api/publish-targets/nuclei/push", anyway} {
		errCode(t, e.do("POST", rt, "", "", nil), 401, "unauthorized")
		for _, k := range []string{"c1", "a1"} {
			if w := e.do("POST", rt, "", "", nil, bearer(k)...); w.Code != 401 && w.Code != 403 {
				t.Errorf("%s with key %s: %d %s", rt, k, w.Code, w.Body)
			}
		}
		errCode(t, e.do("POST", rt, "", "", c, "Origin", "http://evil.example"), 403, "forbidden")
	}
}
