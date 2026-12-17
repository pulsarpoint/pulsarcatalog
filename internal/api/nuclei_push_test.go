package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

type nucDelivery struct {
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

// nucTargetBody is the body of a save of the location name (on the bucket of the same name).
func nucTargetBody(name string) string { return locationBody(name) }

// tick is the templates' part of the five-minute tick: make what is pending, push to every
// target, and wait for the pushes.
func (e *env) tick() {
	e.t.Helper()
	e.cat.Wait() // the pushes a save started
	if _, err := e.cat.MakeNucleiIfPending(e.t.Context(), catalog.BySchedule); err != nil {
		e.t.Fatal(err)
	}
	e.cat.StartNucleiPushAll(catalog.BySchedule)
	e.cat.Wait()
}

func TestTheTargetsAnswerHasTemplates(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.addTarget(c, nucTargetBody("takes"))
	e.tick()
	a, by := e.nucTargets(c)
	rev, err := e.st.NucleiRevision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if *a.NucleiRevision != rev || by["takes"].Revision != rev || by["takes"].PushedAt == nil || by["takes"].Pending ||
		by["takes"].Error != "" || by["takes"].Ahead != 0 || by["takes"].CleanupFailed != 0 || by["takes"].Running {
		t.Fatalf("%+v %+v", *a.NucleiRevision, by)
	}
	// a location added after the tick holds nothing of the templates yet and has them pending
	e.addTarget(c, nucTargetBody("later"))
	e.cat.Wait()
	e.tick()
	if _, by = e.nucTargets(c); by["later"].Revision != rev || by["later"].Pending || by["later"].PushedAt == nil {
		t.Fatalf("%+v", by["later"])
	}
}

func TestDeliveryIsShownPerTarget(t *testing.T) {
	e := newEnv(t)
	c := e.withNuclei()
	e.addTarget(c, nucTargetBody("first"))
	e.addTarget(c, nucTargetBody("second"))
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

func TestNucleiPushRoutes(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	c := e.withNuclei()
	takes := e.addTarget(c, nucTargetBody("takes"))
	e.cat.Wait()
	for _, path := range []string{fmt.Sprintf("/api/publish-targets/%d/nuclei/push", takes), "/api/publish-targets/nuclei/push"} {
		if w := e.do("POST", path, "", "", c); w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	e.cat.Wait()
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
