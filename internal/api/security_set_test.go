package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// setMadeAt is when the tests' hand-made security set was made.
var setMadeAt = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

// storeSecuritySet stores a small security set made by hand (one part, cves-2024, of one row),
// as a make would, with 2 records and 1 NVD item left out; no list is recorded in sec_feeds, so a
// make waits and this set stays.
func (e *env) storeSecuritySet() (secset.Pointer, string) {
	e.t.Helper()
	ctx := e.t.Context()
	w := secset.NewPartWriter("cves-2024")
	if err := w.Add(secset.CVE{ID: "CVE-2024-0001", State: "PUBLISHED", CWEs: []string{}}); err != nil {
		e.t.Fatal(err)
	}
	ref, data, err := w.Finish()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.KeepSecurityPart(ctx, ref, data, setMadeAt); err != nil {
		e.t.Fatal(err)
	}
	f := secset.Feed{Version: "v1", ImportedAt: "2026-12-06T08:00:00.000Z"}
	p := secset.Pointer{Format: secset.Format, MadeAt: setMadeAt.Format(secset.TimeFormat),
		Feeds:        secset.Feeds{CVEList: f, NVD: f, KEV: f, EPSS: f, ExploitDB: f, Metasploit: f, PoCGitHub: f, EOL: f},
		NamesBuiltAt: "2026-12-06T08:30:00.000Z", Parts: []secset.PartRef{ref}}
	raw, err := p.Marshal()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SaveSecuritySet(ctx, string(raw), p, store.SecSetInputs{LeftOutRecords: 2, LeftOutNVD: 1}, setMadeAt); err != nil {
		e.t.Fatal(err)
	}
	return p, string(raw)
}

// secTargets reads GET /api/publish-targets: each target's "security" by name, and "security_set",
// both as the answer writes them.
func (e *env) secTargets(c *http.Cookie) (map[string]string, string) {
	e.t.Helper()
	w := e.do("GET", "/api/publish-targets", "", "", c)
	var a struct {
		Items []struct {
			Name     string          `json:"name"`
			Security json.RawMessage `json:"security"`
		} `json:"items"`
		SecuritySet json.RawMessage `json:"security_set"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &a) != nil || a.SecuritySet == nil {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	by := map[string]string{}
	for _, it := range a.Items {
		if it.Security == nil {
			e.t.Fatalf("no security in %s", w.Body)
		}
		by[it.Name] = string(it.Security)
	}
	return by, string(a.SecuritySet)
}

// kindFields are what a kind of a location gained when the page began to show the state (the check, the
// remote summary, the kind's last publish task); TestTheTargetsListCarriesStateRemoteAndTask pins them.
var kindFields = []string{"state", "reason", "checked_at", "files", "missing", "remote", "task"}

// sameJSON fails the test unless the two objects are equal as JSON, but for the fields named in ignore
// (of either one).
func sameJSON(t *testing.T, what, got, want string, ignore ...string) {
	t.Helper()
	var g, w map[string]any
	if json.Unmarshal([]byte(got), &g) != nil || json.Unmarshal([]byte(want), &w) != nil {
		t.Fatalf("%s: not JSON objects:\n got %s\nwant %s", what, got, want)
	}
	for _, f := range ignore {
		delete(g, f)
		delete(w, f)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("%s:\n got %s\nwant %s", what, got, want)
	}
}

// holdsSecurity says whether the bucket named name holds the pointer raw.
func (e *env) holdsSecurity(name, raw string) bool {
	e.t.Helper()
	got, err := e.bucket(name).ReadAll(e.t.Context(), publish.SecurityLatestKey)
	return err == nil && string(got) == raw
}

func TestTheTargetsListCarriesSecurity(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	for _, name := range []string{"never", "pushed", "failed", "unreadable"} {
		e.addTarget(c, locationBody(name))
	}
	e.cat.Wait()
	by, set := e.secTargets(c)
	if want := `{"parts":0,"bytes":0,"rows":0,"waits":"the list cvelist was never imported","due":false,"error":"","left_out_records":0,"left_out_nvd":0}`; set != want {
		t.Fatalf("security_set with none stored:\n got %s\nwant %s", set, want)
	}
	sameJSON(t, "a target never pushed, no set stored", by["never"], `{"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":false,"running":false}`, kindFields...)

	p, raw := e.storeSecuritySet()
	a, _ := e.targets(c)
	ids := map[string]int32{}
	for _, it := range a.Items {
		ids[it.Name] = it.ID
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", ids["pushed"]), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("pushed", raw) {
		t.Fatal("the target was not pushed")
	}
	if _, err := e.d.ExecContext(t.Context(), `UPDATE publish_targets SET security_error = 'publish: writing failed (Unknown)',
		security_cleanup_failed = 2, security_pointer = $1 WHERE id = $2`, raw, ids["failed"]); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.ExecContext(t.Context(), `UPDATE publish_targets SET security_pointer = 'not a pointer' WHERE id = $1`, ids["unreadable"]); err != nil {
		t.Fatal(err)
	}
	by, set = e.secTargets(c)
	b := p.Parts[0].Bytes
	sameJSON(t, "security_set", set, fmt.Sprintf(`{"made_at":"2026-12-06T09:00:00Z","parts":1,"bytes":%d,"rows":1,"waits":"the list cvelist was never imported",
		"due":false,"error":"","left_out_records":2,"left_out_nvd":1}`, b), "feeds")
	for name, want := range map[string]string{
		"never": `{"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":true,"running":false}`,
		"pushed": fmt.Sprintf(`{"pushed_at":"2026-12-06T10:00:00Z","verified_at":"2026-12-06T10:00:00Z","made_at":"2026-12-06T09:00:00Z",
			"parts":1,"bytes":%d,"error":"","cleanup_failed":0,"pending":false,"running":false}`, b),
		"failed": fmt.Sprintf(`{"made_at":"2026-12-06T09:00:00Z","parts":1,"bytes":%d,"error":"publish: writing failed (Unknown)",
			"cleanup_failed":2,"pending":false,"running":false}`, b),
		"unreadable": `{"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":true,"running":false}`,
	} {
		sameJSON(t, name, by[name], want, kindFields...)
	}
}

func TestPublishSecurityNow(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	takes := e.addTarget(c, locationBody("takes"))
	e.addTarget(c, locationBody("other"))
	e.cat.Wait() // the pushes the adds started found no set
	_, raw := e.storeSecuritySet()
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", takes), "", "", c); w.Code != http.StatusAccepted ||
		w.Body.String() != `{"ok":true}`+"\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("takes", raw) || e.holdsSecurity("other", raw) {
		t.Fatal("the button pushed another target, or not this one")
	}
	errCode(t, e.do("POST", "/api/publish-targets/999/security/push", "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/publish-targets/x/security/push", "", "", c), 404, "not_found")
	if w := e.do("POST", "/api/publish-targets/security/push", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("other", raw) {
		t.Fatal("the push of all did not write the other target")
	}
}

// Adding a location starts a push of the stored set, and so does a save.
func TestAddingALocationStartsTheSecurityPush(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	_, raw := e.storeSecuritySet()
	id := e.addTarget(c, locationBody("added"))
	e.cat.Wait()
	if !e.holdsSecurity("added", raw) {
		t.Fatal("a location added was not pushed")
	}
	if err := e.bucket("added").Delete(t.Context(), publish.SecurityLatestKey); err != nil {
		t.Fatal(err)
	}
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), locationBody("added"), "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("added", raw) {
		t.Fatal("a save did not push the set")
	}
}
