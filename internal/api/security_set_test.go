package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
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

func compact(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(s)); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return b.String()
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
		e.addWith(c, locationBody(name), "catalogue", "security")
	}
	e.addOn(c, locationBody("plain"))
	e.cat.Wait()
	by, set := e.secTargets(c)
	if want := `{"parts":0,"bytes":0,"rows":0,"waits":"the list cvelist was never imported","due":false,"error":"","left_out_records":0,"left_out_nvd":0}`; set != want {
		t.Fatalf("security_set with none stored:\n got %s\nwant %s", set, want)
	}
	if want := `{"on":true,"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":false,"running":false}`; by["never"] != want {
		t.Fatalf("a target never pushed, no set stored:\n got %s\nwant %s", by["never"], want)
	}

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
	if want := compact(t, fmt.Sprintf(`{"made_at":"2026-12-06T09:00:00Z","parts":1,"bytes":%d,"rows":1,"waits":"the list cvelist was never imported",
		"due":false,"error":"","left_out_records":2,"left_out_nvd":1}`, b)); set != want {
		t.Fatalf("security_set:\n got %s\nwant %s", set, want)
	}
	for name, want := range map[string]string{
		"never": `{"on":true,"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":true,"running":false}`,
		"pushed": fmt.Sprintf(`{"on":true,"pushed_at":"2026-12-06T10:00:00Z","verified_at":"2026-12-06T10:00:00Z","made_at":"2026-12-06T09:00:00Z",
			"parts":1,"bytes":%d,"error":"","cleanup_failed":0,"pending":false,"running":false}`, b),
		"failed": fmt.Sprintf(`{"on":true,"made_at":"2026-12-06T09:00:00Z","parts":1,"bytes":%d,"error":"publish: writing failed (Unknown)",
			"cleanup_failed":2,"pending":false,"running":false}`, b),
		"unreadable": `{"on":true,"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":true,"running":false}`,
		"plain":      `{"on":false,"parts":0,"bytes":0,"error":"","cleanup_failed":0,"pending":false,"running":false}`,
	} {
		if want = compact(t, want); by[name] != want {
			t.Errorf("%s:\n got %s\nwant %s", name, by[name], want)
		}
	}
}

// The security data's switch is its own request, and a save keeps it as stored, on or off.
func TestATargetSavesItsSecuritySwitch(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	on := e.addWith(c, locationBody("on"), "security")
	off := e.addTarget(c, locationBody("off"))
	e.cat.Wait()
	switches := func() (bool, bool) {
		t.Helper()
		by, _ := e.secTargets(c)
		return strings.Contains(by["on"], `"on":true`), strings.Contains(by["off"], `"on":true`)
	}
	if a, b := switches(); !a || b {
		t.Fatalf("after the posts and the switch: %v %v", a, b)
	}
	// a PUT keeps the stored value, on and off, whatever an older page's body says
	for _, id := range []int32{on, off} {
		name := map[int32]string{on: "on", off: "off"}[id]
		for _, body := range []string{locationBody(name), strings.Replace(locationBody(name), `{`, `{"security":true,"enabled":true,`, 1),
			strings.Replace(locationBody(name), `{`, `{"security":false,`, 1)} {
			if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), body, "", c); w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		}
	}
	e.cat.Wait()
	if a, b := switches(); !a || b {
		t.Fatalf("after the puts: %v %v", a, b)
	}
	if w := e.switchKind(c, on, "security", false); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if a, _ := switches(); a {
		t.Fatal("the switch off left it on")
	}
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", on), locationBody("on"), "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if a, _ := switches(); a {
		t.Fatal("a save switched it on")
	}
	// not JSON: the body's shape
	for _, req := range []struct{ method, path string }{{"POST", "/api/publish-targets"}, {"PUT", fmt.Sprintf("/api/publish-targets/%d", on)}} {
		w := e.do(req.method, req.path, `{"name":`, "", c)
		errCode(t, w, 400, "bad_request")
		if !strings.Contains(w.Body.String(), "{name, endpoint, region, bucket, prefix, access_key, secret_key}") {
			t.Errorf("%s %s: %s", req.method, req.path, w.Body)
		}
	}
}

func TestPublishSecurityNow(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	_, raw := e.storeSecuritySet()
	takes := e.addOn(c, locationBody("takes")) // switched on below, by the database: no push starts
	plain := e.addOn(c, locationBody("plain"))
	catalogueOff := e.addTarget(c, locationBody("catalogue-off"))
	other := e.addOn(c, locationBody("other"))
	e.cat.Wait()
	if _, err := e.d.ExecContext(t.Context(), `UPDATE publish_targets SET security = true WHERE id IN ($1, $2, $3)`, takes, other, catalogueOff); err != nil {
		t.Fatal(err)
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", takes), "", "", c); w.Code != http.StatusAccepted ||
		w.Body.String() != `{"ok":true}`+"\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("takes", raw) || e.holdsSecurity("other", raw) {
		t.Fatal("the button pushed another target, or not this one")
	}
	const refusal = "The security data is switched off for this target: switch it on to publish it."
	w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", plain), "", "", c)
	errCode(t, w, 409, "conflict")
	var b struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Error != refusal {
		t.Errorf("%q, want %q", b.Error, refusal)
	}
	// the catalogue's switch is not asked
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", catalogueOff), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("catalogue-off", raw) {
		t.Fatal("a location whose catalogue is off was not pushed")
	}
	errCode(t, e.do("POST", "/api/publish-targets/999/security/push", "", "", c), 404, "not_found")
	errCode(t, e.do("POST", "/api/publish-targets/x/security/push", "", "", c), 404, "not_found")
	if w := e.do("POST", "/api/publish-targets/security/push", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("other", raw) || e.holdsSecurity("plain", raw) {
		t.Fatal("the push of all wrote the wrong targets")
	}
}

func TestSwitchingSecurityOnStartsAPush(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	_, raw := e.storeSecuritySet()
	e.addWith(c, locationBody("added-on"), "security")
	id := e.addOn(c, locationBody("later"))
	e.cat.Wait()
	if !e.holdsSecurity("added-on", raw) {
		t.Fatal("a location switched on was not pushed")
	}
	if e.holdsSecurity("later", raw) {
		t.Fatal("a location that does not take the set was pushed")
	}
	// a save of a location whose switch is off starts no push of the set
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), locationBody("later"), "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if e.holdsSecurity("later", raw) {
		t.Fatal("a save pushed a set the location does not take")
	}
	e.turnOn(c, id, "security")
	if !e.holdsSecurity("later", raw) {
		t.Fatal("a location switched on was not pushed")
	}
	// switched on to on again: no push; a save of a location that takes it: a push
	if err := e.bucket("later").Delete(t.Context(), publish.SecurityLatestKey); err != nil {
		t.Fatal(err)
	}
	e.turnOn(c, id, "security")
	if e.holdsSecurity("later", raw) {
		t.Fatal("a switch that was on already pushed")
	}
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), locationBody("later"), "", c); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("later", raw) {
		t.Fatal("a save of a location that takes the set did not push it")
	}
}
