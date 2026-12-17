package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/api"
	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
)

// locationBody is the body of a save: the location and its keys, no switch.
func locationBody(name string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "endpoint": "https://s3.example", "region": "auto", "bucket": name, "prefix": "",
		"access_key": "a", "secret_key": "s"})
	return string(b)
}

// switchKind is PUT /api/publish-targets/{id}/switches/{kind} with {"on": on}.
func (e *env) switchKind(c *http.Cookie, id int32, kind string, on bool) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/switches/%s", id, kind), fmt.Sprintf(`{"on":%v}`, on), "", c)
}

// switchesOf reads a target's three switches from the stored row.
func (e *env) switchesOf(id int32) [3]bool {
	e.t.Helper()
	g, err := e.st.PublishTarget(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return [3]bool{g.Enabled, g.Nuclei, g.Security}
}

// addWith adds the location in body and switches the kinds on through the route, as the page does;
// the pushes that start run in the background.
func (e *env) addWith(c *http.Cookie, body string, kinds ...string) int32 {
	e.t.Helper()
	id := e.addTarget(c, body)
	for _, k := range kinds {
		if w := e.switchKind(c, id, k, true); w.Code != 200 {
			e.t.Fatalf("switching %s on: %d %s", k, w.Code, w.Body)
		}
	}
	return id
}

// addOn is addWith the catalogue's switch.
func (e *env) addOn(c *http.Cookie, body string) int32 {
	e.t.Helper()
	return e.addWith(c, body, "catalogue")
}

// turnOn switches kinds on through the route, and waits for the pushes that starts.
func (e *env) turnOn(c *http.Cookie, id int32, kinds ...string) {
	e.t.Helper()
	for _, k := range kinds {
		if w := e.switchKind(c, id, k, true); w.Code != 200 {
			e.t.Fatalf("switching %s on: %d %s", k, w.Code, w.Body)
		}
	}
	e.cat.Wait()
}

// the 409's text for a switch on without the machine's key
const noKeySwitchText = "This machine has no secret key (PC_SECRET_KEY), so nothing can be pushed and no target can be switched on; the deploy makes it (deploy/README.md)."

func TestTheSwitchRoute(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	id := e.addTarget(c, locationBody("r2"))
	if got := e.switchesOf(id); got != [3]bool{} {
		t.Fatalf("a new location: %v", got)
	}
	want := map[string]int{"catalogue": 0, "nuclei": 1, "security": 2}
	for kind, at := range want {
		for _, on := range []bool{true, false} {
			w := e.switchKind(c, id, kind, on)
			if w.Code != 200 || w.Body.String() != `{"ok":true}`+"\n" {
				t.Fatalf("%s %v: %d %q", kind, on, w.Code, w.Body)
			}
			e.cat.Wait()
			got := e.switchesOf(id)
			for i, v := range got {
				if v != (i == at && on) {
					t.Fatalf("%s %v: switches %v", kind, on, got)
				}
			}
		}
	}
	// the list says what it said
	e.turnOn(c, id, "nuclei")
	a, raw := e.targets(c)
	if a.Items[0].Enabled || !strings.Contains(raw, `"nuclei":{"on":true`) || !strings.Contains(raw, `"security":{"on":false`) {
		t.Fatalf("%s", raw)
	}
	errCode(t, e.switchKind(c, id, "icons", true), 404, "not_found")
	errCode(t, e.switchKind(c, id+1000, "nuclei", true), 404, "not_found")
	errCode(t, e.do("PUT", "/api/publish-targets/x/switches/nuclei", `{"on":true}`, "", c), 404, "not_found")
	for _, body := range []string{`{}`, `{"on":"yes"}`, `{"on":null}`, ``, `[true]`, `{"on":true,"x":1}`} {
		w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/switches/nuclei", id), body, "", c)
		errCode(t, w, 400, "bad_request")
		if !strings.Contains(w.Body.String(), "the body must be {on}") {
			t.Errorf("%q: %s", body, w.Body)
		}
	}
	errCode(t, e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/switches/nuclei", id), `{"on":true}`, "", nil), 401, "unauthorized")

	// without the machine's key: on is a 409, off is 200
	keyless := api.New(e.st, catalog.New(e.st, e.clk.now), e.clk.now)
	e.h = keyless.Handler()
	w := e.switchKind(c, id, "security", true)
	errCode(t, w, 409, "conflict")
	if !strings.Contains(w.Body.String(), noKeySwitchText) {
		t.Fatalf("the refused switch's text: %s", w.Body)
	}
	if got := e.switchesOf(id); got != [3]bool{false, true, false} {
		t.Fatalf("after the refused switch: %v", got)
	}
	if w = e.switchKind(c, id, "nuclei", false); w.Code != 200 {
		t.Fatalf("off without the key: %d %s", w.Code, w.Body)
	}
	if got := e.switchesOf(id); got != [3]bool{} {
		t.Fatalf("after the switch off: %v", got)
	}
}

// A save of the location never changes a switch, whatever an older page sends.
func TestASaveNeverChangesASwitch(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	id := e.addTarget(c, locationBody("r2"))
	e.turnOn(c, id, "catalogue", "security")
	if got := e.switchesOf(id); got != [3]bool{true, false, true} {
		t.Fatalf("before: %v", got)
	}
	for _, body := range []string{
		`{"name":"r2-saved","endpoint":"https://s3.example","region":"auto","bucket":"r2","prefix":"","enabled":false,"nuclei":true,"security":false,"access_key":"","secret_key":""}`,
		locationBody("r2"),
	} {
		if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), body, "", c); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		e.cat.Wait()
		if got := e.switchesOf(id); got != [3]bool{true, false, true} {
			t.Fatalf("after a save with %s: %v", body, got)
		}
	}
	// a new location: the keys of an older page's body do not switch anything on either
	old := e.addTarget(c, `{"name":"old","endpoint":"https://s3.example","region":"auto","bucket":"old","prefix":"","enabled":true,"nuclei":true,"security":true,"access_key":"a","secret_key":"s"}`)
	e.cat.Wait()
	if got := e.switchesOf(old); got != [3]bool{} {
		t.Fatalf("a new location from an older page's body: %v", got)
	}
	// the body that is not the location's names the new body
	w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id), `{"name":`, "", c)
	errCode(t, w, 400, "bad_request")
	if !strings.Contains(w.Body.String(), "{name, endpoint, region, bucket, prefix, access_key, secret_key}") {
		t.Fatalf("%s", w.Body)
	}
}

// Each push route is refused by its own switch only.
func TestThePushRoutesRefuseByTheirOwnSwitch(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	_, raw := e.storeSecuritySet()
	id := e.addTarget(c, locationBody("r2"))
	refusal := func(path string) string {
		t.Helper()
		w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/%s", id, path), "", "", c)
		errCode(t, w, 409, "conflict")
		var b struct{ Error string }
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
		return b.Error
	}
	for path, want := range map[string]string{
		"push":          "The catalogue is switched off for this target: switch it on to push it.",
		"nuclei/push":   "The Nuclei templates are switched off for this target: switch them on to publish them.",
		"security/push": "The security data is switched off for this target: switch it on to publish it.",
	} {
		if got := refusal(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	// the other two on, still refused by its own: the catalogue's push
	e.turnOn(c, id, "nuclei", "security")
	if got := refusal("push"); !strings.HasPrefix(got, "The catalogue is switched off") {
		t.Errorf("push: %q", got)
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/security/push", id), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("security with the catalogue off: %d %s", w.Code, w.Body)
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/nuclei/push", id), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("nuclei with the catalogue off: %d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !e.holdsSecurity("r2", raw) {
		t.Fatal("the security data was not pushed")
	}
	// the catalogue on, the others off: only the others are refused
	e.turnOn(c, id, "catalogue")
	if w := e.switchKind(c, id, "security", false); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := e.switchKind(c, id, "nuclei", false); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/push", id), "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("catalogue: %d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if !strings.HasPrefix(refusal("security/push"), "The security data is switched off") ||
		!strings.HasPrefix(refusal("nuclei/push"), "The Nuclei templates are switched off") {
		t.Fatal("not refused")
	}
}
