package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// The switch route is gone: it answers as any unknown route does.
func TestTheSwitchRouteIsGone(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	id := e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	for _, kind := range []string{"catalogue", "nuclei", "security"} {
		w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/switches/%s", id, kind), `{"on":true}`, "", c)
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d %s", kind, w.Code, w.Body)
		}
	}
	unknown := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/nothing/nuclei", id), `{"on":true}`, "", c)
	if w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d/switches/nuclei", id), `{"on":true}`, "", c); w.Code != unknown.Code {
		t.Errorf("the switch route answers %d, an unknown route %d", w.Code, unknown.Code)
	}
}

// The list says nothing of a switch: no "enabled" on a location, no "on" on its templates or its
// security data; the rest keeps its names.
func TestTheListHasNoSwitches(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	_, raw := e.targets(c)
	for _, s := range []string{`"enabled"`, `"on"`} {
		if strings.Contains(raw, s) {
			t.Errorf("%s is in the list: %s", s, raw)
		}
	}
	for _, s := range []string{`"nuclei":{`, `"security":{`, `"pushed_version"`, `"credentials"`, `"running"`} {
		if !strings.Contains(raw, s) {
			t.Errorf("%s is not in the list: %s", s, raw)
		}
	}
}

// A save of the location ignores the fields of a page left open before the upgrade: they were
// its switches.
func TestASaveIgnoresTheFieldsOfAnOlderPage(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	id := e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	w := e.do("PUT", fmt.Sprintf("/api/publish-targets/%d", id),
		`{"name":"r2-saved","endpoint":"https://s3.example","region":"auto","bucket":"r2","prefix":"","enabled":false,"nuclei":true,"security":false,"access_key":"","secret_key":""}`, "", c)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	if a, _ := e.targets(c); a.Items[0].Name != "r2-saved" {
		t.Fatalf("%+v", a.Items[0])
	}
	if w := e.do("POST", "/api/publish-targets", `{"name":"old","endpoint":"https://s3.example","region":"auto","bucket":"old","prefix":"","enabled":true,"nuclei":true,"security":true,"access_key":"a","secret_key":"s"}`, "", c); w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	e.cat.Wait()
	// the body that is not the location's names the new body
	for _, req := range []struct{ method, path string }{{"POST", "/api/publish-targets"}, {"PUT", fmt.Sprintf("/api/publish-targets/%d", id)}} {
		w := e.do(req.method, req.path, `{"name":`, "", c)
		errCode(t, w, 400, "bad_request")
		if !strings.Contains(w.Body.String(), "{name, endpoint, region, bucket, prefix, access_key, secret_key}") {
			t.Errorf("%s %s: %s", req.method, req.path, w.Body)
		}
	}
}

// Each push route takes any location: none is refused for a kind being off.
func TestThePushRoutesTakeAnyLocation(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	_, raw := e.storeSecuritySet()
	id := e.addTarget(c, locationBody("r2"))
	e.cat.Wait()
	for _, path := range []string{"push", "nuclei/push", "security/push"} {
		w := e.do("POST", fmt.Sprintf("/api/publish-targets/%d/%s", id, path), "", "", c)
		if w.Code == http.StatusConflict && strings.Contains(w.Body.String(), "switch") {
			t.Errorf("%s is refused by a switch: %s", path, w.Body)
		} else if w.Code != http.StatusAccepted && w.Code != http.StatusConflict {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	e.cat.Wait()
	if !e.holdsSecurity("r2", raw) {
		t.Fatal("the security data was not pushed")
	}
}

// locationBody is the body of a save: the location and its keys.
func locationBody(name string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "endpoint": "https://s3.example", "region": "auto", "bucket": name, "prefix": "",
		"access_key": "a", "secret_key": "s"})
	return string(b)
}
