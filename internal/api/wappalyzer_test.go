package api_test

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

func TestWappalyzerSettings(t *testing.T) {
	e := newEnv(t)
	const path = "/api/imports/wappalyzer/settings"
	const testPath = "/api/imports/wappalyzer/test"
	for method, url := range map[string]string{"PUT": path, "GET": path, "POST": testPath} {
		errCode(t, e.do(method, url, "{}", "", nil), http.StatusUnauthorized, "unauthorized")
	}
	c := e.signedIn()
	read := func() string {
		w := e.do("GET", path, "", "", c)
		if w.Code != 200 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "github_token") {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	if body := read(); !strings.Contains(body, "enthec/webappanalyzer") || !strings.Contains(body, `"auto_sync_enabled":false`) {
		t.Fatal(body)
	}
	const edit = `{"repository":"pulsarpoint/webappanalyzer","branch":"main","sync_interval_minutes":15,"auto_sync_enabled":true`
	for _, bad := range []string{strings.Replace(edit, "main", "../bad", 1), strings.Replace(edit, "pulsarpoint", "https://example", 1), strings.Replace(edit, "15", "1", 1), edit + `,"github_token":"secret","remove_token":true`} {
		errCode(t, e.do("PUT", path, bad+"}", "", c), 400, "bad_request")
	}
	save := func(extra string) []byte {
		w := e.do("PUT", path, edit+extra+"}", "", c)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		v, err := e.st.WappalyzerSettings(t.Context())
		if err != nil || v.UpdatedBy != "owner" || v.SyncIntervalMinutes != 15 || !v.AutoSyncEnabled {
			t.Fatalf("settings %v", err)
		}
		if bytes.Contains(v.SealedToken, []byte("secret")) {
			t.Fatal("stored plaintext")
		}
		return v.SealedToken
	}
	first := save(`,"github_token":"secret1"`)
	if len(first) == 0 || !strings.Contains(read(), `"token_configured":true`) {
		t.Fatal("missing credential")
	}
	if !bytes.Equal(first, save(`,"github_token":""`)) {
		t.Fatal("blank token replaced stored value")
	}
	if bytes.Equal(first, save(`,"github_token":"secret2"`)) {
		t.Fatal("token unchanged")
	}
	if _, err := catalog.New(e.st, e.clk.now).WappalyzerRemote(t.Context()); !errors.Is(err, catalog.ErrTokenUnreadable) {
		t.Fatal(err)
	}
	e.exec("UPDATE wappalyzer_settings SET github_token = 'bad'::bytea")
	if !strings.Contains(read(), `"token_unreadable":true`) {
		t.Fatal("restore problem missing")
	}
	errCode(t, e.do("POST", testPath, edit+"}", "", c), 400, "bad_request")
	if save(`,"remove_token":true`) != nil || !strings.Contains(read(), `"token_configured":false`) {
		t.Fatal("token not removed")
	}
	lock, ok, err := e.st.TryLockSchedule(t.Context(), source.Wappalyzer)
	if err != nil || !ok {
		t.Fatal(err)
	}
	defer lock.Release()
	errCode(t, e.do("POST", "/api/imports/wappalyzer", "{}", "", c), 409, "conflict")
}
