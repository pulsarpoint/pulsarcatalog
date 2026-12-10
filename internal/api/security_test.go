package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// securityPage is the part of GET /api/imports the security lists need.
type securityPage struct {
	Security []struct {
		Feed string `json:"feed"`
		Run  *struct {
			Running  bool    `json:"running"`
			Finished *string `json:"finished_at"`
			Error    string  `json:"error"`
		} `json:"run"`
		Version    string          `json:"version"`
		ImportedAt *string         `json:"imported_at"`
		Counts     json.RawMessage `json:"counts"`
	} `json:"security"`
}

// withSecurity gives the server schedules whose list jobs ask one httptest server: the KEV
// and End of life fixtures. When hold is not nil, the KEV answer waits until it is closed.
func (e *env) withSecurity(hold <-chan struct{}) {
	e.t.Helper()
	fixture := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "security", "testdata", name))
		if err != nil {
			e.t.Fatal(err)
		}
		return b
	}
	kev, eol := fixture("kev.json"), fixture("eol.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			if hold != nil {
				<-hold
			}
			_, _ = w.Write(kev)
		case "/eol":
			_, _ = w.Write(eol)
		default:
			http.NotFound(w, r)
		}
	}))
	e.t.Cleanup(srv.Close)
	e.srv.SetSchedules(schedule.New(schedule.Config{Store: e.st, Catalog: e.cat, Clock: e.clk.now, Logf: func(string, ...any) {},
		Security: &schedule.SecuritySources{Client: schedule.NewSecurityClient(srv.Client().Transport, time.Minute),
			KEVURL: srv.URL + "/kev", EOLURL: srv.URL + "/eol"}}))
}

func TestImportsListsTheSecurityFeeds(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	// jobs off: an empty list, never null
	w := e.do("GET", "/api/imports", "", "", c)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || string(raw["security"]) != "[]" {
		t.Fatalf("jobs off: %s (%v)", raw["security"], err)
	}
	e.withSecurity(nil)
	var p securityPage
	get(t, e, c, "/api/imports", &p)
	if len(p.Security) != len(security.Feeds) {
		t.Fatalf("%d feeds", len(p.Security))
	}
	for i, f := range p.Security {
		if f.Feed != string(security.Feeds[i]) || f.Run != nil || f.Version != "" || f.ImportedAt != nil || string(f.Counts) != "{}" {
			t.Errorf("%d: %+v", i, f)
		}
	}
}

func TestImportNowStartsAFeed(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	e.withSecurity(nil)
	if w := e.do("POST", "/api/imports/security/kev", "", "", c); w.Code != http.StatusAccepted || w.Body.String() != "{\"ok\":true}\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	e.srv.Wait()
	var p securityPage
	get(t, e, c, "/api/imports", &p)
	for _, f := range p.Security {
		if f.Feed != "kev" {
			if f.Run != nil {
				t.Errorf("%s ran", f.Feed)
			}
			continue
		}
		if f.Run == nil || f.Run.Running || f.Run.Finished == nil || f.Run.Error != "" || f.Version != "2026.12.10" || f.ImportedAt == nil {
			t.Errorf("kev: %+v", f)
		}
	}
}

func TestImportNowOfAnUnknownFeedIsNotFound(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/other", "", "", c), 404, "not_found")
	e.withSecurity(nil)
	errCode(t, e.do("POST", "/api/imports/security/other", "", "", c), 404, "not_found")
}

func TestImportNowWhileItRunsIsAConflict(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	hold := make(chan struct{})
	e.withSecurity(hold)
	if w := e.do("POST", "/api/imports/security/kev", "", "", c); w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w := e.do("POST", "/api/imports/security/kev", "", "", c)
	errCode(t, w, 409, "conflict")
	if want := "this import is running already"; !strings.Contains(w.Body.String(), want) {
		t.Errorf("%s", w.Body)
	}
	close(hold)
	e.srv.Wait()
}

func TestImportNowWhenTheJobsAreOffIsAConflict(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", c), 409, "conflict")
}

func TestImportNowNeedsASignIn(t *testing.T) {
	e := newEnv(t)
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", nil), 401, "unauthorized")
}

func TestImportNowFromAnotherOriginIsRefused(t *testing.T) {
	e := newEnv(t)
	c := e.signedIn()
	errCode(t, e.do("POST", "/api/imports/security/kev", "", "", c, "Origin", "https://evil.test"), 403, "forbidden")
}
