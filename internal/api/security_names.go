package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityNamesView is the "Names for search" card on the Imports page: the job's last run (null
// when it never ran) and the last build (built false, built_at null when never built).
type securityNamesView struct {
	Run            *runView        `json:"run"`
	Built          bool            `json:"built"`
	CVEListVersion string          `json:"cvelist_version"`
	NVDVersion     string          `json:"nvd_version"`
	BuiltAt        *time.Time      `json:"built_at"`
	Counts         json.RawMessage `json:"counts"`
}

// securityNamesView reads the card; it is shown whether or not the lists' sources are set up
// (the build downloads nothing).
func (s *Server) securityNamesView(r *http.Request) (securityNamesView, error) {
	n, err := s.sched.SecurityNamesRun(r.Context())
	if err != nil {
		return securityNamesView{}, err
	}
	v := securityNamesView{Run: viewRun(n.Run), Built: n.Built, CVEListVersion: n.CVEListVersion, NVDVersion: n.NVDVersion,
		Counts: orEmptyObject(n.Counts)}
	if n.Built {
		t := n.BuiltAt.UTC()
		v.BuiltAt = &t
	}
	return v, nil
}

// startSecurityNames answers POST /api/imports/security-names ("Build now"): 202, and the names
// are built in the background, due or not. 409 with the reason while a build runs, or while an
// import of the CVE list or the NVD, a list with rows, is not whole.
func (s *Server) startSecurityNames(w http.ResponseWriter, r *http.Request) {
	run, err := s.sched.StartSecurityNames(s.bg, Username(r.Context()))
	switch {
	case errors.Is(err, schedule.ErrNamesBusy), errors.Is(err, schedule.ErrNamesWait):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		slog.Error("starting the names build failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the build")
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// securityNameSuggestions answers GET /api/vulnerabilities/names?q=: whether the names were ever
// built (false: the page says so instead of "no match", and both groups are empty), and up to 10
// vendors and up to 10 products for the typed text of the "Vendor or product" field; without q
// both are empty. One read (store.SearchSecNames).
func (s *Server) securityNameSuggestions(w http.ResponseWriter, r *http.Request) {
	found, err := s.st.SearchSecNames(r.Context(), r.URL.Query().Get("q"))
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the text is not valid")
		return
	}
	if err != nil {
		slog.Error("name suggestions failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the suggestions")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, found)
}
