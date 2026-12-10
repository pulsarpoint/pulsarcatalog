package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// securityView is one security list on the Imports page: its last run, and the state of its
// last import (version, when, counts). Run is null when the list never ran, ImportedAt when
// it was never imported.
type securityView struct {
	Feed       string          `json:"feed"`
	Run        *runView        `json:"run"`
	Version    string          `json:"version"`
	ImportedAt *time.Time      `json:"imported_at"`
	Counts     json.RawMessage `json:"counts"`
}

// securityViews reads the five lists in security.Feeds order; none (an empty list) when the
// jobs are off.
func (s *Server) securityViews(r *http.Request) ([]securityView, error) {
	out := []securityView{}
	if !s.sched.SecurityConfigured() {
		return out, nil
	}
	runs, err := s.sched.SecurityRuns(r.Context())
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		v := securityView{Feed: string(run.Feed), Run: viewRun(run.Run), Version: run.Version, Counts: orEmptyObject(run.Counts)}
		if !run.ImportedAt.IsZero() {
			t := run.ImportedAt.UTC()
			v.ImportedAt = &t
		}
		out = append(out, v)
	}
	return out, nil
}

// startSecurity answers POST /api/imports/security/{feed} ("Import now" of one list): 202, and
// the list's import runs in the background. 404 for a name that is no list; 409 with the
// reason when the list is importing or the jobs are off.
func (s *Server) startSecurity(w http.ResponseWriter, r *http.Request) {
	feed := security.Feed(r.PathValue("feed"))
	if !slices.Contains(security.Feeds, feed) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such list")
		return
	}
	run, err := s.sched.StartSecurity(s.bg, feed, Username(r.Context()))
	switch {
	case errors.Is(err, schedule.ErrSecurityBusy), errors.Is(err, schedule.ErrSecurityOff):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		slog.Error("starting a security list import failed", "feed", feed, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the import")
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}
