package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

type wappalyzerView struct {
	store.WappalyzerSettings
	TokenConfigured bool     `json:"token_configured"`
	TokenUnreadable bool     `json:"token_unreadable"`
	CanSaveToken    bool     `json:"can_save_token"`
	Check           *runView `json:"check"`
	Commit          string   `json:"commit"`
}

func (s *Server) wappalyzerSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	settings, err := s.st.WappalyzerSettings(ctx)
	if err != nil {
		httpx.WriteErr(w, 500, "internal", "could not read Wappalyzer settings")
		return
	}
	check, err := s.sched.WappalyzerRun(ctx)
	if err != nil {
		httpx.WriteErr(w, 500, "internal", "could not read the last check")
		return
	}
	last, _, err := s.st.LastImport(ctx, source.Wappalyzer)
	if err != nil {
		httpx.WriteErr(w, 500, "internal", "could not read the last import")
		return
	}
	_, openErr := s.cat.ResolveWappalyzerRemote(settings)
	httpx.WriteJSON(w, http.StatusOK, wappalyzerView{
		WappalyzerSettings: settings,
		TokenConfigured:    settings.SealedToken != nil,
		TokenUnreadable:    errors.Is(openErr, catalog.ErrTokenUnreadable),
		CanSaveToken:       s.cat.HasKey(),
		Check:              viewRun(check),
		Commit:             last.Version,
	})
}

func (s *Server) editWappalyzer(w http.ResponseWriter, r *http.Request) {
	var in catalog.WappalyzerInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		httpx.WriteErr(w, 400, "bad_request", "invalid settings")
		return
	}
	if r.Method == http.MethodPost {
		sha, err := s.cat.TestWappalyzer(r.Context(), in)
		if err != nil {
			httpx.WriteErr(w, 400, "bad_request", err.Error())
			return
		}
		httpx.WriteJSON(w, 200, map[string]string{"commit": sha})
		return
	}
	if err := s.cat.SaveWappalyzer(r.Context(), in, Username(r.Context())); err != nil {
		httpx.WriteErr(w, 400, "bad_request", err.Error())
		return
	}
	httpx.WriteJSON(w, 200, map[string]bool{"ok": true})
}
