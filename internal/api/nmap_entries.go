package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// nmapEntries answers GET /api/nmap-entries?kind=&resolution=&ignored=&service=&q=&sort=&page=.
func (s *Server) nmapEntries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.NmapFilter{
		Kind:        q.Get("kind"),
		Resolution:  q.Get("resolution"),
		IgnoredMode: q.Get("ignored"),
		Service:     q.Get("service"),
		Search:      q.Get("q"),
		Sort:        q.Get("sort"),
	}
	page := pageParam(r)
	list, err := s.st.ListNmapEntries(r.Context(), f, page)
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid filter parameter")
		return
	}
	if err != nil {
		slog.Error("nmap entries list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read nmap entries")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list)
}

// nmapEntry answers GET /api/nmap-entries/detail?kind=&key=.
func (s *Server) nmapEntry(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	e, err := s.st.NmapEntryByKey(r.Context(), q.Get("kind"), q.Get("key"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	}
	if err != nil {
		slog.Error("nmap entry detail failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read nmap entry")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, e)
}

// mapNmapEntry answers POST /api/nmap-entries/map.
func (s *Server) mapNmapEntry(w http.ResponseWriter, r *http.Request) {
	var body store.MapNmapEntryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	entry, err := s.st.MapNmapEntryToProduct(r.Context(), body, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrBadInput):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	case errors.Is(err, store.ErrClaimConflict):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		slog.Error("map nmap entry failed", "kind", body.Kind, "key", body.Key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not map the nmap entry")
		return
	}
	s.respondAfterNmapMutation(w, r, http.StatusOK, map[string]any{"entry": entry})
}

// unmapNmapEntry answers POST /api/nmap-entries/unmap.
func (s *Server) unmapNmapEntry(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind string `json:"kind"`
		Key  string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	entry, err := s.st.UnmapNmapEntry(r.Context(), body.Kind, body.Key, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrBadInput):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	case err != nil:
		slog.Error("unmap nmap entry failed", "kind", body.Kind, "key", body.Key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not unmap the nmap entry")
		return
	}
	s.respondAfterNmapMutation(w, r, http.StatusOK, map[string]any{"entry": entry})
}

// createProductFromNmapEntry answers POST /api/nmap-entries/create-product.
func (s *Server) createProductFromNmapEntry(w http.ResponseWriter, r *http.Request) {
	var body store.CreateProductFromNmapRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	productKey, entry, err := s.st.CreateProductFromNmapEntry(r.Context(), body, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrBadInput):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	case errors.Is(err, store.ErrClaimConflict):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		slog.Error("create product from nmap entry failed", "kind", body.Kind, "key", body.Key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not create product")
		return
	}
	s.respondAfterNmapMutation(w, r, http.StatusCreated, map[string]any{"product_key": productKey, "entry": entry})
}

// ignoreNmapEntry answers POST /api/nmap-entries/ignore.
func (s *Server) ignoreNmapEntry(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind   string `json:"kind"`
		Key    string `json:"key"`
		Reason string `json:"reason"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	entry, err := s.st.SetNmapIgnore(r.Context(), body.Kind, body.Key, body.Reason, body.Note, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrBadInput):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	case err != nil:
		slog.Error("ignore nmap entry failed", "kind", body.Kind, "key", body.Key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not ignore nmap entry")
		return
	}
	s.respondAfterNmapMutation(w, r, http.StatusOK, map[string]any{"entry": entry})
}

// unignoreNmapEntry answers POST /api/nmap-entries/unignore.
func (s *Server) unignoreNmapEntry(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind string `json:"kind"`
		Key  string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	entry, err := s.st.DeleteNmapIgnore(r.Context(), body.Kind, body.Key, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such nmap entry")
		return
	case err != nil:
		slog.Error("unignore nmap entry failed", "kind", body.Kind, "key", body.Key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not unignore nmap entry")
		return
	}
	s.respondAfterNmapMutation(w, r, http.StatusOK, map[string]any{"entry": entry})
}

func (s *Server) respondAfterNmapMutation(w http.ResponseWriter, r *http.Request, status int, resp map[string]any) {
	resp["published"] = int64(0)
	v, perr := s.cat.MakeNow(r.Context())
	switch {
	case errors.Is(perr, catalog.ErrPublishBusy):
		resp["busy"] = true
		resp["note"] = "saved; another publish is running and includes it"
	case perr != nil:
		slog.Error("publishing after nmap mapping change failed; retried while pending", "err", perr)
		resp["note"] = "saved; publishing will be retried"
	default:
		resp["published"] = v
	}
	httpx.WriteJSON(w, status, resp)
}
