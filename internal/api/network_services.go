package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// networkServices answers GET /api/network-services?q=&category=&exposure=&sort=&page=.
func (s *Server) networkServices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.NetworkServiceFilter{
		Q:        q.Get("q"),
		Category: q.Get("category"),
		Exposure: q.Get("exposure"),
		Sort:     q.Get("sort"),
	}
	page := pageParam(r)
	list, err := s.st.ListNetworkServices(r.Context(), f, int(page))
	if errors.Is(err, store.ErrNetworkServiceInvalid) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err != nil {
		slog.Error("network services list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read network services")
		return
	}
	more := int64(list.Page*list.PageSize) < list.Total
	httpx.WriteJSON(w, http.StatusOK, listFrame(list.Items, page, more, list.Total))
}

// networkService answers GET /api/network-services/{key}.
func (s *Server) networkService(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	detail, err := s.st.NetworkService(r.Context(), key)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such network service")
		return
	}
	if err != nil {
		slog.Error("network service detail failed", "key", key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the network service")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, detail)
}

type networkServicePayload struct {
	Key              string              `json:"key"`
	Revision         string              `json:"revision"`
	Name             string              `json:"name"`
	Category         string              `json:"category"`
	Exposure         string              `json:"exposure"`
	Summary          string              `json:"summary"`
	NmapNames        []string            `json:"nmap_names"`
	ImplicitTLSNames []string            `json:"implicit_tls_names"`
	DefaultPorts     []local.DefaultPort `json:"default_ports"`
	Products         []string            `json:"products"`
	SecurityNotes    []string            `json:"security_notes"`
	Notices          []local.Notice      `json:"notices"`
}

func (p networkServicePayload) toLocal() local.NetworkService {
	return local.NetworkService{
		Name:             p.Name,
		Category:         p.Category,
		Exposure:         p.Exposure,
		Summary:          p.Summary,
		NmapNames:        p.NmapNames,
		ImplicitTLSNames: p.ImplicitTLSNames,
		DefaultPorts:     p.DefaultPorts,
		Products:         p.Products,
		SecurityNotes:    p.SecurityNotes,
		Notices:          p.Notices,
	}
}

// createNetworkService answers POST /api/network-services.
func (s *Server) createNetworkService(w http.ResponseWriter, r *http.Request) {
	var body networkServicePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	s.saveNetworkService(w, r, body.Key, body.toLocal(), true, "")
}

// updateNetworkService answers PUT /api/network-services/{key}.
func (s *Server) updateNetworkService(w http.ResponseWriter, r *http.Request) {
	var body networkServicePayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	s.saveNetworkService(w, r, r.PathValue("key"), body.toLocal(), false, body.Revision)
}

func (s *Server) saveNetworkService(w http.ResponseWriter, r *http.Request, key string, ns local.NetworkService, createOnly bool, expectedRevision string) {
	detail, err := s.st.SaveNetworkService(r.Context(), key, ns, createOnly, expectedRevision, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrNetworkServiceInvalid):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	case errors.Is(err, store.ErrNetworkServiceExists):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "a network service with this key already exists")
		return
	case errors.Is(err, store.ErrNetworkServiceStale):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This network service changed since you opened it. Reload the page and apply your edits again.")
		return
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such network service")
		return
	case err != nil:
		slog.Error("save network service failed", "key", key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not save the network service")
		return
	}

	status := http.StatusOK
	if createOnly {
		status = http.StatusCreated
	}
	resp := map[string]any{"service": detail, "published": int64(0)}
	v, perr := s.cat.MakeNow(r.Context())
	switch {
	case errors.Is(perr, catalog.ErrPublishBusy):
		resp["busy"] = true
		resp["note"] = "saved; another publish is running and includes it"
	case perr != nil:
		slog.Error("publishing after saving network service failed; retried while pending", "key", detail.Key, "err", perr)
		resp["note"] = "saved; publishing will be retried"
	default:
		resp["published"] = v
	}
	httpx.WriteJSON(w, status, resp)
}
