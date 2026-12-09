package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The Providers pages are read-only: every handler here answers a GET.

// providerFrame adds what both lists of the Providers page show above the table: the KPIs
// over every provider and where the data comes from (null before the first import).
func (s *Server) providerFrame(ctx context.Context, answer map[string]any) error {
	totals, err := s.st.ProviderTotals(ctx)
	if err != nil {
		return err
	}
	src, ok, err := s.st.ProviderSource(ctx)
	if err != nil {
		return err
	}
	answer["totals"] = totals
	answer["source"] = nil
	if ok {
		answer["source"] = src
	}
	return nil
}

// providers answers GET /api/providers?q=&category=&has_ranges=&sort=&page=.
func (s *Server) providers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.ProviderFilter{Search: q.Get("q"), Category: q.Get("category"), HasRanges: q.Get("has_ranges"), Sort: q.Get("sort")}
	page := pageParam(r)
	ctx := r.Context()
	rows, more, err := s.st.Providers(ctx, f, page)
	var total int64
	var cats []string
	if err == nil {
		total, err = s.st.CountProviders(ctx, f)
	}
	if err == nil {
		cats, err = s.st.ProviderCategories(ctx)
	}
	answer := listFrame(rows, page, more, total)
	if err == nil {
		answer["filters"] = map[string]any{"categories": cats}
		err = s.providerFrame(ctx, answer)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("providers list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the providers")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, answer)
}

// provider answers GET /api/providers/{slug}: the whole provider and where the data comes from.
func (s *Server) provider(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.st.Provider(ctx, r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such provider")
		return
	}
	var src store.ProviderSource
	var ok bool
	if err == nil {
		src, ok, err = s.st.ProviderSource(ctx)
	}
	if err != nil {
		slog.Error("provider failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the provider")
		return
	}
	answer := struct {
		store.ProviderDetail
		Source *store.ProviderSource `json:"source"`
	}{ProviderDetail: d}
	if ok {
		answer.Source = &src
	}
	httpx.WriteJSON(w, http.StatusOK, answer)
}

// providerServices answers GET /api/provider-services?q=&type=&provider=&sort=&page=: the
// services of every provider in one list.
func (s *Server) providerServices(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.ProviderServiceFilter{Search: q.Get("q"), Type: q.Get("type"), Provider: q.Get("provider"), Sort: q.Get("sort")}
	page := pageParam(r)
	ctx := r.Context()
	rows, more, err := s.st.ProviderServices(ctx, f, page)
	var total int64
	var types []string
	var provs []store.ProviderRef
	if err == nil {
		total, err = s.st.CountProviderServices(ctx, f)
	}
	if err == nil {
		types, err = s.st.ProviderServiceTypes(ctx)
	}
	if err == nil {
		provs, err = s.st.ProviderNames(ctx)
	}
	answer := listFrame(rows, page, more, total)
	if err == nil {
		answer["filters"] = map[string]any{"service_types": types, "providers": provs}
		err = s.providerFrame(ctx, answer)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("provider services list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the services")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, answer)
}
