package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The providers' address ranges, read-only like the rest of the Providers pages. The search
// text q is read by store.ReadRangeQuery (an address, a block or text); the answer says how in
// "query".

// providerRanges answers GET /api/providers/{slug}/ranges?service=&status=&source=&q=&sort=&page=:
// one page of a provider's ranges, the provider's totals by status (whatever the filter), the
// entries its import skipped, and the filters' values.
func (s *Server) providerRanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	slug := r.PathValue("slug")
	f := store.RangeFilter{Query: q.Get("q"), Service: q.Get("service"), Status: q.Get("status"), Source: q.Get("source"), Sort: q.Get("sort")}
	page := pageParam(r)
	ctx := r.Context()
	name, err := s.st.ProviderName(ctx, slug)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such provider")
		return
	}
	var rows []store.RangeRow
	var more bool
	var total int64
	var totals store.RangeCounts
	var skipped int
	var services, sources []string
	if err == nil {
		rows, more, err = s.st.ProviderRanges(ctx, slug, f, page)
	}
	if err == nil {
		total, err = s.st.CountProviderRanges(ctx, slug, f)
	}
	if err == nil {
		totals, skipped, err = s.st.ProviderRangeTotals(ctx, slug)
	}
	if err == nil {
		services, sources, err = s.st.ProviderRangeFilters(ctx, slug)
	}
	var answer map[string]any
	if err == nil {
		answer = listFrame(rows, page, more, total)
		answer["provider"] = store.ProviderRef{Slug: slug, Name: name}
		answer["totals"] = totals
		answer["skipped"] = skipped
		answer["query"] = store.ReadRangeQuery(f.Query)
		answer["filters"] = map[string]any{"services": services, "sources": sources}
		err = s.rangesSource(r, answer)
	}
	s.writeRanges(w, answer, err)
}

// providerRangesSearch answers GET /api/provider-ranges?q=&provider=&status=&page=: the ranges
// of every provider that match, each with its provider, and the totals of every provider's
// ranges by status.
func (s *Server) providerRangesSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.RangeSearch{Query: q.Get("q"), Provider: q.Get("provider"), Status: q.Get("status")}
	page := pageParam(r)
	ctx := r.Context()
	rows, more, err := s.st.SearchRanges(ctx, f, page)
	var total int64
	var totals store.RangeCounts
	var provs []store.ProviderRef
	if err == nil {
		total, err = s.st.CountSearchRanges(ctx, f)
	}
	if err == nil {
		totals, err = s.st.RangeTotals(ctx)
	}
	if err == nil {
		provs, err = s.st.RangeProviders(ctx)
	}
	var answer map[string]any
	if err == nil {
		answer = listFrame(rows, page, more, total)
		answer["totals"] = totals
		answer["query"] = store.ReadRangeQuery(f.Query)
		answer["filters"] = map[string]any{"providers": provs}
		err = s.rangesSource(r, answer)
	}
	s.writeRanges(w, answer, err)
}

// rangesSource adds where the data comes from (null before the first import).
func (s *Server) rangesSource(r *http.Request, answer map[string]any) error {
	src, ok, err := s.st.ProviderSource(r.Context())
	if err != nil {
		return err
	}
	answer["source"] = nil
	if ok {
		answer["source"] = src
	}
	return nil
}

func (s *Server) writeRanges(w http.ResponseWriter, answer map[string]any, err error) {
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("address ranges failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the address ranges")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, answer)
}
