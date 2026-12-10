package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// pageParam reads ?page=; anything that is not a number, and anything below 1, is page 1.
func pageParam(r *http.Request) int64 {
	page, err := strconv.ParseInt(r.URL.Query().Get("page"), 10, 64)
	if err != nil {
		page = 1
	}
	return store.Page(page)
}

// listFrame is the frame of every list answer.
func listFrame(items any, page int64, more bool, total int64) map[string]any {
	return map[string]any{"items": items, "page": page, "page_size": store.PageSize, "has_more": more, "total": total}
}

// vendors answers GET /api/vendors.
func (s *Server) vendors(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.VendorFilter{Search: q.Get("q"), Source: q.Get("source"), Retired: q.Get("retired") == "1", Sort: q.Get("sort"), Icon: q.Get("icon")}
	page := pageParam(r)
	rows, more, err := s.st.Vendors(r.Context(), f, page)
	var total int64
	if err == nil {
		total, err = s.st.CountVendors(r.Context(), f)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("vendors list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the vendors")
		return
	}
	body := listFrame(rows, page, more, total)
	body["filters"] = map[string]any{"sources": slices.Clone(store.VendorSources)}
	httpx.WriteJSON(w, http.StatusOK, body)
}

// vendor answers GET /api/vendors/{key}.
func (s *Server) vendor(w http.ResponseWriter, r *http.Request) {
	v, err := s.st.Vendor(r.Context(), r.PathValue("key"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such vendor")
		return
	}
	if err != nil {
		slog.Error("vendor failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the vendor")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, v)
}
