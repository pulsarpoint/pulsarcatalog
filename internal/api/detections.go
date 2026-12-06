package api

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// detections answers GET /api/detections: one page of the rules of living products, the
// number that match (total), how many of those no scanner evaluates (not_evaluated) and the
// values the filter controls offer. evaluated is 0, 1 or missing.
func (s *Server) detections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.DetectionFilter{Search: q.Get("q"), Method: q.Get("method"), Source: q.Get("source")}
	switch q.Get("evaluated") {
	case "":
	case "1", "0":
		on := q.Get("evaluated") == "1"
		f.Evaluated = &on
	default:
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	page := pageParam(r)
	rows, more, err := s.st.Detections(r.Context(), f, page)
	var n store.DetectionCount
	var methods []string
	if err == nil {
		n, err = s.st.CountDetections(r.Context(), f)
	}
	if err == nil {
		methods, err = s.st.DetectionMethods(r.Context())
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("detections list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the detections")
		return
	}
	body := listFrame(rows, page, more, n.Total)
	body["not_evaluated"] = n.NotEvaluated
	body["filters"] = map[string]any{"methods": methods, "sources": slices.Clone(source.NameOrder)}
	httpx.WriteJSON(w, http.StatusOK, body)
}
