package api

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityLists answers GET /api/security-lists: the index of the lists, in the order the
// pages show them: for each its key, its row count, the version and time of its last import.
func (s *Server) securityLists(w http.ResponseWriter, r *http.Request) {
	lists, err := s.st.FeedLists(r.Context())
	if err != nil && r.Context().Err() != nil { // the client went away: no error to log, nothing to answer
		return
	}
	if err != nil {
		slog.Error("security lists failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the security lists")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"lists": lists})
}

// securityList answers GET /api/security-lists/{key}?q=&sort=&dir=&then=&thendir=&page=&<facet>=: one
// page of a list's table (cvelist, nvd, kev, epss, exploitdb, metasploit, pocgithub), the rows
// that match, and the facets' counts of the whole list. A facet may repeat (any of its values).
// 404 for a key that is no table ("eol" too); 400 for a sort column the list does not have, a bad
// direction, a second level that is the first level's column, a facet value the list does not
// have, a text over 200 bytes or more than 20 values of a facet, or a NUL character or bytes that are not UTF-8 in a text. An NVD status that is not present
// now is no error: the answer has no rows (and the facets as usual).
func (s *Server) securityList(w http.ResponseWriter, r *http.Request) {
	key, q := r.PathValue("key"), r.URL.Query()
	f := store.FeedListQuery{Q: q.Get("q"), Sort: q.Get("sort"), Dir: q.Get("dir"), Then: q.Get("then"), ThenDir: q.Get("thendir"),
		Facets: map[string][]string{}}
	for _, name := range store.FeedListFacets(key) {
		f.Facets[name] = q[name]
	}
	page := pageParam(r)
	res, err := s.st.FeedList(r.Context(), key, f, page)
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such list")
		return
	case errors.Is(err, store.ErrBadFilter):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	case err != nil && r.Context().Err() != nil: // the client went away: no error to log, nothing to answer
		return
	case err != nil:
		slog.Error("security list failed", "list", key, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the list")
		return
	}
	body := listFrame(res.Items, page, res.HasMore, res.Total)
	body["facets"] = res.Facets
	httpx.WriteJSON(w, http.StatusOK, body)
}
