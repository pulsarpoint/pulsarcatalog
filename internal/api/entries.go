package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// entryFilter reads the list's query. A flag is on only for the value 1. A category that is
// not a number is a bad request, as the store judges an unknown source, method or sort.
func entryFilter(r *http.Request) (store.EntryFilter, error) {
	q := r.URL.Query()
	flag := func(name string) bool { return q.Get(name) == "1" }
	f := store.EntryFilter{Search: q.Get("q"), Source: q.Get("source"), Method: q.Get("method"), Vendor: q.Get("vendor"),
		CPEPart: q.Get("cpe_part"), CPEVendor: q.Get("cpe_vendor"), CPEProduct: q.Get("cpe_product"),
		HasService: flag("has_service"), NoVendor: flag("no_vendor"), NoDetection: flag("no_detection"),
		Disagree: flag("disagree"), Protocol: flag("protocol"), Retired: flag("retired"), Sort: q.Get("sort"), Icon: q.Get("icon")}
	if c := q.Get("category"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil {
			return store.EntryFilter{}, store.ErrBadFilter
		}
		f.Category = n
	}
	return f, nil
}

// entries answers GET /api/entries: one page of the list, the number of entries that match
// and the values the filter controls offer.
func (s *Server) entries(w http.ResponseWriter, r *http.Request) {
	f, err := entryFilter(r)
	if err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	page, err := strconv.ParseInt(r.URL.Query().Get("page"), 10, 64)
	if err != nil {
		page = 1
	}
	page = store.Page(page)
	rows, more, err := s.st.Entries(r.Context(), f, page)
	var total int64
	var filters store.Filters
	if err == nil {
		total, err = s.st.CountEntries(r.Context(), f)
	}
	if err == nil {
		filters, err = s.st.EntryFilters(r.Context())
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("entries list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the entries")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": rows, "page": page, "page_size": store.PageSize,
		"has_more": more, "total": total, "filters": filters})
}

// entryCPEOptions answers GET /api/entries/cpe-options?part=&vendor=&vendor_q=&product_q=&retired=1.
func (s *Server) entryCPEOptions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts, err := s.st.CPEOptions(r.Context(), q.Get("part"), q.Get("vendor"), q.Get("vendor_q"), q.Get("product_q"), q.Get("retired") == "1")
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("entry cpe options failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read CPE options")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, opts)
}

// entry answers GET /api/entries/{key}.
func (s *Server) entry(w http.ResponseWriter, r *http.Request) {
	d, err := s.st.Entry(r.Context(), r.PathValue("key"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such entry")
		return
	}
	if err != nil {
		slog.Error("entry failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the entry")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

// setReplacedBy answers PUT /api/entries/{key}/replaced-by with {"target": "<key>"}: the
// living product that replaced the retired entry; "" clears it. The store's refusals are
// bad requests with its own words. After the commit the version is made at once (publishAfter).
func (s *Server) setReplacedBy(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Target *string `json:"target"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&b); err != nil || b.Target == nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be {\"target\": \"<key>\"}")
		return
	}
	err := s.st.ChangeReplacedBy(r.Context(), r.PathValue("key"), *b.Target, Username(r.Context()), s.clock())
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such entry")
	case errors.Is(err, store.ErrNotRetired), errors.Is(err, store.ErrTargetNotLiving), errors.Is(err, store.ErrChain):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
	case err != nil:
		slog.Error("replaced by failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not save the replacement")
	default:
		s.publishAfter(w, r, "replaced by")
	}
}

// publishAfter makes the version of what a committed change did and answers 200 {"ok": true,
// "published": N} (0: nothing new). The version's pushes run in the background: the request
// never waits for a bucket. It never waits for the publish lock either: when another make
// holds it, the change stays pending, that make includes it, and the answer says so. A failed
// make does not undo the change: it is logged, stays pending for serve's ticker, and the
// answer says so.
func (s *Server) publishAfter(w http.ResponseWriter, r *http.Request, what string) {
	v, err := s.cat.MakeNow(r.Context())
	if errors.Is(err, catalog.ErrPublishBusy) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": 0, "busy": true, "note": "saved; another publish is running and includes it"})
		return
	}
	if err != nil {
		slog.Error("publishing after a change failed; retried while pending", "change", what, "err", err)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": 0, "note": "saved; publishing will be retried"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "published": v})
}
