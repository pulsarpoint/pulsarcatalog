package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityView is one security list on the Imports page: its last run, and the state of its
// last import (version, when, counts, when an import last ended well, changed or not). Run is
// null when the list never ran, ImportedAt when it was never imported, CheckedAt when no import
// was recorded as ending well.
type securityView struct {
	Feed       string          `json:"feed"`
	Run        *runView        `json:"run"`
	Version    string          `json:"version"`
	ImportedAt *time.Time      `json:"imported_at"`
	Counts     json.RawMessage `json:"counts"`
	CheckedAt  *time.Time      `json:"checked_at"`
}

// securityViews reads the lists in security.Feeds order; none (an empty list) when the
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
		if !run.CheckedAt.IsZero() {
			t := run.CheckedAt.UTC()
			v.CheckedAt = &t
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

// vulnerabilities answers GET /api/vulnerabilities: one page of the published CVEs that match
// the filter, the number that match, the page's summary and the shown spellings of the name
// filters (names). A flag is on only for the value 1; vendor may repeat (vendor keys), vproduct
// is a product key of the one vendor or of none. sort is the column the list is ordered by
// (published, the default; severity; epss; cve) and dir its direction (desc, the default: the
// newest or highest first; asc). then is a second level (the same columns; not the first
// level's, and none when the first is cve) and thendir its direction (desc, the default; asc,
// read only with then): with it the first level is read by the day (published) or by whole
// percent (epss). exploit is a level of exploit evidence, 1 to 4: the CVEs at it or stronger;
// empty is off.
func (s *Server) vulnerabilities(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.CVEFilter{Query: q.Get("q"), Severity: q.Get("severity"), KEV: q.Get("kev") == "1", Linked: q.Get("linked") == "1",
		Product: q.Get("product"), Vendors: q["vendor"], VProduct: q.Get("vproduct"), Sort: q.Get("sort"), Dir: q.Get("dir"),
		Then: q.Get("then"), ThenDir: q.Get("thendir")}
	page := pageParam(r)
	var rows []store.CVERow
	var more bool
	var err error
	if f.Exploit, err = exploitParam(q.Get("exploit")); err == nil {
		rows, more, err = s.st.CVEs(r.Context(), f, page)
	}
	var total int64
	var sum store.CVESummary
	var names store.FilterNames
	if err == nil {
		total, err = s.st.CountCVEs(r.Context(), f)
	}
	if err == nil {
		sum, err = s.st.CVESummary(r.Context())
	}
	if err == nil {
		names, err = s.st.FilterNames(r.Context(), f)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("vulnerabilities list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the vulnerabilities")
		return
	}
	body := listFrame(rows, page, more, total)
	body["summary"] = map[string]int64{"published": sum.Published, "with_cpe": sum.WithCPE, "in_kev": sum.InKEV, "linked": sum.Linked,
		"with_exploit": sum.WithExploit}
	body["names"] = names
	httpx.WriteJSON(w, http.StatusOK, body)
}

// exploitParam reads the exploit filter: "" is off (0), "1" to "4" a level; any other text,
// "0" and "+2" too, is store.ErrBadFilter, answered as every bad filter of the list is.
func exploitParam(v string) (int, error) {
	switch v {
	case "":
		return 0, nil
	case "1", "2", "3", "4":
		return int(v[0] - '0'), nil
	}
	return 0, store.ErrBadFilter
}

// subList is one paged list inside a detail answer.
type subList struct {
	Items   any   `json:"items"`
	Page    int64 `json:"page"`
	HasMore bool  `json:"has_more"`
	Total   int64 `json:"total"`
}

// refusedList is the CPE names of a CVE that could not be read, the first of them (never null)
// and how many there are.
type refusedList struct {
	Items []store.RefusedRow `json:"items"`
	Total int64              `json:"total"`
}

// namedPage reads a page number from the query parameter name, as pageParam reads ?page=.
func namedPage(r *http.Request, name string) int64 {
	page, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	if err != nil {
		page = 1
	}
	return store.Page(page)
}

// vulnerability answers GET /api/vulnerabilities/{id}?mpage=&apage=&gpage=&npage=: a CVE's page, with
// one page of its CPE match rows (mpage), of its "affected" statements (apage) and of its
// PoC-in-GitHub repositories (gpage, the most stars first) and of the Nuclei templates that name it
// (npage), and the CPE names that could not be read (refused), all read in one view of the
// database (store.CVEPageView). 404 for an id that is no CVE; a rejected CVE is found.
func (s *Server) vulnerability(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	mpage, apage, gpage, npage := namedPage(r, "mpage"), namedPage(r, "apage"), namedPage(r, "gpage"), namedPage(r, "npage")
	var d store.CVEDetail
	var matches []store.CPEMatchRow
	var affected []store.AffectedRow
	var github []store.ExploitRow
	var templates []store.CVENucleiRow
	var refused []store.RefusedRow
	var rtotal int64
	var mmore, amore, gmore, nmore bool
	var mtotal, atotal, gtotal, ntotal int64
	// the whole page is one view of the database: an import that commits meanwhile is wholly in or out
	err := s.st.CVEPageView(ctx, func(v *store.Store) error {
		var err error
		if d, err = v.CVE(ctx, id); err != nil {
			return err
		}
		if matches, mmore, mtotal, err = v.CVEMatches(ctx, id, mpage); err != nil {
			return err
		}
		if affected, amore, atotal, err = v.CVEAffected(ctx, id, apage); err != nil {
			return err
		}
		if refused, rtotal, err = v.CVERefused(ctx, id); err != nil {
			return err
		}
		if github, gmore, gtotal, err = v.CVEGitHubPoCs(ctx, id, gpage); err != nil {
			return err
		}
		templates, nmore, ntotal, err = v.CVENucleiTemplates(ctx, id, npage)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such CVE")
		return
	}
	if err != nil {
		slog.Error("vulnerability failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the CVE")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		store.CVEDetail
		Matches  subList `json:"matches"`
		Affected subList `json:"affected"`
		GitHub   subList `json:"github"`
		// Nuclei templates that name the CVE: a display only, never read by the level, the
		// exploit sources, the list's filter or the summary.
		Nuclei subList `json:"nuclei"`
		// The CPE names of the CVE that could not be read: the first ones and how many there are.
		Refused refusedList `json:"refused"`
	}{d, subList{matches, mpage, mmore, mtotal}, subList{affected, apage, amore, atotal}, subList{github, gpage, gmore, gtotal},
		subList{templates, npage, nmore, ntotal}, refusedList{refused, rtotal}})
}

// entrySecurity answers GET /api/entries/{key}/security: the security section of a catalogue
// product's page. 404 for a key that is no product.
func (s *Server) entrySecurity(w http.ResponseWriter, r *http.Request) {
	d, err := s.st.EntrySecurity(r.Context(), r.PathValue("key"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such entry")
		return
	}
	if err != nil {
		slog.Error("entry security failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the entry's security")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

// endOfLife answers GET /api/end-of-life?q=&linked=&page=: one page of the end-of-life products
// that match, and the number that match.
func (s *Server) endOfLife(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.EOLFilter{Query: q.Get("q"), Linked: q.Get("linked")}
	page := pageParam(r)
	rows, more, err := s.st.EOLProducts(r.Context(), f, page)
	var total int64
	if err == nil {
		total, err = s.st.CountEOLProducts(r.Context(), f)
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("end-of-life list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the end-of-life products")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, listFrame(rows, page, more, total))
}

// endOfLifeProduct answers GET /api/end-of-life/{name}: the product and its release cycles in the
// file's order. 404 for a name that is no product.
func (s *Server) endOfLifeProduct(w http.ResponseWriter, r *http.Request) {
	p, rels, err := s.st.EOLProduct(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such end-of-life product")
		return
	}
	if err != nil {
		slog.Error("end-of-life product failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the end-of-life product")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"product": p, "releases": rels})
}
