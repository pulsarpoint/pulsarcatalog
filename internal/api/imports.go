package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// importView is an import as the answers show it. It names no bucket, endpoint or key: the
// store holds none, and the registry's version is "<run_id> <published_at>".
type importView struct {
	ID           int64           `json:"id"`
	Version      string          `json:"version"`
	Status       string          `json:"status"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at"`
	ImportedBy   string          `json:"imported_by"`
	Counts       json.RawMessage `json:"counts"`
	WarningCount int             `json:"warning_count"` // how many warnings the source's reader gave
	Error        string          `json:"error"`         // why it failed; "" when it did not
}

func view(r store.ImportRow) importView {
	v := importView{ID: r.ID, Version: r.Version, Status: r.Status, StartedAt: r.StartedAt.UTC(), ImportedBy: r.ImportedBy,
		Counts: orEmptyObject(r.Counts), WarningCount: len(r.Warnings), Error: r.Error}
	if !r.FinishedAt.IsZero() {
		t := r.FinishedAt.UTC()
		v.FinishedAt = &t
	}
	return v
}

func orEmptyObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	return raw
}

// historyItem is a row of the history: the import and its source.
type historyItem struct {
	importView
	Source string `json:"source"`
}

// imports answers GET /api/imports: the newest import of each imported source (Wappalyzer,
// the registry, Nmap) and of the merge (null when none), one page of the history, newest first, and the registry poll:
// whether its bucket is set up (never its address) and its last check (null when never), and
// the security lists (eight, or none when their jobs are off) and the names for search (always).
func (s *Server) imports(w http.ResponseWriter, r *http.Request) {
	page := pageParam(r)
	rows, more, err := s.st.Imports(r.Context(), page)
	var total int64
	var newest map[string]store.ImportRow
	if err == nil {
		total, err = s.st.CountImports(r.Context())
	}
	if err == nil {
		newest, err = s.st.NewestImports(r.Context())
	}
	if err != nil {
		slog.Error("imports list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the imports")
		return
	}
	items := make([]historyItem, len(rows))
	for i, row := range rows {
		items[i] = historyItem{importView: view(row), Source: row.Source}
	}
	type perSource struct {
		Source string      `json:"source"`
		Import *importView `json:"import"`
	}
	// the sources that are imported; the internal definitions (local, custom) are no import
	names := []string{source.Wappalyzer, source.Registry, source.Nmap, "merge"}
	sources := make([]perSource, len(names))
	for i, n := range names {
		sources[i].Source = n
		if row, ok := newest[n]; ok {
			v := view(row)
			sources[i].Import = &v
		}
	}
	check, err := s.sched.RegistryRun(r.Context())
	if err != nil {
		slog.Error("imports list: the registry check failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the imports")
		return
	}
	sec, err := s.securityViews(r)
	if err != nil {
		slog.Error("imports list: the security lists failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the imports")
		return
	}
	searchNames, err := s.securityNamesView(r)
	if err != nil {
		slog.Error("imports list: the names for search failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the imports")
		return
	}
	body := listFrame(items, page, more, total)
	body["security"] = sec
	body["security_names"] = searchNames
	body["security_scheduled"] = s.sched.SecurityScheduled() // false with PC_SECURITY_SCHEDULE=off: only "Import now" imports
	body["sources"] = sources
	body["registry"] = map[string]any{"configured": s.sched.RegistryConfigured(), "check": viewRun(check)}
	httpx.WriteJSON(w, http.StatusOK, body)
}

// startRegistry answers POST /api/imports/registry ("Import now"): 202, and the registry
// poll's work runs at once in the background (an import it makes is recorded as the person
// who pressed it); the Imports page shows the check's result. A 409 with the reason when the
// registry bucket is not set up or the poll runs.
func (s *Server) startRegistry(w http.ResponseWriter, r *http.Request) {
	run, err := s.sched.StartRegistry(s.bg, Username(r.Context()))
	switch {
	case errors.Is(err, schedule.ErrRegistryNotConfigured), errors.Is(err, schedule.ErrRegistryBusy):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		slog.Error("starting the registry check failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the registry check")
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// startMerge answers POST /api/imports/merge ("Merge now"): it inserts the running row of a
// merge, answers 202 with its id and merges in the background what `pulsarcatalog merge`
// merges (every source's stored records), then makes the version (pushed to every target
// that is on). The row ends merged, or merge_failed with the reason. A 409 while one runs.
func (s *Server) startMerge(w http.ResponseWriter, r *http.Request) {
	id, err := s.st.StartMerge(r.Context(), Username(r.Context()), s.clock())
	if errors.Is(err, store.ErrImportRunning) {
		httpx.WriteErr(w, http.StatusConflict, "conflict", "a merge is running")
		return
	}
	if err != nil {
		slog.Error("starting the merge failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the merge")
		return
	}
	s.background(func() {
		ctx := s.bg
		_, _, err := s.cat.Merge(ctx, id)
		if err == nil {
			return
		}
		slog.Error("merge failed", "err", err)
		// Store.Merge records a failure on the row; this ends it only when that record failed
		// too (a row that is not running is left alone), so the page never shows it running
		if ferr := s.st.FailImport(ctx, id, err.Error(), s.clock()); ferr != nil {
			slog.Error("merge: recording the failure failed", "err", ferr)
		}
	})
	httpx.WriteJSON(w, http.StatusAccepted, map[string]int64{"id": id})
}

// importByID answers GET /api/imports/{id}: the row with its report, error and the
// reader's warnings (always a list).
func (s *Server) importByID(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such import")
		return
	}
	row, err := s.st.ImportByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such import")
		return
	}
	if err != nil {
		slog.Error("import failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the import")
		return
	}
	warnings := row.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		historyItem
		Report   json.RawMessage `json:"report"`
		Warnings []string        `json:"warnings"`
	}{historyItem{view(row), row.Source}, orEmptyObject(row.Report), warnings})
}

// startWappalyzer answers POST /api/imports/wappalyzer {"ref": ""}: it inserts the running
// import row, starts the download and the import in the background and answers 202 with the
// row's id. A second one while the source's import runs is a 409. The background work ends
// the row: imported and merged (the import uses the row), or failed with the reason, so a
// download that fails is visible on the Imports page.
func (s *Server) startWappalyzer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref string `json:"ref"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the request body is not valid")
		return
	}
	by := Username(r.Context())
	lock, taken, err := s.st.TryLockSchedule(r.Context(), source.Wappalyzer)
	if err != nil {
		httpx.WriteErr(w, 500, "internal", "could not lock the import")
		return
	}
	if !taken {
		httpx.WriteErr(w, 409, "conflict", "a Wappalyzer import is running")
		return
	}
	id, err := s.st.StartImport(r.Context(), source.Wappalyzer, by, s.clock())
	if err != nil {
		lock.Release()
	}
	if errors.Is(err, store.ErrImportRunning) {
		httpx.WriteErr(w, http.StatusConflict, "conflict", "a Wappalyzer import is running")
		return
	}
	if err != nil {
		slog.Error("starting the wappalyzer import failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the import")
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer lock.Release()
		s.runWappalyzer(id, body.Ref, by)
	}()
	httpx.WriteJSON(w, http.StatusAccepted, map[string]int64{"id": id})
}

// runWappalyzer downloads, reads and imports into the running row id. A failure before the
// row was used ends it as failed; one after it (a merge, a publish) is on the row already.
func (s *Server) runWappalyzer(id int64, ref, by string) {
	ctx := s.bg
	b, warnings, err := s.wappalyzer(ctx, ref)
	if err == nil {
		var res store.ImportResult
		res, _, _, err = s.cat.Import(ctx, b, warnings, by, catalog.Into(id))
		if res.ID != 0 { // the row became an import: its status says the rest
			if err != nil {
				slog.Error("wappalyzer import: after the import", "err", err)
			}
			return
		}
	}
	slog.Error("wappalyzer import failed", "err", err)
	if ferr := s.st.FailImport(ctx, id, err.Error(), s.clock()); ferr != nil {
		slog.Error("wappalyzer import: recording the failure failed", "err", ferr)
	}
}

func downloadNmap(ctx context.Context, ref string) (source.Batch, error) {
	return nmap.Download(ctx, ref, nmap.RawBase, nmap.GitHubAPI)
}

// startNmap answers POST /api/imports/nmap {"ref": ""}: starts a background download and
// strict full-corpus import of nmap-service-probes.
func (s *Server) startNmap(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ref string `json:"ref"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the request body is not valid")
		return
	}
	by := Username(r.Context())
	id, err := s.st.StartImport(r.Context(), source.Nmap, by, s.clock())
	if errors.Is(err, store.ErrImportRunning) {
		httpx.WriteErr(w, http.StatusConflict, "conflict", "an Nmap import is running")
		return
	}
	if err != nil {
		slog.Error("starting the nmap import failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the import")
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runNmap(id, body.Ref, by)
	}()
	httpx.WriteJSON(w, http.StatusAccepted, map[string]int64{"id": id})
}

func (s *Server) runNmap(id int64, ref, by string) {
	ctx := s.bg
	b, err := s.nmap(ctx, ref)
	if err == nil {
		var res store.ImportResult
		res, _, _, err = s.cat.Import(ctx, b, nil, by, catalog.Into(id))
		if res.ID != 0 {
			if err != nil {
				slog.Error("nmap import: after the import", "err", err)
			}
			return
		}
	}
	slog.Error("nmap import failed", "err", err)
	if ferr := s.st.FailImport(ctx, id, err.Error(), s.clock()); ferr != nil {
		slog.Error("nmap import: recording the failure failed", "err", ferr)
	}
}

// publishedVersions answers GET /api/published-versions: the versions made (each pushed to the
// publish targets), newest first, with the size and the number of rules the Go check left out.
func (s *Server) publishedVersions(w http.ResponseWriter, r *http.Request) {
	page := pageParam(r)
	rows, more, err := s.st.PublishedVersions(r.Context(), page)
	var total int64
	if err == nil {
		total, err = s.st.CountPublishedVersions(r.Context())
	}
	if err != nil {
		slog.Error("published versions list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the published versions")
		return
	}
	type item struct {
		Version   int64             `json:"version"`
		CreatedAt time.Time         `json:"created_at"`
		Bytes     int64             `json:"bytes"`
		LeftOut   int64             `json:"left_out"`
		Icons     *store.IconCounts `json:"icons"` // null: made before its icons were counted
	}
	items := make([]item, len(rows))
	for i, v := range rows {
		items[i] = item{v.Version, v.CreatedAt.UTC(), v.Bytes, v.LeftOut, v.Icons}
	}
	httpx.WriteJSON(w, http.StatusOK, listFrame(items, page, more, total))
}
