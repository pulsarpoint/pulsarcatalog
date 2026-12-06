package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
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
}

func view(r store.ImportRow) importView {
	v := importView{ID: r.ID, Version: r.Version, Status: r.Status, StartedAt: r.StartedAt.UTC(), ImportedBy: r.ImportedBy,
		Counts: orEmptyObject(r.Counts), WarningCount: len(r.Warnings)}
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

// imports answers GET /api/imports: the newest import of each source (the four sources and
// the merge, null when none) and one page of the history, newest first.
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
	names := append(append([]string{}, source.NameOrder...), "merge")
	sources := make([]perSource, len(names))
	for i, n := range names {
		sources[i].Source = n
		if row, ok := newest[n]; ok {
			v := view(row)
			sources[i].Import = &v
		}
	}
	body := listFrame(items, page, more, total)
	body["sources"] = sources
	httpx.WriteJSON(w, http.StatusOK, body)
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
		Error    string          `json:"error"`
		Warnings []string        `json:"warnings"`
	}{historyItem{view(row), row.Source}, orEmptyObject(row.Report), row.Error, warnings})
}
