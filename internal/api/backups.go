package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// runView is the last run of a backup, a restore or the registry check; null when it never
// ran. While a restore runs, result is the step it is at.
type runView struct {
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"` // null while running, or when a stop cut it off
	Running    bool       `json:"running"`
	Result     string     `json:"result"`
	Error      string     `json:"error"`
}

func viewRun(r schedule.Run) *runView {
	if !r.Ran {
		return nil
	}
	v := &runView{StartedAt: r.Started.UTC(), Running: r.Running, Result: r.Result, Error: r.Error}
	if !r.Finished.IsZero() {
		t := r.Finished.UTC()
		v.FinishedAt = &t
	}
	return v
}

// backupsPage answers GET /api/backups: whether the bucket is set (never its address) and why
// it may not be used now (blocked: it is a publish target's bucket; "" when it may), the
// settings, the last backup and restore runs, the newest restore, the dumps (read from the
// bucket, newest first, bounded by keep; a failure to list them is items_error, its class
// only) and a page (?opage=) of the databases restores replaced.
func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	opage, err := strconv.ParseInt(r.URL.Query().Get("opage"), 10, 64)
	if err != nil {
		opage = 1
	}
	opage = store.Page(opage)
	o, err := s.sched.BackupOverview(r.Context(), opage)
	if err != nil {
		slog.Error("backups page failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the backups")
		return
	}
	type settings struct {
		Enabled    bool       `json:"enabled"`
		EveryHours int32      `json:"every_hours"`
		Keep       int32      `json:"keep"`
		UpdatedBy  string     `json:"updated_by"`
		UpdatedAt  *time.Time `json:"updated_at"`
	}
	type restoreRow struct {
		RestoredFrom     string    `json:"restored_from"`
		RestoredAt       time.Time `json:"restored_at"`
		RestoredBy       string    `json:"restored_by"`
		PreviousDatabase string    `json:"previous_database"`
	}
	type item struct {
		Name  string    `json:"name"`
		Kind  string    `json:"kind"`
		At    time.Time `json:"at"`
		Bytes int64     `json:"bytes"`
	}
	type oldDatabase struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	}
	set := settings{Enabled: o.Settings.Enabled, EveryHours: o.Settings.EveryHours, Keep: o.Settings.Keep, UpdatedBy: o.Settings.UpdatedBy}
	if !o.Settings.UpdatedAt.IsZero() {
		t := o.Settings.UpdatedAt.UTC()
		set.UpdatedAt = &t
	}
	var last *restoreRow
	if o.LastRestore != nil {
		last = &restoreRow{o.LastRestore.RestoredFrom, o.LastRestore.RestoredAt.UTC(), o.LastRestore.RestoredBy, o.LastRestore.PreviousDatabase}
	}
	items := make([]item, len(o.Dumps))
	for i, d := range o.Dumps {
		items[i] = item{d.Name, d.Kind, d.At.UTC(), d.Bytes}
	}
	olds := make([]oldDatabase, len(o.OldDatabases))
	for i, d := range o.OldDatabases {
		olds[i] = oldDatabase{d.Name, d.Bytes}
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"configured": o.Configured,
		"blocked":    o.Blocked,
		"settings":   set,
		"last_run":   viewRun(o.Backup),
		"restore": map[string]any{
			"run":  viewRun(o.Restore),
			"last": last,
		},
		"items":              items,
		"items_error":        o.DumpsError,
		"old_databases":      olds,
		"old_databases_page": opage,
		"old_databases_more": o.OldMore,
	})
}

// saveBackupSettings answers PUT /api/backups/settings {enabled, every_hours, keep}: all three
// are required; the numbers are whole and at least 1 (and fit the column, a 32-bit integer).
func (s *Server) saveBackupSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled    *bool  `json:"enabled"`
		EveryHours *int64 `json:"every_hours"`
		Keep       *int64 `json:"keep"`
	}
	const bad = "the settings need enabled (true or false), every_hours and keep (whole numbers of at least 1)"
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil ||
		body.Enabled == nil || body.EveryHours == nil || body.Keep == nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", bad)
		return
	}
	for _, n := range []int64{*body.EveryHours, *body.Keep} {
		if n < 1 || n > math.MaxInt32 {
			httpx.WriteErr(w, http.StatusBadRequest, "bad_request", bad)
			return
		}
	}
	err := s.st.SaveBackupSettings(r.Context(), store.BackupSettings{Enabled: *body.Enabled, EveryHours: int32(*body.EveryHours),
		Keep: int32(*body.Keep), UpdatedBy: Username(r.Context()), UpdatedAt: s.clock()})
	if err != nil {
		slog.Error("saving the backup settings failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not save the settings")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// backUpNow answers POST /api/backups: it takes the backup lock and records the start, runs
// the dump in the background and answers 202 at once; the page follows the run. A backup or a
// restore running, or no bucket, is a 409.
func (s *Server) backUpNow(w http.ResponseWriter, r *http.Request) {
	run, err := s.sched.StartBackup(s.bg)
	if s.refusedBackup(w, err, "could not start the backup") {
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// restore answers POST /api/backups/restore {name, confirm}: confirm must be the name typed
// in again, and the name a dump in the list. It answers 202 at once and the restore runs in
// the background; the page follows its steps. When it has replaced the live database the
// service stops and its supervisor starts it again; everybody is signed out.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil || body.Name == "" || body.Confirm != body.Name {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "type the dump's name to confirm the restore")
		return
	}
	run, err := s.sched.StartRestore(s.bg, body.Name, Username(r.Context()))
	if errors.Is(err, schedule.ErrNoSuchDump) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if s.refusedBackup(w, err, "the restore could not start") {
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// refusedBackup answers a start that failed and says whether it did. Every error of the
// backup's work names no bucket, endpoint, key or database address, so its text is shown.
func (s *Server) refusedBackup(w http.ResponseWriter, err error, what string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, schedule.ErrBusy), errors.Is(err, schedule.ErrNotConfigured), errors.Is(err, schedule.ErrNotAllowed),
		errors.Is(err, schedule.ErrBlocked):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
	default:
		slog.Error(what, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", what+": "+err.Error())
	}
	return true
}

// background runs the work of a backup or a restore beside the request; Wait waits for it.
func (s *Server) background(run func()) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		run()
	}()
}

// deleteOldDatabase answers DELETE /api/backups/old-databases/{name} {confirm}: the name typed
// in again; only a database a restore replaced (<db>_before_<stamp>) is dropped, any other
// name is a 404.
func (s *Server) deleteOldDatabase(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&body); err != nil || body.Confirm != name {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "type the database's name to confirm the delete")
		return
	}
	err := s.st.DropOldDatabase(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no database a restore replaced has that name")
		return
	}
	if err != nil {
		slog.Error("dropping an old database failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not delete the database: "+err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
