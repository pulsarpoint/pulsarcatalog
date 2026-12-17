package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// targetView is a publish target as an answer shows it: never a key, only whether the keys
// open with this machine's key ("set" or "unreadable"). The endpoint, bucket, prefix and
// region are shown here, to signed-in admins, and nowhere else.
type targetView struct {
	ID            int32              `json:"id"`
	Name          string             `json:"name"`
	Endpoint      string             `json:"endpoint"`
	Region        string             `json:"region"`
	Bucket        string             `json:"bucket"`
	Prefix        string             `json:"prefix"`
	Credentials   string             `json:"credentials"`
	PushedVersion int64              `json:"pushed_version"`
	PushedAt      *time.Time         `json:"pushed_at"`
	LastError     string             `json:"last_error"`
	Running       bool               `json:"running"`
	IconsPushed   int64              `json:"icons_pushed"` // of the newest version's icon objects (newest.icons), how many it holds
	Catalogue     kindView           `json:"catalogue"`
	Nuclei        nucleiView         `json:"nuclei"`
	Security      targetSecurityView `json:"security"`
	CheckTask     *taskView          `json:"check_task"` // the location's running or last check, null when none
}

// kindView is what the last check of one kind of a location found, with the state worked out
// from it (catalog.TargetStatuses) and the kind's running or last publish: reason is the error
// for a state failed or check_failed, and what differs for differs; checked_at is null when the
// kind was never checked; remote is null or the summary of the pointer S3 holds (the kind's
// catalog.*Remote); task is null or the task view of the kind's publish.
type kindView struct {
	State     string     `json:"state"`
	Reason    string     `json:"reason"`
	CheckedAt *time.Time `json:"checked_at"`
	Files     int        `json:"files"`
	Missing   int        `json:"missing"`
	Remote    any        `json:"remote"`
	Task      *taskView  `json:"task"`
}

// kindViewOf is the view of one kind: its status and its publish task (nil: none).
func kindViewOf(st catalog.KindStatus, task *store.Task) kindView {
	v := kindView{State: string(st.State), Reason: st.Reason, CheckedAt: timeOrNil(st.CheckedAt), Files: st.Files, Missing: st.Missing,
		Remote: st.Remote}
	if task != nil {
		tv := taskViewOf(*task)
		v.Task = &tv
	}
	return v
}

// taskOf is the task of kind of one location in what TasksOfTargets read (nil: none).
func taskOf(tasks map[int32]map[store.TaskKind]store.Task, id int32, kind store.TaskKind) *store.Task {
	if t, ok := tasks[id][kind]; ok {
		return &t
	}
	return nil
}

// nucleiView is what a target holds of the Nuclei templates: the decisions'
// revision and when its pointer was written, its template error, the revision of a pointer found
// above the database's (ahead, 0: none), the old archives its last cleanup could not delete,
// whether the pointer a push would build now differs from the one it was left holding
// (pending), and whether a template push of it runs.
type nucleiView struct {
	kindView
	Revision      int64      `json:"revision"`
	PushedAt      *time.Time `json:"pushed_at"`
	Error         string     `json:"error"`
	Ahead         int64      `json:"ahead"`
	CleanupFailed int        `json:"cleanup_failed"`
	Pending       bool       `json:"pending"`
	Running       bool       `json:"running"`
}

// targetSecurityView is what a target holds of the security set: when the
// pointer it was last left holding was written to it and when its parts were last checked there
// (both left out when never), when that pointer's set was made and its parts and their bytes
// (read from the pointer's text: made_at left out, and zeros, when there is none or it does not
// parse), its security error, the old parts its last cleanup could not delete, whether the stored
// set is not the one it holds (pending), and whether a security push of it runs.
type targetSecurityView struct {
	kindView
	PushedAt      *time.Time `json:"pushed_at,omitempty"`
	VerifiedAt    *time.Time `json:"verified_at,omitempty"`
	MadeAt        *time.Time `json:"made_at,omitempty"`
	Parts         int        `json:"parts"`
	Bytes         int64      `json:"bytes"`
	Error         string     `json:"error"`
	CleanupFailed int        `json:"cleanup_failed"`
	Pending       bool       `json:"pending"`
	Running       bool       `json:"running"`
}

// securitySetView is the stored security set: when it was made (left out when none is stored, or
// it cannot be read), its parts and their bytes and rows, why a make waits ("" when it can run or
// none is needed), whether a make is due, the last make's error ("" when the last make did not
// fail), and the rows left out as not read since the last
// upgrade (records of the CVE list, items of the NVD).
type securitySetView struct {
	MadeAt         *time.Time             `json:"made_at,omitempty"`
	Parts          int                    `json:"parts"`
	Bytes          int64                  `json:"bytes"`
	Rows           int64                  `json:"rows"`
	Waits          string                 `json:"waits"`
	Due            bool                   `json:"due"`
	Error          string                 `json:"error"`
	LeftOutRecords int64                  `json:"left_out_records"`
	LeftOutNVD     int64                  `json:"left_out_nvd"`
	Feeds          []catalog.SecurityFeed `json:"feeds,omitempty"` // the eight lists the stored set was made from, in order
}

// timeOrNil is t in UTC, nil when it is zero.
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// targetIDs are the ids of the targets.
func targetIDs(rows []store.PublishTarget) []int32 {
	ids := make([]int32, len(rows))
	for i, t := range rows {
		ids[i] = t.ID
	}
	return ids
}

// makeOf is the running make of kind (nil: none runs).
func makeOf(makes map[store.TaskKind]store.Task, kind store.TaskKind) *store.Task {
	if t, ok := makes[kind]; ok {
		return &t
	}
	return nil
}

// optTaskView is the view of a task, nil for none.
func optTaskView(t *store.Task) *taskView {
	if t == nil {
		return nil
	}
	v := taskViewOf(*t)
	return &v
}

// publishTargets answers GET /api/publish-targets?page=: the newest version (null before the
// first; icons its icon names by kind and its files, null when they were not counted;
// icon_objects how many icon objects a target must hold for it), whether the machine has its secret key (machine_key: without it no target can be
// saved), the targets whose first check after the start the first make waits for
// (waiting_for: removing one releases the make), and one page of the
// targets by name. nuclei_revision is the decisions' revision of the Nuclei templates;
// security_set is the stored security set (securitySetView).
func (s *Server) publishTargets(w http.ResponseWriter, r *http.Request) {
	page := pageParam(r)
	rows, creds, more, err := s.cat.Targets(r.Context(), page)
	var total int64
	if err == nil {
		total, err = s.st.CountPublishTargets(r.Context())
	}
	var newest *map[string]any
	if err == nil {
		var f store.PublishedFile
		var ok bool
		if f, ok, err = s.st.PublishedFileInfo(r.Context()); ok {
			n := map[string]any{"version": f.Version, "created_at": f.CreatedAt.UTC(), "bytes": f.Bytes, "sha256": f.SHA256, "icons": f.Icons}
			newest = &n
		}
	}
	var pushed map[int32]int64
	if err == nil {
		var total int64
		if pushed, total, err = s.st.IconsPushed(r.Context()); err == nil && newest != nil {
			(*newest)["icon_objects"] = total
		}
	}
	var revision int64
	var pending map[int32]bool
	if err == nil {
		revision, pending, err = s.cat.NucleiDelivery(r.Context(), rows)
	}
	var set catalog.SecuritySetView
	var secPending map[int32]bool
	if err == nil {
		set, secPending, err = s.cat.SecurityDelivery(r.Context(), rows)
	}
	var statuses map[int32]map[store.CheckKind]catalog.KindStatus
	var tasks map[int32]map[store.TaskKind]store.Task
	var makes map[store.TaskKind]store.Task
	var local *catalog.TemplatesLocal
	if err == nil {
		statuses, err = s.cat.TargetStatuses(r.Context(), rows) // once for the page, not per item
	}
	if err == nil {
		tasks, err = s.st.TasksOfTargets(r.Context(), targetIDs(rows))
	}
	if err == nil {
		makes, err = s.st.RunningMakes(r.Context())
	}
	if err == nil {
		local, err = s.cat.TemplatesLocal(r.Context())
	}
	if err != nil {
		slog.Error("publish targets page failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the publish targets")
		return
	}
	items := make([]targetView, len(rows))
	for i, t := range rows {
		items[i] = targetView{ID: t.ID, Name: t.Name, Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, Prefix: t.Prefix,
			Credentials: creds[i], PushedVersion: t.PushedVersion, LastError: t.LastError, Running: t.Running,
			IconsPushed: pushed[t.ID]}
		if !t.PushedAt.IsZero() {
			at := t.PushedAt.UTC()
			items[i].PushedAt = &at
		}
		items[i].Catalogue = kindViewOf(statuses[t.ID][store.CheckCatalogue], taskOf(tasks, t.ID, store.TaskPublishCatalogue))
		items[i].CheckTask = optTaskView(taskOf(tasks, t.ID, store.TaskCheck))
		items[i].Nuclei = nucleiView{kindView: kindViewOf(statuses[t.ID][store.CheckTemplates], taskOf(tasks, t.ID, store.TaskPublishTemplates)),
			Revision: t.NucleiRevision, Error: t.NucleiError, Ahead: t.NucleiAhead,
			CleanupFailed: t.NucleiCleanupFailed, Pending: pending[t.ID], Running: t.NucleiRunning}
		if !t.NucleiPushedAt.IsZero() {
			at := t.NucleiPushedAt.UTC()
			items[i].Nuclei.PushedAt = &at
		}
		madeAt, parts, bytes := catalog.SecurityHeld(t.SecurityPointer)
		items[i].Security = targetSecurityView{kindView: kindViewOf(statuses[t.ID][store.CheckSecurity], taskOf(tasks, t.ID, store.TaskPublishSecurity)),
			PushedAt: timeOrNil(t.SecurityPushedAt), VerifiedAt: timeOrNil(t.SecurityVerifiedAt),
			MadeAt: timeOrNil(madeAt), Parts: parts, Bytes: bytes, Error: t.SecurityError, CleanupFailed: t.SecurityCleanupFailed,
			Pending: secPending[t.ID], Running: t.SecurityRunning}
	}
	a := listFrame(items, page, more, total)
	a["machine_key"] = s.cat.HasKey()
	a["newest"] = newest
	a["waiting_for"] = s.cat.WaitingFor()
	a["nuclei_revision"] = revision
	a["security_set"] = securitySetView{MadeAt: timeOrNil(set.MadeAt), Parts: set.Parts, Bytes: set.Bytes, Rows: set.Rows, Waits: set.Waits,
		Due: set.Due, Error: set.Error, LeftOutRecords: set.LeftOutRecords, LeftOutNVD: set.LeftOutNVD}
	if set.Feeds[0].Feed != "" {
		sv := a["security_set"].(securitySetView)
		sv.Feeds = set.Feeds[:]
		a["security_set"] = sv
	}
	a["templates_local"] = local // what a publish of the templates would write now; null when there is nothing to publish
	a["makes"] = map[string]*taskView{"security": optTaskView(makeOf(makes, store.TaskMakeSecuritySet)),
		"templates": optTaskView(makeOf(makes, store.TaskMakeTemplates))}
	httpx.WriteJSON(w, http.StatusOK, a)
}

// targetInput reads the body of a save: {name, endpoint, region, bucket, prefix, access_key,
// secret_key}; a key left empty on an edit keeps the stored one. Other keys (the enabled, nuclei
// and security of a page left open since before the switches went) are ignored.
func targetInput(w http.ResponseWriter, r *http.Request) (catalog.TargetInput, bool) {
	var b struct {
		Name      string `json:"name"`
		Endpoint  string `json:"endpoint"`
		Region    string `json:"region"`
		Bucket    string `json:"bucket"`
		Prefix    string `json:"prefix"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&b); err != nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request",
			"the body must be {name, endpoint, region, bucket, prefix, access_key, secret_key}")
		return catalog.TargetInput{}, false
	}
	return catalog.TargetInput{Name: b.Name, Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix,
		AccessKey: b.AccessKey, SecretKey: b.SecretKey}, true
}

// targetID reads {id} of the path; a 404 when it is not a target's id.
func targetID(w http.ResponseWriter, r *http.Request) (int32, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 32)
	if err != nil || id < 1 {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
		return 0, false
	}
	return int32(id), true
}

// refusedTarget answers a save that failed and says whether it did. The refusals' texts name
// no endpoint, bucket or key, so they are shown.
func refusedTarget(w http.ResponseWriter, err error) bool {
	var bad *catalog.BadTargetError
	switch {
	case err == nil:
		return false
	case errors.As(err, &bad), errors.Is(err, catalog.ErrBackupBucket):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, catalog.ErrNoSecretKey), errors.Is(err, catalog.ErrTargetNameUsed), errors.Is(err, catalog.ErrTargetPlaceUsed):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
	default:
		slog.Error("saving a publish target failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not save the publish target")
	}
	return true
}

// addPublishTarget answers POST /api/publish-targets: 201 {"ok": true, "id": N}. A push of each
// of the three kinds to the new location starts in the background.
func (s *Server) addPublishTarget(w http.ResponseWriter, r *http.Request) {
	in, ok := targetInput(w, r)
	if !ok {
		return
	}
	id, err := s.cat.AddTarget(r.Context(), in, Username(r.Context()))
	if refusedTarget(w, err) {
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": id})
}

// savePublishTarget answers PUT /api/publish-targets/{id}: the location's place and keys. A push
// of each of the three kinds starts in the background.
func (s *Server) savePublishTarget(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	in, ok := targetInput(w, r)
	if !ok {
		return
	}
	if refusedTarget(w, s.cat.EditTarget(r.Context(), id, in, Username(r.Context()))) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// removePublishTarget answers DELETE /api/publish-targets/{id}: the target leaves the list;
// nothing in its bucket is deleted.
func (s *Server) removePublishTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := targetID(w, r)
	if !ok {
		return
	}
	if refusedTarget(w, s.cat.RemoveTarget(r.Context(), id)) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// checkPublishTarget answers POST /api/publish-targets/{id}/check: 202, a check of the location's
// three kinds runs in the background (a task of kind check, started by the signed-in user), and
// the page shows it. 409 when the machine has no secret key: no location can be read without it.
func (s *Server) checkPublishTarget(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	if !s.cat.HasKey() {
		httpx.WriteErr(w, http.StatusConflict, "conflict", catalog.ErrNoSecretKey.Error())
		return
	}
	s.cat.StartCheck(id, Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushPublishTarget answers POST /api/publish-targets/{id}/push: 202, the push runs in the
// background and the page shows it.
func (s *Server) pushPublishTarget(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	s.cat.StartPush(id, Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// targetOf reads the target {id} of the path; it answers a 404 (no such target) or a 500
// itself, and ok is then false.
func (s *Server) targetOf(w http.ResponseWriter, r *http.Request) (int32, store.PublishTarget, bool) {
	id, ok := targetID(w, r)
	if !ok {
		return 0, store.PublishTarget{}, false
	}
	t, err := s.cat.Target(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
		return 0, t, false
	case err != nil:
		slog.Error("reading a publish target failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the publish target")
		return 0, t, false
	}
	return id, t, true
}

// pushNucleiTarget answers POST /api/publish-targets/{id}/nuclei/push ("Publish"): 202, what is
// pending is made and the templates are pushed in the background.
func (s *Server) pushNucleiTarget(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	s.cat.StartNucleiPush(id, Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushNucleiAll answers POST /api/publish-targets/nuclei/push: 202, what is pending is made and
// the templates are pushed to every target, in the background.
func (s *Server) pushNucleiAll(w http.ResponseWriter, r *http.Request) {
	s.cat.StartNucleiPushAll(Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// publishNucleiAnyway answers POST /api/publish-targets/{id}/nuclei/publish-anyway: {ok: true};
// the decisions' revision is raised above the one the target holds and its templates are pushed.
// A target that is not marked ahead is a 409, and so is an import being written (code busy). The
// log line names the signed-in user.
func (s *Server) publishNucleiAnyway(w http.ResponseWriter, r *http.Request) {
	id, ok := targetID(w, r)
	if !ok {
		return
	}
	err := s.cat.PublishNucleiAnyway(r.Context(), id, Username(r.Context()))
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
	case errors.Is(err, catalog.ErrNucleiNotAhead):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This target does not hold newer decisions than this database: there is nothing to confirm.")
	case errors.Is(err, store.ErrNucleiWriting):
		httpx.WriteErr(w, http.StatusConflict, "busy", writingText)
	case err != nil:
		slog.Error("publish anyway failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not raise the decisions' revision")
	default:
		httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// pushSecurityTarget answers POST /api/publish-targets/{id}/security/push ("Publish"): 202, the
// stored set is pushed in the background and the target's parts are checked (a missing one is
// put back).
func (s *Server) pushSecurityTarget(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	s.cat.StartSecurityPush(id, Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushSecurityAll answers POST /api/publish-targets/security/push: 202, in the background, what a
// tick does for the security data: a make when one is needed, then a push of every target.
func (s *Server) pushSecurityAll(w http.ResponseWriter, r *http.Request) {
	s.cat.StartSecuritySet(Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushAllPublishTargets answers POST /api/publish-targets/push: 202, a push of every target runs in the
// background.
func (s *Server) pushAllPublishTargets(w http.ResponseWriter, r *http.Request) {
	s.cat.StartPushAll(false, Username(r.Context()))
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}
