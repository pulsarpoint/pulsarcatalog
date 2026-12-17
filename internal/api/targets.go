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
	Enabled       bool               `json:"enabled"`
	Credentials   string             `json:"credentials"`
	PushedVersion int64              `json:"pushed_version"`
	PushedAt      *time.Time         `json:"pushed_at"`
	LastError     string             `json:"last_error"`
	Running       bool               `json:"running"`
	IconsPushed   int64              `json:"icons_pushed"` // of the newest version's icon objects (newest.icons), how many it holds
	Nuclei        nucleiView         `json:"nuclei"`
	Security      targetSecurityView `json:"security"`
}

// nucleiView is what a target holds of the Nuclei templates: on (it takes them), the decisions'
// revision and when its pointer was written, its template error, the revision of a pointer found
// above the database's (ahead, 0: none), the old archives its last cleanup could not delete,
// whether the pointer a push would build now differs from the one it was left holding
// (pending), and whether a template push of it runs.
type nucleiView struct {
	On            bool       `json:"on"`
	Revision      int64      `json:"revision"`
	PushedAt      *time.Time `json:"pushed_at"`
	Error         string     `json:"error"`
	Ahead         int64      `json:"ahead"`
	CleanupFailed int        `json:"cleanup_failed"`
	Pending       bool       `json:"pending"`
	Running       bool       `json:"running"`
}

// targetSecurityView is what a target holds of the security set: on (it takes it), when the
// pointer it was last left holding was written to it and when its parts were last checked there
// (both left out when never), when that pointer's set was made and its parts and their bytes
// (read from the pointer's text: made_at left out, and zeros, when there is none or it does not
// parse), its security error, the old parts its last cleanup could not delete, whether the stored
// set is not the one it holds (pending), and whether a security push of it runs.
type targetSecurityView struct {
	On            bool       `json:"on"`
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
	MadeAt         *time.Time `json:"made_at,omitempty"`
	Parts          int        `json:"parts"`
	Bytes          int64      `json:"bytes"`
	Rows           int64      `json:"rows"`
	Waits          string     `json:"waits"`
	Due            bool       `json:"due"`
	Error          string     `json:"error"`
	LeftOutRecords int64      `json:"left_out_records"`
	LeftOutNVD     int64      `json:"left_out_nvd"`
}

// timeOrNil is t in UTC, nil when it is zero.
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// publishTargets answers GET /api/publish-targets?page=: the newest version (null before the
// first; icons its icon names by kind and its files, null when they were not counted;
// icon_objects how many icon objects a target must hold for it), whether the machine has its secret key (machine_key: without it no target can be
// saved), the targets whose first check after the start the first make waits for
// (waiting_for: switching one off or removing it releases the make), and one page of the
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
	if err != nil {
		slog.Error("publish targets page failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the publish targets")
		return
	}
	items := make([]targetView, len(rows))
	for i, t := range rows {
		items[i] = targetView{ID: t.ID, Name: t.Name, Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, Prefix: t.Prefix,
			Enabled: t.Enabled, Credentials: creds[i], PushedVersion: t.PushedVersion, LastError: t.LastError, Running: t.Running,
			IconsPushed: pushed[t.ID]}
		if !t.PushedAt.IsZero() {
			at := t.PushedAt.UTC()
			items[i].PushedAt = &at
		}
		items[i].Nuclei = nucleiView{On: t.Nuclei, Revision: t.NucleiRevision, Error: t.NucleiError, Ahead: t.NucleiAhead,
			CleanupFailed: t.NucleiCleanupFailed, Pending: pending[t.ID], Running: t.NucleiRunning}
		if !t.NucleiPushedAt.IsZero() {
			at := t.NucleiPushedAt.UTC()
			items[i].Nuclei.PushedAt = &at
		}
		madeAt, parts, bytes := catalog.SecurityHeld(t.SecurityPointer)
		items[i].Security = targetSecurityView{On: t.Security, PushedAt: timeOrNil(t.SecurityPushedAt), VerifiedAt: timeOrNil(t.SecurityVerifiedAt),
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
	httpx.WriteJSON(w, http.StatusOK, a)
}

// targetInput reads the body of a save: {name, endpoint, region, bucket, prefix, access_key,
// secret_key}; a key left empty on an edit keeps the stored one. A save never carries a switch:
// the keys enabled, nuclei and security of a page made before are ignored (the switches are
// changed by PUT /api/publish-targets/{id}/switches/{kind}).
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

// refusedSwitch answers a switch that failed and says whether it did. Without the machine's key
// a switch on is a 409 whose text says so; the error names the target by its id only.
func refusedSwitch(w http.ResponseWriter, id int32, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, catalog.ErrNoSecretKey):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This machine has no secret key (PC_SECRET_KEY), so nothing can be pushed and no target can be switched on; the deploy makes it (deploy/README.md).")
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
	default:
		slog.Error("switching a publish target failed", "id", id, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not switch the publish target")
	}
	return true
}

// addPublishTarget answers POST /api/publish-targets: 201 {"ok": true, "id": N}. A new location
// has all three switches off and nothing is pushed to it.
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

// savePublishTarget answers PUT /api/publish-targets/{id}: the location's place and keys. No
// switch is changed; a push of each kind that is on starts in the background.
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

// switchTarget answers PUT /api/publish-targets/{id}/switches/{kind}, kind catalogue, nuclei or
// security, with the body {"on": true|false}: {"ok": true}. Switching on starts that kind's push
// in the background and needs the machine's key (409 as for a save); switching off deletes
// nothing. An unknown kind or target is a 404.
func (s *Server) switchTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := targetID(w, r)
	if !ok {
		return
	}
	kind := store.TargetKind(r.PathValue("kind"))
	if kind != store.KindCatalogue && kind != store.KindNuclei && kind != store.KindSecurity {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such kind of publish target")
		return
	}
	var b struct {
		On *bool `json:"on"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil || b.On == nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the body must be {on}")
		return
	}
	if refusedSwitch(w, id, s.cat.SwitchTarget(r.Context(), id, kind, *b.On, Username(r.Context()))) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// pushPublishTarget answers POST /api/publish-targets/{id}/push: 202, the push runs in the
// background and the page shows it. A target whose catalogue is switched off is a 409.
func (s *Server) pushPublishTarget(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	if !t.Enabled {
		httpx.WriteErr(w, http.StatusConflict, "conflict", "The catalogue is switched off for this target: switch it on to push it.")
		return
	}
	s.cat.StartPush(id)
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

// pushNucleiTarget answers POST /api/publish-targets/{id}/nuclei/push ("Publish templates
// now"): 202, what is pending is made and the templates are pushed in the background. A target
// whose templates are switched off is a 409, whatever its catalogue's switch says.
func (s *Server) pushNucleiTarget(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	if !t.Nuclei {
		httpx.WriteErr(w, http.StatusConflict, "conflict", "The Nuclei templates are switched off for this target: switch them on to publish them.")
		return
	}
	s.cat.StartNucleiPush(id)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushNucleiAll answers POST /api/publish-targets/nuclei/push: 202, what is pending is made and
// the templates are pushed to every target that takes them, in the background.
func (s *Server) pushNucleiAll(w http.ResponseWriter, r *http.Request) {
	s.cat.StartNucleiPushAll()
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

// securityRefusal is the 409 of "Publish security data now" for a target whose security data is
// switched off.
const securityRefusal = "The security data is switched off for this target: switch it on to publish it."

// pushSecurityTarget answers POST /api/publish-targets/{id}/security/push ("Publish security data
// now"): 202, the stored set is pushed in the background and the target's parts are checked (a
// missing one is put back). A target whose security data is switched off is a 409, whatever its
// catalogue's switch says.
func (s *Server) pushSecurityTarget(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.targetOf(w, r)
	if !ok {
		return
	}
	if !t.Security {
		httpx.WriteErr(w, http.StatusConflict, "conflict", securityRefusal)
		return
	}
	s.cat.StartSecurityPush(id)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushSecurityAll answers POST /api/publish-targets/security/push: 202, in the background, what a
// tick does for the security data: a make when one is needed, then a push of every target that
// takes it.
func (s *Server) pushSecurityAll(w http.ResponseWriter, r *http.Request) {
	s.cat.StartSecuritySet()
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushAllPublishTargets answers POST /api/publish-targets/push: 202, a push of every target
// whose catalogue is on runs in the background.
func (s *Server) pushAllPublishTargets(w http.ResponseWriter, r *http.Request) {
	s.cat.StartPushAll(false)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}
