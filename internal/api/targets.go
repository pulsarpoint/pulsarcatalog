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
	ID            int32      `json:"id"`
	Name          string     `json:"name"`
	Endpoint      string     `json:"endpoint"`
	Region        string     `json:"region"`
	Bucket        string     `json:"bucket"`
	Prefix        string     `json:"prefix"`
	Enabled       bool       `json:"enabled"`
	Credentials   string     `json:"credentials"`
	PushedVersion int64      `json:"pushed_version"`
	PushedAt      *time.Time `json:"pushed_at"`
	LastError     string     `json:"last_error"`
	Running       bool       `json:"running"`
	IconsPushed   int64      `json:"icons_pushed"` // of the newest version's icon objects (newest.icons), how many it holds
}

// publishTargets answers GET /api/publish-targets?page=: the newest version (null before the
// first; icons its icon names by kind and its files, null when they were not counted;
// icon_objects how many icon objects a target must hold for it), whether the machine has its secret key (machine_key: without it no target can be
// saved), the targets whose first check after the start the first make waits for
// (waiting_for: switching one off or removing it releases the make), and one page of the
// targets by name.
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
	}
	a := listFrame(items, page, more, total)
	a["machine_key"] = s.cat.HasKey()
	a["newest"] = newest
	a["waiting_for"] = s.cat.WaitingFor()
	httpx.WriteJSON(w, http.StatusOK, a)
}

// targetInput reads the body of a save: {name, endpoint, region, bucket, prefix, enabled,
// access_key, secret_key}; enabled is required, a key left empty on an edit keeps the stored one.
func targetInput(w http.ResponseWriter, r *http.Request) (catalog.TargetInput, bool) {
	var b struct {
		Name      string `json:"name"`
		Endpoint  string `json:"endpoint"`
		Region    string `json:"region"`
		Bucket    string `json:"bucket"`
		Prefix    string `json:"prefix"`
		Enabled   *bool  `json:"enabled"`
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&b); err != nil || b.Enabled == nil {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request",
			"the body must be {name, endpoint, region, bucket, prefix, enabled, access_key, secret_key}")
		return catalog.TargetInput{}, false
	}
	return catalog.TargetInput{Name: b.Name, Endpoint: b.Endpoint, Region: b.Region, Bucket: b.Bucket, Prefix: b.Prefix,
		Enabled: *b.Enabled, AccessKey: b.AccessKey, SecretKey: b.SecretKey}, true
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

// addPublishTarget answers POST /api/publish-targets: 201 {"ok": true, "id": N}. A target that
// is on gets its first push in the background.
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

// savePublishTarget answers PUT /api/publish-targets/{id}.
func (s *Server) savePublishTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := targetID(w, r)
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

// pushPublishTarget answers POST /api/publish-targets/{id}/push: 202, the push runs in the
// background and the page shows it. A target that is off is a 409.
func (s *Server) pushPublishTarget(w http.ResponseWriter, r *http.Request) {
	id, ok := targetID(w, r)
	if !ok {
		return
	}
	t, err := s.cat.Target(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such publish target")
		return
	case err != nil:
		slog.Error("reading a publish target failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the publish target")
		return
	case !t.Enabled:
		httpx.WriteErr(w, http.StatusConflict, "conflict", "This target is switched off: switch it on to push to it.")
		return
	}
	s.cat.StartPush(id)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}

// pushAllPublishTargets answers POST /api/publish-targets/push: 202, a push of every target
// that is on runs in the background.
func (s *Server) pushAllPublishTargets(w http.ResponseWriter, r *http.Request) {
	s.cat.StartPushAll(false)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}
