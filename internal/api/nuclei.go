package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The texts of a refusal because what a person looked at has changed.
const (
	staleTemplateText = "This template changed since you opened it. Look again."
	staleListText     = "The list changed since you opened it. Look again."
	staleSourceText   = "The sources or the decisions changed since you opened this page. Look again."
)

// writingText is the 409 of a write that waited for an import being written longer than the
// store waits (store.ErrNucleiWriting); its code is busy, not conflict: what the person looked at
// has not changed, nothing was written, and the same request can be sent again.
const writingText = "An import is being written. Try again in a moment."

// nucleiFilterOf reads the list's query: source, state, reason, severity, runs, tag, folder, cve,
// q, changed (1 is on), sort, dir.
func nucleiFilterOf(q url.Values) store.NucleiFilter {
	return store.NucleiFilter{Source: q.Get("source"), State: q.Get("state"), Reason: q.Get("reason"), Severity: q.Get("severity"),
		Runs: q.Get("runs"), Tag: q.Get("tag"), Folder: q.Get("folder"), CVE: q.Get("cve"), Query: q.Get("q"),
		Changed: q.Get("changed") == "1", Sort: q.Get("sort"), Dir: q.Get("dir")}
}

// nucleiSourceRef is a source in the list's answer.
type nucleiSourceRef struct {
	ID         int32  `json:"id"`
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Publishing bool   `json:"publishing"`
}

// nucleiTemplates answers GET /api/nuclei/templates?source=&state=&reason=&severity=&runs=&tag=
// &folder=&cve=&q=&changed=1&sort=&dir=&page=: one page of the templates that match, how many
// match (total), the count of each state for the filter without its state (counts), what a
// decision on the list is bound to (revision, imports, reads: the commit of the read of each
// source the filter covers, "" for a source with none) and the sources. A value that is none
// of its values is a 400.
func (s *Server) nucleiTemplates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := nucleiFilterOf(r.URL.Query())
	page := pageParam(r)
	// What the list is bound to is read before the rows: a change in between only makes an
	// action on this list stale.
	revision, err := s.st.NucleiRevision(ctx)
	var imports int64
	if err == nil {
		imports, err = s.st.NucleiImports(ctx)
	}
	var sources []store.NucleiSource
	if err == nil {
		sources, err = s.st.NucleiSources(ctx)
	}
	var rows []store.NucleiRow
	var more bool
	if err == nil {
		rows, more, err = s.st.NucleiTemplates(ctx, f, page)
	}
	// The total is the state counts' (the filter without its state): their state's count, or
	// their sum. One read of the matching templates fewer than a count of its own (measured with
	// ListNucleiTemplates in queries/nuclei.sql).
	var counts map[string]int64
	if err == nil {
		counts, err = s.st.NucleiStateCounts(ctx, f)
	}
	var total int64
	for state, n := range counts {
		if f.State == "" || f.State == state {
			total += n
		}
	}
	if errors.Is(err, store.ErrBadFilter) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
		return
	}
	if err != nil {
		slog.Error("nuclei templates list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the templates")
		return
	}
	reads := map[int32]string{}
	refs := make([]nucleiSourceRef, len(sources))
	for i, src := range sources {
		refs[i] = nucleiSourceRef{ID: src.ID, Slug: src.Slug, Name: src.Name, Publishing: src.Publishing}
		if f.Source == "" || f.Source == src.Slug {
			reads[src.ID] = src.Read.Commit
		}
	}
	body := listFrame(rows, page, more, total)
	body["counts"], body["revision"], body["imports"], body["reads"], body["sources"] = counts, revision, imports, reads, refs
	httpx.WriteJSON(w, http.StatusOK, body)
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// nucleiSourceURL is the link to a template at the commit of its source's last read; "" when the
// source has no read or a part of it is not what a link is built from: the repository as
// owner/name, the commit as 40 hex digits, the folder and the path as segments that are not
// empty, "." or "..". Each segment is escaped.
func nucleiSourceURL(src store.NucleiSource, path string) string {
	if !src.HasData || !commitPattern.MatchString(src.Read.Commit) {
		return ""
	}
	if _, err := github.NewRemote(src.Repository, "main", ""); err != nil {
		return ""
	}
	var segs []string
	for _, p := range []string{src.Read.Folder, path} {
		for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
			if p == "" {
				break
			}
			if seg == "" || seg == "." || seg == ".." {
				return ""
			}
			segs = append(segs, url.PathEscape(seg))
		}
	}
	return "https://github.com/" + src.Repository + "/blob/" + src.Read.Commit + "/" + strings.Join(segs, "/")
}

type nucleiHelperView struct {
	Path    string `json:"path"`
	Present bool   `json:"present"`
}

// nucleiTemplatePage is a template's page.
type nucleiTemplatePage struct {
	store.NucleiRow
	Fingerprint   string                `json:"fingerprint"`
	Info          json.RawMessage       `json:"info"`
	Content       *string               `json:"content,omitempty"`
	ContentBinary bool                  `json:"content_binary"`
	Helpers       []nucleiHelperView    `json:"helpers"`
	Decision      *store.NucleiDecision `json:"decision"`
	Kinds         []string              `json:"kinds"`
	AlsoIn        []store.NucleiAlso    `json:"also_in"`
	SourceURL     string                `json:"source_url"`
	Revision      int64                 `json:"revision"`
}

// nucleiTemplate answers GET /api/nuclei/templates/{slug}/{path...}: the template's row and
// info, its content as text (content_binary instead when the bytes are not UTF-8 or hold
// U+0000), the helpers it names and whether each is stored, the decision about its id, its kinds
// and fingerprint (which a decision on the page is bound to, with the revision), the other
// files with its id and a link to it at the commit of the read. Never HTML.
func (s *Server) nucleiTemplate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	revision, err := s.st.NucleiRevision(ctx)
	var d store.NucleiDetail
	if err == nil {
		d, err = s.st.NucleiTemplate(ctx, r.PathValue("slug"), r.PathValue("path"))
	}
	var src store.NucleiSource
	if err == nil {
		src, err = s.st.NucleiSource(ctx, d.SourceID)
	}
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such template")
		return
	}
	if err != nil {
		slog.Error("nuclei template failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the template")
		return
	}
	p := nucleiTemplatePage{NucleiRow: d.NucleiRow, Fingerprint: d.Fingerprint, Info: d.Info, Decision: d.Decision, Kinds: d.Kinds,
		AlsoIn: d.AlsoIn, SourceURL: nucleiSourceURL(src, d.Path), Revision: revision, Helpers: make([]nucleiHelperView, len(d.Helpers))}
	if utf8.Valid(d.Content) && !strings.ContainsRune(string(d.Content), 0) {
		text := string(d.Content)
		p.Content = &text
	} else {
		p.ContentBinary = true
	}
	for i, h := range d.Helpers {
		p.Helpers[i] = nucleiHelperView{Path: h, Present: !slices.Contains(d.MissingHelpers, h)}
	}
	httpx.WriteJSON(w, http.StatusOK, p)
}

// decodeBody reads a JSON body into v, refusing unknown fields and anything after the value.
// An empty body is v as it is when emptyOK. It answers a 400 itself.
func decodeBody(w http.ResponseWriter, r *http.Request, v any, emptyOK bool, text string) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == io.EOF && emptyOK {
		return true
	}
	if err != nil || dec.Decode(new(any)) != io.EOF {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", text)
		return false
	}
	return true
}

// nucleiRefusal answers an error of a decision or a change of a source, and says whether it
// was one. stale is the text of the 409 for a stale look; an import being written is a 409 too,
// with the code busy.
func nucleiRefusal(w http.ResponseWriter, err error, stale string) bool {
	var bad *catalog.BadNucleiSourceError
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrNucleiStale):
		httpx.WriteErr(w, http.StatusConflict, "conflict", stale)
	case errors.Is(err, store.ErrNucleiWriting):
		httpx.WriteErr(w, http.StatusConflict, "busy", writingText)
	case errors.Is(err, store.ErrNucleiWorkflow):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "A workflow cannot be allowed.")
	case errors.Is(err, store.ErrBadFilter):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
	case errors.As(err, &bad), errors.Is(err, store.ErrNucleiSlugUsed), errors.Is(err, store.ErrNucleiNameUsed):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, store.ErrBadInput):
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the request is not valid")
	case errors.Is(err, catalog.ErrNoSecretKey):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, store.ErrNotFound):
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such source or template")
	default:
		slog.Error("a nuclei change failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not save the change")
	}
	return true
}

func nucleiActionOK(action string) bool {
	return action == "allow" || action == "disallow" || action == "reset"
}

// decideNucleiTemplate answers POST /api/nuclei/templates/decide {slug, path, action, seen:
// {revision, fingerprint, reasons}}: action is allow, disallow or reset; seen is what the
// template's page showed (revision, fingerprint, kinds). 409 when that is no longer so.
func (s *Server) decideNucleiTemplate(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Slug   string `json:"slug"`
		Path   string `json:"path"`
		Action string `json:"action"`
		Seen   struct {
			Revision    int64    `json:"revision"`
			Fingerprint string   `json:"fingerprint"`
			Reasons     []string `json:"reasons"`
		} `json:"seen"`
	}
	if !decodeBody(w, r, &b, false, "the body must be {slug, path, action, seen: {revision, fingerprint, reasons}}") {
		return
	}
	if !nucleiActionOK(b.Action) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the action is allow, disallow or reset")
		return
	}
	ctx := r.Context()
	sources, err := s.st.NucleiSources(ctx)
	if err != nil {
		slog.Error("nuclei decide failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the sources")
		return
	}
	i := slices.IndexFunc(sources, func(src store.NucleiSource) bool { return src.Slug == b.Slug })
	if i < 0 {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such template")
		return
	}
	err = s.st.DecideNucleiTemplate(ctx, sources[i].ID, b.Path, b.Action,
		store.NucleiSeen{Revision: b.Seen.Revision, Fingerprint: b.Seen.Fingerprint, Reasons: b.Seen.Reasons}, Username(ctx), s.clock())
	if errors.Is(err, store.ErrNotFound) {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such template")
		return
	}
	if nucleiRefusal(w, err, staleTemplateText) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// decideNucleiTemplates answers POST /api/nuclei/templates/decide-all {filter, action, seen:
// {revision, imports, count, reads}}: the action on every template the filter matches, as the
// list showed them (filter as the list's query with q for the search, changed as a flag; reads
// by source id). {done, left_out}; 409 when the list is not what it was.
func (s *Server) decideNucleiTemplates(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Filter struct {
			Source   string `json:"source"`
			State    string `json:"state"`
			Reason   string `json:"reason"`
			Severity string `json:"severity"`
			Runs     string `json:"runs"`
			Tag      string `json:"tag"`
			Folder   string `json:"folder"`
			CVE      string `json:"cve"`
			Query    string `json:"q"`
			Changed  bool   `json:"changed"`
			Sort     string `json:"sort"`
			Dir      string `json:"dir"`
		} `json:"filter"`
		Action string `json:"action"`
		Seen   struct {
			Revision int64             `json:"revision"`
			Imports  int64             `json:"imports"`
			Count    int64             `json:"count"`
			Reads    map[string]string `json:"reads"`
		} `json:"seen"`
	}
	if !decodeBody(w, r, &b, false, "the body must be {filter, action, seen: {revision, imports, count, reads}}") {
		return
	}
	fb := b.Filter
	f, err := store.CheckNucleiFilter(store.NucleiFilter{Source: fb.Source, State: fb.State, Reason: fb.Reason, Severity: fb.Severity,
		Runs: fb.Runs, Tag: fb.Tag, Folder: fb.Folder, CVE: fb.CVE, Query: fb.Query, Changed: fb.Changed, Sort: fb.Sort, Dir: fb.Dir})
	if err != nil || !nucleiActionOK(b.Action) {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "the filter or the action is not valid")
		return
	}
	reads := make(map[int32]string, len(b.Seen.Reads))
	for k, v := range b.Seen.Reads {
		id, err := strconv.ParseInt(k, 10, 32)
		if err != nil {
			httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "seen.reads is named by source id")
			return
		}
		reads[int32(id)] = v
	}
	ctx := r.Context()
	done, leftOut, err := s.st.DecideNucleiTemplates(ctx, f, b.Action,
		store.NucleiSeen{Revision: b.Seen.Revision, Imports: b.Seen.Imports, Count: b.Seen.Count, Reads: reads}, Username(ctx), s.clock())
	if nucleiRefusal(w, err, staleListText) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int64{"done": done, "left_out": leftOut})
}

type nucleiReadView struct {
	Commit        string          `json:"commit"`
	Folder        string          `json:"folder"`
	HelperFolders []string        `json:"helper_folders"`
	IgnoreTags    []string        `json:"ignore_tags"`
	IgnoreFiles   []string        `json:"ignore_files"`
	ReadAt        time.Time       `json:"read_at"`
	Counts        json.RawMessage `json:"counts"`
}

type nucleiStoppedView struct {
	Commit string          `json:"commit"`
	Report json.RawMessage `json:"report"`
}

// nucleiSourceView is a source as an answer shows it: its settings, never its token (token is
// "set", "unreadable" with this machine's key, or "none").
type nucleiSourceView struct {
	ID             int32              `json:"id"`
	Slug           string             `json:"slug"`
	Name           string             `json:"name"`
	Repository     string             `json:"repository"`
	Branch         string             `json:"branch"`
	Folder         string             `json:"folder"`
	AutoImport     bool               `json:"auto_import"`
	Publishing     bool               `json:"publishing"`
	DefaultPublish bool               `json:"default_publish"`
	RunsMode       string             `json:"runs_mode"`
	Runs           []string           `json:"runs"`
	HoldTags       []string           `json:"hold_tags"`
	HoldFolders    []string           `json:"hold_folders"`
	HelperFolders  []string           `json:"helper_folders"`
	LicenceNote    string             `json:"licence_note"`
	Token          string             `json:"token"`
	ImportedCommit string             `json:"imported_commit"`
	ImportedAt     *time.Time         `json:"imported_at"`
	HasData        bool               `json:"has_data"`
	Waiting        bool               `json:"waiting"`
	Read           *nucleiReadView    `json:"read"`
	Run            *runView           `json:"run"`
	Stopped        *nucleiStoppedView `json:"stopped"`
	Counts         map[string]int64   `json:"counts"`
	UpdatedBy      string             `json:"updated_by"`
	UpdatedAt      time.Time          `json:"updated_at"`
}

// nucleiSources answers GET /api/nuclei/sources: every source with its settings, token state,
// last read, last run, the import that waits for a person (stopped), how many templates it has
// in each state; whether this machine has its secret key (machine_key) and the revision a save
// is bound to.
func (s *Server) nucleiSources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	revision, err := s.st.NucleiRevision(ctx)
	var sources []store.NucleiSource
	if err == nil {
		sources, err = s.st.NucleiSources(ctx)
	}
	var counts map[int32]map[string]int64
	if err == nil {
		counts, err = s.st.NucleiSourceCounts(ctx)
	}
	var runs map[int32]schedule.Run
	if err == nil {
		runs, err = s.sched.NucleiRuns(ctx)
	}
	if err != nil {
		slog.Error("nuclei sources failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the sources")
		return
	}
	out := make([]nucleiSourceView, len(sources))
	for i, src := range sources {
		v := nucleiSourceView{ID: src.ID, Slug: src.Slug, Name: src.Name, Repository: src.Repository, Branch: src.Branch, Folder: src.Folder,
			AutoImport: src.AutoImport, Publishing: src.Publishing, DefaultPublish: src.DefaultPublish, RunsMode: src.RunsMode,
			Runs: src.Runs, HoldTags: src.HoldTags, HoldFolders: src.HoldFolders, HelperFolders: src.HelperFolders,
			LicenceNote: src.LicenceNote, Token: "none", ImportedCommit: src.ImportedCommit, HasData: src.HasData,
			Waiting: src.ImportedCommit != "" && !src.HasData, Run: viewRun(runs[src.ID]), UpdatedBy: src.UpdatedBy, UpdatedAt: src.UpdatedAt.UTC(),
			Counts: map[string]int64{"published": 0, "held": 0, "disallowed": 0, "workflow": 0}}
		for state, n := range counts[src.ID] {
			v.Counts[state] = n
		}
		if src.SealedToken != nil {
			v.Token = "set"
			if _, err := s.cat.ResolveNucleiRemote(src); errors.Is(err, catalog.ErrTokenUnreadable) {
				v.Token = "unreadable"
			}
		}
		if !src.ImportedAt.IsZero() {
			t := src.ImportedAt.UTC()
			v.ImportedAt = &t
		}
		if src.HasData {
			rd := src.Read
			v.Read = &nucleiReadView{Commit: rd.Commit, Folder: rd.Folder, HelperFolders: rd.HelperFolders, IgnoreTags: rd.IgnoreTags,
				IgnoreFiles: rd.IgnoreFiles, ReadAt: rd.ReadAt.UTC(), Counts: orEmptyObject(rd.Counts)}
		}
		if src.StoppedCommit != "" {
			v.Stopped = &nucleiStoppedView{Commit: src.StoppedCommit, Report: orEmptyObject(src.StoppedReport)}
		}
		out[i] = v
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"sources": out, "machine_key": s.cat.HasKey(), "revision": revision})
}

// nucleiSourceID reads {id} of the path; a 404 when it is none.
func nucleiSourceID(w http.ResponseWriter, r *http.Request) (int32, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 32)
	if err != nil || id < 1 {
		httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such source")
		return 0, false
	}
	return int32(id), true
}

const nucleiSourceBodyText = "the body must be the settings of a source: slug (new), name, repository, branch, folder, auto_import, publishing, " +
	"default_publish, runs_mode, runs, hold_tags, hold_folders, helper_folders, licence_note, github_token, remove_token, seen_revision"

// addNucleiSource answers POST /api/nuclei/sources: 201 {ok, id}.
func (s *Server) addNucleiSource(w http.ResponseWriter, r *http.Request) {
	var in catalog.NucleiSourceInput
	if !decodeBody(w, r, &in, false, nucleiSourceBodyText) {
		return
	}
	id, err := s.cat.AddNucleiSource(r.Context(), in, Username(r.Context()))
	if nucleiRefusal(w, err, staleSourceText) {
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": id})
}

// saveNucleiSource answers PUT /api/nuclei/sources/{id}: the settings of the source, bound to
// seen_revision. The slug is the stored one or absent. github_token empty keeps the stored
// token, remove_token removes it.
func (s *Server) saveNucleiSource(w http.ResponseWriter, r *http.Request) {
	id, ok := nucleiSourceID(w, r)
	if !ok {
		return
	}
	var in catalog.NucleiSourceInput
	if !decodeBody(w, r, &in, false, nucleiSourceBodyText) {
		return
	}
	src, err := s.st.NucleiSource(r.Context(), id)
	if err == nil && in.Slug != "" && in.Slug != src.Slug {
		httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "The slug of a source does not change.")
		return
	}
	if err == nil {
		err = s.cat.SaveNucleiSource(r.Context(), id, in, Username(r.Context()))
	}
	if nucleiRefusal(w, err, staleSourceText) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// previewNucleiSource answers POST /api/nuclei/sources/{id}/preview with the body of a save:
// how many of the source's templates are published now and how many would be under the rules
// of the body. Nothing is written.
func (s *Server) previewNucleiSource(w http.ResponseWriter, r *http.Request) {
	id, ok := nucleiSourceID(w, r)
	if !ok {
		return
	}
	var in catalog.NucleiSourceInput
	if !decodeBody(w, r, &in, false, nucleiSourceBodyText) {
		return
	}
	now, then, err := s.cat.PreviewNucleiSource(r.Context(), id, in)
	if nucleiRefusal(w, err, staleSourceText) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]int64{"published_now": now, "published_then": then})
}

// removeNucleiSource answers DELETE /api/nuclei/sources/{id}: the source with its templates and
// its decisions. A source that is being imported is a 409.
func (s *Server) removeNucleiSource(w http.ResponseWriter, r *http.Request) {
	id, ok := nucleiSourceID(w, r)
	if !ok {
		return
	}
	lock, taken, err := s.st.TryLockNucleiSource(r.Context(), id)
	if err != nil {
		slog.Error("removing a nuclei source failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not remove the source")
		return
	}
	if !taken {
		httpx.WriteErr(w, http.StatusConflict, "conflict", schedule.ErrNucleiBusy.Error())
		return
	}
	defer lock.Release()
	if nucleiRefusal(w, s.st.RemoveNucleiSource(r.Context(), id), staleSourceText) {
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// startNucleiSource answers POST /api/nuclei/sources/{id}/import {confirm_commit?, newest?}
// ("Import now"): 202, and the import runs in the background. confirm_commit applies the commit
// whose import stopped; newest reads the newest commit of a source that waits for its saved one.
// 409 when the source is being imported, the jobs are off, or confirm_commit is not the stopped one.
func (s *Server) startNucleiSource(w http.ResponseWriter, r *http.Request) {
	id, ok := nucleiSourceID(w, r)
	if !ok {
		return
	}
	var b struct {
		ConfirmCommit string `json:"confirm_commit"`
		Newest        bool   `json:"newest"`
	}
	if !decodeBody(w, r, &b, true, "the body is {confirm_commit, newest}") {
		return
	}
	if _, err := s.st.NucleiSource(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			httpx.WriteErr(w, http.StatusNotFound, "not_found", "no such source")
			return
		}
		slog.Error("starting a nuclei import failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the import")
		return
	}
	run, err := s.sched.StartNuclei(s.bg, id, schedule.NucleiAsk{ConfirmCommit: b.ConfirmCommit, Newest: b.Newest}, Username(r.Context()))
	switch {
	case errors.Is(err, schedule.ErrNucleiBusy), errors.Is(err, schedule.ErrNucleiOff):
		httpx.WriteErr(w, http.StatusConflict, "conflict", err.Error())
		return
	case errors.Is(err, schedule.ErrNucleiNotStopped):
		httpx.WriteErr(w, http.StatusConflict, "conflict", "That is not the import waiting for you now. Look again.")
		return
	case err != nil:
		slog.Error("starting a nuclei import failed", "id", id, "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not start the import")
		return
	}
	s.background(run)
	httpx.WriteJSON(w, http.StatusAccepted, map[string]bool{"ok": true})
}
