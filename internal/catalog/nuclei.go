package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// nucleiTokenPurpose is what a Nuclei source's GitHub token is sealed for.
const nucleiTokenPurpose = "nuclei_sources.github_token"

// ResolveNucleiRemote opens the source's sealed token (ErrTokenUnreadable when this machine's
// key cannot) and returns the remote of its repository and branch, as ResolveWappalyzerRemote
// does for Wappalyzer's.
func (s *Service) ResolveNucleiRemote(src store.NucleiSource) (github.Remote, error) {
	token := ""
	if src.SealedToken != nil {
		if s.key == nil {
			return github.Remote{}, ErrTokenUnreadable
		}
		var err error
		token, err = s.key.Open(nucleiTokenPurpose, src.SealedToken)
		if err != nil {
			return github.Remote{}, ErrTokenUnreadable
		}
	}
	return github.NewRemote(src.Repository, src.Branch, token)
}

// NucleiSourceInput is the settings of a source as a person sends them. GitHubToken empty
// keeps the stored token on a save, RemoveToken removes it; SeenRevision is the revision of the
// decisions and rules the person looked at (a save only). Slug names a new source and is the
// stored one, or empty, on a save.
type NucleiSourceInput struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Repository     string   `json:"repository"`
	Branch         string   `json:"branch"`
	Folder         string   `json:"folder"`
	AutoImport     bool     `json:"auto_import"`
	Publishing     bool     `json:"publishing"`
	DefaultPublish bool     `json:"default_publish"`
	RunsMode       string   `json:"runs_mode"`
	Runs           []string `json:"runs"`
	HoldTags       []string `json:"hold_tags"`
	HoldFolders    []string `json:"hold_folders"`
	HelperFolders  []string `json:"helper_folders"`
	LicenceNote    string   `json:"licence_note"`
	GitHubToken    string   `json:"github_token"`
	RemoveToken    bool     `json:"remove_token"`
	SeenRevision   int64    `json:"seen_revision"`
}

// BadNucleiSourceError is a refusal of a source's settings that the person can fix: the API
// answers it with a 400. Its text names no token.
type BadNucleiSourceError struct{ Reason string }

func (e *BadNucleiSourceError) Error() string { return e.Reason }

func badSource(format string, args ...any) error {
	return &BadNucleiSourceError{fmt.Sprintf(format, args...)}
}

var nucleiSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// nucleiList trims a list, drops what is repeated and sorts it. what names the list in a
// refusal; item says whether a trimmed entry is valid (a reason, or "").
func nucleiList(what string, list []string, item func(string) string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range list {
		v = strings.TrimSpace(v)
		if reason := item(v); reason != "" {
			return nil, badSource("%s: %q %s", what, v, reason)
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out, nil
}

// nucleiPathProblem says what is wrong with a folder or file path of a source ("" when
// nothing): empty, a leading "/", a segment that is empty, "." or "..", a control character or a
// backslash.
func nucleiPathProblem(p string) string {
	if p == "" {
		return "is empty"
	}
	if strings.HasPrefix(p, "/") {
		return "must not start with /"
	}
	if strings.ContainsFunc(p, unicode.IsControl) || strings.Contains(p, `\`) {
		return "holds a character a path does not"
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "must not hold an empty segment, . or .."
		}
	}
	return ""
}

// rules checks and returns the settings that decide a template's state, into v.
func (in NucleiSourceInput) rules(v *store.NucleiSource) error {
	if in.RunsMode != "hold_listed" && in.RunsMode != "hold_unlisted" {
		return badSource("runs_mode is hold_listed or hold_unlisted")
	}
	var err error
	v.DefaultPublish, v.RunsMode = in.DefaultPublish, in.RunsMode
	if v.Runs, err = nucleiList("runs", in.Runs, func(s string) string {
		if !slices.Contains(store.NucleiRunNames, s) {
			return "is not something a template runs (" + strings.Join(store.NucleiRunNames, ", ") + ")"
		}
		return ""
	}); err != nil {
		return err
	}
	if v.HoldTags, err = nucleiList("hold_tags", in.HoldTags, func(s string) string {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return "is empty or holds a space or a control character"
		}
		return ""
	}); err != nil {
		return err
	}
	v.HoldFolders, err = nucleiList("hold_folders", in.HoldFolders, nucleiPathProblem)
	return err
}

// source checks the settings of a new or a saved source and returns them as stored (without
// the token).
func (in NucleiSourceInput) source(adding bool) (store.NucleiSource, error) {
	v := store.NucleiSource{Slug: in.Slug, Name: strings.TrimSpace(in.Name), Repository: strings.TrimSpace(in.Repository),
		Branch: strings.TrimSpace(in.Branch), Folder: in.Folder, AutoImport: in.AutoImport, Publishing: in.Publishing,
		LicenceNote: in.LicenceNote}
	if adding && !nucleiSlugPattern.MatchString(v.Slug) {
		return v, badSource("the slug is lower-case letters, digits and hyphens, 1 to 40, and starts with a letter or a digit")
	}
	if v.Name == "" || strings.ContainsFunc(v.Name, unicode.IsControl) {
		return v, badSource("a source needs a name, without control characters")
	}
	if in.RemoveToken && in.GitHubToken != "" {
		return v, badSource("choose either replace or remove token")
	}
	if _, err := github.NewRemote(v.Repository, v.Branch, in.GitHubToken); err != nil {
		return v, badSource("%s", err.Error())
	}
	if v.Folder != "" {
		if reason := nucleiPathProblem(v.Folder); reason != "" || !strings.HasSuffix(v.Folder, "/") {
			return v, badSource("the folder is empty or a path that ends with /, without .. or a leading /")
		}
	}
	var err error
	if v.HelperFolders, err = nucleiList("helper_folders", in.HelperFolders, func(s string) string {
		if reason := nucleiPathProblem(s); reason != "" {
			return reason
		}
		if !strings.HasSuffix(s, "/") {
			return "must end with /"
		}
		return ""
	}); err != nil {
		return v, err
	}
	if strings.ContainsRune(v.LicenceNote, 0) {
		return v, badSource("the licence note holds a character that cannot be stored")
	}
	return v, in.rules(&v)
}

// sealed seals a token for a source; nil, nil when there is none to seal.
func (s *Service) sealNucleiToken(token string) ([]byte, error) {
	if token == "" {
		return nil, nil
	}
	if s.key == nil {
		return nil, ErrNoSecretKey
	}
	sealed, err := s.key.Seal(nucleiTokenPurpose, token)
	if err != nil {
		return nil, errors.New("could not encrypt the GitHub token")
	}
	return sealed, nil
}

// AddNucleiSource checks the settings and adds the source, its token sealed with the
// machine's key (ErrNoSecretKey without one). The refusals are *BadNucleiSourceError,
// store.ErrNucleiSlugUsed and store.ErrNucleiNameUsed.
func (s *Service) AddNucleiSource(ctx context.Context, in NucleiSourceInput, by string) (int32, error) {
	v, err := in.source(true)
	if err != nil {
		return 0, err
	}
	if v.SealedToken, err = s.sealNucleiToken(in.GitHubToken); err != nil {
		return 0, err
	}
	v.UpdatedBy = by
	return s.st.AddNucleiSource(ctx, v)
}

// SaveNucleiSource checks the settings and saves them; an empty token keeps the stored one
// unless in.RemoveToken. A slug that is not the stored one is store.ErrBadInput; a revision that
// is not in.SeenRevision, store.ErrNucleiStale; no such source, store.ErrNotFound.
func (s *Service) SaveNucleiSource(ctx context.Context, id int32, in NucleiSourceInput, by string) error {
	v, err := in.source(false)
	if err != nil {
		return err
	}
	if v.SealedToken, err = s.sealNucleiToken(in.GitHubToken); err != nil {
		return err
	}
	v.ID, v.UpdatedBy = id, by
	return s.st.SaveNucleiSource(ctx, v, in.GitHubToken == "" && !in.RemoveToken, in.SeenRevision)
}

// PreviewNucleiSource says how many of the source's templates are published now and how many
// would be under the rules in: only the rules are checked, nothing is written.
func (s *Service) PreviewNucleiSource(ctx context.Context, id int32, in NucleiSourceInput) (now, then int64, err error) {
	v, err := s.st.NucleiSource(ctx, id)
	if err != nil {
		return 0, 0, err
	}
	if err := in.rules(&v); err != nil {
		return 0, 0, err
	}
	return s.st.PreviewNucleiRules(ctx, v)
}

// MakeNuclei makes or removes each source's archive, under the make lock; made says whether
// anything changed. A source with data and publishing on gets an archive of its published
// templates (nuclei.Pack of store.NucleiSetFiles) when the list of (path, file sha256) it would
// hold differs from the one of the archive kept; a source with publishing off, or no published
// template, has its archive removed; a source without data is not touched (its archive went
// with its templates, and the pointer carries its entry). A source whose archive cannot be made
// does not hold back the others; the errors are joined. When another make holds the lock,
// nothing is done and made is false.
func (s *Service) MakeNuclei(ctx context.Context) (made bool, err error) {
	l, taken, err := s.st.TryLockNucleiMake(ctx)
	if err != nil || !taken {
		return false, err
	}
	defer l.Release()
	return s.makeNuclei(ctx)
}

// MakeNucleiIfPending is MakeNuclei when a change waits (an import, a decision, a change of a
// source): the flag is cleared before the tables are read, so a change that commits while the
// make runs is made next time, and a make that fails sets it again. When another make holds the
// lock, the flag is left as it is.
func (s *Service) MakeNucleiIfPending(ctx context.Context) (made bool, err error) {
	l, taken, err := s.st.TryLockNucleiMake(ctx)
	if err != nil || !taken {
		return false, err
	}
	defer l.Release()
	return s.makeIfPending(ctx)
}

// makeIfPending is MakeNucleiIfPending's work, under the make lock.
func (s *Service) makeIfPending(ctx context.Context) (made bool, err error) {
	pending, err := s.st.TakeNucleiPending(ctx)
	if err != nil || !pending {
		return false, err
	}
	made, err = s.makeNuclei(ctx)
	if err != nil {
		if perr := s.st.SetNucleiPending(context.WithoutCancel(ctx)); perr != nil {
			err = errors.Join(err, perr)
		}
	}
	return made, err
}

// nucleiAfterSet is a test seam, nil in production: called after a source's set is read and
// before its archive is saved.
var nucleiAfterSet func()

// nucleiMakeTries is how often a make does one source again after a save was refused.
const nucleiMakeTries = 3

func (s *Service) makeNuclei(ctx context.Context) (made bool, err error) {
	sources, err := s.st.NucleiSources(ctx)
	if err != nil {
		return false, err
	}
	var errs []error
	for _, listed := range sources {
		did, err := s.makeNucleiSource(ctx, listed.ID)
		made = made || did
		if err != nil {
			errs = append(errs, fmt.Errorf("nuclei source %s: %w", listed.Slug, err))
		}
	}
	return made, errors.Join(errs...)
}

// makeNucleiSource makes or removes one source's archive. An archive row is only ever stored
// for the decisions and imports it was read under: each try reads the counters first, then the
// source's row (publishing, licence note), the archive kept and the source's set, packs, and
// hands the counters to SaveNucleiArchive, which stores nothing when a decision, a change of a
// source or an import has happened since. The source is then done again from the top, at most
// nucleiMakeTries times; after that its row is left as it was, pending is set again (the next
// tick makes it) and the make goes on with the next source. made says a row was stored or
// removed. The source's files are held until packed: about the size of the published templates
// and their helpers, plus the archive.
func (s *Service) makeNucleiSource(ctx context.Context, id int32) (bool, error) {
	for range nucleiMakeTries {
		revision, imports, err := s.st.NucleiCounters(ctx)
		if err != nil {
			return false, err
		}
		src, err := s.st.NucleiSource(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !src.HasData {
			return false, nil // its archive went with its templates; the pointer carries its entry
		}
		rows, err := s.st.NucleiArchives(ctx)
		if err != nil {
			return false, err
		}
		var kept store.NucleiArchive
		for _, r := range rows {
			if r.SourceID == id {
				kept = r
			}
		}
		remove := func() (bool, error) {
			if kept.SHA256 == "" {
				return false, nil // removing a row is always the safe side: no guard
			}
			return s.st.RemoveNucleiArchive(ctx, id)
		}
		if !src.Publishing {
			return remove()
		}
		var entries []nuclei.Entry
		list := sha256.New()
		templates, err := s.st.NucleiSetFiles(ctx, id, func(path string, content []byte) error {
			sum := sha256.Sum256(content)
			fmt.Fprintf(list, "%s %s\n", path, hex.EncodeToString(sum[:]))
			entries = append(entries, nuclei.Entry{Path: path, Content: content})
			return nil
		})
		if err != nil {
			return false, err
		}
		if nucleiAfterSet != nil {
			nucleiAfterSet()
		}
		if templates == 0 {
			return remove()
		}
		listSHA := hex.EncodeToString(list.Sum(nil))
		if kept.SHA256 != "" && kept.ListSHA256 == listSHA {
			return false, nil
		}
		data, err := nuclei.Pack(entries)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(data)
		a := store.NucleiArchive{SourceID: id, SHA256: hex.EncodeToString(sum[:]), ListSHA256: listSHA, Bytes: int64(len(data)),
			Templates: templates, MadeAt: s.clock()}
		saved, err := s.st.SaveNucleiArchive(ctx, a, data, revision, imports)
		if err != nil || saved {
			return saved, err
		}
	}
	return false, s.st.SetNucleiPending(ctx)
}

// ErrNucleiNotAhead is PublishNucleiAnyway's refusal of a target that is not marked ahead.
var ErrNucleiNotAhead = store.ErrNucleiNotAhead

// nucleiPushTries is how often one template push starts again when the target was moved, or an
// archive was made again, while it ran.
const nucleiPushTries = 3

// PushNuclei pushes the Nuclei templates to target id, under the target's template push lock
// taken without waiting (Busy when a template push of it runs; the catalogue's push of the
// target is another lock). Off when the target is switched off or does not take the templates.
// One push:
//
//  1. a target marked ahead (nuclei_ahead) is Ahead, and nothing is read or written there;
//  2. what is pending is made, and the target's pointer read: a pointer whose decisions'
//     revision is above the database's marks the target ahead, and nothing is written or deleted;
//  3. the pointer is built (nucleiPointerOf);
//  4. the archives of the database's entries that the target lacks are uploaded, with the bytes
//     the database holds;
//  5. the lock is checked: lost, the push fails and writes nothing more;
//  6. a pointer that differs from the target's is written, and only then the archives that
//     neither it nor the one it replaced names are deleted (cleanUp);
//  7. the revision, the pointer as written, the time and the count of failed deletes are
//     recorded: Pushed when anything was written, else UpToDate.
//
// A failure is recorded on the target (its template error, never the catalogue's) and holds
// back nothing else. Its text names no endpoint, bucket or key.
func (s *Service) PushNuclei(ctx context.Context, id int32) PushResult {
	lock, taken, err := s.st.TryLockNucleiPush(ctx, id)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: fmt.Errorf("taking its template push lock: %w", err)}
	}
	if !taken {
		r := PushResult{ID: id, Outcome: Busy}
		if t, err := s.st.PublishTarget(ctx, id); err == nil {
			r.Name = t.Name
		}
		return r
	}
	defer lock.Release()
	var r PushResult
	for range nucleiPushTries {
		if r = s.pushNucleiOnce(ctx, lock, id); r.Outcome != moved {
			return r
		}
	}
	r.Outcome, r.Err = Failed, fmt.Errorf("the target or its archives changed during each of %d tries; the next round pushes it", nucleiPushTries)
	return r
}

// nucleiPush is one template push's view of a target: its row as read when the push started.
type nucleiPush struct {
	s   *Service
	ctx context.Context
	t   store.PublishTarget
	r   PushResult
}

// fail records the push's failure as the target's template error (when the target is still
// where the push read it) and returns the result.
func (p *nucleiPush) fail(err error) PushResult {
	p.r.Outcome, p.r.Err = Failed, err
	if _, ferr := p.s.st.NucleiTargetFailed(p.ctx, p.t, err.Error()); ferr != nil {
		p.r.Err = fmt.Errorf("%w (recording the failure: %v)", err, ferr)
	}
	return p.r
}

// ahead marks the target as holding the decisions' revision rev, above the database's; nothing
// is written to it.
func (p *nucleiPush) ahead(rev int64) PushResult {
	p.r.Outcome, p.r.Version = Ahead, rev
	if _, err := p.s.st.NucleiTargetAhead(p.ctx, p.t, rev); err != nil {
		p.r.Outcome, p.r.Err = Failed, fmt.Errorf("it holds decisions' revision %d, above this database's; marking it failed: %w", rev, err)
	}
	return p.r
}

func (s *Service) pushNucleiOnce(ctx context.Context, lock *store.SessionLock, id int32) PushResult {
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return PushResult{ID: id, Outcome: Gone}
	}
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: err}
	}
	p := &nucleiPush{s: s, ctx: ctx, t: t, r: PushResult{ID: id, Name: t.Name}}
	switch {
	case !t.Enabled || !t.Nuclei:
		p.r.Outcome = Off
		return p.r
	case t.NucleiAhead != 0: // 1
		p.r.Outcome, p.r.Version = Ahead, t.NucleiAhead
		return p.r
	}
	view, err := s.nucleiReady(ctx)
	if err != nil {
		return p.fail(fmt.Errorf("%s: %w", errNucleiNotMade, err))
	}
	b, ok, err := s.openBucket(t)
	if !ok {
		p.r.Outcome, p.r.quiet = Unreadable, t.NucleiError == errUnreadableKeys.Error()
		if !p.r.quiet {
			_, _ = s.st.NucleiTargetFailed(ctx, t, errUnreadableKeys.Error())
		}
		return p.r
	}
	if err != nil {
		return p.fail(err)
	}
	defer b.Close()
	held, heldRaw, has, err := publish.ReadNucleiPointer(ctx, b) // 2
	if err != nil {
		return p.fail(err) // one that cannot be understood is not written over
	}
	if has && held.DecisionsRevision > view.Revision {
		return p.ahead(held.DecisionsRevision)
	}
	var old *publish.NucleiPointer
	if has {
		old = &held
	}
	ptr, ours := nucleiPointerOf(view, old, s.clock()) // 3
	p.r.Version = view.Revision
	wrote, r, done := p.upload(b, ptr, ours) // 4
	if done {
		return r
	}
	if err := lock.Held(ctx); err != nil { // 5
		return p.fail(errors.New("the template push lock was lost before the pointer was written; nothing more was written"))
	}
	raw, cleanupFailed := heldRaw, t.NucleiCleanupFailed
	if !has || ptr.MadeAt != held.MadeAt || !sameEntries(ptr, held) { // 6
		if raw, err = publish.WriteNucleiPointer(ctx, b, ptr); err != nil {
			return p.fail(err)
		}
		wrote = true
		var lost bool
		if cleanupFailed, lost = p.cleanUp(lock, b, ptr, old); lost {
			return p.fail(errors.New("the pointer was written, but the template push lock was lost before the old archives were deleted; none was deleted"))
		}
	}
	p.r.Outcome, p.r.cleanupFailed = UpToDate, cleanupFailed
	if wrote {
		p.r.Outcome = Pushed
	}
	recorded, err := s.st.NucleiTargetPushed(ctx, t, view.Revision, raw, cleanupFailed, s.clock()) // 7
	switch {
	case err != nil:
		p.r.Outcome, p.r.Err = Failed, fmt.Errorf("the templates of revision %d are there, recording it failed: %w", view.Revision, err)
	case !recorded:
		p.r.Outcome = moved // pushed again to where the target is now
	}
	return p.r
}

// errNucleiNotMade begins the error of a push whose make failed: nothing is pushed then.
const errNucleiNotMade = "the template archives could not be made, so nothing was pushed"

// nucleiReady makes what is pending and reads what a push builds its pointer from, both while it
// holds the make lock (waited for): the archives read are those of the revision read with them,
// never older ones with a newer revision. A change that commits after the make and before the
// read leaves the view pending, and the make runs again (at most nucleiMakeTries times).
func (s *Service) nucleiReady(ctx context.Context) (store.NucleiPublish, error) {
	l, err := s.st.LockNucleiMake(ctx)
	if err != nil {
		return store.NucleiPublish{}, err
	}
	defer l.Release()
	for range nucleiMakeTries {
		if _, err := s.makeIfPending(ctx); err != nil {
			return store.NucleiPublish{}, err
		}
		v, err := s.st.NucleiPublishView(ctx)
		if err != nil {
			return store.NucleiPublish{}, err
		}
		if err := l.Held(ctx); err != nil {
			return store.NucleiPublish{}, errors.New("the lock of making the archives was lost")
		}
		if !v.Pending {
			return v, nil
		}
	}
	return store.NucleiPublish{}, errors.New("the decisions or the sources changed while the archives were made, each time; the next round makes them")
}

// nucleiPointerOf builds the pointer a push writes: the sources in id order; a source with
// publishing on and an archive gives its entry (ours maps the archive's key to the source); a
// source that waits to be read again (imported before, no data now) with publishing on gives
// the entry the target's own pointer (held, nil when it has none) has for its slug, unchanged;
// every other source gives none. made_at is held's when everything else is equal.
func nucleiPointerOf(v store.NucleiPublish, held *publish.NucleiPointer, now time.Time) (p publish.NucleiPointer, ours map[string]int32) {
	p = publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: now.UTC().Format(publish.TimeFormat), DecisionsRevision: v.Revision,
		Sources: []publish.NucleiPointerSource{}}
	ours = map[string]int32{}
	for _, src := range v.Sources {
		if !src.Publishing {
			continue
		}
		if !src.HasData {
			if src.ImportedCommit == "" || held == nil {
				continue
			}
			if i := slices.IndexFunc(held.Sources, func(e publish.NucleiPointerSource) bool { return e.Slug == src.Slug }); i >= 0 {
				p.Sources = append(p.Sources, held.Sources[i])
			}
			continue
		}
		a, ok := v.Archives[src.ID]
		if !ok {
			continue
		}
		key := publish.NucleiArchiveKey(a.SHA256)
		p.Sources = append(p.Sources, publish.NucleiPointerSource{Slug: src.Slug, Name: src.Name, Repository: src.Repository,
			Commit: src.Read.Commit, LicenceNote: src.LicenceNote, Archive: key, SHA256: a.SHA256, Bytes: a.Bytes, Templates: a.Templates})
		ours[key] = src.ID
	}
	if held != nil && sameEntries(p, *held) {
		p.MadeAt = held.MadeAt
	}
	return p, ours
}

// sameEntries says whether two pointers are equal but for made_at.
func sameEntries(a, b publish.NucleiPointer) bool {
	return a.Format == b.Format && a.DecisionsRevision == b.DecisionsRevision && slices.Equal(a.Sources, b.Sources)
}

// upload uploads the archives of the pointer's entries made from the database (ours) that the
// target lacks, each with the bytes the database holds; a waiting source's entry is the
// target's own and is neither checked nor uploaded. wrote says one was written. A result is
// returned instead (done) when a check or an upload fails, and when an archive was made again
// since the pointer was built (moved: the push starts again).
func (p *nucleiPush) upload(b *blob.Bucket, ptr publish.NucleiPointer, ours map[string]int32) (wrote bool, r PushResult, done bool) {
	for _, e := range ptr.Sources {
		id, ok := ours[e.Archive]
		if !ok {
			continue
		}
		there, err := b.Exists(p.ctx, e.Archive)
		if err != nil {
			return wrote, p.fail(fmt.Errorf("publish: looking for %s failed (%s)", e.Archive, gcerrors.Code(err))), true
		}
		if there {
			continue
		}
		data, ok, err := p.s.st.NucleiArchiveData(p.ctx, id)
		if err != nil {
			return wrote, p.fail(err), true
		}
		if sum := sha256.Sum256(data); !ok || hex.EncodeToString(sum[:]) != e.SHA256 {
			p.r.Outcome = moved
			return wrote, p.r, true
		}
		if err := publish.PutNucleiArchive(p.ctx, b, e.SHA256, data); err != nil {
			return wrote, p.fail(err), true
		}
		wrote = true
	}
	return wrote, PushResult{}, false
}

// cleanUp deletes, after a new pointer ptr was written in place of old (nil: the target had
// none), every archive the target's listing shows that neither names; the lock is checked first
// (lost: nothing is deleted). failed counts the deletes that failed; a listing that fails counts
// as one. Neither is an error of the push: the page shows the count.
func (p *nucleiPush) cleanUp(lock *store.SessionLock, b *blob.Bucket, ptr publish.NucleiPointer, old *publish.NucleiPointer) (failed int, lost bool) {
	keep := map[string]bool{}
	for _, q := range []*publish.NucleiPointer{&ptr, old} {
		if q == nil {
			continue
		}
		for _, e := range q.Sources {
			keep[e.Archive], keep[publish.NucleiArchiveKey(e.SHA256)] = true, true
		}
	}
	listed, err := publish.ListNucleiArchives(p.ctx, b)
	if err != nil {
		return 1, false
	}
	var gone []string
	for _, k := range listed {
		if !keep[k] {
			gone = append(gone, k)
		}
	}
	if len(gone) == 0 {
		return 0, false
	}
	if err := lock.Held(p.ctx); err != nil {
		return 0, true
	}
	for _, k := range gone {
		if err := publish.DeleteNucleiArchive(p.ctx, b, k); err != nil {
			failed++
		}
	}
	return failed, false
}

// nucleiLine says a template push's result in one line, naming the target by its name only.
func nucleiLine(r PushResult) string {
	var line string
	switch r.Outcome {
	case Pushed:
		line = fmt.Sprintf("%s: templates of decisions' revision %d pushed", r.Name, r.Version)
	case UpToDate:
		line = fmt.Sprintf("%s: holds the templates of decisions' revision %d already", r.Name, r.Version)
	case Ahead:
		return fmt.Sprintf("%s: holds templates of decisions' revision %d, above this database's; nothing is written there until Publish anyway", r.Name, r.Version)
	case Failed:
		return fmt.Sprintf("%s: templates not pushed: %v", r.Name, r.Err)
	case Busy:
		return fmt.Sprintf("%s: a template push of it runs already", r.Name)
	case Unreadable:
		return fmt.Sprintf("%s: templates not pushed: %s", r.Name, errUnreadableKeys)
	case Off:
		return fmt.Sprintf("%s: switched off or takes no templates, not pushed", r.Name)
	default:
		return fmt.Sprintf("%s: removed", r.Name)
	}
	if r.cleanupFailed > 0 {
		line += fmt.Sprintf("; %d old archive(s) could not be deleted", r.cleanupFailed)
	}
	return line
}

// logNuclei logs a background template push's result when it says something.
func (s *Service) logNuclei(r PushResult) {
	switch {
	case r.Outcome == Pushed, r.Outcome == Failed, r.Outcome == Ahead, r.Outcome == Unreadable && !r.quiet:
		s.logf("publish target %s", nucleiLine(r))
	}
}

// StartNucleiPush starts a template push of target id in the background (a button, a save) and
// returns at once; nothing happens without Background. The push makes what is pending first.
func (s *Service) StartNucleiPush(id int32) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.wg.Go(func() { s.logNuclei(s.PushNuclei(ctx, id)) })
}

// StartNucleiPushAll starts, in the background, a template push of every target that is on and
// takes them, each on its own, and returns at once. What is pending is made first: when that
// fails, nothing is pushed in this round and the failure is recorded as the template error of
// each of those targets (the next make that works, and its push, clear it).
func (s *Service) StartNucleiPushAll() {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	s.wg.Go(func() {
		targets, err := s.st.EnabledNucleiTargets(ctx)
		if err != nil {
			s.logf("pushing the templates: reading the targets failed, the next tick tries again: %v", err)
			return
		}
		if len(targets) == 0 {
			return
		}
		if _, err := s.nucleiReady(ctx); err != nil {
			text := fmt.Sprintf("%s: %v", errNucleiNotMade, err)
			for _, ref := range targets {
				if t, err := s.st.PublishTarget(ctx, ref.ID); err == nil {
					_, _ = s.st.NucleiTargetFailed(ctx, t, text)
				}
			}
			s.logf("nuclei templates: %s; tried again on the next tick", text)
			return
		}
		var wg sync.WaitGroup
		for _, ref := range targets {
			wg.Go(func() { s.logNuclei(s.PushNuclei(ctx, ref.ID)) })
		}
		wg.Wait()
	})
}

// PublishNucleiAnyway is a person's answer to a target marked ahead (its pointer holds newer
// decisions than this database, after a restore): the decisions' revision is raised above the
// target's, the mark cleared and the archives set to be made, and a push of the target starts.
// The log line names who pressed it. store.ErrNotFound when there is no such target;
// ErrNucleiNotAhead when it is not marked.
func (s *Service) PublishNucleiAnyway(ctx context.Context, id int32, by string) error {
	ahead, revision, err := s.st.PublishNucleiAnyway(ctx, id)
	if err != nil {
		return err
	}
	name := fmt.Sprint(id)
	if t, err := s.st.PublishTarget(ctx, id); err == nil {
		name = t.Name
	}
	s.logf("nuclei templates: %s pressed Publish anyway for publish target %s: the decisions' revision is now %d, above the %d the target holds; "+
		"its templates are replaced by this database's, and one disallowed after the backup may be published again", by, name, revision, ahead)
	s.StartNucleiPush(id)
	return nil
}

// NucleiDelivery reads the decisions' revision and says, for each target given that takes the
// templates, whether the pointer a push would build now differs, made_at aside, from the one it
// was last left holding (pending). No bucket is read and nothing is made.
func (s *Service) NucleiDelivery(ctx context.Context, targets []store.PublishTarget) (revision int64, pending map[int32]bool, err error) {
	v, err := s.st.NucleiPublishView(ctx)
	if err != nil {
		return 0, nil, err
	}
	pending = map[int32]bool{}
	for _, t := range targets {
		if !t.Nuclei {
			continue
		}
		var held publish.NucleiPointer
		if t.NucleiPointer == "" || json.Unmarshal([]byte(t.NucleiPointer), &held) != nil {
			pending[t.ID] = true
			continue
		}
		p, _ := nucleiPointerOf(v, &held, time.Time{})
		pending[t.ID] = !sameEntries(p, held)
	}
	return v.Revision, pending, nil
}
