package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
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
// would be under the rules and the publishing switch in (none while it does not publish): only
// the rules are checked, nothing is written.
func (s *Service) PreviewNucleiSource(ctx context.Context, id int32, in NucleiSourceInput) (now, then int64, err error) {
	v, err := s.st.NucleiSource(ctx, id)
	if err != nil {
		return 0, 0, err
	}
	if err := in.rules(&v); err != nil {
		return 0, 0, err
	}
	v.Publishing = in.Publishing
	return s.st.PreviewNucleiRules(ctx, v)
}

// MakeNuclei makes or removes each source's archive, under the make lock, whether a change
// waits or not (makeAll); made says whether anything changed. A source with data and
// publishing on gets an archive of its published templates (nuclei.Pack of
// store.NucleiSetFiles) when the list of (path, file sha256) it would hold differs from the one
// of the archive kept; a source with publishing off, or no published template, has its archive
// removed; a source without data is not touched (its archive went with its templates, and the
// pointer carries its entry). A source whose archive cannot be made
// does not hold back the others; the errors are joined. When another make holds the lock,
// nothing is done and made is false.
func (s *Service) MakeNuclei(ctx context.Context, by string) (made bool, err error) {
	l, taken, err := s.st.TryLockNucleiMake(ctx)
	if err != nil || !taken {
		return false, err
	}
	defer l.Release()
	return s.makeAll(ctx, false, by)
}

// MakeNucleiIfPending is MakeNuclei when a change waits (an import, a decision, a change of a
// source). The flag is cleared only after every archive was made, and only when nothing asked
// for a make meanwhile (makeAll): a change that commits while the make runs is made next time,
// and a make that fails, or is cut off at any point, leaves the flag as it was. When another make
// holds the lock, the flag is left as it is.
func (s *Service) MakeNucleiIfPending(ctx context.Context, by string) (made bool, err error) {
	l, taken, err := s.st.TryLockNucleiMake(ctx)
	if err != nil || !taken {
		return false, err
	}
	defer l.Release()
	return s.makeIfPending(ctx, by)
}

// makeIfPending is MakeNucleiIfPending's work, under the make lock.
func (s *Service) makeIfPending(ctx context.Context, by string) (made bool, err error) {
	return s.makeAll(ctx, true, by)
}

// makeAll is a make, under the make lock: the counters and the flag are read first
// (NucleiMakeState); with onlyPending, nothing is done unless a change waits. When every source
// was made without an error and the flag was set, it is cleared under the counters read first
// (ClearNucleiPending): a change since then moved them and stays to be made. Nothing puts the
// flag back after a failure: it was never cleared.
//
// A make that makes is a task (make-templates), started by by: it begins when the make is to be
// done. A scheduled make records itself from the first archive it stores, or when it fails.
func (s *Service) makeAll(ctx context.Context, onlyPending bool, by string) (made bool, err error) {
	revision, imports, pending, err := s.st.NucleiMakeState(ctx)
	if err != nil || (onlyPending && !pending) {
		return false, err
	}
	run := s.begin(ctx, store.TaskMakeTemplates, 0, "", by)
	made, err = s.makeNuclei(ctx, run)
	if err == nil && pending {
		_, err = s.st.ClearNucleiPending(ctx, revision, imports)
	}
	s.endNucleiMake(ctx, run, made, err)
	return made, err
}

// endNucleiMake ends a make's task: a failure, an import being written (nothing: the templates
// are made after it), or what it made.
func (s *Service) endNucleiMake(ctx context.Context, run *Run, made bool, err error) {
	switch {
	case errors.Is(err, store.ErrNucleiWriting):
		run.End(store.TaskNothing, "An import is being written; the templates are made after it", nil)
	case err != nil && ctx.Err() != nil:
		run.End(store.TaskInterrupted, "", nil)
	case err != nil:
		run.End(store.TaskFailed, "", err)
	case !made:
		run.End(store.TaskNothing, "The archives are current", nil)
	default:
		archives, err := s.st.NucleiArchives(ctx)
		if err != nil {
			run.End(store.TaskDone, "Made", nil)
			return
		}
		var templates int64
		for _, a := range archives {
			templates += int64(a.Templates)
		}
		run.End(store.TaskDone, fmt.Sprintf("%d archives, %d templates", len(archives), templates), nil)
	}
}

// joinFailures joins errs (nil ones left out) so that the result is store.ErrNucleiWriting only
// when nothing else failed: joined with a real failure, an import being written would pass for
// it (errors.Is), and the failure would be neither logged as one nor recorded on the targets. It
// is then said, not wrapped.
func joinFailures(errs ...error) error {
	var real, writing []error
	for _, err := range errs {
		switch {
		case err == nil:
		case errors.Is(err, store.ErrNucleiWriting):
			writing = append(writing, err)
		default:
			real = append(real, err)
		}
	}
	if len(real) == 0 {
		return errors.Join(writing...)
	}
	for _, w := range writing {
		real = append(real, errors.New(w.Error()))
	}
	return errors.Join(real...)
}

// nucleiAfterSet is a test seam, nil in production: called after a source's set is read and
// before its archive is saved.
var nucleiAfterSet func()

// nucleiBeforePack is a test seam, nil in production: called with the source's id before its
// archive is packed; an error from it fails that source's make. The reader keeps no path Pack
// refuses, so a test fails a make through it.
var nucleiBeforePack func(sourceID int32) error

// nucleiMakeTries is how often a make does one source again after a save was refused.
const nucleiMakeTries = 3

func (s *Service) makeNuclei(ctx context.Context, run *Run) (made bool, err error) {
	sources, err := s.st.NucleiSources(ctx)
	if err != nil {
		return false, err
	}
	// An import being written is the round's error only when nothing failed for a real reason
	// (joinFailures).
	var errs []error
	for i, listed := range sources {
		run.Look("Sources", int64(i), int64(len(sources)))
		did, err := s.makeNucleiSource(ctx, listed.ID)
		if did {
			run.Step("Sources", int64(i+1), int64(len(sources)))
		}
		made = made || did
		if err != nil {
			errs = append(errs, fmt.Errorf("nuclei source %s: %w", listed.Slug, err))
		}
		if errors.Is(err, store.ErrNucleiWriting) {
			break // the next source would wait as long: the next round makes them
		}
	}
	return made, joinFailures(errs...)
}

// makeNucleiSource makes or removes one source's archive. An archive row is only ever stored
// for the decisions and imports it was read under: each try reads the counters first, then the
// source's row (publishing, licence note), the archive kept and the source's set, packs, and
// hands the counters to SaveNucleiArchive, which stores nothing when a decision, a change of a
// source or an import has happened since. The source is then done again from the top, at most
// nucleiMakeTries times; after that its row is left as it was and the make goes on with the next
// source: what refused the save moved the counters, so the make does not clear pending and the
// next round makes the source. made says a row was stored or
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
		// The list's line form ("path sha256\n") relies on the path rule of nuclei.Read: no stored
		// path holds a newline, so no file can pass for two.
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
		if nucleiBeforePack != nil {
			if err := nucleiBeforePack(id); err != nil {
				return false, err
			}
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
	return false, nil
}
