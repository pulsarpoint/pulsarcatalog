package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// The advisory locks of the Nuclei templates. None is lockCatalogue, lockPublish, 7050240 (the
// exploit levels' rebuild) or a schedule's.
const (
	// lockNuclei is the transaction lock of every write of this feature: an import's write, the
	// rebuild of the states, a decision. It is taken before the first row is touched.
	lockNuclei = 7050241
	// lockNucleiSources is the session lock of one source's import: lockNucleiSources<<32 | uint32(id).
	lockNucleiSources = 7050242
	// lockNucleiPushes is the session lock of one target's template push, in the same form.
	lockNucleiPushes = 7050243
	// lockNucleiMake is the lock of making the archives.
	lockNucleiMake = 7050244
)

// stoppedPaths is how many rejected paths the report of a stopped import names; stoppedRunes
// the most runes of each path and of each reason in it (it is stored and shown, and an
// archive's path may be of any length).
const stoppedPaths, stoppedRunes = 200, 200

// keepRows is how many unchanged templates one statement of a read's end names.
const keepRows = 5000

// ErrNucleiStopped is returned by WriteNucleiRead when the read would lose templates and no
// person confirmed it.
var ErrNucleiStopped = errors.New("the import would lose templates and waits for a person")

// NucleiSource is a repository of templates and what is set about it.
type NucleiSource struct {
	ID                                         int32
	Slug, Name, Repository, Branch, Folder     string
	SealedToken                                []byte `json:"-"`
	AutoImport, Publishing, DefaultPublish     bool
	RunsMode                                   string
	Runs, HoldTags, HoldFolders, HelperFolders []string
	LicenceNote, ImportedCommit                string
	ImportedAt                                 time.Time
	StoppedCommit                              string
	StoppedReport                              json.RawMessage
	UpdatedBy                                  string
	UpdatedAt                                  time.Time
	HasData                                    bool       // a sec_nuclei_reads row exists
	Read                                       NucleiRead // zero when !HasData
}

// NucleiRead is the last read of a source.
type NucleiRead struct {
	Commit, Folder                         string
	HelperFolders, IgnoreTags, IgnoreFiles []string
	ReadAt                                 time.Time
	Counts                                 json.RawMessage
}

// NucleiSources lists the sources in id order.
func (s *Store) NucleiSources(ctx context.Context) ([]NucleiSource, error) {
	return nucleiSourcesWith(ctx, s.q)
}

func nucleiSourcesWith(ctx context.Context, q *dbq.Queries) ([]NucleiSource, error) {
	rows, err := q.ListNucleiSources(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	reads, err := q.ListNucleiReads(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	byID := make(map[int32]dbq.ListNucleiReadsRow, len(reads))
	for _, r := range reads {
		byID[r.SourceID] = r
	}
	out := make([]NucleiSource, 0, len(rows))
	for _, r := range rows {
		src, err := nucleiSourceOf(dbq.GetNucleiSourceRow(r))
		if err != nil {
			return nil, err
		}
		if rd, ok := byID[r.ID]; ok {
			if src.Read, err = nucleiReadOf(dbq.GetNucleiReadRow(rd)); err != nil {
				return nil, err
			}
			src.HasData = true
		}
		out = append(out, src)
	}
	return out, nil
}

// NucleiSource reads one source; ErrNotFound when there is none.
func (s *Store) NucleiSource(ctx context.Context, id int32) (NucleiSource, error) {
	return nucleiSourceWith(ctx, s.q, id)
}

func nucleiSourceWith(ctx context.Context, q *dbq.Queries, id int32) (NucleiSource, error) {
	r, err := q.GetNucleiSource(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return NucleiSource{}, ErrNotFound
	}
	if err != nil {
		return NucleiSource{}, db.CleanError(err)
	}
	src, err := nucleiSourceOf(r)
	if err != nil {
		return NucleiSource{}, err
	}
	rd, err := q.GetNucleiRead(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return src, nil
	}
	if err != nil {
		return NucleiSource{}, db.CleanError(err)
	}
	if src.Read, err = nucleiReadOf(rd); err != nil {
		return NucleiSource{}, err
	}
	src.HasData = true
	return src, nil
}

func nucleiSourceOf(r dbq.GetNucleiSourceRow) (NucleiSource, error) {
	src := NucleiSource{ID: r.ID, Slug: r.Slug, Name: r.Name, Repository: r.Repository, Branch: r.Branch, Folder: r.Folder,
		SealedToken: r.GithubToken, AutoImport: r.AutoImport, Publishing: r.Publishing, DefaultPublish: r.DefaultPublish,
		RunsMode: r.RunsMode, LicenceNote: r.LicenceNote, ImportedCommit: r.ImportedCommit, ImportedAt: r.ImportedAt.Time,
		StoppedCommit: r.StoppedCommit, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt}
	if r.StoppedReport != nil {
		src.StoppedReport = *r.StoppedReport
	}
	for _, f := range []struct {
		raw json.RawMessage
		to  *[]string
	}{{r.Runs, &src.Runs}, {r.HoldTags, &src.HoldTags}, {r.HoldFolders, &src.HoldFolders}, {r.HelperFolders, &src.HelperFolders}} {
		if err := json.Unmarshal(f.raw, f.to); err != nil {
			return NucleiSource{}, fmt.Errorf("nuclei source %s: %w", r.Slug, err)
		}
	}
	return src, nil
}

func nucleiReadOf(r dbq.GetNucleiReadRow) (NucleiRead, error) {
	rd := NucleiRead{Commit: r.Commit, Folder: r.Folder, ReadAt: r.ReadAt, Counts: r.Counts}
	for _, f := range []struct {
		raw json.RawMessage
		to  *[]string
	}{{r.HelperFolders, &rd.HelperFolders}, {r.IgnoreTags, &rd.IgnoreTags}, {r.IgnoreFiles, &rd.IgnoreFiles}} {
		if err := json.Unmarshal(f.raw, f.to); err != nil {
			return NucleiRead{}, fmt.Errorf("nuclei read: %w", err)
		}
	}
	return rd, nil
}

// NucleiWrite is one read to store: Source is the source it belongs to, Commit the commit the
// archive was of, At the time of the write.
type NucleiWrite struct {
	Source  NucleiSource
	Commit  string
	At      time.Time
	Confirm bool // a person confirmed this commit: losses do not stop it
}

// NucleiCounts is what a write did. Gone is a path that was a template and is not delivered
// now; RejectedKept a rejected path that was a template before.
type NucleiCounts struct {
	Templates    int `json:"templates"`
	New          int `json:"new"`
	ChangedCheck int `json:"changed_check"`
	ChangedInfo  int `json:"changed_info"`
	Gone         int `json:"gone"`
	Rejected     int `json:"rejected"`
	RejectedKept int `json:"rejected_kept"`
	Helpers      int `json:"helpers"`
	// NotKept is every file the read rejected, with its reason, in the order met; the run's
	// report names them. Not stored.
	NotKept []nuclei.Rejected `json:"-"`
}

// nucleiBefore is what a template was before the read.
type nucleiBefore struct {
	fingerprint, sha string
	checkedAt        time.Time
}

// WriteNucleiRead replaces the source's templates, contents, files and read row with what
// read delivers, in one transaction under lockNuclei, or changes nothing. read writes through
// the sink while the archive streams: a batch at a time, no content kept beyond it. When the
// read rejects a path that was a template and !w.Confirm, nothing is replaced, the source
// keeps the commit and the report that wait for a person, and the error is ErrNucleiStopped.
// Before it commits, the states of every source's templates are worked out again.
//
// Measured 2026-12-14 (the service on a laptop, Postgres 18 in Docker, both real sources): the
// first import of official takes 5.4 to 6.8 s and the service's memory peaks at 260 to 340 MB;
// the first import of WordPress (95,454 templates) 27.8 to 35 s with a peak of 190 to 220 MB, and
// a read again of the same commit 33 to 42 s (peak 195 to 240 MB). lockNuclei is held from the
// download to the commit (26 to 41 s for WordPress), so a decision made meanwhile waits that long:
// longer than the 22 s the HTTP server gives an answer, so the person sees a broken connection
// while the decision is applied, or refused as stale, once the import commits.
func (s *Store) WriteNucleiRead(ctx context.Context, w NucleiWrite, read func(nuclei.Sink) (nuclei.Report, error)) (NucleiCounts, error) {
	counts, stop, err := s.writeNucleiRead(ctx, w, read)
	if err != nil {
		return counts, err
	}
	if stop == nil {
		return counts, nil
	}
	if err := s.storeNucleiStop(ctx, w, stop); err != nil {
		return counts, err
	}
	return counts, ErrNucleiStopped
}

// nucleiStop is the report of an import that waits for a person.
type nucleiStop struct {
	Commit        string               `json:"commit"`
	Counts        NucleiCounts         `json:"counts"`
	Rejected      []nucleiStopRejected `json:"rejected"`
	RejectedTotal int                  `json:"rejected_total"`
}

type nucleiStopRejected struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

func (s *Store) writeNucleiRead(ctx context.Context, w NucleiWrite, read func(nuclei.Sink) (nuclei.Report, error)) (NucleiCounts, *nucleiStop, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockNuclei); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	id := w.Source.ID
	at := w.At.UTC().Truncate(time.Millisecond)
	if _, err := q.GetNucleiSource(ctx, id); errors.Is(err, sql.ErrNoRows) {
		return NucleiCounts{}, nil, ErrNotFound
	} else if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}

	stored, err := q.NucleiTemplateFingerprints(ctx, id)
	if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	before := make(map[string]nucleiBefore, len(stored))
	for _, r := range stored {
		before[r.Path] = nucleiBefore{r.Fingerprint, r.Sha256, r.CheckChangedAt}
	}
	for _, del := range []func(context.Context, int32) error{q.DeleteNucleiTemplates, q.DeleteNucleiContents, q.DeleteNucleiFiles, q.DeleteNucleiRead} {
		if err := del(ctx, id); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
	}

	sink := &nucleiSink{ctx: ctx, q: q, source: id, at: at, before: before}
	rep, err := read(sink)
	if err != nil {
		return NucleiCounts{}, nil, err
	}
	if err := q.SetNucleiFingerprints(ctx, id); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	after, err := q.NucleiTemplateFingerprints(ctx, id)
	if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}

	counts := NucleiCounts{Templates: sink.templates, Helpers: sink.helpers, Rejected: len(rep.Rejected), NotKept: rep.Rejected}
	type keep struct {
		Path string    `json:"path"`
		At   time.Time `json:"at"`
	}
	var unchanged []keep
	kept := 0
	for _, r := range after {
		old, had := before[r.Path]
		switch {
		case !had:
			counts.New++
			continue
		case old.fingerprint != r.Fingerprint:
			counts.ChangedCheck++
			kept++
			continue
		case old.sha != r.Sha256:
			counts.ChangedInfo++
		}
		kept++
		if !r.CheckChangedAt.Equal(old.checkedAt) { // a template with helpers: written with the read's time
			unchanged = append(unchanged, keep{r.Path, old.checkedAt})
		}
	}
	counts.Gone = len(before) - kept
	for _, r := range rep.Rejected {
		if _, was := before[r.Path]; was {
			counts.RejectedKept++
		}
	}
	if counts.RejectedKept > 0 && !w.Confirm {
		stop := &nucleiStop{Commit: w.Commit, Counts: counts, Rejected: []nucleiStopRejected{}, RejectedTotal: len(rep.Rejected)}
		for _, r := range rep.Rejected[:min(len(rep.Rejected), stoppedPaths)] {
			stop.Rejected = append(stop.Rejected, nucleiStopRejected{nuclei.Cut(r.Path, stoppedRunes), nuclei.Cut(r.Why, stoppedRunes)})
		}
		return counts, stop, nil
	}

	for start := 0; start < len(unchanged); start += keepRows {
		rows, err := json.Marshal(unchanged[start:min(start+keepRows, len(unchanged))])
		if err != nil {
			return NucleiCounts{}, nil, err
		}
		if err := q.KeepNucleiCheckTimes(ctx, dbq.KeepNucleiCheckTimesParams{SourceID: id, Rows: rows}); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
	}
	countsJSON, err := json.Marshal(counts)
	if err != nil {
		return NucleiCounts{}, nil, err
	}
	if err := q.InsertNucleiRead(ctx, dbq.InsertNucleiReadParams{SourceID: id, Commit: w.Commit, Folder: w.Source.Folder,
		HelperFolders: jsonList(w.Source.HelperFolders), IgnoreTags: jsonList(rep.IgnoreTags), IgnoreFiles: jsonList(rep.IgnoreFiles),
		ReadAt: at, Counts: countsJSON}); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	if _, err := q.SetNucleiImported(ctx, dbq.SetNucleiImportedParams{ID: id, Commit: w.Commit, At: sql.NullTime{Time: at, Valid: true}}); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	// Every source: a template of a later source is held while an earlier one has its id.
	if err := rebuildNucleiStates(ctx, q, nil, nil); err != nil {
		return NucleiCounts{}, nil, err
	}
	// Not the revision (a person's decisions only): the import counter, which a list's action
	// is bound to beside the commits (the same commit read again, or another source's import,
	// can change a list).
	if err := q.RaiseNucleiImports(ctx); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	if err := q.SetNucleiPending(ctx); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	return counts, nil, nil
}

// storeNucleiStop records that the import of w.Commit waits for a person, in a transaction of
// its own (the import's was rolled back).
func (s *Store) storeNucleiStop(ctx context.Context, w NucleiWrite, stop *nucleiStop) error {
	report, err := json.Marshal(stop)
	if err != nil {
		return err
	}
	raw := json.RawMessage(report)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockNuclei); err != nil {
		return db.CleanError(err)
	}
	n, err := s.q.WithTx(tx).SetNucleiStopped(ctx, dbq.SetNucleiStoppedParams{ID: w.Source.ID, Commit: w.Commit, Report: &raw})
	if err != nil {
		return db.CleanError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return db.CleanError(tx.Commit())
}

// jsonList is list as a JSON array, [] for none.
func jsonList(list []string) json.RawMessage {
	if list == nil {
		return json.RawMessage(`[]`)
	}
	b, _ := json.Marshal(list)
	return b
}

// nucleiSink writes what a read delivers, a batch at a time. before is what the source's
// templates were before the read, by path.
type nucleiSink struct {
	ctx       context.Context
	q         *dbq.Queries
	source    int32
	at        time.Time
	before    map[string]nucleiBefore
	templates int
	helpers   int
}

// bodyFingerprint is the fingerprint of a template that names no helper: the sha256 of its body
// (SetNucleiFingerprints's form with no helper line).
func bodyFingerprint(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (k *nucleiSink) Templates(batch []nuclei.Template) error {
	type row struct {
		Path          string          `json:"path"`
		TemplateID    string          `json:"template_id"`
		Name          string          `json:"name"`
		Severity      string          `json:"severity"`
		Authors       json.RawMessage `json:"authors"`
		Tags          json.RawMessage `json:"tags"`
		CVEIDs        json.RawMessage `json:"cve_ids"`
		Verified      bool            `json:"verified"`
		Runs          json.RawMessage `json:"runs"`
		UnknownKeys   json.RawMessage `json:"unknown_keys"`
		Workflow      bool            `json:"workflow"`
		SignatureLine bool            `json:"signature_line"`
		SHA256        string          `json:"sha256"`
		Body          string          `json:"body"`
		Helpers       json.RawMessage `json:"helpers"`
		Bytes         int             `json:"bytes"`
		Fingerprint   string          `json:"fingerprint"` // "" for a template with helpers: SetNucleiFingerprints sets it
		At            time.Time       `json:"at"`          // when its check last changed
		Changed       bool            `json:"changed"`     // its check changed in this read
	}
	type content struct {
		Path    string          `json:"path"`
		Content []byte          `json:"content"` // base64 in JSON: byte for byte
		Info    json.RawMessage `json:"info"`
	}
	rows := make([]row, len(batch))
	contents := make([]content, len(batch))
	for i, t := range batch {
		rows[i] = row{t.Path, t.ID, t.Name, t.Severity, jsonList(t.Authors), jsonList(t.Tags), jsonList(t.CVEs), t.Verified,
			jsonList(t.Runs), jsonList(t.UnknownKeys), t.Workflow, t.SignatureLine, t.SHA256, t.Body, jsonList(t.Helpers), len(t.Content),
			"", k.at, true}
		if len(t.Helpers) == 0 {
			r := &rows[i]
			r.Fingerprint = bodyFingerprint(t.Body)
			if old, had := k.before[t.Path]; had && old.fingerprint == r.Fingerprint {
				r.At, r.Changed = old.checkedAt, false
			}
		}
		info := t.Info
		if len(info) == 0 {
			info = json.RawMessage(`{}`)
		}
		contents[i] = content{t.Path, t.Content, info}
	}
	rowsJSON, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	contentsJSON, err := json.Marshal(contents)
	if err != nil {
		return err
	}
	if err := k.q.InsertNucleiTemplates(k.ctx, dbq.InsertNucleiTemplatesParams{SourceID: k.source, Rows: rowsJSON}); err != nil {
		return db.CleanError(err)
	}
	if err := k.q.InsertNucleiContents(k.ctx, dbq.InsertNucleiContentsParams{SourceID: k.source, Rows: contentsJSON}); err != nil {
		return db.CleanError(err)
	}
	k.templates += len(batch)
	return nil
}

func (k *nucleiSink) File(f nuclei.File) error {
	err := k.q.InsertNucleiFile(k.ctx, dbq.InsertNucleiFileParams{SourceID: k.source, Path: f.Path, Kind: f.Kind, Sha256: f.SHA256,
		Bytes: int32(len(f.Content)), Content: f.Content})
	if err != nil {
		return db.CleanError(err)
	}
	if f.Kind == "helper" {
		k.helpers++
	}
	return nil
}

// NucleiRunNames are the stored names of what a template runs (the constraint's list); a filter
// by what a source's templates run, and a source's list of them, name one of these.
var NucleiRunNames = []string{"http", "dns", "file", "tcp", "headless", "ssl", "websocket", "whois", "code", "javascript", "workflows"}

// nucleiSeverities are the severities a filter names. A template without a severity stores "";
// nuclei.Parse stores any severity it does not know as "unknown". "" in a filter is no filter.
var nucleiSeverities = []string{"info", "low", "medium", "high", "critical", "unknown"}

var nucleiCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// CheckNucleiFilter returns the filter ready for a statement (a CVE upper-cased, sort and dir
// named in full) or ErrBadFilter: a state, severity, runs name, CVE, sort or dir that is none
// of its values, or text with U+0000, which Postgres refuses.
func CheckNucleiFilter(f NucleiFilter) (NucleiFilter, error) {
	for _, v := range []string{f.Source, f.Reason, f.Tag, f.Folder, f.Query} {
		if strings.ContainsRune(v, 0) {
			return f, ErrBadFilter
		}
	}
	if f.State != "" && !slices.Contains([]string{nuclei.Published, nuclei.Held, nuclei.Disallowed, nuclei.WorkflowState}, f.State) ||
		f.Severity != "" && !slices.Contains(nucleiSeverities, f.Severity) ||
		f.Runs != "" && !slices.Contains(NucleiRunNames, f.Runs) {
		return f, ErrBadFilter
	}
	if f.CVE != "" {
		if f.CVE = strings.ToUpper(f.CVE); !nucleiCVEPattern.MatchString(f.CVE) {
			return f, ErrBadFilter
		}
	}
	switch f.Sort {
	case "":
		f.Sort = "id"
	case "id", "changed":
	default:
		return f, ErrBadFilter
	}
	switch f.Dir {
	case "":
		f.Dir = "asc"
		if f.Sort == "changed" {
			f.Dir = "desc" // the newest change first
		}
	case "asc", "desc":
	default:
		return f, ErrBadFilter
	}
	return f, nil
}

// NucleiRow is a template file as the list shows it: the facts, never the content.
type NucleiRow struct {
	SourceID       int32     `json:"source_id"`
	Slug           string    `json:"slug"`
	Path           string    `json:"path"`
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Severity       string    `json:"severity"`
	Runs           []string  `json:"runs"`
	Tags           []string  `json:"tags"`
	State          string    `json:"state"`
	Reasons        []string  `json:"reasons"` // every reason stored beside the state: kinds, "new", "changed", ...
	CheckChangedAt time.Time `json:"check_changed_at"`
	ChangedInRead  bool      `json:"changed_in_read"`
	SignatureLine  bool      `json:"signature_line"`
	Verified       bool      `json:"verified"`
}

// NucleiDecision is a person's decision about a template id of a source.
type NucleiDecision struct {
	Kind string    `json:"kind"` // "allow" | "disallow"
	By   string    `json:"by"`
	At   time.Time `json:"at"`
}

// NucleiAlso is another file with the same template id.
type NucleiAlso struct {
	Slug string `json:"slug"`
	Path string `json:"path"`
}

// NucleiDetail is one template file with its content. Kinds are nuclei.OnlyKinds of its stored
// reasons: what a decision on it is bound to, with Fingerprint.
type NucleiDetail struct {
	NucleiRow
	Fingerprint    string
	Info           json.RawMessage
	Content        []byte
	Helpers        []string // every helper path the template names
	MissingHelpers []string // those of them no stored file answers
	Decision       *NucleiDecision
	Kinds          []string
	AlsoIn         []NucleiAlso
}

// jsonStrings reads a JSON array of texts (never nil).
func jsonStrings(raw json.RawMessage) ([]string, error) {
	out := []string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func nucleiRowOf(source int32, slug, path, id, name, severity string, runs, tags, reasons json.RawMessage, state string,
	changedAt time.Time, changed, signature, verified bool) (NucleiRow, error) {
	r := NucleiRow{SourceID: source, Slug: slug, Path: path, ID: id, Name: name, Severity: severity, State: state,
		CheckChangedAt: changedAt.UTC(), ChangedInRead: changed, SignatureLine: signature, Verified: verified}
	var err error
	for _, f := range []struct {
		raw json.RawMessage
		to  *[]string
	}{{runs, &r.Runs}, {tags, &r.Tags}, {reasons, &r.Reasons}} {
		if *f.to, err = jsonStrings(f.raw); err != nil {
			return NucleiRow{}, fmt.Errorf("nuclei template %s: %w", path, err)
		}
	}
	return r, nil
}

// NucleiTemplates lists one page of the templates that match f, and whether more follow. It
// never reads a template's content. ErrBadFilter for a value that is none.
func (s *Store) NucleiTemplates(ctx context.Context, f NucleiFilter, page int64) ([]NucleiRow, bool, error) {
	f, err := CheckNucleiFilter(f)
	if err != nil {
		return nil, false, err
	}
	c := f.params()
	rows, err := s.q.ListNucleiTemplates(ctx, dbq.ListNucleiTemplatesParams{Source: c.Source, State: c.State, Reason: c.Reason,
		Severity: c.Severity, Runs: c.Runs, Tag: c.Tag, Folder: c.Folder, Cve: c.Cve, Query: c.Query, Changed: c.Changed,
		Sort: f.Sort, Dir: f.Dir, PageLimit: PageSize + 1, PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]NucleiRow, len(rows))
	for i, r := range rows {
		if out[i], err = nucleiRowOf(r.SourceID, r.Slug, r.Path, r.TemplateID, r.Name, r.Severity, r.Runs, r.Tags, r.Reasons, r.State,
			r.CheckChangedAt, r.ChangedInRead, r.SignatureLine, r.Verified); err != nil {
			return nil, false, err
		}
	}
	return out, more, nil
}

// CVENucleiRow is a template that names a CVE, with the name of its source and whether that
// source publishes (the card of the CVE's page shows the one and needs the other for the state's text).
type CVENucleiRow struct {
	NucleiRow
	SourceName string `json:"source_name"`
	Publishing bool   `json:"publishing"`
}

// CVENucleiTemplates lists one page of the templates that name the CVE (as stored: upper case),
// by source, then template id, then path, with whether more pages follow and how many there are.
// The rows are never nil.
func (s *Store) CVENucleiTemplates(ctx context.Context, cve string, page int64) ([]CVENucleiRow, bool, int64, error) {
	rows, err := s.q.ListCVENucleiTemplates(ctx, dbq.ListCVENucleiTemplatesParams{Cve: cve, PageLimit: PageSize + 1,
		PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]CVENucleiRow, len(rows))
	for i, r := range rows {
		row, err := nucleiRowOf(r.SourceID, r.Slug, r.Path, r.TemplateID, r.Name, r.Severity, r.Runs, r.Tags, r.Reasons, r.State,
			r.CheckChangedAt, r.ChangedInRead, r.SignatureLine, r.Verified)
		if err != nil {
			return nil, false, 0, err
		}
		out[i] = CVENucleiRow{NucleiRow: row, SourceName: r.SourceName, Publishing: r.Publishing}
	}
	total, err := s.q.CountCVENucleiTemplates(ctx, cve)
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	return out, more, total, nil
}

// CountNucleiTemplates is the number of templates that match f, whatever the page.
func (s *Store) CountNucleiTemplates(ctx context.Context, f NucleiFilter) (int64, error) {
	f, err := CheckNucleiFilter(f)
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountNucleiTemplates(ctx, f.params())
	return n, db.CleanError(err)
}

// NucleiStateCounts counts the templates f matches in each state, f's own State left out; every
// state is in the answer, with 0 when none.
func (s *Store) NucleiStateCounts(ctx context.Context, f NucleiFilter) (map[string]int64, error) {
	f, err := CheckNucleiFilter(f)
	if err != nil {
		return nil, err
	}
	c := f.params()
	rows, err := s.q.NucleiStateCounts(ctx, dbq.NucleiStateCountsParams{Source: c.Source, Reason: c.Reason, Severity: c.Severity,
		Runs: c.Runs, Tag: c.Tag, Folder: c.Folder, Cve: c.Cve, Query: c.Query, Changed: c.Changed})
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := map[string]int64{nuclei.Published: 0, nuclei.Held: 0, nuclei.Disallowed: 0, nuclei.WorkflowState: 0}
	for _, r := range rows {
		out[r.State] = r.N
	}
	return out, nil
}

// NucleiSourceCounts counts every source's templates in each state: source id, then state.
func (s *Store) NucleiSourceCounts(ctx context.Context) (map[int32]map[string]int64, error) {
	rows, err := s.q.NucleiSourceStateCounts(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := map[int32]map[string]int64{}
	for _, r := range rows {
		if out[r.SourceID] == nil {
			out[r.SourceID] = map[string]int64{}
		}
		out[r.SourceID][r.State] = r.N
	}
	return out, nil
}

// NucleiTemplate reads one template file of the source named slug, with its content, its
// decision and the other files with its id; ErrNotFound when there is none. The path is
// compared as it is; it is never used to name anything.
func (s *Store) NucleiTemplate(ctx context.Context, slug, path string) (NucleiDetail, error) {
	r, err := s.q.GetNucleiTemplate(ctx, dbq.GetNucleiTemplateParams{Slug: slug, Path: path})
	if errors.Is(err, sql.ErrNoRows) {
		return NucleiDetail{}, ErrNotFound
	}
	if err != nil {
		return NucleiDetail{}, db.CleanError(err)
	}
	row, err := nucleiRowOf(r.SourceID, r.Slug, r.Path, r.TemplateID, r.Name, r.Severity, r.Runs, r.Tags, r.Reasons, r.State,
		r.CheckChangedAt, r.ChangedInRead, r.SignatureLine, r.Verified)
	if err != nil {
		return NucleiDetail{}, err
	}
	d := NucleiDetail{NucleiRow: row, Fingerprint: r.Fingerprint, Info: r.Info, Content: r.Content, Kinds: nuclei.OnlyKinds(row.Reasons)}
	if d.Helpers, err = jsonStrings(r.Helpers); err != nil {
		return NucleiDetail{}, fmt.Errorf("nuclei template %s: %w", path, err)
	}
	if d.MissingHelpers, err = jsonStrings(r.MissingHelpers); err != nil {
		return NucleiDetail{}, fmt.Errorf("nuclei template %s: %w", path, err)
	}
	dec, err := s.q.GetNucleiDecision(ctx, dbq.GetNucleiDecisionParams{SourceID: r.SourceID, TemplateID: r.TemplateID})
	switch {
	case err == nil:
		d.Decision = &NucleiDecision{Kind: dec.Decision, By: dec.DecidedBy, At: dec.DecidedAt.UTC()}
	case !errors.Is(err, sql.ErrNoRows):
		return NucleiDetail{}, db.CleanError(err)
	}
	also, err := s.q.ListNucleiAlso(ctx, dbq.ListNucleiAlsoParams{TemplateID: r.TemplateID, SourceID: r.SourceID, Path: r.Path})
	if err != nil {
		return NucleiDetail{}, db.CleanError(err)
	}
	d.AlsoIn = make([]NucleiAlso, len(also))
	for i, a := range also {
		d.AlsoIn[i] = NucleiAlso{Slug: a.Slug, Path: a.Path}
	}
	return d, nil
}

// DeleteNucleiRuns removes the schedule records of every Nuclei source (a restore: each
// source then waits and is read again at once).
func (s *Store) DeleteNucleiRuns(ctx context.Context) error {
	return db.CleanError(s.q.DeleteNucleiRuns(ctx))
}
