package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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

// stoppedPaths is how many rejected paths the report of a stopped import names.
const stoppedPaths = 200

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
	var commitBefore string // "" when the source has no read
	if rd, err := q.GetNucleiRead(ctx, id); err == nil {
		commitBefore = rd.Commit
	} else if !errors.Is(err, sql.ErrNoRows) {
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

	sink := &nucleiSink{ctx: ctx, q: q, source: id, at: at}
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

	counts := NucleiCounts{Templates: sink.templates, Helpers: sink.helpers, Rejected: len(rep.Rejected)}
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
		unchanged = append(unchanged, keep{r.Path, old.checkedAt})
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
			stop.Rejected = append(stop.Rejected, nucleiStopRejected{r.Path, r.Why})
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
	changed, err := rebuildNucleiStates(ctx, q, nil, nil)
	if err != nil {
		return NucleiCounts{}, nil, err
	}
	// A list's action is bound to the commit each of its sources showed. When that commit
	// cannot tell (the same commit read again, perhaps under another folder, or a state of
	// another source changed), the revision moves instead.
	delete(changed, id)
	if commitBefore == w.Commit || len(changed) > 0 {
		if err := q.RaiseNucleiRevision(ctx); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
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

// nucleiSink writes what a read delivers, a batch at a time.
type nucleiSink struct {
	ctx       context.Context
	q         *dbq.Queries
	source    int32
	at        time.Time
	templates int
	helpers   int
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
			jsonList(t.Runs), jsonList(t.UnknownKeys), t.Workflow, t.SignatureLine, t.SHA256, t.Body, jsonList(t.Helpers), len(t.Content)}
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
	if err := k.q.InsertNucleiTemplates(k.ctx, dbq.InsertNucleiTemplatesParams{SourceID: k.source, At: k.at, Rows: rowsJSON}); err != nil {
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
