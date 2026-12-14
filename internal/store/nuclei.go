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
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// The advisory locks of the Nuclei templates. None is lockCatalogue, lockPublish, 7050240 (the
// exploit levels' rebuild) or a schedule's.
const (
	// lockNuclei is the transaction lock of every write of this feature: an import's write, the
	// rebuild of the states, a decision. It is taken before the first live row is written, and
	// before the first is read, except by an import: its staged rows and its reads of its own
	// source's live rows come before it (WriteNucleiRead says why those hold).
	lockNuclei = 7050241
	// lockNucleiSources is the session lock of one source's import: lockNucleiSources<<32 | uint32(id).
	lockNucleiSources = 7050242
	// lockNucleiPushes is the session lock of one target's template push, in the same form.
	lockNucleiPushes = 7050243
	// lockNucleiMake is the lock of making the archives.
	lockNucleiMake = 7050244
	// lockNucleiStaging is the transaction lock of one source's staged rows, in the same form:
	// an import takes it first, so two reads of one source never stage at once.
	lockNucleiStaging = 7050245
)

// stoppedPaths is how many rejected paths the report of a stopped import names; stoppedRunes
// the most runes of each path and of each reason in it (it is stored and shown, and an
// archive's path may be of any length).
const stoppedPaths, stoppedRunes = 200, 200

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

// WriteNucleiRead brings the source's templates, contents, files and read row to what read
// delivers, in one transaction, or changes nothing. read writes through the sink while the
// archive streams, a batch at a time and no content kept beyond it, into the staging tables,
// and the difference with the live rows is worked out (the counts, the stop rule, the gone
// paths; the staged rows that did not change are pruned): lockNuclei is not held, so a decision,
// a save or another source's import goes on meanwhile. Then, under lockNuclei (waited for
// without a limit), what is left is written (a row that did not change is not written), the
// states of every source's templates are worked out again, and the staged rows are deleted
// before the commit. When the read rejects a path that was a template and !w.Confirm, nothing
// is replaced, the source keeps the commit and the report that wait for a person, and the error
// is ErrNucleiStopped. ErrNotFound when the source was removed meanwhile.
//
// Measured 2026-12-14 (the service on a laptop, Postgres 18.6 in Docker, a copy of the
// development database, both real sources): the first import of official takes 8.0 s, 1.0 s of
// it under lockNuclei, the service's memory peaking at 285 MB; the first import of WordPress
// (95,454 templates) 24.4 s, 8.5 s of it under lockNuclei (the rows inserted 3.5 s, the states
// of every template worked out and written 4 s, the staged rows deleted 0.5 s), peak 265 MB. A
// read again of the same commit: official 5.7 s, 0.8 s under the lock; WordPress 25.4 s, 1.6 s
// under the lock (most of it the states worked out again); with 200 templates changed in the
// copy beforehand 8.1 s / 0.9 s and 23.1 s / 1.9 s. The first read again after a first import
// writes every template once more (its flag of a change in the last read falls): 1.8 s under
// the lock for official, 6.6 s for WordPress. A decision made while the archive streamed
// answered in 6 to 909 ms; one made while the import held the lock waited for it, 0.9 to 2.6 s
// on a read again, 7.4 to 7.9 s on WordPress's first read again and 9.3 s on its first import
// (a write waits at most nucleiWaitDefault, then answers ErrNucleiWriting). Before the staging
// tables an import held lockNuclei from the download to the commit: 26 to 41 s for WordPress.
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
// PublishedLeaving counts the published templates the import would take from the targets
// (CountNucleiPublishedLeaving); a report stored before it was counted has none.
type nucleiStop struct {
	Commit           string               `json:"commit"`
	Counts           NucleiCounts         `json:"counts"`
	Rejected         []nucleiStopRejected `json:"rejected"`
	RejectedTotal    int                  `json:"rejected_total"`
	PublishedLeaving int64                `json:"published_leaving"`
}

type nucleiStopRejected struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

// nucleiReadTimeoutDefault caps each statement of an import before lockNuclei (SET LOCAL
// statement_timeout): the source's lock and the staging tables' are held meanwhile, and a
// statement that hangs would hold them, and the next imports, without end. Four times the
// longest pre-lock phase in the measured imports (Task 15's phase logs, 2026-12-14: the batches
// staged by WordPress's read again, StageNucleiContents, 15.5 s in all, an upper bound for one of
// its statements; an ANALYZE took at most 9.5 s).
const nucleiReadTimeoutDefault = 4 * 15_501 * time.Millisecond

// pastTheCap says, of an error of an import before lockNuclei, that a statement ran past the
// cap (Postgres' query_canceled while ctx is live): nothing was stored, the transaction is rolled
// back with the staged rows.
func pastTheCap(ctx context.Context, err error, limit time.Duration) error {
	var pe *pgconn.PgError
	if ctx.Err() == nil && errors.As(err, &pe) && pe.Code == "57014" {
		return fmt.Errorf("a statement of the import ran past its cap of %s before the write (statement_timeout), so nothing was stored: %w", limit, err)
	}
	return err
}

func (s *Store) writeNucleiRead(ctx context.Context, w NucleiWrite, read func(nuclei.Sink) (nuclei.Report, error)) (_ NucleiCounts, _ *nucleiStop, err error) {
	tx, err := s.db.BeginTx(ctx, nil) // READ COMMITTED: each statement under the lock sees what committed while the archive streamed
	if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	defer tx.Rollback()
	id := w.Source.ID
	at := w.At.UTC().Truncate(time.Millisecond)
	q := s.q.WithTx(tx)

	// 1. The archive into the staging tables: one read of a source stages at a time (the
	// schedule's lock of the source already keeps two apart; this keeps two calls without it
	// from meeting on the staged key, and keeps the source's live rows as step 2 reads them).
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockNucleiStaging<<32|int64(uint32(id))); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	// Each statement up to lockNuclei is capped (nucleiReadTimeoutDefault); the setting is back
	// at its default before the lock, for the writes under it.
	limit := s.nucleiReadTimeout
	if limit <= 0 {
		limit = nucleiReadTimeoutDefault
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`SET LOCAL statement_timeout = %d`, max(limit.Milliseconds(), 1))); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	capped := true
	defer func() {
		if capped && err != nil {
			err = pastTheCap(ctx, err, limit)
		}
	}()
	sink := &nucleiSink{ctx: ctx, q: q, source: id}
	rep, err := read(sink)
	if err != nil {
		return NucleiCounts{}, nil, err
	}
	// The planner is told what was staged (the rows of this transaction count): a vacuum after
	// an import's delete leaves the tables pages and no rows in pg_class, and planned on that the
	// deletion of the gone rows compared every live row with every staged one (256 s under
	// lockNuclei on the WordPress source, measured). Only the key's columns are sampled. The
	// ShareUpdateExclusive lock it takes is held to the commit: another source's import waits
	// here for this one's end, and holds nothing this one waits for (its staging lock and its
	// own staged rows).
	analyze := func() error {
		_, err := tx.ExecContext(ctx, `ANALYZE sec_nuclei_staged_templates (source_id, path),
			sec_nuclei_staged_contents (source_id, path), sec_nuclei_staged_files (source_id, path)`)
		return db.CleanError(err)
	}
	if err := analyze(); err != nil {
		return NucleiCounts{}, nil, err
	}
	if err := q.SetNucleiStagedFingerprints(ctx, id); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}

	// 2. The difference, still without lockNuclei: only an import of this source writes its live
	// rows, and the staging lock keeps a second one away, so what is read of them here holds to
	// the commit (decisions and rules write state and reasons, which nothing here compares).
	c, err := q.NucleiReadCounts(ctx, id)
	if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	counts := NucleiCounts{Templates: sink.templates, New: int(c.New), ChangedCheck: int(c.ChangedCheck), ChangedInfo: int(c.ChangedInfo),
		Gone: int(c.Gone), Rejected: len(rep.Rejected), Helpers: sink.helpers, NotKept: rep.Rejected}
	if counts.RejectedKept, err = nucleiRejectedKept(ctx, q, id, rep.Rejected); err != nil {
		return NucleiCounts{}, nil, err
	}
	if counts.RejectedKept > 0 && !w.Confirm {
		stop := &nucleiStop{Commit: w.Commit, Counts: counts, Rejected: []nucleiStopRejected{}, RejectedTotal: len(rep.Rejected)}
		if stop.PublishedLeaving, err = q.CountNucleiPublishedLeaving(ctx, id); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
		for _, r := range rep.Rejected[:min(len(rep.Rejected), stoppedPaths)] {
			stop.Rejected = append(stop.Rejected, nucleiStopRejected{nuclei.Cut(r.Path, stoppedRunes), nuclei.Cut(r.Why, stoppedRunes)})
		}
		return counts, stop, nil
	}
	var gone [3][]string // templates, contents, files
	for i, read := range []func(context.Context, int32) ([]string, error){q.GoneNucleiTemplatePaths, q.GoneNucleiContentPaths, q.GoneNucleiFilePaths} {
		if gone[i], err = read(ctx, id); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
	}
	// What did not change leaves the staging (a read again of the same commit leaves nothing),
	// and the planner is told what is left, for the statements under the lock.
	for _, prune := range []func(context.Context, int32) error{q.PruneSameNucleiTemplates, q.PruneSameNucleiContents, q.PruneSameNucleiFiles} {
		if err := prune(ctx, id); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
	}
	if err := analyze(); err != nil {
		return NucleiCounts{}, nil, err
	}

	// 3. Under lockNuclei: the difference is written, then the states of every source.
	if _, err := tx.ExecContext(ctx, `SET LOCAL statement_timeout TO DEFAULT`); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	capped = false
	if s.beforeNucleiLock != nil {
		s.beforeNucleiLock(tx)
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockNuclei); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	if _, err := q.GetNucleiSource(ctx, id); errors.Is(err, sql.ErrNoRows) {
		return NucleiCounts{}, nil, ErrNotFound
	} else if err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	byTime := dbq.UpdateChangedNucleiTemplatesParams{At: at, SourceID: id}
	for _, apply := range []func() error{
		func() error {
			return q.DeleteNucleiTemplatesAt(ctx, dbq.DeleteNucleiTemplatesAtParams{SourceID: id, Paths: jsonList(gone[0])})
		},
		func() error { return q.UpdateChangedNucleiTemplates(ctx, byTime) },
		func() error { return q.InsertNewNucleiTemplates(ctx, dbq.InsertNewNucleiTemplatesParams(byTime)) },
		func() error {
			return q.DeleteNucleiContentsAt(ctx, dbq.DeleteNucleiContentsAtParams{SourceID: id, Paths: jsonList(gone[1])})
		},
		func() error { return q.UpdateChangedNucleiContents(ctx, id) },
		func() error { return q.InsertNewNucleiContents(ctx, id) },
		func() error {
			return q.DeleteNucleiFilesAt(ctx, dbq.DeleteNucleiFilesAtParams{SourceID: id, Paths: jsonList(gone[2])})
		},
		func() error { return q.UpdateChangedNucleiFiles(ctx, id) },
		func() error { return q.InsertNewNucleiFiles(ctx, id) },
		func() error { return q.DeleteNucleiRead(ctx, id) },
	} {
		if err := apply(); err != nil {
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
	if err := q.RaiseNucleiImports(ctx); err != nil { // and sets pending
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	for _, del := range []func(context.Context, int32) error{q.DeleteStagedNucleiTemplates, q.DeleteStagedNucleiContents, q.DeleteStagedNucleiFiles} {
		if err := del(ctx, id); err != nil {
			return NucleiCounts{}, nil, db.CleanError(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return NucleiCounts{}, nil, db.CleanError(err)
	}
	return counts, nil, nil
}

// nucleiRejectedKept counts the templates of the source now that are files the read rejected:
// matched by the sha256 of the path when the read gives it (nuclei.Read always does: a path the
// path rule refuses is named quoted and cut, so only its sha256 says which stored path it is),
// else by the path. A path Postgres cannot hold (U+0000, not UTF-8) is no stored path.
func nucleiRejectedKept(ctx context.Context, q *dbq.Queries, id int32, rejected []nuclei.Rejected) (int, error) {
	var paths, sums []string
	for _, r := range rejected {
		switch {
		case r.PathSHA256 != "":
			sums = append(sums, r.PathSHA256)
		case utf8.ValidString(r.Path) && !strings.ContainsRune(r.Path, 0):
			paths = append(paths, r.Path)
		}
	}
	if len(paths) == 0 && len(sums) == 0 {
		return 0, nil
	}
	n, err := q.CountNucleiTemplatePaths(ctx, dbq.CountNucleiTemplatePathsParams{Paths: jsonList(paths), PathSha256s: jsonList(sums), SourceID: id})
	return int(n), db.CleanError(err)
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

// nucleiSink stages what a read delivers, a batch at a time.
type nucleiSink struct {
	ctx       context.Context
	q         *dbq.Queries
	source    int32
	templates int
	helpers   int
}

// bodyFingerprint is the fingerprint of a template that names no helper: the sha256 of its body
// (SetNucleiStagedFingerprints's form with no helper line).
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
		Fingerprint   string          `json:"fingerprint"` // "" for a template with helpers: SetNucleiStagedFingerprints sets it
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
			jsonList(t.Runs), jsonList(t.UnknownKeys), t.Workflow, t.SignatureLine, t.SHA256, t.Body, jsonList(t.Helpers), len(t.Content), ""}
		if len(t.Helpers) == 0 {
			rows[i].Fingerprint = bodyFingerprint(t.Body)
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
	if err := k.q.StageNucleiTemplates(k.ctx, dbq.StageNucleiTemplatesParams{SourceID: k.source, Rows: rowsJSON}); err != nil {
		return db.CleanError(err)
	}
	if err := k.q.StageNucleiContents(k.ctx, dbq.StageNucleiContentsParams{SourceID: k.source, Rows: contentsJSON}); err != nil {
		return db.CleanError(err)
	}
	k.templates += len(batch)
	return nil
}

func (k *nucleiSink) File(f nuclei.File) error {
	err := k.q.StageNucleiFile(k.ctx, dbq.StageNucleiFileParams{SourceID: k.source, Path: f.Path, Kind: f.Kind, Sha256: f.SHA256,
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
