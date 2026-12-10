package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// ImportResult says what one import did to its source's records, and for the registry to the
// providers' address ranges: how many providers' ranges were written (the others' did not
// change), how many ranges that wrote, and in the whole batch how many entries were skipped (no
// CIDR), how many dates were unreadable (stored empty) and how many CIDRs were masked.
type ImportResult struct {
	ID                                 int64
	Added, Changed, Removed, Unchanged int
	RangeProviders, Ranges             int
	RangesSkipped, DatesUnreadable     int
	RangesMasked                       int
	Icons                              int // the icons the batch brought (Wappalyzer and companycollect only)
	IconFilesNew                       int // of them, the contents not stored before
}

// ImportRow is one row of the imports table.
type ImportRow struct {
	ID         int64
	Source     string
	Version    string
	StartedAt  time.Time
	FinishedAt time.Time // zero when the import has not finished
	ImportedBy string
	Status     string
	Counts     json.RawMessage
	Report     json.RawMessage
	Error      string
	Warnings   []string // the reader's warnings, never nil
}

// ErrImportRunning is StartImport's answer when the source already has a running import.
var ErrImportRunning = errors.New("an import of this source is running")

// ErrNotRunning is ImportInto's answer when its row is not a running row of the source.
var ErrNotRunning = errors.New("the import is not running")

var knownSources = map[string]bool{
	source.Wappalyzer: true, source.Registry: true, source.CompanyCollect: true, source.Local: true, source.Nmap: true,
}

type prepared struct {
	rec  source.Record
	hash string
}

// Import replaces the records of b.Source with b.Records in one transaction, and keeps the
// warnings the source's reader gave on the import's row.
func (s *Store) Import(ctx context.Context, b source.Batch, warnings []string, by string, now time.Time) (ImportResult, error) {
	return s.importInto(ctx, 0, b, warnings, by, now)
}

// ImportInto is Import for an import that already has its row: the 'running' row StartImport
// made. The row takes the batch's version, who runs it and the warnings, becomes 'imported'
// and gets the counts; nothing else differs. ErrNotRunning when the row is not a running
// row of b's source.
func (s *Store) ImportInto(ctx context.Context, id int64, b source.Batch, warnings []string, by string, now time.Time) (ImportResult, error) {
	return s.importInto(ctx, id, b, warnings, by, now)
}

func (s *Store) importInto(ctx context.Context, into int64, b source.Batch, warnings []string, by string, now time.Time) (ImportResult, error) {
	if !knownSources[b.Source] {
		return ImportResult{}, fmt.Errorf("import: unknown source %q", b.Source)
	}
	if len(b.Records) == 0 {
		return ImportResult{}, fmt.Errorf("import %s: the source gave no records", b.Source)
	}
	recs := make([]prepared, 0, len(b.Records))
	seen := make(map[[2]string]bool, len(b.Records))
	for _, r := range b.Records {
		h, err := checkRecord(r)
		if err != nil {
			return ImportResult{}, fmt.Errorf("%s %s %q: %w", b.Source, r.Kind, r.Key, err)
		}
		id := [2]string{r.Kind, r.Key}
		if seen[id] {
			return ImportResult{}, fmt.Errorf("%s %s %q: the batch has this record twice", b.Source, r.Kind, r.Key)
		}
		seen[id] = true
		recs = append(recs, prepared{r, h})
	}
	var icons []preparedIcon
	if iconSources[b.Source] {
		var err error
		if icons, err = prepareIcons(b); err != nil {
			return ImportResult{}, err
		}
	} else if len(b.Icons) > 0 {
		return ImportResult{}, fmt.Errorf("import %s: the source brings no icons", b.Source)
	}
	var sets []rangeSet
	if b.Source == source.Registry {
		var more []string
		var err error
		if sets, more, err = prepareRanges(b); err != nil {
			return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
		}
		warnings = append(slices.Clone(warnings), more...)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)
	if warnings == nil {
		warnings = []string{}
	}
	warningsJSON, err := json.Marshal(warnings)
	if err != nil {
		return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
	}
	var id int64
	if into != 0 {
		id, err = q.UseRunningImport(ctx, dbq.UseRunningImportParams{ID: into, Source: b.Source, Version: b.Version, ImportedBy: by, Warnings: warningsJSON})
		if errors.Is(err, sql.ErrNoRows) {
			return ImportResult{}, ErrNotRunning
		}
	} else {
		id, err = q.InsertImport(ctx, dbq.InsertImportParams{Source: b.Source, Version: b.Version, StartedAt: now, ImportedBy: by,
			Warnings: warningsJSON})
	}
	if err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	stored, err := q.SourceHashes(ctx, b.Source)
	if err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	old := make(map[[2]string]string, len(stored))
	for _, h := range stored {
		old[[2]string{h.Kind, h.Key}] = h.ContentHash
	}

	// The added and changed records are written in one statement, the removed ones deleted in
	// another (one JSON array each), not one round trip per record.
	type recordRow struct {
		Kind        string          `json:"kind"`
		Key         string          `json:"key"`
		Document    json.RawMessage `json:"document,omitempty"`
		ContentHash string          `json:"content_hash,omitempty"`
	}
	var writes, removes []recordRow
	res := ImportResult{ID: id}
	for _, p := range recs {
		prev, had := old[[2]string{p.rec.Kind, p.rec.Key}]
		switch {
		case had && prev == p.hash:
			res.Unchanged++
			continue
		case had:
			res.Changed++
		default:
			res.Added++
		}
		writes = append(writes, recordRow{Kind: p.rec.Kind, Key: p.rec.Key, Document: p.rec.Document, ContentHash: p.hash})
	}
	for k := range old {
		if !seen[k] {
			removes = append(removes, recordRow{Kind: k[0], Key: k[1]})
		}
	}
	res.Removed = len(removes)
	if len(writes) > 0 {
		rows, err := json.Marshal(writes)
		if err != nil {
			return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
		}
		if err := q.UpsertRecords(ctx, dbq.UpsertRecordsParams{Source: b.Source, ImportID: id, Rows: rows}); err != nil {
			return ImportResult{}, fmt.Errorf("import %s: writing the records: %w", b.Source, db.CleanError(err))
		}
	}
	if len(removes) > 0 {
		rows, err := json.Marshal(removes)
		if err != nil {
			return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
		}
		if err := q.DeleteRecords(ctx, dbq.DeleteRecordsParams{Source: b.Source, Rows: rows}); err != nil {
			return ImportResult{}, fmt.Errorf("import %s: deleting the removed records: %w", b.Source, db.CleanError(err))
		}
	}
	counts := map[string]int{"added": res.Added, "changed": res.Changed, "removed": res.Removed, "unchanged": res.Unchanged}
	if iconSources[b.Source] {
		if res.IconFilesNew, err = putIcons(ctx, tx, q, b.Source, icons); err != nil {
			return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
		}
		res.Icons = len(icons)
		counts["icons"], counts["icon_files_new"] = res.Icons, res.IconFilesNew
	}
	if b.Source == source.Registry {
		rr, err := writeRanges(ctx, q, sets)
		if err != nil {
			return ImportResult{}, fmt.Errorf("import %s: writing the address ranges: %w", b.Source, err)
		}
		res.RangeProviders, res.Ranges, res.RangesSkipped, res.DatesUnreadable, res.RangesMasked = rr.providers, rr.rows, rr.skipped, rr.dates, rr.masked
		counts["ranges_providers"], counts["ranges"], counts["ranges_skipped"] = rr.providers, rr.rows, rr.skipped
		counts["ranges_dates_unreadable"], counts["ranges_masked"] = rr.dates, rr.masked
	}
	countsJSON, err := json.Marshal(counts)
	if err != nil {
		return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: countsJSON}); err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	if err := q.AdvanceSourceInputHead(ctx, dbq.AdvanceSourceInputHeadParams{Source: b.Source, ImportID: id, Version: b.Version}); err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	if iconSources[b.Source] {
		s.prune(ctx) // a blob only the replaced refs named, and no version lists
	}
	return res, nil
}

// checkRecord says whether Postgres can store the record and returns the content hash: the
// hex SHA-256 of the document's bytes after compacting, so whitespace is no change.
func checkRecord(r source.Record) (string, error) {
	for _, v := range []string{r.Kind, r.Key} {
		if v == "" {
			return "", errors.New("kind and key must not be empty")
		}
		if err := checkText(v); err != nil {
			return "", err
		}
	}
	if !json.Valid(r.Document) {
		return "", errors.New("the document is not valid JSON")
	}
	if !utf8.Valid(r.Document) {
		return "", errors.New("the document is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(r.Document))
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", errors.New("the document is not valid JSON")
	}
	if err := checkValue(v); err != nil {
		return "", err
	}
	var c bytes.Buffer
	if err := json.Compact(&c, r.Document); err != nil {
		return "", errors.New("the document is not valid JSON")
	}
	sum := sha256.Sum256(c.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func checkText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("the text is not valid UTF-8")
	}
	if strings.ContainsRune(s, 0) {
		return errors.New(`the text has a \u0000 character, which Postgres cannot store`)
	}
	return nil
}

func checkValue(v any) error {
	switch x := v.(type) {
	case string:
		return checkText(x)
	case []any:
		for _, e := range x {
			if err := checkValue(e); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, e := range x {
			if err := checkText(k); err != nil {
				return err
			}
			if err := checkValue(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// Records returns every stored record by source, sorted by kind and key.
func (s *Store) Records(ctx context.Context) (map[string][]source.Record, error) {
	return records(ctx, s.q)
}

func records(ctx context.Context, q *dbq.Queries) (map[string][]source.Record, error) {
	rows, err := q.AllRecords(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := map[string][]source.Record{}
	for _, r := range rows {
		out[r.Source] = append(out[r.Source], source.Record{Kind: r.Kind, Key: r.Key, Document: r.Document})
	}
	return out, nil
}

// Imports lists one page of imports, newest first. The bool says whether more pages follow.
func (s *Store) Imports(ctx context.Context, page int64) ([]ImportRow, bool, error) {
	page = Page(page)
	rows, err := s.q.ListImports(ctx, dbq.ListImportsParams{Limit: PageSize + 1, Offset: int32((page - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]ImportRow, len(rows))
	for i, r := range rows {
		out[i] = importRow(r)
	}
	return out, more, nil
}

// ImportByID returns one import, or ErrNotFound.
func (s *Store) ImportByID(ctx context.Context, id int64) (ImportRow, error) {
	r, err := s.q.ImportByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ImportRow{}, ErrNotFound
	}
	if err != nil {
		return ImportRow{}, db.CleanError(err)
	}
	return importRow(r), nil
}

func importRow(r dbq.Import) ImportRow {
	warnings := []string{}
	if err := json.Unmarshal(r.Warnings, &warnings); err != nil || warnings == nil {
		warnings = []string{} // the column is an array of texts by its default and its only writer
	}
	return ImportRow{ID: r.ID, Source: r.Source, Version: r.Version, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt.Time,
		ImportedBy: r.ImportedBy, Status: r.Status, Counts: r.Counts, Report: r.Report, Error: r.Error, Warnings: warnings}
}

// StartImport inserts the 'running' row of an import that runs in the background (the
// Wappalyzer button) and returns its id. ErrImportRunning when the source has one already.
func (s *Store) StartImport(ctx context.Context, src, by string, now time.Time) (int64, error) {
	if !knownSources[src] {
		return 0, fmt.Errorf("import: unknown source %q", src)
	}
	id, err := s.q.InsertRunningImport(ctx, dbq.InsertRunningImportParams{Source: src, StartedAt: now.UTC().Truncate(time.Millisecond), ImportedBy: by})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == "imports_one_running" {
		return 0, ErrImportRunning
	}
	return id, db.CleanError(err)
}

// StartMerge inserts the 'running' row of a merge the Imports page starts ("Merge now") and
// returns its id; Merge with that id makes it merged (or merge_failed). ErrImportRunning when
// a merge of the page runs already.
func (s *Store) StartMerge(ctx context.Context, by string, now time.Time) (int64, error) {
	id, err := s.q.InsertRunningImport(ctx, dbq.InsertRunningImportParams{Source: "merge", StartedAt: now.UTC().Truncate(time.Millisecond), ImportedBy: by})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == "imports_one_running" {
		return 0, ErrImportRunning
	}
	return id, db.CleanError(err)
}

// FailImport makes a running import a failed one with the reason; a row that is not running
// is left alone. It is written even when ctx has ended.
func (s *Store) FailImport(ctx context.Context, id int64, reason string, now time.Time) error {
	return db.CleanError(s.q.FailRunningImport(context.WithoutCancel(ctx), dbq.FailRunningImportParams{ID: id, Error: reason,
		FinishedAt: sql.NullTime{Time: now.UTC().Truncate(time.Millisecond), Valid: true}}))
}

// FailRunningImports fails every running import: at start no import runs yet, so a row left
// running is one a stop or a crash cut off. It returns how many.
func (s *Store) FailRunningImports(ctx context.Context, reason string, now time.Time) (int64, error) {
	n, err := s.q.FailAllRunningImports(ctx, dbq.FailAllRunningImportsParams{Error: reason,
		FinishedAt: sql.NullTime{Time: now.UTC().Truncate(time.Millisecond), Valid: true}})
	return n, db.CleanError(err)
}

// LastImport is the newest import of a source that read its source.
type LastImport struct {
	ID      int64
	Version string
	Merged  bool // false: stored, and its merge not run yet or failed
}

// LastImport is the newest import of src that read its source (not a running or a failed
// one); ok is false when there is none. One whose merge failed is not merged: a schedule
// merges it again (it is read already) instead of taking its version as done.
func (s *Store) LastImport(ctx context.Context, src string) (last LastImport, ok bool, err error) {
	r, err := s.q.LastImport(ctx, src)
	if errors.Is(err, sql.ErrNoRows) {
		return LastImport{}, false, nil
	}
	if err != nil {
		return LastImport{}, false, db.CleanError(err)
	}
	return LastImport{ID: r.ID, Version: r.Version, Merged: r.Merged}, true, nil
}

// UnmergedImports returns the ids, oldest first, of the newest import of each source when it
// is not merged: stored and its merge not run (a stop came between), or its merge failed. An
// older import of a source is not returned: a newer one holds the source's records.
func (s *Store) UnmergedImports(ctx context.Context) ([]int64, error) {
	ids, err := s.q.UnmergedImports(ctx)
	return ids, db.CleanError(err)
}
