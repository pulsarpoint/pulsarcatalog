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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// ImportResult says what one import did to its source's records.
type ImportResult struct {
	ID                                 int64
	Added, Changed, Removed, Unchanged int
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

var knownSources = map[string]bool{
	source.Wappalyzer: true, source.Registry: true, source.CompanyCollect: true, source.PulsarProtect: true,
}

type prepared struct {
	rec  source.Record
	hash string
}

// Import replaces the records of b.Source with b.Records in one transaction, and keeps the
// warnings the source's reader gave on the import's row.
func (s *Store) Import(ctx context.Context, b source.Batch, warnings []string, by string, now time.Time) (ImportResult, error) {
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
	id, err := q.InsertImport(ctx, dbq.InsertImportParams{Source: b.Source, Version: b.Version, StartedAt: now, ImportedBy: by,
		Warnings: warningsJSON})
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
	counts, err := json.Marshal(map[string]int{"added": res.Added, "changed": res.Changed, "removed": res.Removed, "unchanged": res.Unchanged})
	if err != nil {
		return ImportResult{}, fmt.Errorf("import %s: %w", b.Source, err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: counts}); err != nil {
		return ImportResult{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return ImportResult{}, db.CleanError(err)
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
