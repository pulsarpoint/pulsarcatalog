package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// LocalApply says what applying the definitions folder did.
type LocalApply struct {
	Applied   bool // false: this folder (its fingerprint) is the one applied last, nothing happened
	ImportID  int64
	Added     int
	Changed   int
	LeftAlone []string // product keys the folder names but whose edit here the folder has not pulled
}

// ApplyLocal applies the folder b (the source local) record by record, in one transaction
// under the catalogue lock, so two starts apply once; a folder is skipped only when its
// fingerprint is the one applied last (an earlier folder is applied again). It is not Import: a record the folder
// does not name stays, and a product or network service that was edited here (it has a local_marks row) whose
// mark is not in pulled is left as it is. The import row (source local, version =
// fingerprint) is its own, and the records it writes carry its id.
func (s *Store) ApplyLocal(ctx context.Context, b source.Batch, pulled local.Pulled, fingerprint string, now time.Time) (LocalApply, error) {
	if b.Source != source.Local {
		return LocalApply{}, fmt.Errorf("apply local: the batch is of source %q", b.Source)
	}
	if fingerprint == "" {
		return LocalApply{}, fmt.Errorf("apply local: no fingerprint")
	}
	type prep struct {
		rec  source.Record
		hash string
	}
	recs := make([]prep, 0, len(b.Records))
	seen := make(map[[2]string]bool, len(b.Records))
	for _, r := range b.Records {
		h, err := checkRecord(r)
		if err != nil {
			return LocalApply{}, fmt.Errorf("local %s %q: %w", r.Kind, r.Key, err)
		}
		id := [2]string{r.Kind, r.Key}
		if seen[id] {
			return LocalApply{}, fmt.Errorf("local %s %q: the batch has this record twice", r.Kind, r.Key)
		}
		seen[id] = true
		recs = append(recs, prep{r, h})
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)
	// Only the folder applied last is skipped: an earlier one comes back with a git revert or
	// a rollback deploy and is applied again. Its row's applied_at is moved past the last one,
	// so the newest row is the folder applied last even when the clock gives the same time or
	// goes back.
	appliedAt := now
	last, err := q.LastLocalApply(ctx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return LocalApply{}, db.CleanError(err)
	case last.Fingerprint == fingerprint:
		return LocalApply{}, nil
	case !appliedAt.After(last.AppliedAt):
		appliedAt = last.AppliedAt.UTC().Add(time.Millisecond)
	}
	marks, err := q.LocalMarks(ctx)
	if err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	markOf := make(map[[2]string]string, len(marks))
	for _, m := range marks {
		markOf[[2]string{m.Kind, m.Key}] = m.EditMark
	}
	stored, err := q.SourceHashes(ctx, source.Local)
	if err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	old := make(map[[2]string]string, len(stored))
	for _, h := range stored {
		old[[2]string{h.Kind, h.Key}] = h.ContentHash
	}
	id, err := q.InsertImport(ctx, dbq.InsertImportParams{Source: source.Local, Version: fingerprint, StartedAt: now,
		ImportedBy: "start", Warnings: []byte("[]")})
	if err != nil {
		return LocalApply{}, db.CleanError(err)
	}

	res := LocalApply{Applied: true, ImportID: id}
	var writes []localWriteRow
	unchanged := 0
	for _, p := range recs {
		switch p.rec.Kind {
		case local.KindProduct:
			if mark, ok := markOf[[2]string{local.KindProduct, p.rec.Key}]; ok && !pulled.Has(local.KindProduct, p.rec.Key, mark) {
				res.LeftAlone = append(res.LeftAlone, p.rec.Key)
				continue
			}
		case local.KindNetworkService:
			if mark, ok := markOf[[2]string{local.KindNetworkService, p.rec.Key}]; ok && !pulled.Has(local.KindNetworkService, p.rec.Key, mark) {
				res.LeftAlone = append(res.LeftAlone, local.KindNetworkService+":"+p.rec.Key)
				continue
			}
		case local.KindNmapIgnore:
			if mark, ok := markOf[[2]string{local.KindNmapIgnore, p.rec.Key}]; ok && !pulled.Has(local.KindNmapIgnore, p.rec.Key, mark) {
				res.LeftAlone = append(res.LeftAlone, local.KindNmapIgnore+":"+p.rec.Key)
				continue
			}
		}
		prev, had := old[[2]string{p.rec.Kind, p.rec.Key}]
		switch {
		case had && prev == p.hash:
			unchanged++
			continue
		case had:
			res.Changed++
		default:
			res.Added++
		}
		writes = append(writes, localWriteRow{p.rec.Kind, p.rec.Key, p.rec.Document, p.hash})
	}
	slices.Sort(res.LeftAlone)
	if err := checkEffectiveNetworkServiceAliases(ctx, q, writes); err != nil {
		return LocalApply{}, err
	}
	if len(writes) > 0 {
		rows, err := json.Marshal(writes)
		if err != nil {
			return LocalApply{}, fmt.Errorf("apply local: %w", err)
		}
		if err := q.UpsertRecords(ctx, dbq.UpsertRecordsParams{Source: source.Local, ImportID: id, Rows: rows}); err != nil {
			return LocalApply{}, fmt.Errorf("apply local: writing the records: %w", db.CleanError(err))
		}
	}
	counts, err := json.Marshal(map[string]int{"added": res.Added, "changed": res.Changed, "unchanged": unchanged,
		"left_alone": len(res.LeftAlone)})
	if err != nil {
		return LocalApply{}, fmt.Errorf("apply local: %w", err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: counts}); err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	if err := q.AdvanceSourceInputHead(ctx, dbq.AdvanceSourceInputHeadParams{Source: source.Local, ImportID: id, Version: fingerprint}); err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	if err := q.UpsertLocalApply(ctx, dbq.UpsertLocalApplyParams{Fingerprint: fingerprint, AppliedAt: appliedAt}); err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return LocalApply{}, db.CleanError(err)
	}
	return res, nil
}

// LocalExport is what ExportLocal returns (see local.LocalExport).
type LocalExport = local.LocalExport

type localWriteRow struct {
	Kind        string          `json:"kind"`
	Key         string          `json:"key"`
	Document    json.RawMessage `json:"document"`
	ContentHash string          `json:"content_hash"`
}

// checkEffectiveNetworkServiceAliases validates that applying writes on top of the
// database's retained local network_service records (both records omitted from the folder
// and records left alone due to unpulled edit marks) leaves every nmap_names alias unique
// across all effective definitions.
func checkEffectiveNetworkServiceAliases(ctx context.Context, q *dbq.Queries, writes []localWriteRow) error {
	hasNSWrite := false
	for _, w := range writes {
		if w.Kind == local.KindNetworkService {
			hasNSWrite = true
			break
		}
	}
	if !hasNSWrite {
		return nil
	}
	existing, err := q.LocalNetworkServiceRecords(ctx)
	if err != nil {
		return fmt.Errorf("apply local: reading existing network services: %w", db.CleanError(err))
	}
	effective := make(map[string]json.RawMessage, len(existing)+len(writes))
	for _, r := range existing {
		effective[r.Key] = r.Document
	}
	for _, w := range writes {
		if w.Kind == local.KindNetworkService {
			effective[w.Key] = w.Document
		}
	}
	keys := make([]string, 0, len(effective))
	for k := range effective {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	owner := make(map[string]string)
	for _, key := range keys {
		ns, err := local.DecodeNetworkService(effective[key])
		if err != nil {
			return fmt.Errorf("apply local: network service %q: %w", key, err)
		}
		ns = local.NormalizeNetworkService(ns)
		if err := local.CheckNetworkService(key, ns); err != nil {
			return fmt.Errorf("apply local: network service %q: %w", key, err)
		}
		for _, alias := range ns.NmapNames {
			if prev, ok := owner[alias]; ok {
				return fmt.Errorf("apply local: network service %q: nmap_names %q is already claimed by network service %q", key, alias, prev)
			}
			owner[alias] = key
		}
	}
	return nil
}

// WriteLocalDefinition stores doc as the `local` product record of key, inside the caller's
// transaction (q is bound to it). It inserts its own import row first (the record's
// import_id is not null), writes the record with the content hash Import and ApplyLocal
// give, and leaves a new edit mark for the key. The caller passes importID to Merge.
func (s *Store) WriteLocalDefinition(ctx context.Context, q *dbq.Queries, key string, doc json.RawMessage, by string, now time.Time) (string, int64, error) {
	p, err := local.DecodeProduct(doc)
	if err != nil {
		return "", 0, fmt.Errorf("write local definition %q: %w", key, err)
	}
	if p.Name == "" {
		return "", 0, fmt.Errorf("write local definition %q: the product has no name", key)
	}
	if err := local.CheckProduct(p); err != nil {
		return "", 0, fmt.Errorf("write local definition %q: %w", key, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, doc); err != nil {
		return "", 0, fmt.Errorf("write local definition %q: the document is not valid JSON", key)
	}
	r := source.Record{Kind: local.KindProduct, Key: key, Document: compact.Bytes()}
	hash, err := checkRecord(r)
	if err != nil {
		return "", 0, fmt.Errorf("write local definition %q: %w", key, err)
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("write local definition: %w", err)
	}
	mark := hex.EncodeToString(raw)
	now = now.UTC().Truncate(time.Millisecond)
	id, err := q.InsertImport(ctx, dbq.InsertImportParams{Source: source.Local, Version: "accept " + mark, StartedAt: now,
		ImportedBy: by, Warnings: []byte("[]")})
	if err != nil {
		return "", 0, db.CleanError(err)
	}
	rows, err := json.Marshal([]map[string]any{{"kind": r.Kind, "key": r.Key, "document": json.RawMessage(r.Document), "content_hash": hash}})
	if err != nil {
		return "", 0, fmt.Errorf("write local definition: %w", err)
	}
	if err := q.UpsertRecords(ctx, dbq.UpsertRecordsParams{Source: source.Local, ImportID: id, Rows: rows}); err != nil {
		return "", 0, fmt.Errorf("write local definition: writing the record: %w", db.CleanError(err))
	}
	if err := q.UpsertLocalMark(ctx, dbq.UpsertLocalMarkParams{Kind: local.KindProduct, Key: key, EditMark: mark, EditedBy: by, EditedAt: now}); err != nil {
		return "", 0, db.CleanError(err)
	}
	counts, err := json.Marshal(map[string]int{"added": 0, "changed": 1, "unchanged": 0})
	if err != nil {
		return "", 0, fmt.Errorf("write local definition: %w", err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: counts}); err != nil {
		return "", 0, db.CleanError(err)
	}
	if err := q.AdvanceSourceInputHead(ctx, dbq.AdvanceSourceInputHeadParams{Source: source.Local, ImportID: id, Version: "accept " + mark}); err != nil {
		return "", 0, db.CleanError(err)
	}
	return mark, id, nil
}

// WriteLocalNetworkService stores doc as the `local` network_service record of key, inside
// the caller's transaction (q is bound to it). It validates the service, inserts its own
// import row, upserts the source_record, and leaves a new (network_service, key) edit mark.
func (s *Store) WriteLocalNetworkService(ctx context.Context, q *dbq.Queries, key string, doc json.RawMessage, by string, now time.Time) (string, int64, error) {
	ns, err := local.DecodeNetworkService(doc)
	if err != nil {
		return "", 0, fmt.Errorf("write local network service %q: %w", key, err)
	}
	if err := local.CheckNetworkService(key, ns); err != nil {
		return "", 0, fmt.Errorf("write local network service %q: %w", key, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, doc); err != nil {
		return "", 0, fmt.Errorf("write local network service %q: the document is not valid JSON", key)
	}
	r := source.Record{Kind: local.KindNetworkService, Key: key, Document: compact.Bytes()}
	hash, err := checkRecord(r)
	if err != nil {
		return "", 0, fmt.Errorf("write local network service %q: %w", key, err)
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("write local network service: %w", err)
	}
	mark := hex.EncodeToString(raw)
	now = now.UTC().Truncate(time.Millisecond)
	id, err := q.InsertImport(ctx, dbq.InsertImportParams{Source: source.Local, Version: "network_service " + mark, StartedAt: now,
		ImportedBy: by, Warnings: []byte("[]")})
	if err != nil {
		return "", 0, db.CleanError(err)
	}
	rows, err := json.Marshal([]map[string]any{{"kind": r.Kind, "key": r.Key, "document": json.RawMessage(r.Document), "content_hash": hash}})
	if err != nil {
		return "", 0, fmt.Errorf("write local network service: %w", err)
	}
	if err := q.UpsertRecords(ctx, dbq.UpsertRecordsParams{Source: source.Local, ImportID: id, Rows: rows}); err != nil {
		return "", 0, fmt.Errorf("write local network service: writing the record: %w", db.CleanError(err))
	}
	if err := q.UpsertLocalMark(ctx, dbq.UpsertLocalMarkParams{Kind: local.KindNetworkService, Key: key, EditMark: mark, EditedBy: by, EditedAt: now}); err != nil {
		return "", 0, db.CleanError(err)
	}
	counts, err := json.Marshal(map[string]int{"added": 0, "changed": 1, "unchanged": 0})
	if err != nil {
		return "", 0, fmt.Errorf("write local network service: %w", err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: counts}); err != nil {
		return "", 0, db.CleanError(err)
	}
	if err := q.AdvanceSourceInputHead(ctx, dbq.AdvanceSourceInputHeadParams{Source: source.Local, ImportID: id, Version: "network_service " + mark}); err != nil {
		return "", 0, db.CleanError(err)
	}
	return mark, id, nil
}

// WriteLocalNmapIgnores stores the canonical sorted ignore list (including explicit "[]"
// when empty) as the single aggregate `local` nmap_ignore record inside the caller's
// transaction, stamping a fresh edit mark on (nmap_ignore, nmap_ignores) so live unignores
// are protected against older Git checkouts.
func (s *Store) WriteLocalNmapIgnores(ctx context.Context, q *dbq.Queries, items []local.NmapIgnore, by string, now time.Time) (string, int64, error) {
	norm, err := local.NormalizeNmapIgnores(items)
	if err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	doc, err := json.Marshal(norm)
	if err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	r := source.Record{Kind: local.KindNmapIgnore, Key: local.NmapIgnoresKey, Document: doc}
	hash, err := checkRecord(r)
	if err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	mark := hex.EncodeToString(raw)
	now = now.UTC().Truncate(time.Millisecond)
	id, err := q.InsertImport(ctx, dbq.InsertImportParams{Source: source.Local, Version: "nmap_ignores " + mark, StartedAt: now,
		ImportedBy: by, Warnings: []byte("[]")})
	if err != nil {
		return "", 0, db.CleanError(err)
	}
	rows, err := json.Marshal([]map[string]any{{"kind": r.Kind, "key": r.Key, "document": json.RawMessage(r.Document), "content_hash": hash}})
	if err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	if err := q.UpsertRecords(ctx, dbq.UpsertRecordsParams{Source: source.Local, ImportID: id, Rows: rows}); err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: writing the record: %w", db.CleanError(err))
	}
	if err := q.UpsertLocalMark(ctx, dbq.UpsertLocalMarkParams{Kind: local.KindNmapIgnore, Key: local.NmapIgnoresKey, EditMark: mark, EditedBy: by, EditedAt: now}); err != nil {
		return "", 0, db.CleanError(err)
	}
	counts, err := json.Marshal(map[string]int{"added": 0, "changed": 1, "unchanged": 0})
	if err != nil {
		return "", 0, fmt.Errorf("write local nmap ignores: %w", err)
	}
	if err := q.FinishImport(ctx, dbq.FinishImportParams{ID: id, FinishedAt: sql.NullTime{Time: now, Valid: true}, Counts: counts}); err != nil {
		return "", 0, db.CleanError(err)
	}
	if err := q.AdvanceSourceInputHead(ctx, dbq.AdvanceSourceInputHeadParams{Source: source.Local, ImportID: id, Version: "nmap_ignores " + mark}); err != nil {
		return "", 0, db.CleanError(err)
	}
	return mark, id, nil
}

// ExportLocal returns the `local` product and network service records, the protocol marks,
// and the edit marks scoped by definition kind, read together from one REPEATABLE READ
// snapshot so an export never pairs an older definition with a newer edit mark.
func (s *Store) ExportLocal(ctx context.Context) (LocalExport, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return LocalExport{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)

	all, err := records(ctx, q)
	if err != nil {
		return LocalExport{}, err
	}
	if s.beforeExportMarks != nil {
		s.beforeExportMarks()
	}
	marks, err := q.LocalMarkList(ctx)
	if err != nil {
		return LocalExport{}, db.CleanError(err)
	}

	out := LocalExport{
		Definitions:         map[string]json.RawMessage{},
		NetworkServices:     map[string]json.RawMessage{},
		Protocols:           []string{},
		Marks:               map[string]string{},
		NetworkServiceMarks: map[string]string{},
		NmapIgnoreMarks:     map[string]string{},
	}
	for _, r := range all[source.Local] {
		switch r.Kind {
		case local.KindProduct:
			out.Definitions[r.Key] = r.Document
		case local.KindNetworkService:
			out.NetworkServices[r.Key] = r.Document
		case local.KindProtocolMark:
			out.Protocols = append(out.Protocols, r.Key)
		case local.KindNmapIgnore:
			if r.Key == local.NmapIgnoresKey {
				out.NmapIgnores = r.Document
			}
		}
	}
	slices.Sort(out.Protocols)
	for _, m := range marks {
		switch m.Kind {
		case local.KindProduct:
			out.Marks[m.Key] = m.EditMark
		case local.KindNetworkService:
			out.NetworkServiceMarks[m.Key] = m.EditMark
		case local.KindNmapIgnore:
			out.NmapIgnoreMarks[m.Key] = m.EditMark
		}
	}
	if len(out.NmapIgnoreMarks) > 0 && len(out.NmapIgnores) == 0 {
		out.NmapIgnores = json.RawMessage("[]")
	}
	return out, nil
}
