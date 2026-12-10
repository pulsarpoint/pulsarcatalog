package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// SecFeed is the state of one security list: the version last imported, when, and what the
// import counted (a JSON object).
type SecFeed struct {
	Name       string
	Version    string
	ImportedAt time.Time
	Counts     json.RawMessage
}

// SecFeed reads a feed's state; ok is false when the feed was never imported.
func (s *Store) SecFeed(ctx context.Context, name string) (SecFeed, bool, error) {
	r, err := s.q.SecFeed(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return SecFeed{}, false, nil
	}
	if err != nil {
		return SecFeed{}, false, db.CleanError(err)
	}
	return SecFeed{Name: r.Name, Version: r.Version, ImportedAt: r.ImportedAt.UTC(), Counts: r.Counts}, true, nil
}

// SaveSecFeed writes a feed's state, replacing the row of the same name.
func (s *Store) SaveSecFeed(ctx context.Context, f SecFeed) error {
	counts := f.Counts
	if len(counts) == 0 {
		counts = json.RawMessage(`{}`)
	}
	return db.CleanError(s.q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: f.Name, Version: f.Version,
		ImportedAt: f.ImportedAt.UTC().Truncate(time.Millisecond), Counts: counts}))
}

// ReplaceKEV replaces the whole KEV table and saves the feed's state in one transaction; on an
// error the table and the state stay as they were.
func (s *Store) ReplaceKEV(ctx context.Context, version string, entries []security.KEVEntry, now time.Time) error {
	type row struct {
		CVE           string `json:"cve_id"`
		VendorProject string `json:"vendor_project"`
		Product       string `json:"product"`
		Name          string `json:"name"`
		DateAdded     string `json:"date_added"`
		DueDate       string `json:"due_date"`
		Ransomware    bool   `json:"ransomware"`
		Short         string `json:"short_description"`
		Action        string `json:"required_action"`
		Notes         string `json:"notes"`
	}
	rows := make([]row, len(entries))
	for i, e := range entries {
		rows[i] = row{e.CVE, e.VendorProject, e.Product, e.Name, e.DateAdded, e.DueDate, e.Ransomware,
			e.ShortDescription, e.RequiredAction, e.Notes}
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if err := q.DeleteKEV(ctx); err != nil {
		return db.CleanError(err)
	}
	if err := q.InsertKEV(ctx, data); err != nil {
		return db.CleanError(err)
	}
	counts, err := json.Marshal(map[string]int{"entries": len(entries)})
	if err != nil {
		return err
	}
	if err := q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: string(security.KEV), Version: version,
		ImportedAt: now.UTC().Truncate(time.Millisecond), Counts: counts}); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(tx.Commit())
}

// batchRows is how many rows a replace statement carries; a starting value. Task 14 writes the
// measured time of a full replace here (and checks whether staging into a TEMP TABLE to apply
// only changed/deleted rows is needed to reduce daily WAL and index bloat).
var batchRows = 5000

// ReplaceEPSS replaces the whole EPSS table (in statements of batchRows rows) and saves the
// feed's state in one transaction; on an error the table and the state stay as they were.
func (s *Store) ReplaceEPSS(ctx context.Context, version string, scores []security.EPSSScore, now time.Time) error {
	type row struct {
		CVE        string `json:"cve_id"`
		Score      string `json:"score"`
		Percentile string `json:"percentile"`
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if err := q.DeleteEPSS(ctx); err != nil {
		return db.CleanError(err)
	}
	for start := 0; start < len(scores); start += batchRows {
		batch := scores[start:min(start+batchRows, len(scores))]
		rows := make([]row, len(batch))
		for i, e := range batch {
			rows[i] = row{e.CVE, e.Score, e.Percentile}
		}
		data, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		if err := q.InsertEPSS(ctx, data); err != nil {
			return db.CleanError(err)
		}
	}
	counts, err := json.Marshal(map[string]int{"scores": len(scores)})
	if err != nil {
		return err
	}
	if err := q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: string(security.EPSS), Version: version,
		ImportedAt: now.UTC().Truncate(time.Millisecond), Counts: counts}); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(tx.Commit())
}
