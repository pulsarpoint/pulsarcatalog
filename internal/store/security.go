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

// ReplaceEOL replaces the three end-of-life tables (releases in statements of batchRows rows)
// and saves the feed's state in one transaction; on an error the tables and the state stay as
// they were. refused is the count of CPE identifiers the reader could not use.
func (s *Store) ReplaceEOL(ctx context.Context, version string, products []security.EOLProduct, refused int, now time.Time) error {
	type productRow struct {
		Name     string `json:"name"`
		Label    string `json:"label"`
		Category string `json:"category"`
		Link     string `json:"link"`
	}
	type cpeRow struct {
		Name    string `json:"name"`
		Part    string `json:"part"`
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
	}
	type releaseRow struct {
		Name        string `json:"name"`
		Ord         int    `json:"ord"`
		Cycle       string `json:"cycle"`
		Label       string `json:"label"`
		ReleaseDate string `json:"release_date"`
		EOLFrom     string `json:"eol_from"`
		EOASFrom    string `json:"eoas_from"`
		IsEOL       bool   `json:"is_eol"`
		IsMaintain  bool   `json:"is_maintained"`
		IsLTS       bool   `json:"is_lts"`
		Latest      string `json:"latest"`
		LatestDate  string `json:"latest_date"`
	}
	var prows []productRow
	var crows []cpeRow
	var rrows []releaseRow
	for _, p := range products {
		prows = append(prows, productRow{p.Name, p.Label, p.Category, p.Link})
		for _, c := range p.CPEs {
			crows = append(crows, cpeRow{p.Name, c.Part, c.Vendor, c.Product})
		}
		for i, r := range p.Releases {
			rrows = append(rrows, releaseRow{p.Name, i, r.Cycle, r.Label, r.ReleaseDate, r.EOLFrom, r.EOASFrom,
				r.IsEOL, r.IsMaintained, r.IsLTS, r.Latest, r.LatestDate})
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if err := q.DeleteEOL(ctx); err != nil {
		return db.CleanError(err)
	}
	if err := insertBatches(prows, func(data []byte) error { return q.InsertEOLProducts(ctx, data) }); err != nil {
		return err
	}
	if err := insertBatches(crows, func(data []byte) error { return q.InsertEOLCPEs(ctx, data) }); err != nil {
		return err
	}
	if err := insertBatches(rrows, func(data []byte) error { return q.InsertEOLReleases(ctx, data) }); err != nil {
		return err
	}
	counts, err := json.Marshal(map[string]int{"products": len(prows), "releases": len(rrows),
		"cpes": len(crows), "cpes_refused": refused})
	if err != nil {
		return err
	}
	if err := q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: string(security.EOL), Version: version,
		ImportedAt: now.UTC().Truncate(time.Millisecond), Counts: counts}); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(tx.Commit())
}

// insertBatches marshals rows in slices of batchRows and hands each to insert.
func insertBatches[T any](rows []T, insert func(data []byte) error) error {
	for start := 0; start < len(rows); start += batchRows {
		data, err := json.Marshal(rows[start:min(start+batchRows, len(rows))])
		if err != nil {
			return err
		}
		if err := insert(data); err != nil {
			return db.CleanError(err)
		}
	}
	return nil
}
