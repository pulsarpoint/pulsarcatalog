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

// SecFeed is the state of one security list: the version last imported, when, what the import
// counted (a JSON object), and when its import last ended well, changed or not (CheckedAt; zero:
// never recorded).
type SecFeed struct {
	Name       string
	Version    string
	ImportedAt time.Time
	Counts     json.RawMessage
	CheckedAt  time.Time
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
	f := SecFeed{Name: r.Name, Version: r.Version, ImportedAt: r.ImportedAt.UTC(), Counts: r.Counts}
	if r.CheckedAt.Valid {
		f.CheckedAt = r.CheckedAt.Time.UTC()
	}
	return f, true, nil
}

// SaveSecFeed writes a feed's state, replacing the row of the same name; CheckedAt is not
// written (MarkSecFeedChecked is), and a stored one stays.
func (s *Store) SaveSecFeed(ctx context.Context, f SecFeed) error {
	counts := f.Counts
	if len(counts) == 0 {
		counts = json.RawMessage(`{}`)
	}
	return db.CleanError(s.q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: f.Name, Version: f.Version,
		ImportedAt: f.ImportedAt.UTC().Truncate(time.Millisecond), Counts: counts}))
}

// SetSecFeedLongestWait writes a run's longest wait for data, in milliseconds, into the counts of
// the feed's last import as longest_wait_ms; a feed never imported is left as it is.
func (s *Store) SetSecFeedLongestWait(ctx context.Context, name string, ms int64) error {
	return db.CleanError(s.q.SetSecFeedLongestWait(ctx, dbq.SetSecFeedLongestWaitParams{Ms: ms, Name: name}))
}

// MarkSecFeedChecked records now as when the feed's import last ended well; a feed never
// imported has no row and is left as it is.
func (s *Store) MarkSecFeedChecked(ctx context.Context, name string, now time.Time) error {
	return db.CleanError(s.q.MarkSecFeedChecked(ctx, dbq.MarkSecFeedCheckedParams{
		CheckedAt: sql.NullTime{Time: now.UTC().Truncate(time.Millisecond), Valid: true}, Name: name}))
}

// ReplaceKEV replaces the whole KEV table, saves the feed's state and rebuilds the exploit
// levels (a CVE in KEV is at level 4) in one transaction; on an error the table, the state and
// the levels stay as they were. skipped is the count of entries the reader left out
// (items_skipped).
func (s *Store) ReplaceKEV(ctx context.Context, version string, entries []security.KEVEntry, skipped int, now time.Time) error {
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
	counts, err := json.Marshal(map[string]int{"entries": len(entries), "items_skipped": skipped})
	if err != nil {
		return err
	}
	if err := q.SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: string(security.KEV), Version: version,
		ImportedAt: now.UTC().Truncate(time.Millisecond), Counts: counts}); err != nil {
		return db.CleanError(err)
	}
	if err := rebuildExploitLevels(ctx, q); err != nil {
		return err
	}
	return db.CleanError(tx.Commit())
}

// batchRows is how many rows a replace statement carries. Measured on 2026-12-10 (the full
// import of Task 14, a laptop's Docker Postgres 18): KEV's replace of 1,825 entries took 0.3 s
// (the whole run), end of life's 490 products and 9,520 releases 0.6 s, EPSS's 424,895 scores
// 2.7 s into the empty table and 3.1 to 3.7 s replacing them. Each EPSS replace writes about
// 145 MB of WAL; sec_epss with its two indexes is 67 MB after the first insert and 128 MB after
// a replace (the deleted rows' space, which autovacuum frees and the next replace reuses: a third
// replace did not grow it). A daily cost of that size does not need staging into a TEMP TABLE
// to write only the changed rows.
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
// they were. refused is the count of CPE identifiers the reader could not use, skipped of the
// products it left out (items_skipped).
func (s *Store) ReplaceEOL(ctx context.Context, version string, products []security.EOLProduct, refused, skipped int, now time.Time) error {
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
		"cpes": len(crows), "cpes_refused": refused, "items_skipped": skipped})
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

// configurationRow is one row of sec_cpe_configurations as InsertConfigurations reads it.
type configurationRow struct {
	CVE       string              `json:"cve_id"`
	Source    string              `json:"source"`
	Ord       int                 `json:"configuration_ord"`
	Container string              `json:"container"`
	Expr      security.ConfigExpr `json:"configuration"`
}

// refusedRow is one row of sec_cpe_refused as InsertRefused reads it.
type refusedRow struct {
	CVE        string `json:"cve_id"`
	Source     string `json:"source"`
	Ord        int    `json:"ord"`
	Container  string `json:"container"`
	Vulnerable bool   `json:"vulnerable"`
	CfgOrd     *int   `json:"configuration_ord"` // null: NULL
	Entry      *int   `json:"affected_entry"`    // null: NULL
	Criteria   string `json:"criteria"`
}

// refusedRows are a CVE's refused CPE names as rows, numbered as the reader numbered them.
func refusedRows(cve string, names []security.RefusedName) []refusedRow {
	rows := make([]refusedRow, 0, len(names))
	for _, r := range names {
		rows = append(rows, refusedRow{cve, r.Source, r.Ord, r.Container, r.Vulnerable, r.ConfigurationOrd, r.AffectedEntry, r.Criteria})
	}
	return rows
}

// configurationRows are a CVE's stored configurations as rows.
func configurationRows(cve string, cfgs []security.Configuration) []configurationRow {
	rows := make([]configurationRow, 0, len(cfgs))
	for _, c := range cfgs {
		rows = append(rows, configurationRow{cve, c.Source, c.Ord, c.Container, c.Expr})
	}
	return rows
}

// WriteNVD writes the items whose Hash differs from the stored item_hash (or that are new): the
// sec_nvd row, and the item's rows of sec_cpe_matches, sec_cpe_configurations and
// sec_cpe_refused with source 'nvd' replaced (rows of other sources stay). Every such row it writes has
// source 'nvd', whatever Source the item's values carry. One transaction, in statements of
// batchRows rows. changed is how many it wrote. An id twice in one call is written once, as its
// last copy. An import must write through WriteNVDOfImport, which holds the import's mark; this
// one is for tests and for writers that are not an import.
func (s *Store) WriteNVD(ctx context.Context, items []security.NVDItem) (changed int, err error) {
	return s.writeNVD(ctx, items, "")
}

// WriteNVDOfImport is WriteNVD for a batch of the NVD's import: in the same transaction it first
// holds the list's mark (sec_imports_open) FOR KEY SHARE, so that a run recording the list's
// version waits until the batch is committed; with no mark it writes nothing and returns
// ErrImportNotOpen.
func (s *Store) WriteNVDOfImport(ctx context.Context, items []security.NVDItem) (changed int, err error) {
	return s.writeNVD(ctx, items, "nvd")
}

// writeNVD is WriteNVD, holding the mark of feed first when feed is not "".
func (s *Store) writeNVD(ctx context.Context, items []security.NVDItem, feed string) (changed int, err error) {
	type nvdRow struct {
		CVE      string  `json:"cve_id"`
		Status   string  `json:"status"`
		Modified string  `json:"modified_at"`
		Version  string  `json:"cvss_version"`
		Score    float64 `json:"cvss_score"`
		Severity string  `json:"cvss_severity"`
		Vector   string  `json:"cvss_vector"`
		Hash     string  `json:"item_hash"`
	}
	type matchRow struct {
		CVE     string `json:"cve_id"`
		Ord     int    `json:"ord"`
		Part    string `json:"part"`
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
		Version string `json:"version"`
		Update  string `json:"update"`
		StartIn string `json:"start_including"`
		StartEx string `json:"start_excluding"`
		EndIn   string `json:"end_including"`
		EndEx   string `json:"end_excluding"`
		Rest    string `json:"rest"`
		CfgOrd  *int   `json:"configuration_ord"` // null: NULL
		Entry   *int   `json:"affected_entry"`    // null: NULL
	}
	last := make(map[string]int, len(items))
	for i, it := range items {
		last[it.ID] = i
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if err := holdImport(ctx, q, feed); err != nil {
		return 0, err
	}
	for start := 0; start < len(items); start += batchRows {
		chunk := items[start:min(start+batchRows, len(items))]
		ids := make([]string, len(chunk))
		for i, it := range chunk {
			ids[i] = it.ID
		}
		idData, err := json.Marshal(ids)
		if err != nil {
			return 0, err
		}
		stored, err := q.NVDHashes(ctx, idData)
		if err != nil {
			return 0, db.CleanError(err)
		}
		hashes := make(map[string]string, len(stored))
		for _, r := range stored {
			hashes[r.CveID] = r.ItemHash
		}
		var nrows []nvdRow
		var mrows []matchRow
		var frows []configurationRow
		var rrows []refusedRow
		var changedIDs []string
		for i, it := range chunk {
			if last[it.ID] != start+i {
				continue // a later copy is written
			}
			if h, ok := hashes[it.ID]; ok && h == it.Hash {
				continue
			}
			modified := ""
			if !it.Modified.IsZero() {
				modified = it.Modified.UTC().Format(time.RFC3339Nano)
			}
			nrows = append(nrows, nvdRow{it.ID, it.Status, modified, it.CVSS.Version, it.CVSS.Score, it.CVSS.Severity, it.CVSS.Vector, it.Hash})
			changedIDs = append(changedIDs, it.ID)
			for i, m := range it.Matches {
				mrows = append(mrows, matchRow{it.ID, i, m.Part, m.Vendor, m.Product, m.Version, m.Update,
					m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding, m.Rest, m.ConfigurationOrd, m.AffectedEntry})
			}
			for _, r := range configurationRows(it.ID, it.Configurations) {
				r.Source = "nvd" // as InsertNVDMatches writes every match: the delete is for 'nvd' only
				frows = append(frows, r)
			}
			for _, r := range refusedRows(it.ID, it.Refused) {
				r.Source = "nvd" // the same: the delete is for 'nvd' only
				rrows = append(rrows, r)
			}
		}
		if len(nrows) == 0 {
			continue
		}
		changedData, err := json.Marshal(changedIDs)
		if err != nil {
			return 0, err
		}
		if err := q.DeleteNVDMatches(ctx, changedData); err != nil {
			return 0, db.CleanError(err)
		}
		if err := q.DeleteNVDConfigurations(ctx, changedData); err != nil {
			return 0, db.CleanError(err)
		}
		if err := q.DeleteNVDRefused(ctx, changedData); err != nil {
			return 0, db.CleanError(err)
		}
		if err := insertBatches(nrows, func(data []byte) error { return q.UpsertNVD(ctx, data) }); err != nil {
			return 0, err
		}
		if err := insertBatches(mrows, func(data []byte) error { return q.InsertNVDMatches(ctx, data) }); err != nil {
			return 0, err
		}
		if err := insertBatches(frows, func(data []byte) error { return q.InsertConfigurations(ctx, data) }); err != nil {
			return 0, err
		}
		if err := insertBatches(rrows, func(data []byte) error { return q.InsertRefused(ctx, data) }); err != nil {
			return 0, err
		}
		changed += len(nrows)
	}
	if err := tx.Commit(); err != nil {
		return 0, db.CleanError(err)
	}
	return changed, nil
}

// NVDFileHash is the sha256 saved for a yearly file; "" when the year was never imported.
func (s *Store) NVDFileHash(ctx context.Context, year int) (string, error) {
	h, err := s.q.NVDFileHash(ctx, int32(year))
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return h, db.CleanError(err)
}

// SaveNVDFile saves the sha256 of a yearly file that was imported, replacing an earlier one.
func (s *Store) SaveNVDFile(ctx context.Context, year int, sha256 string, now time.Time) error {
	return db.CleanError(s.q.SaveNVDFile(ctx, dbq.SaveNVDFileParams{Year: int32(year), Sha256: sha256,
		ImportedAt: now.UTC().Truncate(time.Millisecond)}))
}

// CountNVDCVEsWithCPE is how many CVEs have at least one CPE match row from the NVD.
func (s *Store) CountNVDCVEsWithCPE(ctx context.Context) (int64, error) {
	n, err := s.q.CountNVDCVEsWithCPE(ctx)
	return n, db.CleanError(err)
}

// CountPublishedCVEs is how many CVEs of the list are published (not rejected).
func (s *Store) CountPublishedCVEs(ctx context.Context) (int64, error) {
	n, err := s.q.CountPublishedCVEs(ctx)
	return n, db.CleanError(err)
}

// CVEHashes is every stored CVE id with the hash of the record it was read from.
func (s *Store) CVEHashes(ctx context.Context) (map[string]string, error) {
	rows, err := s.q.CVEHashes(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.ID] = r.RecordHash
	}
	return out, nil
}

// WriteCVEs upserts the records and replaces, for each, its sec_cna_affected rows and its
// sec_cpe_matches, sec_cpe_configurations and sec_cpe_refused rows with source 'cna' or 'adp'
// (rows of source 'nvd' stay). The rows written are the ones the record carries: the CVE list's
// reader gives a rejected record none, so it keeps its sec_cves row and has no rows in the four
// others. One
// transaction, in statements of batchRows rows. An id twice in one call is written once, the
// last record winning. An import must write through WriteCVEsOfImport, which holds the import's
// mark; this one is for tests and for writers that are not an import.
func (s *Store) WriteCVEs(ctx context.Context, recs []security.CVE) error {
	return s.writeCVEs(ctx, recs, "")
}

// WriteCVEsOfImport is WriteCVEs for a batch of the CVE list's import: in the same transaction it
// first holds the list's mark (sec_imports_open) FOR KEY SHARE, so that a run recording the
// list's version waits until the batch is committed; with no mark it writes nothing and returns
// ErrImportNotOpen.
func (s *Store) WriteCVEsOfImport(ctx context.Context, recs []security.CVE) error {
	return s.writeCVEs(ctx, recs, "cvelist")
}

// writeCVEs is WriteCVEs, holding the mark of feed first when feed is not "".
func (s *Store) writeCVEs(ctx context.Context, recs []security.CVE, feed string) error {
	type cveRow struct {
		ID        string   `json:"id"`
		State     string   `json:"state"`
		Published string   `json:"published_at"`
		Updated   string   `json:"updated_at"`
		Assigner  string   `json:"assigner"`
		Title     string   `json:"title"`
		Summary   string   `json:"summary"`
		CWEs      []string `json:"cwes"`
		Version   string   `json:"cvss_version"`
		Score     float64  `json:"cvss_score"`
		Severity  string   `json:"cvss_severity"`
		Vector    string   `json:"cvss_vector"`
		Source    string   `json:"cvss_source"`
		Hash      string   `json:"record_hash"`
		SSVCExpl  string   `json:"ssvc_exploitation"`
		SSVCAuto  string   `json:"ssvc_automatable"`
		SSVCImpct string   `json:"ssvc_technical_impact"`
		SSVCAt    string   `json:"ssvc_at"`
	}
	type affectedRow struct {
		CVE       string                  `json:"cve_id"`
		Source    string                  `json:"source"`
		Ord       int                     `json:"ord"`
		EntryOrd  int                     `json:"entry_ord"`
		Container string                  `json:"container"`
		Vendor    string                  `json:"vendor"`
		Product   string                  `json:"product"`
		Default   string                  `json:"default_status"`
		Version   string                  `json:"version"`
		Less      string                  `json:"less_than"`
		LessEq    string                  `json:"less_than_or_equal"`
		Type      string                  `json:"version_type"`
		Status    string                  `json:"status"`
		Platforms []string                `json:"platforms"` // never null: [] when none
		Changes   []security.StatusChange `json:"changes"`   // never null: [] when none
		Named     bool                    `json:"named"`
	}
	type matchRow struct {
		CVE     string `json:"cve_id"`
		Source  string `json:"source"`
		Ord     int    `json:"ord"`
		Part    string `json:"part"`
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
		Version string `json:"version"`
		Update  string `json:"update"`
		StartIn string `json:"start_including"`
		StartEx string `json:"start_excluding"`
		EndIn   string `json:"end_including"`
		EndEx   string `json:"end_excluding"`
		Rest    string `json:"rest"`
		CfgOrd  *int   `json:"configuration_ord"` // null: NULL
		Entry   *int   `json:"affected_entry"`    // null: NULL
	}
	last := make(map[string]int, len(recs))
	for i, r := range recs {
		last[r.ID] = i
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if err := holdImport(ctx, q, feed); err != nil {
		return err
	}
	for start := 0; start < len(recs); start += batchRows {
		var crows []cveRow
		var arows []affectedRow
		var mrows []matchRow
		var frows []configurationRow
		var rrows []refusedRow
		var ids []string
		for i := start; i < min(start+batchRows, len(recs)); i++ {
			r := recs[i]
			if last[r.ID] != i {
				continue
			}
			ids = append(ids, r.ID)
			row := cveRow{ID: r.ID, State: r.State, Assigner: r.Assigner, Title: r.Title, Summary: r.Summary,
				CWEs: r.CWEs, Version: r.CVSS.Version, Score: r.CVSS.Score, Severity: r.CVSS.Severity,
				Vector: r.CVSS.Vector, Source: r.CVSSSource, Hash: r.Hash, SSVCExpl: r.SSVC.Exploitation,
				SSVCAuto: r.SSVC.Automatable, SSVCImpct: r.SSVC.TechnicalImpact}
			if !r.SSVC.At.IsZero() {
				row.SSVCAt = r.SSVC.At.UTC().Format(time.RFC3339Nano)
			}
			if row.CWEs == nil {
				row.CWEs = []string{}
			}
			if !r.Published.IsZero() {
				row.Published = r.Published.UTC().Format(time.RFC3339Nano)
			}
			if !r.Updated.IsZero() {
				row.Updated = r.Updated.UTC().Format(time.RFC3339Nano)
			}
			crows = append(crows, row)
			// A row's ord is its position among the CVE's rows of the same source.
			aords := map[string]int{}
			for _, a := range r.Affected {
				source := a.Source
				if source == "" {
					source = "cna"
				}
				platforms, changes := a.Platforms, a.Changes
				if platforms == nil {
					platforms = []string{}
				}
				if changes == nil {
					changes = []security.StatusChange{}
				}
				arows = append(arows, affectedRow{r.ID, source, aords[source], a.EntryOrd, a.Container, a.Vendor, a.Product,
					a.DefaultStatus, a.Version, a.LessThan, a.LessThanOrEqual, a.VersionType, a.Status, platforms, changes,
					!a.ForMatchOnly})
				aords[source]++
			}
			ords := map[string]int{}
			for _, m := range r.CPEs {
				mrows = append(mrows, matchRow{r.ID, m.Source, ords[m.Source], m.Part, m.Vendor, m.Product, m.Version,
					m.Update, m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding, m.Rest,
					m.ConfigurationOrd, m.AffectedEntry})
				ords[m.Source]++
			}
			frows = append(frows, configurationRows(r.ID, r.Configurations)...)
			rrows = append(rrows, refusedRows(r.ID, r.Refused)...)
		}
		if len(ids) == 0 {
			continue
		}
		idData, err := json.Marshal(ids)
		if err != nil {
			return err
		}
		if err := q.DeleteCVEAffected(ctx, idData); err != nil {
			return db.CleanError(err)
		}
		if err := q.DeleteCVEMatches(ctx, idData); err != nil {
			return db.CleanError(err)
		}
		if err := q.DeleteCVEConfigurations(ctx, idData); err != nil {
			return db.CleanError(err)
		}
		if err := q.DeleteCVERefused(ctx, idData); err != nil {
			return db.CleanError(err)
		}
		if err := insertBatches(crows, func(data []byte) error { return q.UpsertCVEs(ctx, data) }); err != nil {
			return err
		}
		if err := insertBatches(arows, func(data []byte) error { return q.InsertCVEAffected(ctx, data) }); err != nil {
			return err
		}
		if err := insertBatches(mrows, func(data []byte) error { return q.InsertCVEMatches(ctx, data) }); err != nil {
			return err
		}
		if err := insertBatches(frows, func(data []byte) error { return q.InsertConfigurations(ctx, data) }); err != nil {
			return err
		}
		if err := insertBatches(rrows, func(data []byte) error { return q.InsertRefused(ctx, data) }); err != nil {
			return err
		}
	}
	return db.CleanError(tx.Commit())
}
