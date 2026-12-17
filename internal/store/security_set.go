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
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// lockSecurityMake is the session lock of making the security set.
const lockSecurityMake = 7050246

// readSetBegun is a test seam, nil in production: called with ReadSecuritySet's transaction as
// soon as it has begun.
var readSetBegun func(tx *sql.Tx)

// ErrImportNotOpen refuses a batch of an import whose list's mark is gone.
var ErrImportNotOpen = errors.New("the import of the list is not open: another run ended it")

// holdImport holds feed's mark FOR KEY SHARE in the transaction of q until it ends: a
// SaveSecFeed of the list (which deletes the mark) waits for it. "" holds nothing. With no mark:
// ErrImportNotOpen.
func holdImport(ctx context.Context, q *dbq.Queries, feed string) error {
	if feed == "" {
		return nil
	}
	if _, err := q.HoldSecImportOpen(ctx, feed); errors.Is(err, sql.ErrNoRows) {
		return ErrImportNotOpen
	} else if err != nil {
		return db.CleanError(err)
	}
	return nil
}

// SecSetInputs is what a set is made from, read in the same view as its rows. NotReady, when not
// empty, says in plain English what is waited for; nothing else is then meaningful.
type SecSetInputs struct {
	Feeds          secset.Feeds
	NamesBuiltAt   string   // secset.TimeFormat
	NotReady       string   // "" when a set can be made
	Open           []string // the lists with a sec_imports_open row, in the order cvelist, nvd
	LeftOutRecords int64    // sec_cves rows with an empty record_hash
	LeftOutNVD     int64    // sec_nvd rows with an empty item_hash
}

// SecSet is the stored set, without its parts' bytes. Raw is latest.json exactly as stored.
type SecSet struct {
	Pointer                    secset.Pointer
	Raw                        string
	MadeAt                     time.Time
	Maker                      int
	LeftOutRecords, LeftOutNVD int64
}

// setTime is a time of the set: RFC 3339 in UTC with milliseconds.
func setTime(t time.Time) string { return t.UTC().Format(secset.TimeFormat) }

// setNullTime is a NULL time as "" (left out), else setTime.
func setNullTime(t sql.NullTime) string {
	if !t.Valid {
		return ""
	}
	return setTime(t.Time)
}

// setDate is a DATE as YYYY-MM-DD, "" for NULL.
func setDate(t sql.NullTime) string {
	if !t.Valid {
		return ""
	}
	return t.Time.Format(time.DateOnly)
}

// SecuritySetInputs reads what a set would be made from, in one read-only transaction, without
// reading a row of the parts. rule is namekey.Version (the store does not import namekey).
func (s *Store) SecuritySetInputs(ctx context.Context, rule int) (SecSetInputs, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return SecSetInputs{}, db.CleanError(err)
	}
	defer tx.Rollback()
	in, err := secSetInputs(ctx, s.q.WithTx(tx), rule)
	if err != nil {
		return SecSetInputs{}, err
	}
	return in, db.CleanError(tx.Commit())
}

// secSetInputs reads the inputs with q, in the caller's transaction. NotReady is the first of
// these that holds: a list never imported, a list with an empty version (the first in the
// order of Feeds), an import not whole (cvelist before nvd), no names build, names older than
// the lists, names of another rule.
func secSetInputs(ctx context.Context, q *dbq.Queries, rule int) (SecSetInputs, error) {
	var in SecSetInputs
	feeds, err := q.SecSetFeeds(ctx)
	if err != nil {
		return in, db.CleanError(err)
	}
	stored := make(map[string]secset.Feed, len(feeds))
	for _, f := range feeds {
		stored[f.Name] = secset.Feed{Version: f.Version, ImportedAt: setTime(f.ImportedAt)}
	}
	order := []struct {
		name string
		to   *secset.Feed
	}{{"cvelist", &in.Feeds.CVEList}, {"nvd", &in.Feeds.NVD}, {"kev", &in.Feeds.KEV}, {"epss", &in.Feeds.EPSS},
		{"exploitdb", &in.Feeds.ExploitDB}, {"metasploit", &in.Feeds.Metasploit}, {"pocgithub", &in.Feeds.PoCGitHub}, {"eol", &in.Feeds.EOL}}
	for _, f := range order {
		*f.to = stored[f.name]
	}
	if in.Open, err = q.SecImportsOpen(ctx); err != nil {
		return in, db.CleanError(err)
	}
	left, err := q.SecSetLeftOut(ctx)
	if err != nil {
		return in, db.CleanError(err)
	}
	in.LeftOutRecords, in.LeftOutNVD = left.LeftOutRecords, left.LeftOutNvd
	built, err := q.SecNamesBuild(ctx)
	builtOK := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return in, db.CleanError(err)
	}
	if builtOK {
		in.NamesBuiltAt = setTime(built.BuiltAt)
	}

	for _, f := range order {
		if _, ok := stored[f.name]; !ok {
			in.NotReady = "the list " + f.name + " was never imported"
			return in, nil
		}
	}
	for _, f := range order {
		if f.to.Version == "" {
			in.NotReady = "the list " + f.name + " has had no complete import since the last upgrade"
			return in, nil
		}
	}
	if len(in.Open) > 0 {
		in.NotReady = "an import of the list " + in.Open[0] + " is running or did not finish"
		return in, nil
	}
	switch {
	case !builtOK:
		in.NotReady = "the names for search were never built"
	case built.CvelistVersion != in.Feeds.CVEList.Version || built.NvdVersion != in.Feeds.NVD.Version:
		in.NotReady = "the names for search are older than the lists"
	case int(built.Rule) != rule:
		in.NotReady = "the names for search were built by an older rule"
	}
	return in, nil
}

// ReadSecuritySet reads the inputs and, when a set can be made, hands every row of it to each,
// all in one REPEATABLE READ, READ ONLY transaction: a write that commits meanwhile is wholly out.
// The parts come in the order cves, matches, configurations, affected, cve-names (each year by
// year), kev, epss, exploits, exploit-levels, names, refused, vendors, eol-products, eol-cpes,
// eol-releases; the rows of one part
// together, in the part's key order, byte by byte (COLLATE "C"; numbers as numbers). Every row
// but those of names, vendors and the three end-of-life kinds names a CVE of sec_cves (amendment 4); the match,
// configuration, affected and refused rows of a record or NVD item not read since the last
// upgrade are left out (amendment 3). The rows are streamed: one statement per kind, read row by
// row, never a whole table in memory. An error of each ends the read and is returned as it is.
// rule is namekey.Version.
func (s *Store) ReadSecuritySet(ctx context.Context, rule int, each func(secset.Row) error) (SecSetInputs, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return SecSetInputs{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if readSetBegun != nil {
		readSetBegun(tx)
	}
	in, err := secSetInputs(ctx, s.q.WithTx(tx), rule)
	if err != nil || in.NotReady != "" {
		return in, err
	}
	for _, k := range setKindReads {
		if err := streamKind(ctx, tx, k, each); err != nil {
			return in, err
		}
	}
	return in, db.CleanError(tx.Commit())
}

// streamKind runs one kind's statement and hands each row on as it is read.
func streamKind(ctx context.Context, tx *sql.Tx, k setKindRead, each func(secset.Row) error) error {
	rows, err := tx.QueryContext(ctx, k.query)
	if err != nil {
		return fmt.Errorf("security set, %s: %w", k.kind, db.CleanError(err))
	}
	defer rows.Close()
	for rows.Next() {
		r, err := k.scan(rows)
		if err != nil {
			return fmt.Errorf("security set, %s: %w", k.kind, db.CleanError(err))
		}
		if err := each(r); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("security set, %s: %w", k.kind, db.CleanError(err))
	}
	return nil
}

// setKindRead is the statement of one kind of part and how a row of it is read.
type setKindRead struct {
	kind  string
	query string
	scan  func(*sql.Rows) (secset.Row, error)
}

// A row of the CVE list ('cna', 'adp') is in the set when its record was read since the last
// upgrade (record_hash not empty); a row of the NVD when its item was (item_hash not empty; no
// item at all is not read). m is the row's alias, c the joined sec_cves, n the joined sec_nvd.
const setRowRead = `CASE WHEN %[1]s.source = 'nvd' THEN COALESCE(n.item_hash, '') <> '' ELSE c.record_hash <> '' END`

// setKindReads are the kinds in the order the parts are handed on. The statements are the
// store's, not sqlc's: sqlc's database/sql code reads a whole result into a slice, and a kind
// is a whole table. Each sorts by its key with COLLATE "C" (amendment 7).
var setKindReads = []setKindRead{
	{"cves", `SELECT c.id, c.state, c.published_at, c.updated_at, c.assigner, c.title, c.summary, to_jsonb(c.cwes)::text,
    c.cvss_version, c.cvss_score::text, c.cvss_severity, c.cvss_vector, c.cvss_source,
    c.ssvc_exploitation, c.ssvc_automatable, c.ssvc_technical_impact, c.ssvc_at,
    COALESCE(n.status, ''), n.modified_at, COALESCE(n.cvss_version, ''), n.cvss_score::text,
    COALESCE(n.cvss_severity, ''), COALESCE(n.cvss_vector, ''),
    c.record_hash = '', COALESCE(n.item_hash = '', false)
FROM sec_cves c LEFT JOIN sec_nvd n ON n.cve_id = c.id
ORDER BY c.id COLLATE "C"`, scanSetCVE},
	{"matches", fmt.Sprintf(`SELECT m.cve_id, m.source, m.ord, m.configuration_ord, m.affected_entry, m.part, m.vendor, m.product,
    m.version, m."update", m.start_including, m.start_excluding, m.end_including, m.end_excluding, m.rest
FROM sec_cpe_matches m
JOIN sec_cves c ON c.id = m.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = m.cve_id
WHERE %s
ORDER BY m.cve_id COLLATE "C", m.source COLLATE "C", m.ord`, fmt.Sprintf(setRowRead, "m")), scanSetMatch},
	{"configurations", fmt.Sprintf(`SELECT f.cve_id, f.source, f.configuration_ord, f.container, f.configuration::text
FROM sec_cpe_configurations f
JOIN sec_cves c ON c.id = f.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = f.cve_id
WHERE %s
ORDER BY f.cve_id COLLATE "C", f.source COLLATE "C", f.configuration_ord`, fmt.Sprintf(setRowRead, "f")), scanSetConfiguration},
	{"affected", `SELECT a.cve_id, a.source, a.ord, a.entry_ord, a.container, a.named, a.vendor, a.product, a.platforms::text,
    a.default_status, a.version, a.less_than, a.less_than_or_equal, a.version_type, a.status, a.changes::text
FROM sec_cna_affected a
JOIN sec_cves c ON c.id = a.cve_id
WHERE c.record_hash <> ''
ORDER BY a.cve_id COLLATE "C", a.source COLLATE "C", a.ord`, scanSetAffected},
	{"cve-names", `SELECT p.cve_id, p.vendor_key, p.product_key
FROM sec_cve_names p
JOIN sec_cves c ON c.id = p.cve_id
ORDER BY p.cve_id COLLATE "C", p.vendor_key COLLATE "C", p.product_key COLLATE "C"`, scanSetCVEName},
	{"kev", `SELECT k.cve_id, k.vendor_project, k.product, k.name, k.date_added, k.due_date, k.ransomware,
    k.short_description, k.required_action, k.notes
FROM sec_kev k
JOIN sec_cves c ON c.id = k.cve_id
ORDER BY k.cve_id COLLATE "C"`, scanSetKEV},
	{"epss", `SELECT e.cve_id, e.score::text, e.percentile::text
FROM sec_epss e
JOIN sec_cves c ON c.id = e.cve_id
ORDER BY e.cve_id COLLATE "C"`, scanSetEPSS},
	{"exploits", `SELECT x.cve_id, x.source, x.source_id, x.level, x.title, x.url, x.published, x.details::text
FROM sec_exploits x
JOIN sec_cves c ON c.id = x.cve_id
ORDER BY x.cve_id COLLATE "C", x.source COLLATE "C", x.source_id COLLATE "C"`, scanSetExploit},
	{"exploit-levels", `SELECT l.cve_id, l.level, to_jsonb(l.sources)::text, l.entries
FROM sec_exploit_levels l
JOIN sec_cves c ON c.id = l.cve_id
ORDER BY l.cve_id COLLATE "C"`, scanSetExploitLevel},
	{"names", `SELECT vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher
FROM sec_names
ORDER BY vendor_key COLLATE "C", product_key COLLATE "C"`, scanSetName},
	{"refused", fmt.Sprintf(`SELECT r.cve_id, r.source, r.ord, r.container, r.vulnerable, r.configuration_ord, r.affected_entry, r.criteria
FROM sec_cpe_refused r
JOIN sec_cves c ON c.id = r.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = r.cve_id
WHERE %s
ORDER BY r.cve_id COLLATE "C", r.source COLLATE "C", r.ord`, fmt.Sprintf(setRowRead, "r")), scanSetRefused},
	{"vendors", `SELECT vendor_key, vendor, cves FROM sec_vendors ORDER BY vendor_key COLLATE "C"`, scanSetVendor},
	{"eol-products", `SELECT name, label, category, link FROM sec_eol_products ORDER BY name COLLATE "C"`, scanSetEOLProduct},
	{"eol-cpes", `SELECT name, part, vendor, product FROM sec_eol_cpes
ORDER BY name COLLATE "C", part COLLATE "C", vendor COLLATE "C", product COLLATE "C"`, scanSetEOLCPE},
	{"eol-releases", `SELECT name, ord, cycle, label, release_date, eol_from, eoas_from, is_eol, is_maintained, is_lts, latest, latest_date
FROM sec_eol_releases ORDER BY name COLLATE "C", ord`, scanSetEOLRelease},
}

func scanSetCVE(rows *sql.Rows) (secset.Row, error) {
	var r secset.CVE
	var published, updated, ssvcAt, nvdModified sql.NullTime
	var cwes string
	var score, nvdScore sql.NullString
	if err := rows.Scan(&r.ID, &r.State, &published, &updated, &r.Assigner, &r.Title, &r.Summary, &cwes,
		&r.CVSSVersion, &score, &r.CVSSSeverity, &r.CVSSVector, &r.CVSSSource,
		&r.SSVCExploitation, &r.SSVCAutomatable, &r.SSVCTechnicalImpact, &ssvcAt,
		&r.NVDStatus, &nvdModified, &r.NVDCVSSVersion, &nvdScore, &r.NVDCVSSSeverity, &r.NVDCVSSVector,
		&r.RecordPending, &r.NVDPending); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(cwes), &r.CWEs); err != nil {
		return nil, fmt.Errorf("%s: cwes: %w", r.ID, err)
	}
	r.PublishedAt, r.UpdatedAt, r.SSVCAt, r.NVDModifiedAt = setNullTime(published), setNullTime(updated), setNullTime(ssvcAt), setNullTime(nvdModified)
	r.CVSSScore, r.NVDCVSSScore = secset.Decimal(score.String), secset.Decimal(nvdScore.String)
	return r, nil
}

// nullInt is a NULL INT as nil.
func nullInt(v sql.NullInt32) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int32)
	return &n
}

func scanSetMatch(rows *sql.Rows) (secset.Row, error) {
	var r secset.Match
	var cfg, entry sql.NullInt32
	var version string
	if err := rows.Scan(&r.CVEID, &r.Source, &r.Ord, &cfg, &entry, &r.Part, &r.Vendor, &r.Product, &version, &r.Update,
		&r.StartIncluding, &r.StartExcluding, &r.EndIncluding, &r.EndExcluding, &r.Rest); err != nil {
		return nil, err
	}
	r.ConfigurationOrd, r.AffectedEntry = nullInt(cfg), nullInt(entry)
	r.VersionForm, r.Version = secset.VersionForm(version)
	return r, nil
}

// unreadableAsStored is the expression published for a stored configuration that does not
// decode: never an error of the whole set.
const unreadableAsStored = "not readable as stored"

func scanSetConfiguration(rows *sql.Rows) (secset.Row, error) {
	var r secset.Configuration
	var raw string
	if err := rows.Scan(&r.CVEID, &r.Source, &r.ConfigurationOrd, &r.Container, &raw); err != nil {
		return nil, err
	}
	var e security.ConfigExpr
	if t := bytes.TrimSpace([]byte(raw)); len(t) == 0 || t[0] != '{' || json.Unmarshal(t, &e) != nil {
		r.Configuration = secset.Expr{Unreadable: unreadableAsStored}
	} else {
		r.Configuration = secset.PublishExpr(e)
	}
	return r, nil
}

func scanSetAffected(rows *sql.Rows) (secset.Row, error) {
	var r secset.Affected
	var platforms, changes string
	if err := rows.Scan(&r.CVEID, &r.Source, &r.Ord, &r.EntryOrd, &r.Container, &r.Named, &r.Vendor, &r.Product, &platforms,
		&r.DefaultStatus, &r.Version, &r.LessThan, &r.LessThanOrEqual, &r.VersionType, &r.Status, &changes); err != nil {
		return nil, err
	}
	// as the CVE page reads them (CVEAffected): platforms that do not decode are none; changes
	// that do not decode are the one unknown change, never "none", which would read as settled
	if err := json.Unmarshal([]byte(platforms), &r.Platforms); err != nil {
		r.Platforms = []string{}
	}
	if err := json.Unmarshal([]byte(changes), &r.Changes); err != nil {
		r.Changes = []secset.Change{{At: "", Status: "unknown"}}
	}
	return r, nil
}

func scanSetCVEName(rows *sql.Rows) (secset.Row, error) {
	var r secset.CVEName
	err := rows.Scan(&r.CVEID, &r.VendorKey, &r.ProductKey)
	return r, err
}

func scanSetKEV(rows *sql.Rows) (secset.Row, error) {
	var r secset.KEV
	var added, due sql.NullTime
	if err := rows.Scan(&r.CVEID, &r.VendorProject, &r.Product, &r.Name, &added, &due, &r.Ransomware,
		&r.ShortDescription, &r.RequiredAction, &r.Notes); err != nil {
		return nil, err
	}
	r.DateAdded, r.DueDate = setDate(added), setDate(due)
	return r, nil
}

func scanSetEPSS(rows *sql.Rows) (secset.Row, error) {
	var r secset.EPSS
	var score, percentile string
	if err := rows.Scan(&r.CVEID, &score, &percentile); err != nil {
		return nil, err
	}
	r.Score, r.Percentile = secset.Decimal(score), secset.Decimal(percentile)
	return r, nil
}

func scanSetExploit(rows *sql.Rows) (secset.Row, error) {
	var r secset.Exploit
	var published sql.NullTime
	var details string
	if err := rows.Scan(&r.CVEID, &r.Source, &r.SourceID, &r.Level, &r.Title, &r.URL, &published, &details); err != nil {
		return nil, err
	}
	r.Published = setDate(published)
	r.Details = json.RawMessage(details) // JSONB is never empty: a non-nil value
	return r, nil
}

func scanSetExploitLevel(rows *sql.Rows) (secset.Row, error) {
	var r secset.ExploitLevel
	var sources string
	if err := rows.Scan(&r.CVEID, &r.Level, &sources, &r.Entries); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(sources), &r.Sources); err != nil {
		return nil, fmt.Errorf("%s: sources: %w", r.CVEID, err)
	}
	return r, nil
}

func scanSetName(rows *sql.Rows) (secset.Row, error) {
	var r secset.Name
	err := rows.Scan(&r.VendorKey, &r.ProductKey, &r.Vendor, &r.Product, &r.Search, &r.CVEs, &r.HasCPE, &r.HasPublisher)
	return r, err
}

func scanSetRefused(rows *sql.Rows) (secset.Row, error) {
	var r secset.Refused
	var cfg, entry sql.NullInt32
	if err := rows.Scan(&r.CVEID, &r.Source, &r.Ord, &r.Container, &r.Vulnerable, &cfg, &entry, &r.Criteria); err != nil {
		return nil, err
	}
	r.ConfigurationOrd, r.AffectedEntry = nullInt(cfg), nullInt(entry)
	return r, nil
}

func scanSetVendor(rows *sql.Rows) (secset.Row, error) {
	var r secset.Vendor
	err := rows.Scan(&r.VendorKey, &r.Vendor, &r.CVEs)
	return r, err
}

func scanSetEOLProduct(rows *sql.Rows) (secset.Row, error) {
	var r secset.EOLProduct
	err := rows.Scan(&r.Name, &r.Label, &r.Category, &r.Link)
	return r, err
}

func scanSetEOLCPE(rows *sql.Rows) (secset.Row, error) {
	var r secset.EOLCPE
	err := rows.Scan(&r.Name, &r.Part, &r.Vendor, &r.Product)
	return r, err
}

func scanSetEOLRelease(rows *sql.Rows) (secset.Row, error) {
	var r secset.EOLRelease
	var release, eol, eoas, latest sql.NullTime
	if err := rows.Scan(&r.Name, &r.Ord, &r.Cycle, &r.Label, &release, &eol, &eoas, &r.IsEOL, &r.IsMaintained, &r.IsLTS,
		&r.Latest, &latest); err != nil {
		return nil, err
	}
	r.ReleaseDate, r.EOLFrom, r.EOASFrom, r.LatestDate = setDate(release), setDate(eol), setDate(eoas), setDate(latest)
	return r, nil
}

// importFeed refuses a list whose import is not marked while it is not whole: the six small
// lists replace their rows and record their version in one transaction.
func importFeed(feed string) error {
	if feed != string(security.CVEList) && feed != string(security.NVD) {
		return fmt.Errorf("%q is not a list whose import is marked", feed)
	}
	return nil
}

// SecImportsHoldingNames is the lists, cvelist before nvd, whose import is not whole (a mark of
// sec_imports_open) and whose table has a row (sec_cves for cvelist, sec_nvd for nvd): the names
// for search wait for them. A list never imported holds nothing back, mark or no mark.
func (s *Store) SecImportsHoldingNames(ctx context.Context) ([]string, error) {
	feeds, err := s.q.SecImportsHoldingNames(ctx)
	return feeds, db.CleanError(err)
}

// OpenSecImport says, in a statement of its own that is committed before it returns, that an
// import of the list is about to write rows (feed is "cvelist" or "nvd"; a row already there stays
// as it is). SaveSecFeed removes the row in the statement that records the version.
func (s *Store) OpenSecImport(ctx context.Context, feed string, at time.Time) error {
	if err := importFeed(feed); err != nil {
		return err
	}
	return db.CleanError(s.q.OpenSecImport(ctx, dbq.OpenSecImportParams{Feed: feed, OpenedAt: at.UTC().Truncate(time.Millisecond)}))
}

// SecImportOpen says whether the list's import is marked as not whole.
func (s *Store) SecImportOpen(ctx context.Context, feed string) (bool, error) {
	open, err := s.q.SecImportOpen(ctx, feed)
	return open, db.CleanError(err)
}

// KeepSecurityPart stores a part's bytes under its name; a part already kept stays as it is.
// It refuses bytes that are not those ref describes (their SHA-256 and size).
func (s *Store) KeepSecurityPart(ctx context.Context, ref secset.PartRef, data []byte, at time.Time) error {
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != ref.SHA256 || int64(len(data)) != ref.Bytes {
		return fmt.Errorf("security part %s: the bytes are not the ones its reference describes", ref.Name)
	}
	return db.CleanError(s.q.KeepSecSetPart(ctx, dbq.KeepSecSetPartParams{Sha256: ref.SHA256, Name: ref.Name, Bytes: ref.Bytes,
		Rows: ref.Rows, Data: data, MadeAt: at.UTC().Truncate(time.Millisecond)}))
}

// SaveSecuritySet stores raw as the set (made at at, by secset.Maker, with in's counts of rows
// left out) and deletes every kept part p does not name, in one transaction. raw must be what
// p.Marshal writes. It fails, storing nothing, when a part p names is not kept (also when a save
// at the same time, committed first, deleted it).
func (s *Store) SaveSecuritySet(ctx context.Context, raw string, p secset.Pointer, in SecSetInputs, at time.Time) error {
	want, err := p.Marshal()
	if err != nil {
		return err
	}
	if string(want) != raw {
		return errors.New("security set: the pointer's text is not the one the pointer writes")
	}
	shas := make([]string, 0, len(p.Parts))
	for _, part := range p.Parts {
		shas = append(shas, part.SHA256)
	}
	named, err := json.Marshal(shas)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	// sec_set first: its one row serializes two saves, so that the second counts the parts only
	// after the first deleted the ones it does not name
	if err := q.SaveSecSet(ctx, dbq.SaveSecSetParams{Pointer: raw, MadeAt: at.UTC().Truncate(time.Millisecond), Maker: secset.Maker,
		LeftOutRecords: in.LeftOutRecords, LeftOutNvd: in.LeftOutNVD}); err != nil {
		return db.CleanError(err)
	}
	kept, err := q.CountSecSetParts(ctx, named)
	if err != nil {
		return db.CleanError(err)
	}
	if kept != int64(len(shas)) { // Validate refused a part named twice: the names are distinct
		return fmt.Errorf("security set: %d of the %d parts the pointer names are not kept", int64(len(shas))-kept, len(shas))
	}
	if err := q.DeleteSecSetPartsNotIn(ctx, named); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(tx.Commit())
}

// DropSecurityPartsExcept deletes every kept part that neither the stored pointer names nor keep
// holds (keep: SHA-256s), and returns how many went. No stored set, or a stored pointer that is
// not JSON or has no parts, names nothing. It first locks sec_set (SHARE ROW EXCLUSIVE), in its
// own transaction: a save that is open is waited for and its pointer seen, and a save that starts
// later waits and counts its parts after the delete, so a stored pointer never names a part this
// deleted. A make that failed calls it with the parts it kept.
func (s *Store) DropSecurityPartsExcept(ctx context.Context, keep []string) (int64, error) {
	if keep == nil {
		keep = []string{}
	}
	kept, err := json.Marshal(keep)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `LOCK TABLE sec_set IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return 0, db.CleanError(err)
	}
	n, err := s.q.WithTx(tx).DropSecSetPartsExcept(ctx, kept)
	if err != nil {
		return 0, db.CleanError(err)
	}
	return n, db.CleanError(tx.Commit())
}

// ErrSecuritySetUnreadable is what SecuritySet's error is (errors.Is) when the stored pointer does
// not parse; an error of the database is not.
var ErrSecuritySetUnreadable = errors.New("the stored security set cannot be read")

// unreadableSetError is SecuritySet's error for a stored pointer that does not parse.
type unreadableSetError struct{ err error }

func (e unreadableSetError) Error() string {
	return ErrSecuritySetUnreadable.Error() + ": " + e.err.Error()
}
func (e unreadableSetError) Unwrap() error        { return e.err }
func (e unreadableSetError) Is(target error) bool { return target == ErrSecuritySetUnreadable }

// SecuritySet reads the stored set; ok is false when none is stored. A stored pointer that does
// not parse is an error that is ErrSecuritySetUnreadable.
func (s *Store) SecuritySet(ctx context.Context) (set SecSet, ok bool, err error) {
	r, err := s.q.SecSet(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return SecSet{}, false, nil
	}
	if err != nil {
		return SecSet{}, false, db.CleanError(err)
	}
	p, err := secset.ParsePointer([]byte(r.Pointer))
	if err != nil {
		return SecSet{}, false, unreadableSetError{err}
	}
	return SecSet{Pointer: p, Raw: r.Pointer, MadeAt: r.MadeAt.UTC(), Maker: int(r.Maker), LeftOutRecords: r.LeftOutRecords,
		LeftOutNVD: r.LeftOutNvd}, true, nil
}

// SecurityPartData reads a kept part's bytes; ok is false when no part has that SHA-256.
func (s *Store) SecurityPartData(ctx context.Context, sha string) (data []byte, ok bool, err error) {
	data, err = s.q.SecSetPartData(ctx, sha)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	return data, true, nil
}

// TryLockSecurityMake takes the session lock of making the security set without waiting: taken
// is false when another make holds it. See TryLockSchedule.
func (s *Store) TryLockSecurityMake(ctx context.Context) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, lockSecurityMake, true)
}
