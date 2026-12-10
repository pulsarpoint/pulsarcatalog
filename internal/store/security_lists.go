package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// The vulnerabilities pages: the list of published CVEs and a CVE's page. The statements and
// why the list is split into one statement per driving filter are in
// internal/db/queries/security.sql.

// CVEFilter is the vulnerabilities list's search, filters and sort. An empty text and a false
// flag are off.
type CVEFilter struct {
	Query      string // a CVE id or its beginning ("CVE-2024-63" or "2024-63", auto-prefixed with "CVE-"); any other text matches nothing
	Severity   string // "", "critical", "high", "medium", "low", "none" (CVSS 0.0), "unscored" (no score)
	KEV        bool
	Linked     bool   // only CVEs of a catalogue product
	Product    string // a product key
	CPEPart    string // "", "a", "o", "h"; only allowed when both CPEVendor and CPEProduct are set
	CPEVendor  string // decoded lowercase literal; CPEVendor and CPEProduct must be both set or both empty (else ErrBadFilter)
	CPEProduct string // decoded lowercase literal
	Sort       string // "" (published, newest first) or "epss" (highest first, CVEs without a score last)
}

// CVERow is one item of the vulnerabilities list.
type CVERow struct {
	ID          string       `json:"id"`
	PublishedAt *time.Time   `json:"published_at"`
	Title       string       `json:"title"`
	Summary     string       `json:"summary"`
	Severity    string       `json:"severity"` // NVD's when NVD has a score, else the record's
	Score       *float64     `json:"score"`
	ScoreSource string       `json:"score_source"` // "nvd", "cna", "adp", ""
	KEV         bool         `json:"kev"`
	EPSS        *float64     `json:"epss"`
	Products    []ProductRef `json:"products"`
}

// CVESummary heads the list. Published and WithCPE are what the last imports of the CVE list
// and the NVD counted (WithCPE may briefly include a CVE rejected since the NVD last updated, or
// published after midnight UTC); InKEV and Linked are counted over the published CVEs, as the
// list's filters count them.
type CVESummary struct{ Published, WithCPE, InKEV, Linked int64 }

// CVSSView is one CVSS score of a CVE.
type CVSSView struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Vector   string  `json:"vector"`
}

// KEVView is a CVE's entry in the CISA KEV list; dates are YYYY-MM-DD.
type KEVView struct {
	VendorProject    string  `json:"vendor_project"`
	Product          string  `json:"product"`
	Name             string  `json:"name"`
	DateAdded        string  `json:"date_added"`
	DueDate          *string `json:"due_date"`
	Ransomware       bool    `json:"ransomware"`
	ShortDescription string  `json:"short_description"`
	RequiredAction   string  `json:"required_action"`
	Notes            string  `json:"notes"`
}

// CVEDetail is a CVE's page: the list row's fields and the rest of the record, NVD's item, the
// KEV entry and the EPSS percentile.
type CVEDetail struct {
	CVERow
	State          string     `json:"state"`
	Assigner       string     `json:"assigner"`
	UpdatedAt      *time.Time `json:"updated_at"`
	CWEs           []string   `json:"cwes"`
	Record         *CVSSView  `json:"record"` // the record's score; nil when it has none
	NVD            *CVSSView  `json:"nvd"`    // NVD's score; nil when none
	NVDStatus      string     `json:"nvd_status"`
	NVDModifiedAt  *time.Time `json:"nvd_modified_at"`
	KEVEntry       *KEVView   `json:"kev_entry"` // nil when not in KEV
	EPSSPercentile *float64   `json:"epss_percentile"`
}

// CPEMatchRow is one CPE match row of a CVE; Owner is the catalogue product that owns its
// application CPE, nil when none does.
type CPEMatchRow struct {
	Source         string      `json:"source"`
	Part           string      `json:"part"`
	Vendor         string      `json:"vendor"`
	Product        string      `json:"product"`
	Version        string      `json:"version"`
	Update         string      `json:"update"`
	StartIncluding string      `json:"start_including"`
	StartExcluding string      `json:"start_excluding"`
	EndIncluding   string      `json:"end_including"`
	EndExcluding   string      `json:"end_excluding"`
	Rest           string      `json:"rest"`
	Owner          *ProductRef `json:"owner"`
}

// AffectedRow is one "affected" statement of a CVE record by name.
type AffectedRow struct {
	Vendor          string `json:"vendor"`
	Product         string `json:"product"`
	DefaultStatus   string `json:"default_status"`
	Version         string `json:"version"`
	LessThan        string `json:"less_than"`
	LessThanOrEqual string `json:"less_than_or_equal"`
	VersionType     string `json:"version_type"`
	Status          string `json:"status"`
}

var (
	cveYearRE   = regexp.MustCompile(`^[0-9]{4}(-[0-9]*)?$`)
	cvePrefixRE = regexp.MustCompile(`^CVE-[0-9]{0,4}(-[0-9]*)?$`)
)

// cveQuery is a checked filter: the CVE id prefix it searches ("" none) and whether the query
// can match anything at all.
type cveQuery struct {
	prefix string
	none   bool
}

// check judges the filter's values and reads its query: trimmed and upper-cased, "2024-63"
// becomes "CVE-2024-63", and any text that is not the beginning of a CVE id matches nothing.
func (f CVEFilter) check() (cveQuery, error) {
	switch f.Severity {
	case "", "critical", "high", "medium", "low", "none", "unscored":
	default:
		return cveQuery{}, ErrBadFilter
	}
	switch f.Sort {
	case "", "epss":
	default:
		return cveQuery{}, ErrBadFilter
	}
	if (f.CPEVendor == "") != (f.CPEProduct == "") {
		return cveQuery{}, ErrBadFilter
	}
	switch f.CPEPart {
	case "":
	case "a", "o", "h":
		if f.CPEVendor == "" {
			return cveQuery{}, ErrBadFilter
		}
	default:
		return cveQuery{}, ErrBadFilter
	}
	q := strings.ToUpper(strings.TrimSpace(f.Query))
	if q == "" {
		return cveQuery{}, nil
	}
	if cveYearRE.MatchString(q) {
		q = "CVE-" + q
	}
	if !cvePrefixRE.MatchString(q) {
		return cveQuery{none: true}, nil
	}
	return cveQuery{prefix: q}, nil
}

// prefixEnd is the first text after every text that starts with prefix (its last byte, an
// ASCII letter, digit or "-", plus one): the end of the id range a prefix searches.
func prefixEnd(prefix string) string {
	return prefix[:len(prefix)-1] + string(prefix[len(prefix)-1]+1)
}

// CVEs lists one page of the published CVEs that match the filter; the bool says whether more
// pages follow. ErrBadFilter for a value outside the lists. One statement drives the list, by
// the first filter set of: a product, a CPE, a CVE id prefix, KEV; else the whole list by date
// or, for the "epss" sort, by score (then the CVEs without one).
func (s *Store) CVEs(ctx context.Context, f CVEFilter, pageNo int64) ([]CVERow, bool, error) {
	cq, err := f.check()
	if err != nil {
		return nil, false, err
	}
	if cq.none {
		return []CVERow{}, false, nil
	}
	limit, offset := int32(PageSize+1), int32((Page(pageNo)-1)*PageSize)
	var rows []dbq.ListCVEsRow
	switch {
	case f.Product != "": // a product's CVEs are all linked: Linked is no condition here
		got, err := s.q.ListCVEsOfProduct(ctx, dbq.ListCVEsOfProductParams{Product: f.Product, CpeVendor: f.CPEVendor,
			CpeProduct: f.CPEProduct, CpePart: f.CPEPart, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity, Sort: f.Sort,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.CPEVendor != "":
		got, err := s.q.ListCVEsOfCPE(ctx, dbq.ListCVEsOfCPEParams{CpeVendor: f.CPEVendor, CpeProduct: f.CPEProduct,
			CpePart: f.CPEPart, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Sort: f.Sort,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case cq.prefix != "":
		got, err := s.q.ListCVEsByPrefix(ctx, dbq.ListCVEsByPrefixParams{IDFrom: cq.prefix, IDTo: prefixEnd(cq.prefix),
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Sort: f.Sort, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.KEV:
		got, err := s.q.ListCVEsInKEV(ctx, dbq.ListCVEsInKEVParams{Severity: f.Severity, Linked: f.Linked, Sort: f.Sort,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.Sort == "epss":
		if rows, err = s.cvesByEPSS(ctx, f, limit, offset); err != nil {
			return nil, false, err
		}
	default:
		if rows, err = s.q.ListCVEs(ctx, dbq.ListCVEsParams{Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset}); err != nil {
			return nil, false, db.CleanError(err)
		}
	}
	rows, more := page(rows)
	out, err := s.cveRows(ctx, rows)
	return out, more, err
}

// cvesByEPSS reads a page of the whole list by EPSS score: the CVEs with a score, and when the
// page reaches past them, the CVEs without one, newest first.
func (s *Store) cvesByEPSS(ctx context.Context, f CVEFilter, limit, offset int32) ([]dbq.ListCVEsRow, error) {
	got, err := s.q.ListCVEsByEPSS(ctx, dbq.ListCVEsByEPSSParams{Severity: f.Severity, Linked: f.Linked,
		PageLimit: limit, PageOffset: offset})
	if err != nil {
		return nil, db.CleanError(err)
	}
	rows := make([]dbq.ListCVEsRow, 0, len(got))
	for _, r := range got {
		rows = append(rows, dbq.ListCVEsRow{ID: r.ID, PublishedAt: r.PublishedAt, Title: r.Title, Summary: r.Summary,
			Severity: r.Severity, Score: r.Score, ScoreSource: r.ScoreSource, Kev: r.Kev, Epss: sql.NullString{String: r.Epss, Valid: true}})
	}
	if len(rows) == int(limit) {
		return rows, nil
	}
	// the scored CVEs end on this page (some rows) or before it (none: count them)
	scored := int64(offset) + int64(len(rows))
	if len(rows) == 0 {
		if scored, err = s.q.CountCVEsWithEPSS(ctx, dbq.CountCVEsWithEPSSParams{Severity: f.Severity, Linked: f.Linked}); err != nil {
			return nil, db.CleanError(err)
		}
	}
	rest, err := s.q.ListCVEsWithoutEPSS(ctx, dbq.ListCVEsWithoutEPSSParams{Severity: f.Severity, Linked: f.Linked,
		PageLimit: limit - int32(len(rows)), PageOffset: int32(max(0, int64(offset)-scored))})
	if err != nil {
		return nil, db.CleanError(err)
	}
	for _, r := range rest {
		rows = append(rows, dbq.ListCVEsRow(r))
	}
	return rows, nil
}

// CountCVEs is the number of published CVEs that match the filter, counted by the statement
// that drives the list.
func (s *Store) CountCVEs(ctx context.Context, f CVEFilter) (int64, error) {
	cq, err := f.check()
	if err != nil {
		return 0, err
	}
	if cq.none {
		return 0, nil
	}
	var n int64
	switch {
	case f.Product != "":
		n, err = s.q.CountCVEsOfProduct(ctx, dbq.CountCVEsOfProductParams{Product: f.Product, CpeVendor: f.CPEVendor,
			CpeProduct: f.CPEProduct, CpePart: f.CPEPart, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity})
	case f.CPEVendor != "":
		n, err = s.q.CountCVEsOfCPE(ctx, dbq.CountCVEsOfCPEParams{CpeVendor: f.CPEVendor, CpeProduct: f.CPEProduct,
			CpePart: f.CPEPart, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity, Linked: f.Linked})
	case cq.prefix != "":
		n, err = s.q.CountCVEsByPrefix(ctx, dbq.CountCVEsByPrefixParams{IDFrom: cq.prefix, IDTo: prefixEnd(cq.prefix),
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked})
	case f.KEV:
		n, err = s.q.CountCVEsInKEV(ctx, dbq.CountCVEsInKEVParams{Severity: f.Severity, Linked: f.Linked})
	default:
		n, err = s.q.CountCVEs(ctx, dbq.CountCVEsParams{Severity: f.Severity, Linked: f.Linked})
	}
	return n, db.CleanError(err)
}

// decimal reads a NUMERIC column read as text; nil when it is NULL.
func decimal(v sql.NullString) (*float64, error) {
	if !v.Valid {
		return nil, nil
	}
	f, err := strconv.ParseFloat(v.String, 64)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// timeOf is a NULL-able time in UTC; nil when it is NULL.
func timeOf(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

// cveRowOf is the list row of a statement's row; its Products are set by cveRows.
func cveRowOf(r dbq.ListCVEsRow) (CVERow, error) {
	out := CVERow{ID: r.ID, PublishedAt: timeOf(r.PublishedAt), Title: r.Title, Summary: r.Summary, Severity: r.Severity,
		ScoreSource: r.ScoreSource, KEV: r.Kev, Products: []ProductRef{}}
	var err error
	if out.Score, err = decimal(r.Score); err != nil {
		return CVERow{}, err
	}
	if out.EPSS, err = decimal(r.Epss); err != nil {
		return CVERow{}, err
	}
	return out, nil
}

// cveRows turns a page's rows into list rows and reads their catalogue products with one
// statement for the page's ids.
func (s *Store) cveRows(ctx context.Context, rows []dbq.ListCVEsRow) ([]CVERow, error) {
	out := make([]CVERow, len(rows))
	idx := make(map[string]int, len(rows))
	ids := make([]string, len(rows))
	for i, r := range rows {
		row, err := cveRowOf(r)
		if err != nil {
			return nil, err
		}
		out[i], idx[r.ID], ids[i] = row, i, r.ID
	}
	if len(rows) == 0 {
		return out, nil
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	prods, err := s.q.CVEProducts(ctx, data)
	if err != nil {
		return nil, db.CleanError(err)
	}
	for _, p := range prods {
		i := idx[p.CveID]
		out[i].Products = append(out[i].Products, ProductRef{Key: p.Key, Name: p.Name})
	}
	return out, nil
}

// CVESummary reads the list's summary.
func (s *Store) CVESummary(ctx context.Context) (CVESummary, error) {
	r, err := s.q.CVESummary(ctx)
	if err != nil {
		return CVESummary{}, db.CleanError(err)
	}
	return CVESummary{Published: r.Published, WithCPE: r.WithCpe, InKEV: r.InKev, Linked: r.Linked}, nil
}

// CVE reads one CVE's page; ErrNotFound when there is no such CVE. A rejected CVE is found, with
// State "rejected".
func (s *Store) CVE(ctx context.Context, id string) (CVEDetail, error) {
	r, err := s.q.CVEByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return CVEDetail{}, ErrNotFound
	}
	if err != nil {
		return CVEDetail{}, db.CleanError(err)
	}
	rows, err := s.cveRows(ctx, []dbq.ListCVEsRow{{ID: r.ID, PublishedAt: r.PublishedAt, Title: r.Title, Summary: r.Summary,
		Severity: r.Severity, Score: r.Score, ScoreSource: r.ScoreSource, Kev: r.Kev, Epss: r.Epss}})
	if err != nil {
		return CVEDetail{}, err
	}
	d := CVEDetail{CVERow: rows[0], State: r.State, Assigner: r.Assigner, UpdatedAt: timeOf(r.UpdatedAt), CWEs: []string{},
		NVDStatus: r.NvdStatus, NVDModifiedAt: timeOf(r.NvdModifiedAt)}
	if err := json.Unmarshal(r.Cwes, &d.CWEs); err != nil {
		return CVEDetail{}, err
	}
	if d.CWEs == nil {
		d.CWEs = []string{}
	}
	if d.Record, err = cvss(r.CvssVersion, r.RecordScore, r.CvssSeverity, r.CvssVector); err != nil {
		return CVEDetail{}, err
	}
	if d.NVD, err = cvss(r.NvdVersion, r.NvdScore, r.NvdSeverity, r.NvdVector); err != nil {
		return CVEDetail{}, err
	}
	if r.Kev {
		d.KEVEntry = &KEVView{VendorProject: r.KevVendorProject, Product: r.KevProduct, Name: r.KevName, DateAdded: r.KevDateAdded,
			Ransomware: r.KevRansomware, ShortDescription: r.KevShortDescription, RequiredAction: r.KevRequiredAction, Notes: r.KevNotes}
		if r.KevDueDate != "" {
			due := r.KevDueDate
			d.KEVEntry.DueDate = &due
		}
	}
	if d.EPSSPercentile, err = decimal(r.EpssPercentile); err != nil {
		return CVEDetail{}, err
	}
	return d, nil
}

// cvss is a score's view; nil when there is no score.
func cvss(version string, score sql.NullString, severity, vector string) (*CVSSView, error) {
	f, err := decimal(score)
	if err != nil || f == nil {
		return nil, err
	}
	return &CVSSView{Version: version, Score: *f, Severity: severity, Vector: vector}, nil
}

// CVEMatches lists one page of a CVE's CPE match rows, by source and order, with whether more
// pages follow and how many there are.
func (s *Store) CVEMatches(ctx context.Context, id string, pageNo int64) (rows []CPEMatchRow, more bool, total int64, err error) {
	got, err := s.q.CVEMatches(ctx, dbq.CVEMatchesParams{CveID: id, PageLimit: PageSize + 1, PageOffset: int32((Page(pageNo) - 1) * PageSize)})
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	got, more = page(got)
	rows = make([]CPEMatchRow, len(got))
	for i, m := range got {
		rows[i] = CPEMatchRow{Source: m.Source, Part: m.Part, Vendor: m.Vendor, Product: m.Product, Version: m.Version,
			Update: m.Update, StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding, EndIncluding: m.EndIncluding,
			EndExcluding: m.EndExcluding, Rest: m.Rest}
		if m.OwnerKey != "" {
			rows[i].Owner = &ProductRef{Key: m.OwnerKey, Name: m.OwnerName}
		}
	}
	total, err = s.q.CountCVEMatches(ctx, id)
	return rows, more, total, db.CleanError(err)
}

// CVEAffected lists one page of a CVE record's "affected" statements in the record's order,
// with whether more pages follow and how many there are.
func (s *Store) CVEAffected(ctx context.Context, id string, pageNo int64) (rows []AffectedRow, more bool, total int64, err error) {
	got, err := s.q.CVEAffected(ctx, dbq.CVEAffectedParams{CveID: id, PageLimit: PageSize + 1, PageOffset: int32((Page(pageNo) - 1) * PageSize)})
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	got, more = page(got)
	rows = make([]AffectedRow, len(got))
	for i, a := range got {
		rows[i] = AffectedRow(a)
	}
	total, err = s.q.CountCVEAffected(ctx, id)
	return rows, more, total, db.CleanError(err)
}
