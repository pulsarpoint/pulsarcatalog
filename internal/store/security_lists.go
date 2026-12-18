package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// The vulnerabilities pages: the list of published CVEs and a CVE's page. The statements and
// why the list is split into one statement per driving filter are in
// internal/db/queries/security.sql.

// CVEFilter is the vulnerabilities list's search, filters and order. An empty text, an empty
// list and a false flag are off.
type CVEFilter struct {
	Query    string // a CVE id or its beginning ("CVE-2024-63" or "2024-63", auto-prefixed with "CVE-"); any other text matches nothing
	Severity string // "", "critical", "high", "medium", "low", "none" (CVSS 0.0), "unscored" (no score)
	KEV      bool
	Linked   bool     // only CVEs of a catalogue product
	Product  string   // a catalogue product key
	Vendors  []string // vendor keys (namekey.VendorKey), none empty; the same key twice counts once
	VProduct string   // a product key (namekey.ProductKey) of the one vendor of Vendors, or of no vendor (the key "") when Vendors is empty
	Sort     string   // the column the list is ordered by: "" or "published" (the publication date), "severity" (the score), "epss", "cve" (the id's year and number)
	Dir      string   // "" or "desc" (the newest or highest first), "asc"; CVEs without a score are last either way
	Then     string   // the second level: "" none, else "published", "severity", "epss" or "cve"; not the first level's column, and not with the first level "cve"
	ThenDir  string   // "" or "desc" (the newest or highest first), "asc"; read only with Then
	Exploit  int      // 0 off; 1 to 4: the CVEs at that level of exploit evidence (sec_exploit_levels) or stronger
}

// CVERow is one item of the vulnerabilities list.
type CVERow struct {
	ID           string       `json:"id"`
	PublishedAt  *time.Time   `json:"published_at"`
	Title        string       `json:"title"`
	Summary      string       `json:"summary"`
	Severity     string       `json:"severity"` // NVD's when NVD has a score, else the record's
	Score        *float64     `json:"score"`
	ScoreSource  string       `json:"score_source"` // "nvd", "cna", "adp", ""
	KEV          bool         `json:"kev"`
	EPSS         *float64     `json:"epss"`
	Products     []ProductRef `json:"products"`
	ExploitLevel int          `json:"exploit_level"` // the CVE's exploit evidence (sec_exploit_levels): 1 to 4, 0 none
}

// CVESummary heads the list. Published and WithCPE are what the last imports of the CVE list
// and the NVD counted (WithCPE may briefly include a CVE rejected since the NVD last updated, or
// published after midnight UTC); InKEV, Linked and WithExploit (a public exploit or stronger:
// level 2 or more) are counted over the published CVEs, as the list's filters count them.
type CVESummary struct{ Published, WithCPE, InKEV, Linked, WithExploit int64 }

// publicExploit is the weakest level the counts of exploits count: a public exploit (level 1 is
// an unverified GitHub listing). The statement CVESummary counts from the same level.
const publicExploit = 2

// CVSSView is one CVSS score of a CVE.
type CVSSView struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Vector   string  `json:"vector"`
}

// RecordScoreView is the record's own score and whose it is: Source is "cna" (the publisher's)
// or "adp" (an ADP's, when the publisher gives none).
type RecordScoreView struct {
	CVSSView
	Source string `json:"source"`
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
// KEV entry, the EPSS percentile and the exploit evidence.
type CVEDetail struct {
	CVERow
	State          string           `json:"state"`
	Assigner       string           `json:"assigner"`
	UpdatedAt      *time.Time       `json:"updated_at"`
	CWEs           []string         `json:"cwes"`
	Record         *RecordScoreView `json:"record"` // the record's score; nil when it has none
	NVD            *CVSSView        `json:"nvd"`    // NVD's score; nil when none
	NVDStatus      string           `json:"nvd_status"`
	NVDModifiedAt  *time.Time       `json:"nvd_modified_at"`
	KEVEntry       *KEVView         `json:"kev_entry"` // nil when not in KEV
	EPSSPercentile *float64         `json:"epss_percentile"`
	SSVC           *SSVCView        `json:"ssvc"`            // CISA's assessment; nil when CISA gave none
	ExploitSources []string         `json:"exploit_sources"` // who gives the level (sec_exploit_levels' sources: kev, ssvc, the exploit lists)
	Exploits       []ExploitRow     `json:"exploits"`        // the rows of every exploit list but PoC-in-GitHub (CVEGitHubPoCs pages those)
	ListsRead      []ListRead       `json:"lists_read"`      // the lists that feed the level, when each last ended well
	// RecordPending says the CVE's record was not read since the last upgrade (its record_hash is
	// empty): what is stored of it (its affected rows, platforms, changes and refused names) may be
	// incomplete until it is imported again, whether or not it has any rows now.
	RecordPending bool `json:"record_pending"`
}

// CPEMatchRow is one CPE match row of a CVE; Owner is the catalogue product that owns its
// CPE name (same part, vendor and product), nil when none does. VendorKey and ProductKey are the keys of its vendor and
// product (namekey; "" for a placeholder), the values of the list's name filters.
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
	VendorKey      string      `json:"vendor_key"`
	ProductKey     string      `json:"product_key"`
	// Condition is what the row's configuration demands beside it; nil: the row applies as it
	// stands. A row with Pending says nothing about its condition (nil there means unknown, not
	// none): a reader of the JSON checks pending first.
	Condition *Condition `json:"condition"`
	// AffectedEntry is the entry (AffectedRow.EntryOrd, same source) of the CVE record whose
	// CPE names gave this row; nil: the name came from no such entry. Such a name has no version
	// and no bound of its own, so the page must not read it as "all versions".
	AffectedEntry *int `json:"affected_entry"`
	// Pending says the row was not read since the last upgrade (its record's or NVD item's hash
	// is empty, or the item has no row): it may lack its conditions and its entry, and nothing
	// about its applicability may be read from it.
	Pending bool `json:"pending"`
}

// conditionNames is the most names a ConditionGroup lists.
const conditionNames = 10

// ConditionName is one name a match requires beside itself.
type ConditionName struct {
	Part           string `json:"part"`
	Vendor         string `json:"vendor"`
	Product        string `json:"product"`
	Version        string `json:"version"`
	Update         string `json:"update"`
	StartIncluding string `json:"start_including"`
	StartExcluding string `json:"start_excluding"`
	EndIncluding   string `json:"end_including"`
	EndExcluding   string `json:"end_excluding"`
	Rest           string `json:"rest"`
}

// ConditionGroup is the names of one other node: the row applies only with one of them. Names
// holds at most conditionNames; More is how many are left out.
type ConditionGroup struct {
	Names []ConditionName `json:"names"`
	More  int             `json:"more"`
}

// Condition is what a match's configuration demands beside it. Unclear: it demands something
// this page cannot spell out (a negation, an AND inside a node, an unreadable expression, a
// configuration row that is missing).
type Condition struct {
	Groups  []ConditionGroup `json:"groups"`
	Unclear bool             `json:"unclear"`
}

// AffectedRow is one "affected" statement of a CVE record by name, with the keys of its vendor
// and product as CPEMatchRow has them; both keys are "" for a row the publisher marked
// unaffected (sec_affected_counts), which names nothing in the list.
type AffectedRow struct {
	Vendor          string `json:"vendor"`
	Product         string `json:"product"`
	DefaultStatus   string `json:"default_status"`
	Version         string `json:"version"`
	LessThan        string `json:"less_than"`
	LessThanOrEqual string `json:"less_than_or_equal"`
	VersionType     string `json:"version_type"`
	Status          string `json:"status"`
	VendorKey       string `json:"vendor_key"`
	ProductKey      string `json:"product_key"`
	// Source is whose container gave the row, "cna" or "adp"; EntryOrd is the entry's position
	// among the CVE's entries of that source (CPEMatchRow.AffectedEntry points at it); Container
	// is the short name of the organisation. Both keys are "" for a row that is not the
	// publisher's own named row (an ADP's, or one stored for its CPE names only).
	Source    string                  `json:"source"`
	EntryOrd  int                     `json:"entry_ord"`
	Container string                  `json:"container"`
	Platforms []string                `json:"platforms"` // never nil
	Changes   []security.StatusChange `json:"changes"`   // never nil
	// Pending says the record was not read since the last upgrade (its hash is empty): its
	// platforms and changes may be missing, not none.
	Pending bool `json:"pending"`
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
// becomes "CVE-2024-63", a text every id starts with ("C" up to "CVE-") is no condition, and any
// text that is not the beginning of a CVE id matches nothing.
func (f CVEFilter) check() (cveQuery, error) {
	switch f.Severity {
	case "", "critical", "high", "medium", "low", "none", "unscored":
	default:
		return cveQuery{}, ErrBadFilter
	}
	if err := (VulnSort{Sort: f.Sort, Dir: f.Dir, Then: f.Then, ThenDir: f.ThenDir}).Check(); err != nil {
		return cveQuery{}, err
	}
	if f.Exploit < 0 || f.Exploit > 4 {
		return cveQuery{}, ErrBadFilter
	}
	// the caps of a request: a text of at most maxTextBytes bytes, at most maxFacetValues values of a name filter
	if len(f.Query) > maxTextBytes || len(f.Product) > maxTextBytes || len(f.VProduct) > maxTextBytes || len(f.Vendors) > maxFacetValues {
		return cveQuery{}, ErrBadFilter
	}
	vendors := f.vendorKeys()
	if slices.ContainsFunc(vendors, func(v string) bool { return len(v) > maxTextBytes }) {
		return cveQuery{}, ErrBadFilter
	}
	if slices.Contains(vendors, "") || (f.VProduct != "" && len(vendors) > 1) {
		return cveQuery{}, ErrBadFilter
	}
	// a NUL character: Postgres refuses it in a text (the query's own check below turns it into "matches nothing")
	hasNUL := func(s string) bool { return strings.ContainsRune(s, 0) }
	if slices.ContainsFunc(append([]string{f.VProduct, f.Product}, vendors...), hasNUL) {
		return cveQuery{}, ErrBadFilter
	}
	// bytes that are no UTF-8 are refused by Postgres in a text too (in the query they would only match nothing)
	if notUTF8(append([]string{f.Query, f.VProduct, f.Product, f.Sort, f.Dir, f.Then, f.ThenDir, f.Severity}, vendors...)...) {
		return cveQuery{}, ErrBadFilter
	}
	q := strings.ToUpper(strings.TrimSpace(f.Query))
	if strings.HasPrefix("CVE-", q) { // "" too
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

// VulnSort is the list's order as the page writes it and a user pins it: the same four values
// as the list's sort, dir, then and thendir parameters.
type VulnSort struct {
	Sort    string `json:"sort"`
	Dir     string `json:"dir"`
	Then    string `json:"then"`
	ThenDir string `json:"thendir"`
}

// Check is ErrBadFilter for a value the list does not take: a column or a direction outside the
// lists, a second level that is the first level's column (with no sort, the first is the
// publication date), or any second level when the first is the id (which is unique).
func (v VulnSort) Check() error {
	cols := []string{"published", "severity", "epss", "cve"}
	first := v.Sort
	if first == "" {
		first = "published"
	}
	switch {
	case v.Sort != "" && !slices.Contains(cols, v.Sort),
		v.Dir != "" && v.Dir != "desc" && v.Dir != "asc",
		v.Then != "" && !slices.Contains(cols, v.Then),
		v.Then != "" && (v.Then == first || first == "cve"),
		v.Then != "" && v.ThenDir != "" && v.ThenDir != "desc" && v.ThenDir != "asc":
		return ErrBadFilter
	}
	return nil
}

// order is a checked filter's order as the list statements take it: the sort column ("" for the
// publication date, newest first, which every statement ends on) and the sign its key is
// multiplied by (-1 the highest first, 1 the lowest). With a second level the first is always
// named ("published" too: its key is then the day) and the statements coarsen it.
func (f CVEFilter) order() (sort string, sign int32) {
	sort, sign = f.Sort, -1
	if f.Dir == "asc" {
		sign = 1
	}
	if f.Then != "" {
		if sort == "" {
			sort = "published"
		}
		return sort, sign
	}
	if sort == "" && sign > 0 {
		sort = "published"
	}
	if sort == "published" && sign < 0 {
		sort = ""
	}
	return sort, sign
}

// secondOrder is a checked filter's second level as the list statements take it: the column
// ("" none) and its sign (-1 the highest first, the default; 1 the lowest).
func (f CVEFilter) secondOrder() (second string, sign int32) {
	if f.Then == "" {
		return "", -1
	}
	if f.ThenDir == "asc" {
		return f.Then, 1
	}
	return f.Then, -1
}

// vendorKeys is the filter's vendor keys, each once, in their first order.
func (f CVEFilter) vendorKeys() []string {
	out := make([]string, 0, len(f.Vendors))
	seen := make(map[string]bool, len(f.Vendors))
	for _, v := range f.Vendors {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// nameVendor is the vendor key of a VProduct filter: the one vendor, or "" (no vendor). Only
// for a checked filter.
func (f CVEFilter) nameVendor() string {
	if len(f.Vendors) == 0 {
		return ""
	}
	return f.Vendors[0]
}

// prefixEnd is the first text after every text that starts with prefix (its last byte, an
// ASCII letter, digit or "-", plus one): the end of the id range a prefix searches.
func prefixEnd(prefix string) string {
	return prefix[:len(prefix)-1] + string(prefix[len(prefix)-1]+1)
}

// CVEs lists one page of the published CVEs that match the filter; the bool says whether more
// pages follow. ErrBadFilter for a value outside the lists. One statement drives the list, by
// the first filter set of: a vendor's product, vendors, a catalogue product, a CVE id prefix,
// KEV, exploit evidence; else the whole list: by date and by EPSS score (then the CVEs without
// one) a walk of an index, forward or backward; by severity and by id a sort of every published
// CVE.
func (s *Store) CVEs(ctx context.Context, f CVEFilter, pageNo int64) ([]CVERow, bool, error) {
	cq, err := f.check()
	if err != nil {
		return nil, false, err
	}
	if cq.none {
		return []CVERow{}, false, nil
	}
	limit, offset := int32(PageSize+1), int32((Page(pageNo)-1)*PageSize)
	sort, sign := f.order()
	second, secondSign := f.secondOrder()
	var rows []dbq.ListCVEsRow
	switch {
	case f.VProduct != "":
		got, err := s.q.ListCVEsOfName(ctx, dbq.ListCVEsOfNameParams{Vendor: f.nameVendor(), Vproduct: f.VProduct,
			Product: f.Product, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit),
			Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case len(f.Vendors) > 0:
		vendors, err := json.Marshal(f.vendorKeys())
		if err != nil {
			return nil, false, err
		}
		got, err := s.q.ListCVEsOfVendors(ctx, dbq.ListCVEsOfVendorsParams{Vendors: vendors, Product: f.Product, Q: cq.prefix,
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit), Sort: sort, Sign: sign, Second: second, Secondsign: secondSign,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.Product != "": // a product's CVEs are all linked: Linked is no condition here
		got, err := s.q.ListCVEsOfProduct(ctx, dbq.ListCVEsOfProductParams{Product: f.Product, Q: cq.prefix, Kev: f.KEV,
			Severity: f.Severity, Exploit: int32(f.Exploit), Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case cq.prefix != "":
		got, err := s.q.ListCVEsByPrefix(ctx, dbq.ListCVEsByPrefixParams{IDFrom: cq.prefix, IDTo: prefixEnd(cq.prefix),
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit), Sort: sort, Sign: sign, Second: second, Secondsign: secondSign,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.KEV:
		got, err := s.q.ListCVEsInKEV(ctx, dbq.ListCVEsInKEVParams{Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit),
			Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.Exploit > 0 && f.Linked: // a pair of its own, so that each pair's generic plan has one honest cost (security.sql)
		got, err := s.q.ListCVEsWithExploitLinked(ctx, dbq.ListCVEsWithExploitLinkedParams{Exploit: int32(f.Exploit),
			Severity: f.Severity, Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.Exploit > 0:
		got, err := s.q.ListCVEsWithExploit(ctx, dbq.ListCVEsWithExploitParams{Exploit: int32(f.Exploit), Severity: f.Severity,
			Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case f.Then != "": // a two-level order: every published CVE is read and sorted, as for severity
		got, err := s.q.ListCVEsSorted(ctx, dbq.ListCVEsSortedParams{Sort: sort, Sign: sign, Second: second, Secondsign: secondSign,
			Severity: f.Severity, Linked: f.Linked, PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case sort == "epss":
		if rows, err = s.cvesByEPSS(ctx, f, sign > 0, limit, offset); err != nil {
			return nil, false, err
		}
	case sort == "severity", sort == "cve":
		got, err := s.q.ListCVEsSorted(ctx, dbq.ListCVEsSortedParams{Sort: sort, Sign: sign, Second: second, Secondsign: secondSign, Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	case sort == "published": // oldest first
		got, err := s.q.ListCVEsOldest(ctx, dbq.ListCVEsOldestParams{Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset})
		if err != nil {
			return nil, false, db.CleanError(err)
		}
		for _, r := range got {
			rows = append(rows, dbq.ListCVEsRow(r))
		}
	default:
		if rows, err = s.q.ListCVEs(ctx, dbq.ListCVEsParams{Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset}); err != nil {
			return nil, false, db.CleanError(err)
		}
	}
	rows, more := page(rows)
	out, err := s.cveRows(ctx, rows, true)
	return out, more, err
}

// cvesByEPSS reads a page of the whole list by EPSS score, the highest first or (asc) the
// lowest: the CVEs with a score, and when the page reaches past them, the CVEs without one,
// newest first.
func (s *Store) cvesByEPSS(ctx context.Context, f CVEFilter, asc bool, limit, offset int32) ([]dbq.ListCVEsRow, error) {
	var got []dbq.ListCVEsByEPSSRow
	var err error
	if asc {
		var up []dbq.ListCVEsByEPSSAscRow
		up, err = s.q.ListCVEsByEPSSAsc(ctx, dbq.ListCVEsByEPSSAscParams{Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset})
		for _, r := range up {
			got = append(got, dbq.ListCVEsByEPSSRow(r))
		}
	} else {
		got, err = s.q.ListCVEsByEPSS(ctx, dbq.ListCVEsByEPSSParams{Severity: f.Severity, Linked: f.Linked,
			PageLimit: limit, PageOffset: offset})
	}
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
	case f.VProduct != "":
		n, err = s.q.CountCVEsOfName(ctx, dbq.CountCVEsOfNameParams{Vendor: f.nameVendor(), Vproduct: f.VProduct,
			Product: f.Product, Q: cq.prefix, Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit)})
	case len(f.Vendors) > 0:
		var vendors []byte
		if vendors, err = json.Marshal(f.vendorKeys()); err != nil {
			return 0, err
		}
		n, err = s.q.CountCVEsOfVendors(ctx, dbq.CountCVEsOfVendorsParams{Vendors: vendors, Product: f.Product, Q: cq.prefix,
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit)})
	case f.Product != "":
		n, err = s.q.CountCVEsOfProduct(ctx, dbq.CountCVEsOfProductParams{Product: f.Product, Q: cq.prefix, Kev: f.KEV,
			Severity: f.Severity, Exploit: int32(f.Exploit)})
	case cq.prefix != "":
		n, err = s.q.CountCVEsByPrefix(ctx, dbq.CountCVEsByPrefixParams{IDFrom: cq.prefix, IDTo: prefixEnd(cq.prefix),
			Kev: f.KEV, Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit)})
	case f.KEV:
		n, err = s.q.CountCVEsInKEV(ctx, dbq.CountCVEsInKEVParams{Severity: f.Severity, Linked: f.Linked, Exploit: int32(f.Exploit)})
	case f.Exploit > 0 && f.Linked:
		n, err = s.q.CountCVEsWithExploitLinked(ctx, dbq.CountCVEsWithExploitLinkedParams{Exploit: int32(f.Exploit), Severity: f.Severity})
	case f.Exploit > 0:
		n, err = s.q.CountCVEsWithExploit(ctx, dbq.CountCVEsWithExploitParams{Exploit: int32(f.Exploit), Severity: f.Severity})
	default:
		n, err = s.q.CountCVEs(ctx, dbq.CountCVEsParams{Severity: f.Severity, Linked: f.Linked})
	}
	return n, db.CleanError(err)
}

// VendorLabel is a vendor filter's key and shown spelling.
type VendorLabel struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// NameLabel is a product filter's keys and shown spellings; Vendor is "" for no vendor.
type NameLabel struct {
	VendorKey  string `json:"vendor_key"`
	Vendor     string `json:"vendor"`
	ProductKey string `json:"product_key"`
	Product    string `json:"product"`
}

// FilterNames is the shown spelling of each active name filter, so a page shows names and not
// keys: Vendors in the filter's order, each once (never nil), and Product when VProduct is set.
// Built is false while the names were never built (a name filter then finds nothing, and the
// page says why).
type FilterNames struct {
	Built   bool          `json:"built"`
	Vendors []VendorLabel `json:"vendors"`
	Product *NameLabel    `json:"product"`
}

// FilterNames reads whether the names are built and the shown spellings of the filter's vendors
// and product from the names tables; a key they do not hold is shown as itself. ErrBadFilter as
// for CVEs.
func (s *Store) FilterNames(ctx context.Context, f CVEFilter) (FilterNames, error) {
	if _, err := f.check(); err != nil {
		return FilterNames{}, err
	}
	built, err := s.SecNamesBuilt(ctx)
	if err != nil {
		return FilterNames{}, err
	}
	keys := f.vendorKeys()
	out := FilterNames{Built: built, Vendors: make([]VendorLabel, len(keys))}
	shown := map[string]string{"": ""}
	if len(keys) > 0 {
		data, err := json.Marshal(keys)
		if err != nil {
			return FilterNames{}, err
		}
		rows, err := s.q.SecVendorLabels(ctx, data)
		if err != nil {
			return FilterNames{}, db.CleanError(err)
		}
		for _, r := range rows {
			shown[r.VendorKey] = r.Vendor
		}
	}
	name := func(key string) string {
		if n, ok := shown[key]; ok {
			return n
		}
		return key
	}
	for i, k := range keys {
		out.Vendors[i] = VendorLabel{Key: k, Name: name(k)}
	}
	if f.VProduct == "" {
		return out, nil
	}
	vk := f.nameVendor()
	p := NameLabel{VendorKey: vk, Vendor: name(vk), ProductKey: f.VProduct, Product: f.VProduct}
	r, err := s.q.SecNameLabel(ctx, dbq.SecNameLabelParams{VendorKey: vk, ProductKey: f.VProduct})
	switch {
	case err == nil:
		p.Vendor, p.Product = r.Vendor, r.Product
	case !errors.Is(err, sql.ErrNoRows):
		return FilterNames{}, db.CleanError(err)
	}
	out.Product = &p
	return out, nil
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

// cveRows turns a page's rows into list rows and reads their catalogue products and, with
// withLevels, their exploit levels, with one statement each for the page's ids. A CVE's page
// reads its level with its sources (CVEByID), not here.
func (s *Store) cveRows(ctx context.Context, rows []dbq.ListCVEsRow, withLevels bool) ([]CVERow, error) {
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
	if !withLevels {
		return out, nil
	}
	levels, err := s.q.CVEExploitLevels(ctx, data)
	if err != nil {
		return nil, db.CleanError(err)
	}
	for _, l := range levels {
		out[idx[l.CveID]].ExploitLevel = int(l.Level)
	}
	return out, nil
}

// CVESummary reads the list's summary.
func (s *Store) CVESummary(ctx context.Context) (CVESummary, error) {
	r, err := s.q.CVESummary(ctx)
	if err != nil {
		return CVESummary{}, db.CleanError(err)
	}
	return CVESummary{Published: r.Published, WithCPE: r.WithCpe, InKEV: r.InKev, Linked: r.Linked, WithExploit: r.WithExploit}, nil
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
		Severity: r.Severity, Score: r.Score, ScoreSource: r.ScoreSource, Kev: r.Kev, Epss: r.Epss}}, false)
	if err != nil {
		return CVEDetail{}, err
	}
	rows[0].ExploitLevel = int(r.ExploitLevel) // with ExploitSources, from the one row of CVEByID
	d := CVEDetail{CVERow: rows[0], State: r.State, Assigner: r.Assigner, UpdatedAt: timeOf(r.UpdatedAt), CWEs: []string{},
		NVDStatus: r.NvdStatus, NVDModifiedAt: timeOf(r.NvdModifiedAt),
		SSVC: ssvcView(r.SsvcExploitation, r.SsvcAutomatable, r.SsvcTechnicalImpact, r.SsvcAt), RecordPending: r.RecordPending}
	if err := json.Unmarshal(r.Cwes, &d.CWEs); err != nil {
		return CVEDetail{}, err
	}
	if d.CWEs == nil {
		d.CWEs = []string{}
	}
	if err := json.Unmarshal(r.ExploitSources, &d.ExploitSources); err != nil {
		return CVEDetail{}, err
	}
	if d.ExploitSources == nil {
		d.ExploitSources = []string{}
	}
	if d.Exploits, err = s.cveExploits(ctx, r.ID); err != nil {
		return CVEDetail{}, err
	}
	if d.ListsRead, err = s.listsRead(ctx); err != nil {
		return CVEDetail{}, err
	}
	record, err := cvss(r.CvssVersion, r.RecordScore, r.CvssSeverity, r.CvssVector)
	if err != nil {
		return CVEDetail{}, err
	}
	if record != nil {
		d.Record = &RecordScoreView{CVSSView: *record, Source: r.RecordSource}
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

// CVEPageView runs fn with a view of the store bound to one read-only REPEATABLE READ
// transaction, so everything a CVE's page reads through it (CVE, CVEMatches, CVEAffected,
// CVERefused, CVEGitHubPoCs, CVENucleiTemplates) is one view of the database: an import that commits
// meanwhile is wholly in or wholly out, never one revision's match rows with the next one's
// configurations. Every statement of those methods goes through the view's queries; the view
// has no pool, so a method that reached for one would fail rather than silently leave the view.
// fn's error is CVEPageView's.
func (s *Store) CVEPageView(ctx context.Context, fn func(v *Store) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	if err := fn(&Store{q: s.q.WithTx(tx)}); err != nil {
		return err
	}
	return db.CleanError(tx.Commit())
}

// cveMatchesAfterRows is a test seam, nil in production: called in CVEMatches after the match
// rows are read and before their configurations are.
var cveMatchesAfterRows func()

// CVEMatches lists one page of a CVE's CPE match rows, by source and order, with whether more
// pages follow and how many there are. A row that belongs to a stored configuration carries what
// that configuration demands beside it (one statement for the page).
func (s *Store) CVEMatches(ctx context.Context, id string, pageNo int64) (rows []CPEMatchRow, more bool, total int64, err error) {
	got, err := s.q.CVEMatches(ctx, dbq.CVEMatchesParams{CveID: id, PageLimit: PageSize + 1, PageOffset: int32((Page(pageNo) - 1) * PageSize)})
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	if cveMatchesAfterRows != nil {
		cveMatchesAfterRows()
	}
	got, more = page(got)
	rows = make([]CPEMatchRow, len(got))
	type pair struct {
		Source string `json:"source"`
		Ord    int32  `json:"ord"`
	}
	var pairs []pair
	for i, m := range got {
		rows[i] = CPEMatchRow{Source: m.Source, Part: m.Part, Vendor: m.Vendor, Product: m.Product, Version: m.Version,
			Update: m.Update, StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding, EndIncluding: m.EndIncluding,
			EndExcluding: m.EndExcluding, Rest: m.Rest, Pending: m.Pending}
		rows[i].VendorKey, rows[i].ProductKey = secNameKeys(m.Vendor, m.Product)
		if m.OwnerKey != "" {
			rows[i].Owner = &ProductRef{Key: m.OwnerKey, Name: m.OwnerName}
		}
		if m.AffectedEntry.Valid {
			n := int(m.AffectedEntry.Int32)
			rows[i].AffectedEntry = &n
		}
		if m.ConfigurationOrd.Valid {
			p := pair{m.Source, m.ConfigurationOrd.Int32}
			if !slices.Contains(pairs, p) {
				pairs = append(pairs, p)
			}
		}
	}
	if len(pairs) > 0 {
		b, err := json.Marshal(pairs)
		if err != nil {
			return nil, false, 0, err
		}
		cfgs, err := s.q.CVEConfigurations(ctx, dbq.CVEConfigurationsParams{CveID: id, Pairs: b})
		if err != nil {
			return nil, false, 0, db.CleanError(err)
		}
		// Each configuration is decoded once, however many rows of the page point at it; one that
		// does not decode stays nil, as a missing one.
		byKey := make(map[pair]*security.ConfigExpr, len(cfgs))
		for _, c := range cfgs {
			var expr security.ConfigExpr
			if json.Unmarshal(c.Configuration, &expr) == nil {
				byKey[pair{c.Source, c.ConfigurationOrd}] = &expr
			}
		}
		for i, m := range got {
			if m.ConfigurationOrd.Valid {
				rows[i].Condition = conditionOf(byKey[pair{m.Source, m.ConfigurationOrd.Int32}], rows[i])
			}
		}
	}
	total, err = s.q.CountCVEMatches(ctx, id)
	return rows, more, total, db.CleanError(err)
}

// conditionOf reads what a stored configuration (expr, decoded; nil when the row is missing or
// does not decode) demands beside the match row m. nil: the row applies as it stands. Anything
// the page cannot spell out is Unclear, with no groups (never null).
func conditionOf(expr *security.ConfigExpr, m CPEMatchRow) *Condition {
	unclear := &Condition{Groups: []ConditionGroup{}, Unclear: true}
	if expr == nil {
		return unclear
	}
	groups, ok := expr.Requires(security.CPEMatch{Source: m.Source, Part: m.Part, Vendor: m.Vendor, Product: m.Product,
		Version: m.Version, Update: m.Update, StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding,
		EndIncluding: m.EndIncluding, EndExcluding: m.EndExcluding, Rest: m.Rest})
	if !ok {
		return unclear
	}
	if len(groups) == 0 {
		return nil
	}
	c := &Condition{Groups: make([]ConditionGroup, len(groups))}
	for i, g := range groups {
		shown := g[:min(len(g), conditionNames)]
		names := make([]ConditionName, len(shown))
		for j, n := range shown {
			names[j] = ConditionName{Part: n.Part, Vendor: n.Vendor, Product: n.Product, Version: n.Version, Update: n.Update,
				StartIncluding: n.StartIncluding, StartExcluding: n.StartExcluding, EndIncluding: n.EndIncluding,
				EndExcluding: n.EndExcluding, Rest: n.Rest}
		}
		c.Groups[i] = ConditionGroup{Names: names, More: len(g) - len(shown)}
	}
	return c
}

// CVEAffected lists one page of a CVE record's "affected" statements with whether more pages
// follow and how many there are: the publisher's first, then each ADP container's, in the
// record's order. A row has keys only when the publisher's own list names it and it counts.
func (s *Store) CVEAffected(ctx context.Context, id string, pageNo int64) (rows []AffectedRow, more bool, total int64, err error) {
	got, err := s.q.CVEAffected(ctx, dbq.CVEAffectedParams{CveID: id, PageLimit: PageSize + 1, PageOffset: int32((Page(pageNo) - 1) * PageSize)})
	if err != nil {
		return nil, false, 0, db.CleanError(err)
	}
	got, more = page(got)
	rows = make([]AffectedRow, len(got))
	for i, a := range got {
		rows[i] = AffectedRow{Vendor: a.Vendor, Product: a.Product, DefaultStatus: a.DefaultStatus, Version: a.Version,
			LessThan: a.LessThan, LessThanOrEqual: a.LessThanOrEqual, VersionType: a.VersionType, Status: a.Status,
			Source: a.Source, EntryOrd: int(a.EntryOrd), Container: a.Container, Platforms: []string{}, Changes: []security.StatusChange{},
			Pending: a.Pending}
		if err := json.Unmarshal(a.Platforms, &rows[i].Platforms); err != nil || rows[i].Platforms == nil {
			rows[i].Platforms = []string{}
		}
		// Changes that do not decode are never "none", which would show the status as settled: they
		// are the one unknown change the CVE list's reader writes for changes it cannot read.
		if err := json.Unmarshal(a.Changes, &rows[i].Changes); err != nil {
			rows[i].Changes = []security.StatusChange{{At: "", Status: "unknown"}}
		} else if rows[i].Changes == nil {
			rows[i].Changes = []security.StatusChange{}
		}
		if a.Named && a.Counts { // a row the names do not count would link to a list without this CVE
			rows[i].VendorKey, rows[i].ProductKey = secNameKeys(a.Vendor, a.Product)
		}
	}
	total, err = s.q.CountCVEAffected(ctx, id)
	return rows, more, total, db.CleanError(err)
}

// RefusedRow is one CPE name of a CVE that the cpe package refused (sec_cpe_refused): nothing is
// matched against it; it says the source named something that could not be read. Vulnerable is
// false for a name that was only a requirement.
type RefusedRow struct {
	Source     string `json:"source"`
	Container  string `json:"container"`
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
}

// refusedShown is the most refused names a CVE's page lists.
const refusedShown = 20

// CVERefused lists the first refusedShown CPE names of a CVE the cpe package refused, by source
// and order, and how many there are. The rows are never nil.
func (s *Store) CVERefused(ctx context.Context, id string) (rows []RefusedRow, total int64, err error) {
	got, err := s.q.CVERefused(ctx, dbq.CVERefusedParams{CveID: id, PageLimit: refusedShown})
	if err != nil {
		return nil, 0, db.CleanError(err)
	}
	rows = make([]RefusedRow, len(got))
	for i, r := range got {
		rows[i] = RefusedRow(r)
	}
	total, err = s.q.CountCVERefused(ctx, id)
	if err != nil {
		return nil, 0, db.CleanError(err)
	}
	return rows, total, nil
}

// EOLReleaseRow is one release cycle of an endoflife.date product, in the file's order; dates
// are YYYY-MM-DD and nil when the file has none.
type EOLReleaseRow struct {
	Cycle        string  `json:"cycle"`
	Label        string  `json:"label"`
	ReleaseDate  *string `json:"release_date"`
	EOLFrom      *string `json:"eol_from"`
	EOASFrom     *string `json:"eoas_from"`
	IsEOL        bool    `json:"is_eol"`
	IsMaintained bool    `json:"is_maintained"`
	IsLTS        bool    `json:"is_lts"`
	Latest       string  `json:"latest"`
	LatestDate   *string `json:"latest_date"`
}

// EOLProductRow is one endoflife.date product: Releases is how many cycles it has, Supported
// how many of them are supported today (not end of life, and an end date after today or a file
// that marks the release maintained), Unknown how many are not end of life but have no date and
// are not marked maintained (support not known), NextEOL the soonest end date after today among
// the supported (YYYY-MM-DD, nil when none has one), CPEs are "a:f5:nginx" texts, and Products are the
// living catalogue products that own one of its CPE names.
type EOLProductRow struct {
	Name      string       `json:"name"`
	Label     string       `json:"label"`
	Category  string       `json:"category"`
	Link      string       `json:"link"`
	Releases  int          `json:"releases"`
	Supported int          `json:"supported"`
	Unknown   int          `json:"unknown"`
	NextEOL   *string      `json:"next_eol"`
	CPEs      []string     `json:"cpes"`
	Products  []ProductRef `json:"products"`
}

// eolRow reads a statement's end-of-life product row.
func eolRow(name, label, category, link string, releases, supported, unknown int64, next string, cpes, products json.RawMessage) (EOLProductRow, error) {
	r := EOLProductRow{Name: name, Label: label, Category: category, Link: link, Releases: int(releases),
		Supported: int(supported), Unknown: int(unknown), NextEOL: dayPtr(next), CPEs: []string{}, Products: []ProductRef{}}
	if err := json.Unmarshal(cpes, &r.CPEs); err != nil {
		return EOLProductRow{}, err
	}
	if err := json.Unmarshal(products, &r.Products); err != nil {
		return EOLProductRow{}, err
	}
	return r, nil
}

// EOLProducts lists every end-of-life product by name. "Today" is the UTC day of the given time.
func (s *Store) EOLProducts(ctx context.Context, today time.Time) ([]EOLProductRow, error) {
	got, err := s.q.ListEOLProducts(ctx, utcDay(today))
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]EOLProductRow, len(got))
	for i, g := range got {
		if out[i], err = eolRow(g.Name, g.Label, g.Category, g.Link, g.Releases, g.Supported, g.Unknown, g.NextEol, g.Cpes, g.Products); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// dayPtr is a statement's YYYY-MM-DD text as the JSON's date: nil when the text is empty.
func dayPtr(d string) *string {
	if d == "" {
		return nil
	}
	return &d
}

// utcDay is the UTC calendar day of t, as the date statements take it.
func utcDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// EOLProduct reads one end-of-life product and its release cycles in the file's order;
// ErrNotFound when there is no such product.
func (s *Store) EOLProduct(ctx context.Context, name string, today time.Time) (EOLProductRow, []EOLReleaseRow, error) {
	g, err := s.q.EOLProductByName(ctx, dbq.EOLProductByNameParams{Name: name, Today: utcDay(today)})
	if errors.Is(err, sql.ErrNoRows) {
		return EOLProductRow{}, nil, ErrNotFound
	}
	if err != nil {
		return EOLProductRow{}, nil, db.CleanError(err)
	}
	p, err := eolRow(g.Name, g.Label, g.Category, g.Link, g.Releases, g.Supported, g.Unknown, g.NextEol, g.Cpes, g.Products)
	if err != nil {
		return EOLProductRow{}, nil, err
	}
	rels, err := s.eolReleases(ctx, name)
	return p, rels, err
}

// eolReleases reads a product's release cycles; an empty list, never nil.
func (s *Store) eolReleases(ctx context.Context, name string) ([]EOLReleaseRow, error) {
	got, err := s.q.EOLReleases(ctx, name)
	if err != nil {
		return nil, db.CleanError(err)
	}
	day := dayPtr
	out := make([]EOLReleaseRow, len(got))
	for i, r := range got {
		out[i] = EOLReleaseRow{Cycle: r.Cycle, Label: r.Label, ReleaseDate: day(r.ReleaseDate), EOLFrom: day(r.EolFrom),
			EOASFrom: day(r.EoasFrom), IsEOL: r.IsEol, IsMaintained: r.IsMaintained, IsLTS: r.IsLts, Latest: r.Latest,
			LatestDate: day(r.LatestDate)}
	}
	return out, nil
}

// EntryEOL is an end-of-life product of a catalogue product, with its release cycles.
type EntryEOL struct {
	Name     string          `json:"name"`
	Label    string          `json:"label"`
	Link     string          `json:"link"`
	Releases []EOLReleaseRow `json:"releases"`
}

// EntrySecurity is what a catalogue product's page shows about security: how many published
// CVEs name the product, how many of those are in the KEV list and how many have a public
// exploit or stronger (exploit evidence of level 2 or more), the newest of them and the
// end-of-life products that name one of its CPE names.
type EntrySecurity struct {
	CVEs     int64      `json:"cves"`
	KEV      int64      `json:"kev"`
	Exploits int64      `json:"exploits"`
	Newest   []CVERow   `json:"newest"`
	EOL      []EntryEOL `json:"eol"`
}

// newestCVEs is how many CVEs the product's page shows; a preview; the section links to the
// full list filtered by the product.
const newestCVEs = 10

// EntrySecurity reads a product's security section; ErrNotFound for a key that is no product
// (a retired one is found). A product with no security rows answers zeros and empty lists.
func (s *Store) EntrySecurity(ctx context.Context, productKey string) (EntrySecurity, error) {
	ok, err := s.q.ProductExists(ctx, productKey)
	if err != nil {
		return EntrySecurity{}, db.CleanError(err)
	}
	if !ok {
		return EntrySecurity{}, ErrNotFound
	}
	out := EntrySecurity{Newest: []CVERow{}, EOL: []EntryEOL{}}
	f := CVEFilter{Product: productKey}
	if out.CVEs, err = s.CountCVEs(ctx, f); err != nil {
		return EntrySecurity{}, err
	}
	if out.KEV, err = s.CountCVEs(ctx, CVEFilter{Product: productKey, KEV: true}); err != nil {
		return EntrySecurity{}, err
	}
	if out.Exploits, err = s.CountCVEs(ctx, CVEFilter{Product: productKey, Exploit: publicExploit}); err != nil {
		return EntrySecurity{}, err
	}
	rows, _, err := s.CVEs(ctx, f, 1)
	if err != nil {
		return EntrySecurity{}, err
	}
	out.Newest = rows[:min(len(rows), newestCVEs)]
	prods, err := s.q.EntryEOLProducts(ctx, productKey)
	if err != nil {
		return EntrySecurity{}, db.CleanError(err)
	}
	for _, p := range prods {
		rels, err := s.eolReleases(ctx, p.Name)
		if err != nil {
			return EntrySecurity{}, err
		}
		out.EOL = append(out.EOL, EntryEOL{Name: p.Name, Label: p.Label, Link: p.Link, Releases: rels})
	}
	return out, nil
}
