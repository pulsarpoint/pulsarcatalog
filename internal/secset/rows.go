package secset

import (
	"encoding/json"
	"fmt"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// The rows of the parts are the contract: one type per part, its fields in the order of the
// spec's parts table, each under the name the spec writes. A text is always written, empty or
// not; a time, a date or a number that is NULL is left out (times and dates are strings the store
// has formatted, "" for NULL); a list is always written, [] when empty.

// Row is one row of a part. PartName is the part that holds it ("matches-2024", "kev", …); ""
// when the row's CVE id has no year.
type Row interface{ PartName() string }

// Decimal is a NUMERIC as Postgres prints it, written as a JSON number with exactly those digits
// ("7.5", "10.0", "0.00043"), never through a float. "" is NULL: give the field omitempty.
type Decimal string

// MarshalJSON writes d as it is; it refuses anything but -?digits(.digits)? in JSON's own form
// (no leading zero but a lone one).
func (d Decimal) MarshalJSON() ([]byte, error) {
	s := string(d)
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	start := i
	for i < len(s) && '0' <= s[i] && s[i] <= '9' {
		i++
	}
	ok := i > start && !(s[start] == '0' && i-start > 1)
	if ok && i < len(s) && s[i] == '.' {
		i++
		frac := i
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
		ok = i > frac
	}
	if !ok || i != len(s) {
		return nil, fmt.Errorf("decimal %q is not a number as Postgres prints it", s)
	}
	return []byte(s), nil
}

// orEmpty is l, or an empty list for nil, so a list is written [] and never null.
func orEmpty[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

// CVE is a row of cves-<year>: a CVE record (sec_cves) with the NVD's item of it (sec_nvd).
// RecordPending says the record has not been read since the last migration that clears the
// marks, NVDPending the same of its NVD item (false when the NVD has none).
type CVE struct {
	ID                  string   `json:"id"`
	State               string   `json:"state"`
	PublishedAt         string   `json:"published_at,omitempty"`
	UpdatedAt           string   `json:"updated_at,omitempty"`
	Assigner            string   `json:"assigner"`
	Title               string   `json:"title"`
	Summary             string   `json:"summary"`
	CWEs                []string `json:"cwes"`
	CVSSVersion         string   `json:"cvss_version"`
	CVSSScore           Decimal  `json:"cvss_score,omitempty"`
	CVSSSeverity        string   `json:"cvss_severity"`
	CVSSVector          string   `json:"cvss_vector"`
	CVSSSource          string   `json:"cvss_source"`
	SSVCExploitation    string   `json:"ssvc_exploitation"`
	SSVCAutomatable     string   `json:"ssvc_automatable"`
	SSVCTechnicalImpact string   `json:"ssvc_technical_impact"`
	SSVCAt              string   `json:"ssvc_at,omitempty"`
	NVDStatus           string   `json:"nvd_status"`
	NVDModifiedAt       string   `json:"nvd_modified_at,omitempty"`
	NVDCVSSVersion      string   `json:"nvd_cvss_version"`
	NVDCVSSScore        Decimal  `json:"nvd_cvss_score,omitempty"`
	NVDCVSSSeverity     string   `json:"nvd_cvss_severity"`
	NVDCVSSVector       string   `json:"nvd_cvss_vector"`
	RecordPending       bool     `json:"record_pending"`
	NVDPending          bool     `json:"nvd_pending"`
}

func (r CVE) PartName() string { return yearly("cves", r.ID) }

// MarshalJSON writes r with its list never null.
func (r CVE) MarshalJSON() ([]byte, error) {
	type plain CVE
	r.CWEs = orEmpty(r.CWEs)
	return marshalLine(plain(r))
}

// Match is a row of matches-<year> (sec_cpe_matches), its version in the published form
// (VersionForm). ConfigurationOrd and AffectedEntry are nil when NULL.
type Match struct {
	CVEID            string `json:"cve_id"`
	Source           string `json:"source"`
	Ord              int    `json:"ord"`
	ConfigurationOrd *int   `json:"configuration_ord,omitempty"`
	AffectedEntry    *int   `json:"affected_entry,omitempty"`
	Part             string `json:"part"`
	Vendor           string `json:"vendor"`
	Product          string `json:"product"`
	VersionForm      string `json:"version_form"`
	Version          string `json:"version"`
	Update           string `json:"update"`
	StartIncluding   string `json:"start_including"`
	StartExcluding   string `json:"start_excluding"`
	EndIncluding     string `json:"end_including"`
	EndExcluding     string `json:"end_excluding"`
	Rest             string `json:"rest"`
}

func (r Match) PartName() string { return yearly("matches", r.CVEID) }

// Configuration is a row of configurations-<year> (sec_cpe_configurations).
type Configuration struct {
	CVEID            string `json:"cve_id"`
	Source           string `json:"source"`
	ConfigurationOrd int    `json:"configuration_ord"`
	Container        string `json:"container"`
	Configuration    Expr   `json:"configuration"`
}

func (r Configuration) PartName() string { return yearly("configurations", r.CVEID) }

// Change is one change of status inside a range of an affected row, as the record gives it.
type Change struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

// Affected is a row of affected-<year> (sec_cna_affected). Named is false for a row whose
// product has no usable name (stored only for its CPE names).
type Affected struct {
	CVEID           string   `json:"cve_id"`
	Source          string   `json:"source"`
	Ord             int      `json:"ord"`
	EntryOrd        int      `json:"entry_ord"`
	Container       string   `json:"container"`
	Named           bool     `json:"named"`
	Vendor          string   `json:"vendor"`
	Product         string   `json:"product"`
	Platforms       []string `json:"platforms"`
	DefaultStatus   string   `json:"default_status"`
	Version         string   `json:"version"`
	LessThan        string   `json:"less_than"`
	LessThanOrEqual string   `json:"less_than_or_equal"`
	VersionType     string   `json:"version_type"`
	Status          string   `json:"status"`
	Changes         []Change `json:"changes"`
}

func (r Affected) PartName() string { return yearly("affected", r.CVEID) }

// MarshalJSON writes r with its lists never null.
func (r Affected) MarshalJSON() ([]byte, error) {
	type plain Affected
	r.Platforms, r.Changes = orEmpty(r.Platforms), orEmpty(r.Changes)
	return marshalLine(plain(r))
}

// Refused is a row of refused (sec_cpe_refused): a CPE name the cpe package refused. Exactly one
// of ConfigurationOrd and AffectedEntry is set.
type Refused struct {
	CVEID            string `json:"cve_id"`
	Source           string `json:"source"`
	Ord              int    `json:"ord"`
	Container        string `json:"container"`
	Vulnerable       bool   `json:"vulnerable"`
	ConfigurationOrd *int   `json:"configuration_ord,omitempty"`
	AffectedEntry    *int   `json:"affected_entry,omitempty"`
	Criteria         string `json:"criteria"`
}

func (r Refused) PartName() string { return "refused" }

// CVEName is a row of cve-names-<year> (sec_cve_names).
type CVEName struct {
	CVEID      string `json:"cve_id"`
	VendorKey  string `json:"vendor_key"`
	ProductKey string `json:"product_key"`
}

func (r CVEName) PartName() string { return yearly("cve-names", r.CVEID) }

// KEV is a row of kev (sec_kev, all its columns).
type KEV struct {
	CVEID            string `json:"cve_id"`
	VendorProject    string `json:"vendor_project"`
	Product          string `json:"product"`
	Name             string `json:"name"`
	DateAdded        string `json:"date_added,omitempty"`
	DueDate          string `json:"due_date,omitempty"`
	Ransomware       bool   `json:"ransomware"`
	ShortDescription string `json:"short_description"`
	RequiredAction   string `json:"required_action"`
	Notes            string `json:"notes"`
}

func (r KEV) PartName() string { return "kev" }

// EPSS is a row of epss (sec_epss).
type EPSS struct {
	CVEID      string  `json:"cve_id"`
	Score      Decimal `json:"score,omitempty"`
	Percentile Decimal `json:"percentile,omitempty"`
}

func (r EPSS) PartName() string { return "epss" }

// Exploit is a row of exploits (sec_exploits, all its columns). Details is the JSON value as the
// database holds it (JSONB: an object's keys reordered, a duplicate key dropped, white space
// gone), not the source's bytes; the encoder writes it compacted.
type Exploit struct {
	CVEID     string          `json:"cve_id"`
	Source    string          `json:"source"`
	SourceID  string          `json:"source_id"`
	Level     int             `json:"level"`
	Title     string          `json:"title"`
	URL       string          `json:"url"`
	Published string          `json:"published,omitempty"`
	Details   json.RawMessage `json:"details"`
}

func (r Exploit) PartName() string { return "exploits" }

// ExploitLevel is a row of exploit-levels (sec_exploit_levels).
type ExploitLevel struct {
	CVEID   string   `json:"cve_id"`
	Level   int      `json:"level"`
	Sources []string `json:"sources"`
	Entries int      `json:"entries"`
}

func (r ExploitLevel) PartName() string { return "exploit-levels" }

// MarshalJSON writes r with its list never null.
func (r ExploitLevel) MarshalJSON() ([]byte, error) {
	type plain ExploitLevel
	r.Sources = orEmpty(r.Sources)
	return marshalLine(plain(r))
}

// Name is a row of names (sec_names, all its columns).
type Name struct {
	VendorKey    string `json:"vendor_key"`
	ProductKey   string `json:"product_key"`
	Vendor       string `json:"vendor"`
	Product      string `json:"product"`
	Search       string `json:"search"`
	CVEs         int    `json:"cves"`
	HasCPE       bool   `json:"has_cpe"`
	HasPublisher bool   `json:"has_publisher"`
}

func (r Name) PartName() string { return "names" }

// Vendor is a row of vendors (sec_vendors, all its columns).
type Vendor struct {
	VendorKey string `json:"vendor_key"`
	Vendor    string `json:"vendor"`
	CVEs      int    `json:"cves"`
}

func (r Vendor) PartName() string { return "vendors" }

// EOLProduct is a row of eol-products (sec_eol_products, all its columns).
type EOLProduct struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Category string `json:"category"`
	Link     string `json:"link"`
}

func (r EOLProduct) PartName() string { return "eol-products" }

// EOLCPE is a row of eol-cpes (sec_eol_cpes, all its columns).
type EOLCPE struct {
	Name    string `json:"name"`
	Part    string `json:"part"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

func (r EOLCPE) PartName() string { return "eol-cpes" }

// EOLRelease is a row of eol-releases (sec_eol_releases, all its columns).
type EOLRelease struct {
	Name         string `json:"name"`
	Ord          int    `json:"ord"`
	Cycle        string `json:"cycle"`
	Label        string `json:"label"`
	ReleaseDate  string `json:"release_date,omitempty"`
	EOLFrom      string `json:"eol_from,omitempty"`
	EOASFrom     string `json:"eoas_from,omitempty"`
	IsEOL        bool   `json:"is_eol"`
	IsMaintained bool   `json:"is_maintained"`
	IsLTS        bool   `json:"is_lts"`
	Latest       string `json:"latest"`
	LatestDate   string `json:"latest_date,omitempty"`
}

func (r EOLRelease) PartName() string { return "eol-releases" }

// Expr is a configuration as published: security.ConfigExpr with each version in its published
// form. An unreadable one is {"unreadable": why, "negate": false}.
type Expr struct {
	Unreadable string `json:"unreadable,omitempty"`
	Operator   string `json:"operator,omitempty"`
	Negate     bool   `json:"negate"`
	Nodes      []Node `json:"nodes,omitempty"`
}

// Node is one node of an Expr (security.ConfigNode).
type Node struct {
	Operator string      `json:"operator"`
	Negate   bool        `json:"negate"`
	Matches  []ExprMatch `json:"matches"`
}

// ExprMatch is one name of an Expr (security.ConfigMatch) with VersionForm. A readable match
// (no Unreadable, a Part) always writes vulnerable, part, vendor, product, version_form and
// version, and leaves out its other empty texts; any other is written {"vulnerable": …,
// "unreadable": …} alone, its mark security.NoCriteria when it has none.
type ExprMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Unreadable     string `json:"unreadable,omitempty"`
	Part           string `json:"part,omitempty"`
	Vendor         string `json:"vendor,omitempty"`
	Product        string `json:"product,omitempty"`
	VersionForm    string `json:"version_form,omitempty"`
	Version        string `json:"version,omitempty"`
	Update         string `json:"update,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
	Rest           string `json:"rest,omitempty"`
}

// MarshalJSON writes m in the shape its readability gives (see ExprMatch).
func (m ExprMatch) MarshalJSON() ([]byte, error) {
	if m.Unreadable != "" || m.Part == "" {
		mark := m.Unreadable
		if mark == "" {
			mark = security.NoCriteria
		}
		return marshalLine(struct {
			Vulnerable bool   `json:"vulnerable"`
			Unreadable string `json:"unreadable"`
		}{m.Vulnerable, mark})
	}
	return marshalLine(struct {
		Vulnerable     bool   `json:"vulnerable"`
		Part           string `json:"part"`
		Vendor         string `json:"vendor"`
		Product        string `json:"product"`
		VersionForm    string `json:"version_form"`
		Version        string `json:"version"`
		Update         string `json:"update,omitempty"`
		StartIncluding string `json:"start_including,omitempty"`
		StartExcluding string `json:"start_excluding,omitempty"`
		EndIncluding   string `json:"end_including,omitempty"`
		EndExcluding   string `json:"end_excluding,omitempty"`
		Rest           string `json:"rest,omitempty"`
	}{m.Vulnerable, m.Part, m.Vendor, m.Product, m.VersionForm, m.Version, m.Update,
		m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding, m.Rest})
}

// VersionForm gives a version as sec_cpe_matches stores it ("" ANY, "-" NA, else the formatted
// string) in the form a reader need not unescape: "any" and "na" with no version, "value" with
// the decoded literal, and "pattern" with the text as stored for a version holding a wildcard,
// or one the cpe package does not read.
func VersionForm(stored string) (form, version string) {
	if stored == "" {
		return "any", ""
	}
	n, err := cpe.Parse("cpe:2.3:a:x:y:" + stored + ":*:*:*:*:*:*:*")
	if err != nil {
		return "pattern", stored
	}
	v := n.Version()
	switch {
	case v.IsAny():
		return "any", ""
	case v.IsNA():
		return "na", ""
	}
	if lit, ok := v.Literal(); ok {
		return "value", lit
	}
	return "pattern", stored
}

// PublishExpr gives a stored expression in its published form: each readable match with its
// version in VersionForm's form, each other match unreadable with a mark that is never empty,
// and an unreadable expression as its reason alone.
func PublishExpr(e security.ConfigExpr) Expr {
	if e.Unreadable != "" {
		return Expr{Unreadable: e.Unreadable}
	}
	out := Expr{Operator: e.Operator, Negate: e.Negate}
	for _, n := range e.Nodes {
		node := Node{Operator: n.Operator, Negate: n.Negate, Matches: make([]ExprMatch, 0, len(n.Matches))}
		for _, m := range n.Matches {
			if !m.Readable() {
				mark := m.Unreadable
				if mark == "" {
					mark = security.NoCriteria
				}
				node.Matches = append(node.Matches, ExprMatch{Vulnerable: m.Vulnerable, Unreadable: mark})
				continue
			}
			form, version := VersionForm(m.Version)
			node.Matches = append(node.Matches, ExprMatch{
				Vulnerable: m.Vulnerable, Part: m.Part, Vendor: m.Vendor, Product: m.Product,
				VersionForm: form, Version: version, Update: m.Update,
				StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding,
				EndIncluding: m.EndIncluding, EndExcluding: m.EndExcluding, Rest: m.Rest,
			})
		}
		out.Nodes = append(out.Nodes, node)
	}
	return out
}
