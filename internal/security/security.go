// Package security holds the values of the public security lists (CVE list, NVD, CISA KEV,
// EPSS, endoflife.date, and the exploit lists Exploit-DB, Metasploit and PoC-in-GitHub) that
// the readers produce and the importers store.
package security

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
)

// Feed names a list; the names are the values of sec_feeds.name.
type Feed string

const (
	CVEList Feed = "cvelist"
	NVD     Feed = "nvd"
	KEV     Feed = "kev"
	EPSS    Feed = "epss"
	EOL     Feed = "eol"

	ExploitDB  Feed = "exploitdb"
	Metasploit Feed = "metasploit"
	PoCGitHub  Feed = "pocgithub"
)

// Feeds is the order of the cards.
var Feeds = []Feed{CVEList, NVD, KEV, EPSS, EOL, ExploitDB, Metasploit, PoCGitHub}

// The levels of exploit evidence, weakest first; a CVE's level is the strongest of what is known
// about it. The numbers are stored (sec_exploits.level, sec_exploit_levels.level).
const (
	LevelUnverified = 1 // a PoC-in-GitHub repository
	LevelPoC        = 2 // an Exploit-DB entry, a Metasploit module of another type, SSVC "poc"
	LevelWeaponised = 3 // a Metasploit module of type exploit
	LevelExploited  = 4 // a CISA KEV entry, SSVC "active"
)

// Exploit is one entry of an exploit list for one CVE. Published is YYYY-MM-DD or "".
// Details is the entry as the source gave it, a JSON object.
type Exploit struct {
	CVE, SourceID, Title, URL, Published string
	Level                                int
	Details                              json.RawMessage
}

// ExploitStats counts a reader's entries: all it read, those that name no CVE, those left out
// (no id of their own, U+0000 in a text, unreadable).
type ExploitStats struct{ Entries, WithoutCVE, Skipped int }

// SSVC is CISA's assessment in a CVE record; "" for a value CISA did not give.
type SSVC struct {
	Exploitation, Automatable, TechnicalImpact string // none|poc|active, yes|no, partial|total
	At                                         time.Time
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// NormalCVE upper-cases and trims s; ok is false unless it matches ^CVE-[0-9]{4}-[0-9]{4,}$.
func NormalCVE(s string) (id string, ok bool) {
	id = strings.ToUpper(strings.TrimSpace(s))
	if !cveID.MatchString(id) {
		return "", false
	}
	return id, true
}

// ExploitHasNUL says whether e cannot be stored: U+0000 in one of its texts, or in a key or a
// text anywhere inside Details once decoded (so the JSON escape \u0000 counts, and the six
// characters of an escaped backslash followed by u0000 do not). Details that are not JSON count
// too; empty Details are stored as {} and do not.
func ExploitHasNUL(e Exploit) bool {
	if HasNUL(e) {
		return true
	}
	if len(e.Details) == 0 {
		return false
	}
	var v any
	if err := json.Unmarshal(e.Details, &v); err != nil {
		return true
	}
	return jsonHasNUL(v)
}

// CleanDetails turns a source's entry into the Details that can be stored: it decodes raw
// (numbers kept as written: json.Decoder.UseNumber), requires a JSON object, and marshals it
// again without HTML escaping, so the bytes are valid UTF-8 with no lone surrogates whatever
// the source sent. ok is false when raw is not one JSON object or holds U+0000 in a key or a
// text (as ExploitHasNUL finds it), or a number anywhere inside it that Postgres numeric might
// refuse (see numberUnstorable).
func CleanDetails(raw json.RawMessage) (clean json.RawMessage, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err == nil || !errors.Is(err, io.EOF) {
		return nil, false
	}
	obj, isObject := v.(map[string]any)
	if !isObject || jsonHasNUL(obj) || jsonNumberUnstorable(obj) {
		return nil, false
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, false
	}
	return json.RawMessage(bytes.TrimRight(out.Bytes(), "\n")), true
}

// jsonHasNUL walks a decoded JSON value: the keys and texts of its objects and arrays.
func jsonHasNUL(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.ContainsRune(v, 0)
	case map[string]any:
		for k, x := range v {
			if strings.ContainsRune(k, 0) || jsonHasNUL(x) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if jsonHasNUL(x) {
				return true
			}
		}
	}
	return false
}

// maxNumberText bounds a number's length in characters and its exponent's magnitude. Postgres
// stores a JSON number as numeric, which holds up to 131,072 digits before the point and 16,383
// after; a number of at most 1,000 characters with an exponent of at most 1,000 either way has
// at most about 2,000 digits on either side, well inside both. The numbers of the real files are
// integers of at most 10 characters (measured on 2026-12-14 on the full import: star counts,
// ids, ports and ranks), well outside the bound.
const maxNumberText = 1000

// numberUnstorable says whether n is a number Postgres numeric might refuse: one float64 cannot
// hold (strconv.ParseFloat's range error, such as 1e999999), one longer than maxNumberText, or
// one whose exponent passes maxNumberText either way. ParseFloat alone is not enough: 1e-20000
// reads as 0 without an error, and numeric refuses its 20,000 digits after the point.
func numberUnstorable(n json.Number) bool {
	s := string(n)
	if len(s) > maxNumberText {
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); errors.Is(err, strconv.ErrRange) {
		return true
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		exp, err := strconv.Atoi(s[i+1:])
		return err != nil || exp > maxNumberText || exp < -maxNumberText
	}
	return false
}

// jsonNumberUnstorable reports a json.Number in v that numberUnstorable finds.
func jsonNumberUnstorable(v any) bool {
	switch v := v.(type) {
	case json.Number:
		return numberUnstorable(v)
	case map[string]any:
		for _, x := range v {
			if jsonNumberUnstorable(x) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if jsonNumberUnstorable(x) {
				return true
			}
		}
	}
	return false
}

// MaxSourceIDBytes is the longest source id a row may have. The id is part of sec_exploits'
// primary key, and a btree index row holds at most about 2,700 bytes. The longest ids measured
// on 2026-12-14 on the full import are 128 bytes (a PoC-in-GitHub owner/repo), 82 (a Metasploit
// module path) and 5 (an Exploit-DB id).
const MaxSourceIDBytes = 512

// TidyExploits is what every row of an exploit list passes before it is stored, whichever list
// read it: one row Postgres refuses fails the whole replace. It returns the rows that can be
// stored, in their order, and stats with the rows it left out added to Skipped (so Skipped then
// counts rows as well as the entries the reader left out):
//   - of rows with the same (CVE, SourceID), the first is kept and the rest are left out (two
//     Metasploit keys with one fullname, one CVE file under two year folders of PoC-in-GitHub's
//     archive);
//   - a row whose SourceID is longer than MaxSourceIDBytes is left out;
//   - a Published that is not a YYYY-MM-DD date of year 1 or later becomes "" (no date; Go
//     parses year 0000, Postgres refuses it); the row is kept.
//
// rows is not changed.
func TidyExploits(rows []Exploit, stats ExploitStats) ([]Exploit, ExploitStats) {
	type key struct{ cve, id string }
	seen := make(map[key]bool, len(rows))
	out := make([]Exploit, 0, len(rows))
	for _, e := range rows {
		k := key{e.CVE, e.SourceID}
		if seen[k] || len(e.SourceID) > MaxSourceIDBytes {
			stats.Skipped++
			continue
		}
		seen[k] = true
		if !storableDate(e.Published) {
			e.Published = ""
		}
		out = append(out, e)
	}
	return out, stats
}

// storableDate says whether s is a YYYY-MM-DD date Postgres stores (year 1 to 9999).
func storableDate(s string) bool {
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Year() >= 1
}

// CVSS is one score; Version "" means none. Severity is lower case ("critical", "high",
// "medium", "low", "none").
type CVSS struct {
	Version  string
	Score    float64
	Severity string
	Vector   string
}

// CPEMatch is one "affected" statement by CPE. Vendor and Product are decoded lowercase
// literals. Version and Update are "" for logical ANY, "-" for logical NA, else the canonical
// CPE 2.3 formatted string (Attr.FormattedString), so a literal "\-" never collides with NA
// "-" and escaped wildcards stay distinct from wildcard patterns. Start* and End* are raw
// strings as NVD or the CNA write them. Rest is edition:language:sw_edition:target_sw:
// target_hw:other as formatted, "" when all are ANY.
type CPEMatch struct {
	Source                                                     string // "nvd", "cna", "adp"
	Part, Vendor, Product, Version, Update                     string // Part: "a", "o" or "h"
	StartIncluding, StartExcluding, EndIncluding, EndExcluding string
	Rest                                                       string
	// ConfigurationOrd is the position of the stored configuration the match came from; nil
	// when its configuration is not stored or it has none.
	ConfigurationOrd *int
	// AffectedEntry is the position of the affected entry whose cpes gave the name; nil when
	// the name did not come from an affected entry's cpes.
	AffectedEntry *int
}

// ReadCPEMatch reads criteria with cpe.Parse. It fails when the string is refused, the part is
// not a, o or h, or vendor or product is not a concrete literal.
func ReadCPEMatch(source, criteria, startIncl, startExcl, endIncl, endExcl string) (CPEMatch, error) {
	n, err := cpe.Parse(criteria)
	if err != nil {
		return CPEMatch{}, err
	}
	part := n.Part().FormattedString()
	if part != "a" && part != "o" && part != "h" {
		return CPEMatch{}, fmt.Errorf("cpe part %q is not a, o or h", part)
	}
	vendor, ok := n.Vendor().Literal()
	if !ok {
		return CPEMatch{}, errors.New("cpe vendor is not a concrete literal")
	}
	product, ok := n.Product().Literal()
	if !ok {
		return CPEMatch{}, errors.New("cpe product is not a concrete literal")
	}
	rest := []cpe.Attr{n.Edition(), n.Language(), n.SWEdition(), n.TargetSW(), n.TargetHW(), n.Other()}
	parts := make([]string, len(rest))
	allAny := true
	for i, a := range rest {
		parts[i] = a.FormattedString()
		allAny = allAny && a.IsAny()
	}
	m := CPEMatch{
		Source: source, Part: part, Vendor: vendor, Product: product,
		Version: attrText(n.Version()), Update: attrText(n.Update()),
		StartIncluding: startIncl, StartExcluding: startExcl, EndIncluding: endIncl, EndExcluding: endExcl,
	}
	if !allAny {
		m.Rest = strings.Join(parts, ":")
	}
	return m, nil
}

// attrText is "" for ANY and the formatted string otherwise (NA is "-").
func attrText(a cpe.Attr) string {
	if a.IsAny() {
		return ""
	}
	return a.FormattedString()
}

// NameAffected is one "affected" statement of a CVE record by name, from the publisher's
// container or an ADP container (Source).
type NameAffected struct {
	Vendor, Product, DefaultStatus, Version, LessThan, LessThanOrEqual, VersionType, Status string
	Source                                                                                  string         // "cna" or "adp"; the store writes "cna" for ""
	EntryOrd                                                                                int            // position of the entry among the record's entries of Source, counted on through its containers
	Container                                                                               string         // short name of the organisation whose container gave the entry
	Platforms                                                                               []string       // the entry's platforms
	Changes                                                                                 []StatusChange // the entry's version status changes
	ForMatchOnly                                                                            bool           // stored only because its entry lists CPE names; no page lists it by name
}

// StatusChange is one change of a version's status as an affected entry writes it.
type StatusChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

// CVE is one record of the CVE list.
type CVE struct {
	ID, State                string // State: "published" or "rejected"
	Published, Updated       time.Time
	Assigner, Title, Summary string
	CWEs                     []string
	CVSS                     CVSS
	CVSSSource               string // "", "cna", "adp"
	SSVC                     SSVC   // CISA's assessment; zero when the record has none
	Affected                 []NameAffected
	CPEs                     []CPEMatch      // Source "cna" or "adp"
	Hash                     string          // sha256 (hex) of the record's file
	Configurations           []Configuration // the record's stored applicability expressions
	Refused                  []RefusedName   // the CPE names the cpe package refused, Source "cna" or "adp"
}

// NVDItem is the NVD's item of one CVE.
type NVDItem struct {
	ID, Status string
	Modified   time.Time
	CVSS       CVSS
	Matches    []CPEMatch
	Hash       string
	// Configurations are the item's stored applicability expressions.
	Configurations []Configuration
	// Refused are the CPE names of the item the cpe package refused (Source "nvd").
	Refused []RefusedName
}

// KEVEntry is one entry of the CISA Known Exploited Vulnerabilities list.
type KEVEntry struct {
	CVE, VendorProject, Product, Name, DateAdded, DueDate string
	Ransomware                                            bool
	ShortDescription, RequiredAction, Notes               string
}

// EPSSScore holds the file's own decimal texts.
type EPSSScore struct{ CVE, Score, Percentile string }

// EOLCPE is one CPE an endoflife.date product names.
type EOLCPE struct{ Part, Vendor, Product string }

// EOLRelease is one release cycle of an endoflife.date product.
type EOLRelease struct {
	Cycle, Label, ReleaseDate, EOLFrom, EOASFrom string
	IsEOL, IsMaintained, IsLTS                   bool
	Latest, LatestDate                           string
}

// EOLProduct is one endoflife.date product.
type EOLProduct struct {
	Name, Label, Category, Link string
	CPEs                        []EOLCPE
	Releases                    []EOLRelease
}

// HasNUL says whether any text in v holds the character U+0000, which Postgres refuses in text
// and in jsonb (one such text fails the whole write of a batch). v is walked whole: its exported
// fields, slices, arrays and pointers.
func HasNUL(v any) bool { return hasNUL(reflect.ValueOf(v)) }

func hasNUL(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		return strings.ContainsRune(v.String(), 0)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && hasNUL(v.Field(i)) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if hasNUL(v.Index(i)) {
				return true
			}
		}
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && hasNUL(v.Elem())
	}
	return false
}
