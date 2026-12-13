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
// text (as ExploitHasNUL finds it), or a number anywhere inside it that float64 cannot hold
// (such as 1e999999), which Postgres numeric would refuse.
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
	if !isObject || jsonHasNUL(obj) || jsonNumberOutOfRange(obj) {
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

// jsonNumberOutOfRange reports a json.Number in v that strconv.ParseFloat finds out of range.
func jsonNumberOutOfRange(v any) bool {
	switch v := v.(type) {
	case json.Number:
		_, err := strconv.ParseFloat(string(v), 64)
		return errors.Is(err, strconv.ErrRange)
	case map[string]any:
		for _, x := range v {
			if jsonNumberOutOfRange(x) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if jsonNumberOutOfRange(x) {
				return true
			}
		}
	}
	return false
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

// NameAffected is one "affected" statement of a CNA record by name.
type NameAffected struct {
	Vendor, Product, DefaultStatus, Version, LessThan, LessThanOrEqual, VersionType, Status string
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
	CPEs                     []CPEMatch // Source "cna" or "adp"
	Hash                     string     // sha256 (hex) of the record's file
}

// NVDItem is the NVD's item of one CVE.
type NVDItem struct {
	ID, Status string
	Modified   time.Time
	CVSS       CVSS
	Matches    []CPEMatch
	Hash       string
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
