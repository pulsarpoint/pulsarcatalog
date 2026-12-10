// Package security holds the values of the public security lists (CVE list, NVD, CISA KEV,
// EPSS, endoflife.date) that the readers produce and the importers store.
package security

import (
	"errors"
	"fmt"
	"reflect"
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
)

// Feeds is the order of the cards.
var Feeds = []Feed{CVEList, NVD, KEV, EPSS, EOL}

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
