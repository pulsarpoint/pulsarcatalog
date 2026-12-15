package security

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RawMatch, RawNode and RawConfig are an applicability expression as NVD and a CVE record
// both write it (the same field names in both).
type RawMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding"`
	StartExcluding string `json:"versionStartExcluding"`
	EndIncluding   string `json:"versionEndIncluding"`
	EndExcluding   string `json:"versionEndExcluding"`
}

// RawOperator is an operator as the source writes it. It decodes from any JSON value and never
// fails, so its shape never costs a record or an item: a string is its value, null is "" (none
// given, which reads as OR), and anything else (a number, bool, object or array) is its JSON
// text as written, cut to MaxRawOperator bytes. Such a text is no AND or OR, so
// ReadConfiguration keeps the expression as unreadable.
type RawOperator string

// MaxRawOperator is the most bytes kept of an operator that is not a JSON string.
const MaxRawOperator = 64

// UnmarshalJSON reads any JSON value; it never returns an error.
func (o *RawOperator) UnmarshalJSON(b []byte) error {
	var s string
	switch {
	case string(b) == "null":
		*o = ""
	case json.Unmarshal(b, &s) == nil:
		*o = RawOperator(s)
	default:
		*o = RawOperator(b[:min(len(b), MaxRawOperator)])
	}
	return nil
}

// RawNode is one node of a RawConfig: a list of names joined by Operator.
type RawNode struct {
	Operator RawOperator `json:"operator"`
	Negate   bool        `json:"negate"`
	Matches  []RawMatch  `json:"cpeMatch"`
}

// RawConfig is one configuration as the source writes it: nodes joined by Operator. An operator
// of any JSON type decodes (see RawOperator).
type RawConfig struct {
	Operator RawOperator `json:"operator"`
	Negate   bool        `json:"negate"`
	Nodes    []RawNode   `json:"nodes"`
}

// ConfigMatch is one name of a stored expression. Unreadable holds the criteria as written, each
// U+0000 replaced by U+FFFD, when ReadCPEMatch refused it, and NoCriteria when that text is empty
// (a criteria "", null or missing); the name fields are then empty. A match is readable only when
// Unreadable is empty and it has a Part (Readable): an expression stored before the marker was
// never empty holds a refused criteria as a match with no name at all, and that one is unreadable
// too.
type ConfigMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Unreadable     string `json:"unreadable,omitempty"`
	Part           string `json:"part,omitempty"`
	Vendor         string `json:"vendor,omitempty"`
	Product        string `json:"product,omitempty"`
	Version        string `json:"version,omitempty"`
	Update         string `json:"update,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
	Rest           string `json:"rest,omitempty"`
}

// NoCriteria is the Unreadable of a refused criteria that is empty, null or missing, so the marker
// of a refused name is never empty.
const NoCriteria = "(no criteria)"

// Readable says whether c is a name the cpe package read: no Unreadable marker and a Part.
func (c ConfigMatch) Readable() bool { return c.Unreadable == "" && c.Part != "" }

// ConfigNode is one node of a stored expression.
type ConfigNode struct {
	Operator string        `json:"operator"` // "AND" or "OR"
	Negate   bool          `json:"negate"`
	Matches  []ConfigMatch `json:"matches"`
}

// ConfigExpr is one stored expression. Unreadable says why it could not be kept whole (a cap
// passed, an operator that is not AND or OR); Operator is then "" and Nodes empty.
type ConfigExpr struct {
	Unreadable string       `json:"unreadable,omitempty"`
	Operator   string       `json:"operator,omitempty"`
	Negate     bool         `json:"negate"`
	Nodes      []ConfigNode `json:"nodes,omitempty"`
}

// Configuration is one stored expression of a CVE. Container is the short name of the
// organisation whose container gave it ("" for the NVD).
type Configuration struct {
	Source    string // "nvd", "cna", "adp"
	Ord       int
	Container string
	Expr      ConfigExpr
}

// The caps are four times a figure measured on the full read of 2026-12-15 (the NVD's 25 years
// and the CVE list's release of that day: 454,749 kept expressions, none over a cap). A kept
// expression over one is stored as unreadable, never cut. They are variables so a test can
// lower them.
var (
	// The largest kept expression has 18 nodes (CVE-2025-10907, its publisher's; the NVD's most
	// is 4), but a publisher wrote a plain list of 262 nodes (CVE-2026-14256), which one name
	// that is not vulnerable would make a kept one: the cap follows the larger.
	MaxConfigNodes = 4 * 262
	// CVE-2023-5113 (NVD): 1,133 names in one configuration.
	MaxConfigMatches = 4 * 1133
	// The cap compares the expression as the importer marshals it: CVE-2023-5113's is 126,643
	// bytes (Postgres' own text form of the same JSONB is longer).
	MaxConfigBytes = 4 * 126_643
)

// operator reads an operator without case: "" is OR. ok is false for anything but AND and OR.
func operator(s RawOperator) (op string, ok bool) {
	switch up := strings.ToUpper(string(s)); up {
	case "":
		return "OR", true
	case "AND", "OR":
		return up, true
	}
	return "", false
}

// ReadConfiguration reads one expression. matches are its vulnerable matches that ReadCPEMatch
// reads, in order, with Source set (ConfigurationOrd is the caller's to set). keep says the
// expression says more than matches do and must be stored as expr. refused counts the criteria
// ReadCPEMatch refused, vulnerable or not.
func ReadConfiguration(source string, raw RawConfig) (matches []CPEMatch, expr ConfigExpr, keep bool, refused int) {
	var bad string // the first operator that is not AND or OR, as written
	cfgOp, ok := operator(raw.Operator)
	if !ok {
		bad = string(raw.Operator)
	}
	keep = raw.Negate || !ok || (cfgOp == "AND" && len(raw.Nodes) > 1)

	full := ConfigExpr{Operator: cfgOp, Negate: raw.Negate}
	nodeCount, matchCount := 0, 0
	for _, rn := range raw.Nodes {
		nodeOp, ok := operator(rn.Operator)
		if !ok && bad == "" {
			bad = string(rn.Operator)
		}
		keep = keep || rn.Negate || !ok || (nodeOp == "AND" && len(rn.Matches) > 1)
		node := ConfigNode{Operator: nodeOp, Negate: rn.Negate, Matches: []ConfigMatch{}}
		nodeCount++
		for _, rm := range rn.Matches {
			matchCount++
			keep = keep || !rm.Vulnerable
			m, err := ReadCPEMatch(source, rm.Criteria, rm.StartIncluding, rm.StartExcluding, rm.EndIncluding, rm.EndExcluding)
			if err != nil {
				refused++
				// U+0000 becomes U+FFFD: the database refuses U+0000, and a name that does not read
				// must not cost the whole item or record.
				unreadable := strings.ReplaceAll(rm.Criteria, "\x00", "\uFFFD")
				if unreadable == "" { // an empty marker would read as a readable name
					unreadable = NoCriteria
				}
				node.Matches = append(node.Matches, ConfigMatch{Vulnerable: rm.Vulnerable, Unreadable: unreadable})
				continue
			}
			if rm.Vulnerable {
				matches = append(matches, m)
			}
			node.Matches = append(node.Matches, ConfigMatch{
				Vulnerable: rm.Vulnerable, Part: m.Part, Vendor: m.Vendor, Product: m.Product,
				Version: m.Version, Update: m.Update,
				StartIncluding: m.StartIncluding, StartExcluding: m.StartExcluding,
				EndIncluding: m.EndIncluding, EndExcluding: m.EndExcluding, Rest: m.Rest,
			})
		}
		full.Nodes = append(full.Nodes, node)
	}
	if !keep {
		return matches, ConfigExpr{}, false, refused
	}
	switch {
	case bad != "":
		return matches, ConfigExpr{Unreadable: fmt.Sprintf("operator %q", bad)}, true, refused
	case nodeCount > MaxConfigNodes:
		return matches, ConfigExpr{Unreadable: fmt.Sprintf("over the cap of %d nodes", MaxConfigNodes)}, true, refused
	case matchCount > MaxConfigMatches:
		return matches, ConfigExpr{Unreadable: fmt.Sprintf("over the cap of %d matches", MaxConfigMatches)}, true, refused
	}
	if b, err := json.Marshal(full); err != nil || len(b) > MaxConfigBytes {
		return matches, ConfigExpr{Unreadable: fmt.Sprintf("over the cap of %d bytes", MaxConfigBytes)}, true, refused
	}
	return matches, full, true, refused
}

// holds says whether c is the vulnerable name m: equal in part, vendor, product, version,
// update, the four bounds and rest.
func (c ConfigMatch) holds(m CPEMatch) bool {
	return c.Vulnerable && c.Readable() &&
		c.Part == m.Part && c.Vendor == m.Vendor && c.Product == m.Product &&
		c.Version == m.Version && c.Update == m.Update &&
		c.StartIncluding == m.StartIncluding && c.StartExcluding == m.StartExcluding &&
		c.EndIncluding == m.EndIncluding && c.EndExcluding == m.EndExcluding &&
		c.Rest == m.Rest
}

// Requires says what e demands beside the vulnerable match m: one group per other node, m
// applying only together with a name of every group. ok is false when e cannot be put that
// way, and when a group holds a name that is not Readable (refused, or with no part): such a
// group is never shown as a name. A node that holds m may hold unreadable names beside it.
func (e ConfigExpr) Requires(m CPEMatch) (groups [][]ConfigMatch, ok bool) {
	if e.Unreadable != "" || e.Negate || (e.Operator != "AND" && e.Operator != "OR") {
		return nil, false
	}
	found := false
	holding := make([]bool, len(e.Nodes))
	for i, n := range e.Nodes {
		if n.Negate || (n.Operator != "AND" && n.Operator != "OR") || (n.Operator == "AND" && len(n.Matches) > 1) {
			return nil, false
		}
		for _, c := range n.Matches {
			if c.holds(m) {
				holding[i], found = true, true
			}
		}
	}
	if !found {
		return nil, false
	}
	if e.Operator == "OR" || len(e.Nodes) == 1 {
		return nil, true
	}
	for i, n := range e.Nodes {
		if holding[i] {
			continue
		}
		if len(n.Matches) == 0 { // a group with no name can never be met
			return nil, false
		}
		for _, c := range n.Matches {
			if !c.Readable() {
				return nil, false
			}
		}
		groups = append(groups, n.Matches)
	}
	return groups, true
}
