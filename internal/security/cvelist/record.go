// Package cvelist reads the CVE list (cvelistV5): finds the newest release on GitHub, downloads
// its archive, walks the records of the archive and reads one record.
package cvelist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

var idPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type description struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type cvssData struct {
	Version  string  `json:"version"`
	Score    float64 `json:"baseScore"`
	Severity string  `json:"baseSeverity"`
	Vector   string  `json:"vectorString"`
}

// metric is one entry of a container's metrics. Other is read only for SSVC, and leniently (see
// ssvc): its shape must never cost the record.
type metric struct {
	Other json.RawMessage `json:"other"`
	V40   *cvssData       `json:"cvssV4_0"`
	V31   *cvssData       `json:"cvssV3_1"`
	V30   *cvssData       `json:"cvssV3_0"`
	V20   *cvssData       `json:"cvssV2_0"`
}

// affected is one entry of a container's affected list. Platforms and a version's Changes are
// read leniently (see platforms and changes): their shape must never cost the record.
type affected struct {
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	DefaultStatus string `json:"defaultStatus"`
	Versions      []struct {
		Version         string          `json:"version"`
		LessThan        string          `json:"lessThan"`
		LessThanOrEqual string          `json:"lessThanOrEqual"`
		VersionType     string          `json:"versionType"`
		Status          string          `json:"status"`
		Changes         json.RawMessage `json:"changes"`
	} `json:"versions"`
	CPEs      []string        `json:"cpes"`
	Platforms json.RawMessage `json:"platforms"`
}

type container struct {
	Provider        json.RawMessage      `json:"providerMetadata"` // read leniently (see shortName)
	Title           string               `json:"title"`
	Descriptions    []description        `json:"descriptions"`
	RejectedReasons []description        `json:"rejectedReasons"`
	Affected        []affected           `json:"affected"`
	CPEApplicab     []security.RawConfig `json:"cpeApplicability"`
	Metrics         []metric             `json:"metrics"`
	ProblemTypes    []struct {
		Descriptions []struct {
			CWEID string `json:"cweId"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
}

type record struct {
	Meta struct {
		ID        string `json:"cveId"`
		Assigner  string `json:"assignerShortName"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
		Updated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA container   `json:"cna"`
		ADP []container `json:"adp"`
	} `json:"containers"`
}

// parseTime reads a record's time; "" is no time. A time before year 1 (in UTC) is an error:
// Go parses year 0000, Postgres refuses it, and one such time would fail its whole batch.
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		// Some records carry no zone; they are UTC.
		if t, err = time.ParseInLocation("2006-01-02T15:04:05.999999999", s, time.UTC); err != nil {
			return time.Time{}, err
		}
	}
	if t = t.UTC(); t.Year() < 1 {
		return time.Time{}, fmt.Errorf("%q is before year 1", s)
	}
	return t, nil
}

// english is the first value whose lang starts with "en", else the first value.
func english(list []description) string {
	for _, d := range list {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			return d.Value
		}
	}
	if len(list) > 0 {
		return list[0].Value
	}
	return ""
}

func pick(d *cvssData, v2 bool) security.CVSS {
	sev := strings.ToLower(d.Severity)
	if sev == "" && v2 {
		switch {
		case d.Score < 4.0:
			sev = "low"
		case d.Score < 7.0:
			sev = "medium"
		default:
			sev = "high"
		}
	}
	return security.CVSS{Version: d.Version, Score: d.Score, Severity: sev, Vector: d.Vector}
}

// score is the newest CVSS version present in the metrics.
func score(metrics []metric) (security.CVSS, bool) {
	for v := 0; v < 4; v++ {
		for _, m := range metrics {
			d := [4]*cvssData{m.V40, m.V31, m.V30, m.V20}[v]
			if d != nil && d.Version != "" {
				return pick(d, v == 3), true
			}
		}
	}
	return security.CVSS{}, false
}

// ssvcValues are the values the store accepts, by the key CISA gives them under.
var ssvcValues = map[string][]string{
	"exploitation":     {"none", "poc", "active"},
	"automatable":      {"yes", "no"},
	"technical impact": {"partial", "total"},
}

// ssvc is the first SSVC metric of the first CISA-ADP container. refused says that a value was
// outside the allowed ones or not a string (and left as ""), or that the metric's content is
// there but not an object; the metric's other values are kept, and a later SSVC metric is never read in its
// place. A timestamp that does not parse, or is before year 1, leaves At zero.
//
// Everything here is decoded leniently from the raw JSON: a providerMetadata, a metric's other or
// its content of an odd shape costs the SSVC assessment at most, never the record.
func ssvc(adp []container) (s security.SSVC, refused bool) {
	for i := range adp {
		if shortName(&adp[i]) != "CISA-ADP" {
			continue
		}
		for _, m := range adp[i].Metrics {
			var other struct {
				Type    string          `json:"type"`
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(m.Other, &other) != nil || other.Type != "ssvc" {
				continue
			}
			var content struct {
				Options   []json.RawMessage `json:"options"`
				Timestamp json.RawMessage   `json:"timestamp"`
			}
			if other.Content != nil && json.Unmarshal(other.Content, &content) != nil {
				return security.SSVC{}, true
			}
			for _, raw := range content.Options {
				var opt map[string]json.RawMessage
				if json.Unmarshal(raw, &opt) != nil {
					refused = true
					continue
				}
				for k, rv := range opt {
					key := strings.ToLower(k)
					allowed, known := ssvcValues[key]
					if !known {
						continue
					}
					var v string
					if json.Unmarshal(rv, &v) != nil {
						refused = true
						continue
					}
					val := strings.ToLower(strings.TrimSpace(v))
					if !slices.Contains(allowed, val) {
						refused = true
						continue
					}
					switch key {
					case "exploitation":
						s.Exploitation = val
					case "automatable":
						s.Automatable = val
					default:
						s.TechnicalImpact = val
					}
				}
			}
			var ts string
			if json.Unmarshal(content.Timestamp, &ts) == nil {
				s.At, _ = parseTime(ts)
			}
			return s, refused
		}
	}
	return security.SSVC{}, false
}

// shortName is the container's providerMetadata.shortName, read leniently: "" when it is not
// there or not a string, or providerMetadata is not an object.
func shortName(c *container) string {
	var provider struct {
		ShortName string `json:"shortName"`
	}
	if json.Unmarshal(c.Provider, &provider) != nil {
		return ""
	}
	return provider.ShortName
}

func skipName(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || strings.EqualFold(s, "n/a")
}

// platforms reads an entry's platforms leniently: anything but a list is none, and an element
// that is not a string is left out. nil when none is left.
func platforms(raw json.RawMessage) []string {
	var list []any
	if json.Unmarshal(raw, &list) != nil {
		return nil
	}
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// unknownChange stands for a version's changes that cannot be read.
var unknownChange = security.StatusChange{At: "", Status: "unknown"}

// changes reads a version's changes leniently: absent, null or an empty list is none (nil);
// anything but a list of objects each with a string at and a string status is the one change
// unknownChange.
func changes(raw json.RawMessage) []security.StatusChange {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var list []map[string]any
	if json.Unmarshal(raw, &list) != nil {
		return []security.StatusChange{unknownChange}
	}
	var out []security.StatusChange
	for _, m := range list {
		at, okAt := m["at"].(string)
		status, okStatus := m["status"].(string)
		if !okAt || !okStatus {
			return []security.StatusChange{unknownChange}
		}
		out = append(out, security.StatusChange{At: at, Status: status})
	}
	return out
}

// counters are the positions that run on through the containers of one source.
type counters struct{ entry, configuration, refused int }

// refuse appends a refused name of the source to c, numbered on through its containers. Its
// container has each U+0000 replaced by U+FFFD, as its criteria: a name that does not read must
// not cost a record that has nothing else holding the container's name.
func refuse(c *security.CVE, n *counters, container string, r security.RefusedName) {
	r.Ord, r.Container = n.refused, strings.ReplaceAll(container, "\x00", "\uFFFD")
	n.refused++
	c.Refused = append(c.Refused, r)
}

// readContainer appends what one container of the given source says to c: the rows and CPE
// names of its affected entries, then its cpeApplicability, and the CPE names ReadCPEMatch
// refused (c.Refused). It returns how many it refused.
func readContainer(c *security.CVE, source string, ct *container, n *counters) (refused int) {
	name := shortName(ct)
	for i := range ct.Affected {
		refused += readAffected(c, source, name, n, &ct.Affected[i])
		n.entry++
	}
	for _, raw := range ct.CPEApplicab {
		ord := n.configuration // this configuration's own copy, so each match points at its own
		n.configuration++
		matches, expr, keep, bad := security.ReadConfigurationRefused(source, ord, raw)
		refused += len(bad)
		for _, r := range bad {
			refuse(c, n, name, r)
		}
		if keep {
			c.Configurations = append(c.Configurations, security.Configuration{Source: source, Ord: ord, Container: name, Expr: expr})
			for j := range matches {
				matches[j].ConfigurationOrd = &ord
			}
		}
		c.CPEs = append(c.CPEs, matches...)
	}
	return refused
}

// readAffected appends one affected entry, at position ord of its source, to c. Its CPE names are
// matches pointing at it. It gives rows when it is the publisher's with a usable product name, or
// when it lists a CPE name (the rows are then only for the matches: ForMatchOnly): one per
// version, or one with no version when it has none. The entry is at position n.entry of its
// source. It appends the CPE strings ReadCPEMatch refused to c.Refused and returns how many.
func readAffected(c *security.CVE, source, container string, n *counters, a *affected) (refused int) {
	ord := n.entry
	for _, s := range a.CPEs {
		m, err := security.ReadCPEMatch(source, s, "", "", "", "")
		if err != nil {
			refused++
			entry := ord
			refuse(c, n, container, security.RefusedName{Source: source, Vulnerable: true, AffectedEntry: &entry,
				Criteria: security.RefusedCriteria(s)})
			continue
		}
		m.AffectedEntry = &ord
		c.CPEs = append(c.CPEs, m)
	}
	named := source == "cna" && !skipName(a.Product)
	if !named && len(a.CPEs) == 0 {
		return refused
	}
	row := security.NameAffected{Vendor: a.Vendor, Product: a.Product, DefaultStatus: a.DefaultStatus,
		Source: source, EntryOrd: ord, Container: container, Platforms: platforms(a.Platforms), ForMatchOnly: !named}
	if len(a.Versions) == 0 {
		c.Affected = append(c.Affected, row)
		return refused
	}
	for _, v := range a.Versions {
		r := row
		r.Version, r.LessThan, r.LessThanOrEqual, r.VersionType, r.Status = v.Version, v.LessThan, v.LessThanOrEqual, v.VersionType, v.Status
		r.Changes = changes(v.Changes)
		c.Affected = append(c.Affected, r)
	}
	return refused
}

// Parse reads one CVE record (format 5.x): the publisher's container (source "cna"), then each
// ADP container (source "adp"), in the record's order. Within a source, entries of affected and
// configurations of cpeApplicability are numbered on through its containers. A configuration that
// says more than its vulnerable names do is kept in Configurations, its matches pointing at it;
// an operator of any JSON type never costs the record (see security.RawOperator).
// cpeRefused counts CPE strings ReadCPEMatch refused, vulnerable or not. A record with U+0000 in
// a text it stores is refused: the database would refuse its whole batch.
func Parse(raw []byte) (c security.CVE, cpeRefused int, err error) {
	c, cpeRefused, _, err = parseChecked(raw)
	return c, cpeRefused, err
}

// parseChecked is Parse that also says whether the record had an SSVC value outside the allowed
// ones.
func parseChecked(raw []byte) (c security.CVE, cpeRefused int, ssvcRefused bool, err error) {
	c, cpeRefused, ssvcRefused, err = parse(raw)
	if err == nil && security.HasNUL(c) {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: %s: a text holds the character U+0000", c.ID)
	}
	return c, cpeRefused, ssvcRefused, err
}

func parse(raw []byte) (c security.CVE, cpeRefused int, ssvcRefused bool, err error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: not a record: %w", err)
	}
	id := r.Meta.ID
	if !idPattern.MatchString(id) {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: %q is not a CVE id", id)
	}
	state := strings.ToLower(r.Meta.State)
	if state != "published" && state != "rejected" {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: %s: state %q", id, r.Meta.State)
	}
	sum := sha256.Sum256(raw)
	c = security.CVE{ID: id, State: state, Assigner: r.Meta.Assigner, Hash: hex.EncodeToString(sum[:])}
	if c.Published, err = parseTime(r.Meta.Published); err != nil {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: %s: datePublished: %w", id, err)
	}
	if c.Updated, err = parseTime(r.Meta.Updated); err != nil {
		return security.CVE{}, 0, false, fmt.Errorf("cvelist: %s: dateUpdated: %w", id, err)
	}
	cna := &r.Containers.CNA
	c.Title = cna.Title
	c.Summary = english(cna.Descriptions)
	if c.Summary == "" {
		c.Summary = english(cna.RejectedReasons)
	}
	seen := map[string]bool{}
	for _, p := range cna.ProblemTypes {
		for _, d := range p.Descriptions {
			if d.CWEID != "" && !seen[d.CWEID] {
				seen[d.CWEID] = true
				c.CWEs = append(c.CWEs, d.CWEID)
			}
		}
	}
	if s, ok := score(cna.Metrics); ok {
		c.CVSS, c.CVSSSource = s, "cna"
	} else {
		var all []metric
		for _, a := range r.Containers.ADP {
			all = append(all, a.Metrics...)
		}
		if s, ok := score(all); ok {
			c.CVSS, c.CVSSSource = s, "adp"
		}
	}
	if state == "rejected" {
		return c, 0, false, nil
	}
	c.SSVC, ssvcRefused = ssvc(r.Containers.ADP)
	cpeRefused = readContainer(&c, "cna", cna, &counters{})
	var adp counters
	for i := range r.Containers.ADP {
		cpeRefused += readContainer(&c, "adp", &r.Containers.ADP[i], &adp)
	}
	return c, cpeRefused, ssvcRefused, nil
}
