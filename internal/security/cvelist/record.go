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

type metric struct {
	Other *struct {
		Type    string          `json:"type"`
		Content json.RawMessage `json:"content"`
	} `json:"other"`
	V40 *cvssData `json:"cvssV4_0"`
	V31 *cvssData `json:"cvssV3_1"`
	V30 *cvssData `json:"cvssV3_0"`
	V20 *cvssData `json:"cvssV2_0"`
}

type affected struct {
	Vendor        string `json:"vendor"`
	Product       string `json:"product"`
	DefaultStatus string `json:"defaultStatus"`
	Versions      []struct {
		Version         string `json:"version"`
		LessThan        string `json:"lessThan"`
		LessThanOrEqual string `json:"lessThanOrEqual"`
		VersionType     string `json:"versionType"`
		Status          string `json:"status"`
	} `json:"versions"`
	CPEs []string `json:"cpes"`
}

type applicability struct {
	Negate bool `json:"negate"`
	Nodes  []struct {
		Negate   bool `json:"negate"`
		CPEMatch []struct {
			Vulnerable     bool   `json:"vulnerable"`
			Criteria       string `json:"criteria"`
			StartIncluding string `json:"versionStartIncluding"`
			StartExcluding string `json:"versionStartExcluding"`
			EndIncluding   string `json:"versionEndIncluding"`
			EndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}

type container struct {
	Provider struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Title           string          `json:"title"`
	Descriptions    []description   `json:"descriptions"`
	RejectedReasons []description   `json:"rejectedReasons"`
	Affected        []affected      `json:"affected"`
	CPEApplicab     []applicability `json:"cpeApplicability"`
	Metrics         []metric        `json:"metrics"`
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

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	// Some records carry no zone; they are UTC.
	t, err := time.ParseInLocation("2006-01-02T15:04:05.999999999", s, time.UTC)
	if err != nil {
		return time.Time{}, err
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

// ssvc is the first SSVC metric of the CISA-ADP container. refused says that a value was outside
// the allowed ones (and left as ""). A timestamp that does not parse leaves At zero.
func ssvc(adp []container) (s security.SSVC, refused bool) {
	for i := range adp {
		if adp[i].Provider.ShortName != "CISA-ADP" {
			continue
		}
		for _, m := range adp[i].Metrics {
			if m.Other == nil || m.Other.Type != "ssvc" {
				continue
			}
			var content struct {
				Options   []map[string]string `json:"options"`
				Timestamp string              `json:"timestamp"`
			}
			if json.Unmarshal(m.Other.Content, &content) != nil {
				continue
			}
			for _, opt := range content.Options {
				for k, v := range opt {
					key, val := strings.ToLower(k), strings.ToLower(strings.TrimSpace(v))
					allowed, known := ssvcValues[key]
					if !known {
						continue
					}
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
			s.At, _ = parseTime(content.Timestamp)
			return s, refused
		}
	}
	return security.SSVC{}, false
}

func skipName(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || strings.EqualFold(s, "n/a")
}

// cpes reads the CPE statements of one container (its affected cpes, then its cpeApplicability).
func cpes(source string, c *container, out *[]security.CPEMatch, refused *int) {
	add := func(criteria, si, se, ei, ee string) {
		m, err := security.ReadCPEMatch(source, criteria, si, se, ei, ee)
		if err != nil {
			*refused++
			return
		}
		*out = append(*out, m)
	}
	for _, a := range c.Affected {
		for _, s := range a.CPEs {
			add(s, "", "", "", "")
		}
	}
	for _, blk := range c.CPEApplicab {
		if blk.Negate {
			continue
		}
		for _, n := range blk.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if m.Vulnerable {
					add(m.Criteria, m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding)
				}
			}
		}
	}
}

// Parse reads one CVE record (format 5.x). cpeRefused counts CPE strings ReadCPEMatch refused. A
// record with U+0000 in a text it stores is refused: the database would refuse its whole batch.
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
	for _, a := range cna.Affected {
		if skipName(a.Product) {
			continue
		}
		if len(a.Versions) == 0 {
			c.Affected = append(c.Affected, security.NameAffected{Vendor: a.Vendor, Product: a.Product, DefaultStatus: a.DefaultStatus})
			continue
		}
		for _, v := range a.Versions {
			c.Affected = append(c.Affected, security.NameAffected{Vendor: a.Vendor, Product: a.Product, DefaultStatus: a.DefaultStatus,
				Version: v.Version, LessThan: v.LessThan, LessThanOrEqual: v.LessThanOrEqual, VersionType: v.VersionType, Status: v.Status})
		}
	}
	cpes("cna", cna, &c.CPEs, &cpeRefused)
	for i := range r.Containers.ADP {
		cpes("adp", &r.Containers.ADP[i], &c.CPEs, &cpeRefused)
	}
	return c, cpeRefused, ssvcRefused, nil
}
