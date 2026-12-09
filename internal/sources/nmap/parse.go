// Package nmap parses Nmap's nmap-service-probes file into raw signature records
// (source = "nmap") for raw-to-product mapping curation. It validates the full
// corpus strictly per Nmap's vscan-fileformat grammar before emitting a batch so
// truncated or malformed downloads never replace valid queue entries.
package nmap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The two raw record kinds emitted by the nmap source.
const (
	KindCPE         = "cpe"
	KindProductName = "product_name"
)

// maxProbesSize caps the raw nmap-service-probes file size (Nmap 7.98 is ~2.8 MiB).
var maxProbesSize int64 = 16 << 20

// EvidenceLine is one compact, lossless per-line evidence profile grouped across
// match/softmatch lines with the exact same signature shape.
type EvidenceLine struct {
	Directive      string   `json:"directive"`
	Service        string   `json:"service"`
	ProductName    string   `json:"product_name,omitempty"`
	StaticAppCPEs  []string `json:"static_app_cpes"`
	DynamicAppCPEs []string `json:"dynamic_app_cpes"`
	HasOSOrHWCPE   bool     `json:"has_os_or_hw_cpe,omitempty"`
	LineCount      int      `json:"line_count"`
}

// CPERecord is the JSON document of a source = "nmap", kind = "cpe" record.
type CPERecord struct {
	CPE                    string         `json:"cpe"`
	CPEVendor              string         `json:"cpe_vendor"`
	CPEProduct             string         `json:"cpe_product"`
	MatchCount             int            `json:"match_count"`
	SoftmatchCount         int            `json:"softmatch_count"`
	Services               []string       `json:"services"`
	EvidenceLines          []EvidenceLine `json:"evidence_lines"`
	SingleCPEProductNames  []string       `json:"single_cpe_product_names"`
	CoOccurringCPEs        []string       `json:"co_occurring_cpes"`
	LinesWithDynamicAppCPE int            `json:"lines_with_dynamic_app_cpe"`
}

// ProductNameRecord is the JSON document of a source = "nmap", kind = "product_name" record.
type ProductNameRecord struct {
	Name                   string         `json:"name"`
	Normalized             string         `json:"normalized"`
	MatchCount             int            `json:"match_count"`
	SoftmatchCount         int            `json:"softmatch_count"`
	Services               []string       `json:"services"`
	EvidenceLines          []EvidenceLine `json:"evidence_lines"`
	DistinctCPESets        [][]string     `json:"distinct_cpe_sets"`
	LinesWithNoAppCPE      int            `json:"lines_with_no_app_cpe"`
	LinesWithDynamicAppCPE int            `json:"lines_with_dynamic_app_cpe"`
	LinesWithMultiAppCPE   int            `json:"lines_with_multi_app_cpe"`
}

// DecodeCPE decodes a source = "nmap", kind = "cpe" record document.
func DecodeCPE(doc json.RawMessage) (CPERecord, error) {
	var r CPERecord
	if err := json.Unmarshal(doc, &r); err != nil {
		return CPERecord{}, fmt.Errorf("nmap: cpe document: %w", err)
	}
	return r, nil
}

// DecodeProductName decodes a source = "nmap", kind = "product_name" record document.
func DecodeProductName(doc json.RawMessage) (ProductNameRecord, error) {
	var r ProductNameRecord
	if err := json.Unmarshal(doc, &r); err != nil {
		return ProductNameRecord{}, fmt.Errorf("nmap: product_name document: %w", err)
	}
	return r, nil
}

// ReadFile reads a local nmap-service-probes file and parses it strictly.
func ReadFile(path string) (source.Batch, error) {
	f, err := os.Open(path)
	if err != nil {
		return source.Batch{}, fmt.Errorf("nmap: %w", err)
	}
	defer f.Close()
	data, err := readBounded(f, maxProbesSize)
	if err != nil {
		return source.Batch{}, fmt.Errorf("nmap: %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return Parse(data, "sha256:"+hex.EncodeToString(sum[:]))
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds size cap of %d bytes", limit)
	}
	return data, nil
}

type evidenceKey struct {
	directive    string
	service      string
	productName  string
	staticCPEs   string
	dynamicCPEs  string
	hasOSOrHWCPE bool
}

type cpeAgg struct {
	key            cpe.ApplicationKey
	matchCount     int
	softmatchCount int
	services       map[string]bool
	evidence       map[evidenceKey]*EvidenceLine
	singleCPENames map[string]bool
	coOccurring    map[string]bool
	dynamicLines   int
}

type nameAgg struct {
	normalized     string
	spellings      map[string]int
	matchCount     int
	softmatchCount int
	services       map[string]bool
	evidence       map[evidenceKey]*EvidenceLine
	cpeSets        map[string][]string
	noAppLines     int
	dynamicLines   int
	multiAppLines  int
}

// Parse strictly validates and parses an entire nmap-service-probes corpus into
// deterministic source.Batch records (KindCPE and KindProductName). Any syntax,
// truncation, or corpus-completeness error fails the entire batch.
func Parse(data []byte, version string) (source.Batch, error) {
	if strings.TrimSpace(version) == "" {
		return source.Batch{}, fmt.Errorf("nmap: version is required")
	}
	lines := strings.Split(string(data), "\n")
	var (
		probeCount int
		matchCount int
		cpes       = map[string]*cpeAgg{}
		prodNames  = map[string]*nameAgg{}
	)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		dir, rest := splitFirstWord(trimmed)
		switch dir {
		case "Exclude", "ports", "sslports", "totalwaitms", "tcpwrappedms", "rarity", "fallback":
			if strings.TrimSpace(rest) == "" {
				return source.Batch{}, fmt.Errorf("nmap: line %d: %s missing argument", lineNo, dir)
			}
		case "Probe":
			if err := validateProbeLine(rest); err != nil {
				return source.Batch{}, fmt.Errorf("nmap: line %d: %w", lineNo, err)
			}
			probeCount++
		case "match", "softmatch":
			ml, err := parseMatchLine(dir, rest)
			if err != nil {
				return source.Batch{}, fmt.Errorf("nmap: line %d: %w", lineNo, err)
			}
			if dir == "match" {
				matchCount++
			}
			recordMatchLine(ml, cpes, prodNames)
		default:
			return source.Batch{}, fmt.Errorf("nmap: line %d: unknown directive %q", lineNo, dir)
		}
	}

	if probeCount == 0 {
		return source.Batch{}, fmt.Errorf("nmap: incomplete corpus: no Probe directives found")
	}
	if matchCount == 0 {
		return source.Batch{}, fmt.Errorf("nmap: incomplete corpus: no match directives found")
	}
	if len(cpes) == 0 {
		return source.Batch{}, fmt.Errorf("nmap: incomplete corpus: no application CPEs found")
	}

	var recs []source.Record

	cpeKeys := sortedMapKeys(cpes)
	for _, k := range cpeKeys {
		a := cpes[k]
		doc := CPERecord{
			CPE:                    k,
			CPEVendor:              a.key.Vendor(),
			CPEProduct:             a.key.Product(),
			MatchCount:             a.matchCount,
			SoftmatchCount:         a.softmatchCount,
			Services:               sortedBoolKeys(a.services),
			EvidenceLines:          sortedEvidenceLines(a.evidence),
			SingleCPEProductNames:  sortedBoolKeys(a.singleCPENames),
			CoOccurringCPEs:        sortedBoolKeys(a.coOccurring),
			LinesWithDynamicAppCPE: a.dynamicLines,
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return source.Batch{}, fmt.Errorf("nmap: marshal cpe %q: %w", k, err)
		}
		recs = append(recs, source.Record{Kind: KindCPE, Key: k, Document: b})
	}

	nameKeys := sortedMapKeys(prodNames)
	for _, k := range nameKeys {
		a := prodNames[k]
		sets := make([][]string, 0, len(a.cpeSets))
		setKeys := sortedMapKeys(a.cpeSets)
		for _, sk := range setKeys {
			sets = append(sets, a.cpeSets[sk])
		}
		doc := ProductNameRecord{
			Name:                   bestSpelling(a.spellings),
			Normalized:             a.normalized,
			MatchCount:             a.matchCount,
			SoftmatchCount:         a.softmatchCount,
			Services:               sortedBoolKeys(a.services),
			EvidenceLines:          sortedEvidenceLines(a.evidence),
			DistinctCPESets:        sets,
			LinesWithNoAppCPE:      a.noAppLines,
			LinesWithDynamicAppCPE: a.dynamicLines,
			LinesWithMultiAppCPE:   a.multiAppLines,
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return source.Batch{}, fmt.Errorf("nmap: marshal product_name %q: %w", k, err)
		}
		recs = append(recs, source.Record{Kind: KindProductName, Key: k, Document: b})
	}

	return source.Batch{
		Source:  source.Nmap,
		Version: version,
		Records: recs,
	}, nil
}

type parsedMatch struct {
	directive      string
	service        string
	productName    string // empty when absent or contains '$' template
	staticCPEs     []cpe.ApplicationKey
	staticCPEKeys  []string
	dynamicAppCPEs []string
	hasOSOrHWCPE   bool
}

func validateProbeLine(rest string) error {
	proto, afterProto := splitFirstWord(strings.TrimSpace(rest))
	if proto != "TCP" && proto != "UDP" {
		return fmt.Errorf("probe protocol %q must be TCP or UDP", proto)
	}
	name, afterName := splitFirstWord(strings.TrimSpace(afterProto))
	if name == "" {
		return fmt.Errorf("probe missing name")
	}
	tail := strings.TrimSpace(afterName)
	if len(tail) < 2 || tail[0] != 'q' {
		return fmt.Errorf("probe %q missing q-delimited probe string", name)
	}
	end, ok := scanEscapedDelim(tail, 2, tail[1])
	if !ok {
		return fmt.Errorf("probe %q has unterminated probe string", name)
	}
	opts := strings.Fields(tail[end+1:])
	for _, opt := range opts {
		if opt == "no-payload" {
			continue
		}
		if portStr, ok := strings.CutPrefix(opt, "source="); ok {
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("probe %q has invalid source option %q", name, opt)
			}
			continue
		}
		return fmt.Errorf("probe %q has unknown option %q", name, opt)
	}
	return nil
}

func parseMatchLine(directive, rest string) (parsedMatch, error) {
	service, afterSvc := splitFirstWord(strings.TrimSpace(rest))
	if service == "" {
		return parsedMatch{}, fmt.Errorf("%s missing service name", directive)
	}
	tail := strings.TrimSpace(afterSvc)
	if len(tail) < 2 || tail[0] != 'm' {
		return parsedMatch{}, fmt.Errorf("%s %q missing m-delimited pattern", directive, service)
	}
	end, ok := scanEscapedDelim(tail, 2, tail[1])
	if !ok {
		return parsedMatch{}, fmt.Errorf("%s %q has unterminated pattern", directive, service)
	}
	pos := end + 1
	// Optional regex flags: i (case-insensitive), s (dot matches newline).
	for pos < len(tail) && (tail[pos] == 'i' || tail[pos] == 's') {
		pos++
	}
	if pos < len(tail) && !isASCIIWhitespace(tail[pos]) {
		return parsedMatch{}, fmt.Errorf("%s %q has invalid pattern flag %q", directive, service, tail[pos])
	}

	ml := parsedMatch{
		directive: directive,
		service:   service,
	}
	staticSeen := map[cpe.ApplicationKey]bool{}
	dynamicSeen := map[string]bool{}

	for pos < len(tail) {
		for pos < len(tail) && isASCIIWhitespace(tail[pos]) {
			pos++
		}
		if pos >= len(tail) {
			break
		}
		var tag string
		if strings.HasPrefix(tail[pos:], "cpe:") {
			tag = "cpe:"
		} else {
			switch tail[pos] {
			case 'p', 'v', 'i', 'h', 'o', 'd':
				tag = tail[pos : pos+1]
			default:
				return parsedMatch{}, fmt.Errorf("%s %q has unexpected versioninfo token at %q", directive, service, truncateErr(tail[pos:]))
			}
		}
		delimPos := pos + len(tag)
		if delimPos >= len(tail) {
			return parsedMatch{}, fmt.Errorf("%s %q has unterminated %s field", directive, service, tag)
		}
		delim := tail[delimPos]
		if isASCIIWhitespace(delim) {
			return parsedMatch{}, fmt.Errorf("%s %q has missing delimiter after %s", directive, service, tag)
		}
		closePos := strings.IndexByte(tail[delimPos+1:], delim)
		if closePos < 0 {
			return parsedMatch{}, fmt.Errorf("%s %q has unterminated %s field", directive, service, tag)
		}
		val := tail[delimPos+1 : delimPos+1+closePos]
		pos = delimPos + 1 + closePos + 1
		if tag == "cpe:" && pos < len(tail) && tail[pos] == 'a' {
			pos++
		}
		if pos < len(tail) && !isASCIIWhitespace(tail[pos]) {
			return parsedMatch{}, fmt.Errorf("%s %q has unexpected trailing character %q after %s field", directive, service, tail[pos], tag)
		}

		switch tag {
		case "p":
			p := strings.TrimSpace(val)
			if p != "" && !strings.Contains(p, "$") {
				ml.productName = p
			}
		case "cpe:":
			if err := parseProbeCPE(val, &ml, staticSeen, dynamicSeen); err != nil {
				return parsedMatch{}, fmt.Errorf("%s %q: %w", directive, service, err)
			}
		}
	}

	sort.Slice(ml.staticCPEs, func(i, j int) bool {
		if ml.staticCPEs[i].Vendor() != ml.staticCPEs[j].Vendor() {
			return ml.staticCPEs[i].Vendor() < ml.staticCPEs[j].Vendor()
		}
		return ml.staticCPEs[i].Product() < ml.staticCPEs[j].Product()
	})
	ml.staticCPEKeys = make([]string, len(ml.staticCPEs))
	for i, k := range ml.staticCPEs {
		ml.staticCPEKeys[i] = k.FormattedString()
	}
	sort.Strings(ml.dynamicAppCPEs)
	return ml, nil
}

func parseProbeCPE(val string, ml *parsedMatch, staticSeen map[cpe.ApplicationKey]bool, dynamicSeen map[string]bool) error {
	parts := strings.Split(val, ":")
	if len(parts) < 2 {
		return fmt.Errorf("malformed cpe %q", val)
	}
	switch parts[0] {
	case "o", "h":
		ml.hasOSOrHWCPE = true
		return nil
	case "a":
		if len(parts) < 3 || parts[1] == "" || parts[2] == "" {
			return fmt.Errorf("malformed application cpe %q", val)
		}
		if strings.Contains(parts[1], "$") || strings.Contains(parts[2], "$") {
			if !dynamicSeen[val] {
				dynamicSeen[val] = true
				ml.dynamicAppCPEs = append(ml.dynamicAppCPEs, val)
			}
			return nil
		}
		// Strip version and trailing components (which frequently contain Nmap $1
		// capture placeholders) and validate vendor+product strictly via cpe.Parse.
		parsed, err := cpe.Parse("cpe:/a:" + parts[1] + ":" + parts[2])
		if err != nil {
			return fmt.Errorf("invalid application cpe %q: %w", val, err)
		}
		key, ok := parsed.ApplicationKey()
		if !ok {
			return fmt.Errorf("application cpe %q has no concrete vendor/product key", val)
		}
		if !staticSeen[key] {
			staticSeen[key] = true
			ml.staticCPEs = append(ml.staticCPEs, key)
		}
		return nil
	default:
		return fmt.Errorf("unknown cpe part %q in %q", parts[0], val)
	}
}

func recordMatchLine(ml parsedMatch, cpes map[string]*cpeAgg, prodNames map[string]*nameAgg) {
	evKey := evidenceKey{
		directive:    ml.directive,
		service:      ml.service,
		productName:  ml.productName,
		staticCPEs:   strings.Join(ml.staticCPEKeys, "\x00"),
		dynamicCPEs:  strings.Join(ml.dynamicAppCPEs, "\x00"),
		hasOSOrHWCPE: ml.hasOSOrHWCPE,
	}
	addEv := func(m map[evidenceKey]*EvidenceLine) {
		if el, ok := m[evKey]; ok {
			el.LineCount++
			return
		}
		m[evKey] = &EvidenceLine{
			Directive:      ml.directive,
			Service:        ml.service,
			ProductName:    ml.productName,
			StaticAppCPEs:  nonNil(slices.Clone(ml.staticCPEKeys)),
			DynamicAppCPEs: nonNil(slices.Clone(ml.dynamicAppCPEs)),
			HasOSOrHWCPE:   ml.hasOSOrHWCPE,
			LineCount:      1,
		}
	}

	for i, k := range ml.staticCPEs {
		fs := ml.staticCPEKeys[i]
		a := cpes[fs]
		if a == nil {
			a = &cpeAgg{
				key:            k,
				services:       map[string]bool{},
				evidence:       map[evidenceKey]*EvidenceLine{},
				singleCPENames: map[string]bool{},
				coOccurring:    map[string]bool{},
			}
			cpes[fs] = a
		}
		if ml.directive == "match" {
			a.matchCount++
		} else {
			a.softmatchCount++
		}
		a.services[ml.service] = true
		addEv(a.evidence)
		if len(ml.dynamicAppCPEs) > 0 {
			a.dynamicLines++
		}
		if len(ml.staticCPEs) == 1 && len(ml.dynamicAppCPEs) == 0 && ml.productName != "" {
			a.singleCPENames[ml.productName] = true
		}
		for _, other := range ml.staticCPEKeys {
			if other != fs {
				a.coOccurring[other] = true
			}
		}
	}

	if ml.productName != "" {
		norm := names.Normalize(ml.productName)
		if norm != "" {
			a := prodNames[norm]
			if a == nil {
				a = &nameAgg{
					normalized: norm,
					spellings:  map[string]int{},
					services:   map[string]bool{},
					evidence:   map[evidenceKey]*EvidenceLine{},
					cpeSets:    map[string][]string{},
				}
				prodNames[norm] = a
			}
			a.spellings[ml.productName]++
			if ml.directive == "match" {
				a.matchCount++
			} else {
				a.softmatchCount++
			}
			a.services[ml.service] = true
			addEv(a.evidence)
			if len(ml.staticCPEKeys) == 0 && len(ml.dynamicAppCPEs) == 0 {
				a.noAppLines++
			}
			if len(ml.dynamicAppCPEs) > 0 {
				a.dynamicLines++
			}
			if len(ml.staticCPEKeys) > 1 {
				a.multiAppLines++
			}
			if len(ml.staticCPEKeys) > 0 {
				setKey := strings.Join(ml.staticCPEKeys, "\x00")
				if _, ok := a.cpeSets[setKey]; !ok {
					a.cpeSets[setKey] = slices.Clone(ml.staticCPEKeys)
				}
			}
		}
	}
}

func scanEscapedDelim(s string, start int, delim byte) (int, bool) {
	for i := start; i < len(s); i++ {
		if s[i] == delim {
			return i, true
		}
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
	}
	return -1, false
}

func splitFirstWord(s string) (string, string) {
	for i := 0; i < len(s); i++ {
		if isASCIIWhitespace(s[i]) {
			return s[:i], s[i:]
		}
	}
	return s, ""
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func truncateErr(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sortedBoolKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedEvidenceLines(m map[evidenceKey]*EvidenceLine) []EvidenceLine {
	out := make([]EvidenceLine, 0, len(m))
	for _, el := range m {
		out = append(out, *el)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Directive != b.Directive {
			return a.Directive < b.Directive
		}
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		if a.ProductName != b.ProductName {
			return a.ProductName < b.ProductName
		}
		if c := slices.Compare(a.StaticAppCPEs, b.StaticAppCPEs); c != 0 {
			return c < 0
		}
		if c := slices.Compare(a.DynamicAppCPEs, b.DynamicAppCPEs); c != 0 {
			return c < 0
		}
		return !a.HasOSOrHWCPE && b.HasOSOrHWCPE
	})
	return out
}

func bestSpelling(spellings map[string]int) string {
	var best string
	bestN := -1
	for s, n := range spellings {
		if n > bestN || (n == bestN && s < best) {
			best, bestN = s, n
		}
	}
	return best
}
