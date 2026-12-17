package secset

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// line marshals v as one line, as the writer writes it but without its newline.
func line(t *testing.T, v any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("encode %T: %v", v, err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// topKeys gives the keys of a JSON object, in the order written.
func topKeys(t *testing.T, text string) []string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(text))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %s", text)
	}
	var keys []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		keys = append(keys, k.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("value of %v: %v", k, err)
		}
	}
	return keys
}

func TestVersionForm(t *testing.T) {
	cases := []struct{ stored, form, version string }{
		{"", "any", ""},
		{"-", "na", ""},
		{"2.4.60", "value", "2.4.60"},
		{`1.0\+build`, "value", "1.0+build"},
		{"1.*", "pattern", "1.*"},
		{"1.?", "pattern", "1.?"},
		{`1\.0`, "value", "1.0"},
		{"a b", "pattern", "a b"},
		{"*", "any", ""},
	}
	for _, c := range cases {
		form, version := VersionForm(c.stored)
		if form != c.form || version != c.version {
			t.Errorf("VersionForm(%q) = (%q, %q), want (%q, %q)", c.stored, form, version, c.form, c.version)
		}
	}
}

// The spec's example, "The published set (the contract)".
const apacheOnWindows = `{"operator": "AND", "negate": false, "nodes": [
  {"operator": "OR", "negate": false, "matches": [
    {"vulnerable": true, "part": "a", "vendor": "apache", "product": "http_server",
     "version_form": "any", "version": "", "end_excluding": "2.4.60"}]},
  {"operator": "OR", "negate": false, "matches": [
    {"vulnerable": false, "part": "o", "vendor": "microsoft", "product": "windows_10",
     "version_form": "any", "version": ""},
    {"vulnerable": false, "part": "o", "vendor": "microsoft", "product": "windows_11",
     "version_form": "any", "version": ""}]}]}`

func TestAnExpressionIsPublishedWhole(t *testing.T) {
	var want bytes.Buffer
	if err := json.Compact(&want, []byte(apacheOnWindows)); err != nil {
		t.Fatal(err)
	}
	e := security.ConfigExpr{Operator: "AND", Nodes: []security.ConfigNode{
		{Operator: "OR", Matches: []security.ConfigMatch{
			{Vulnerable: true, Part: "a", Vendor: "apache", Product: "http_server", EndExcluding: "2.4.60"}}},
		{Operator: "OR", Matches: []security.ConfigMatch{
			{Part: "o", Vendor: "microsoft", Product: "windows_10"},
			{Part: "o", Vendor: "microsoft", Product: "windows_11"}}},
	}}
	if got := line(t, PublishExpr(e)); got != want.String() {
		t.Errorf("the spec's example:\n got %s\nwant %s", got, want.String())
	}

	// An AND inside a node and both negations survive; each version is published in its form.
	e = security.ConfigExpr{Operator: "OR", Negate: true, Nodes: []security.ConfigNode{
		{Operator: "AND", Negate: true, Matches: []security.ConfigMatch{
			{Vulnerable: true, Part: "a", Vendor: "v", Product: "p", Version: `1.0\+build`, Update: "sp1", Rest: "*:*:*:linux:*:*"},
			{Part: "o", Vendor: "w", Product: "q", Version: "-"}}},
	}}
	wantText := `{"operator":"OR","negate":true,"nodes":[{"operator":"AND","negate":true,"matches":[` +
		`{"vulnerable":true,"part":"a","vendor":"v","product":"p","version_form":"value","version":"1.0+build","update":"sp1","rest":"*:*:*:linux:*:*"},` +
		`{"vulnerable":false,"part":"o","vendor":"w","product":"q","version_form":"na","version":""}]}]}`
	if got := line(t, PublishExpr(e)); got != wantText {
		t.Errorf("AND in a node:\n got %s\nwant %s", got, wantText)
	}

	matchText := func(m security.ConfigMatch) string {
		t.Helper()
		x := PublishExpr(security.ConfigExpr{Operator: "OR", Nodes: []security.ConfigNode{{Operator: "OR", Matches: []security.ConfigMatch{m}}}})
		return line(t, x.Nodes[0].Matches[0])
	}
	for _, c := range []struct {
		name string
		m    security.ConfigMatch
		want string
	}{
		{"refused", security.ConfigMatch{Unreadable: "cpe:2.3:a:bad"}, `{"vulnerable":false,"unreadable":"cpe:2.3:a:bad"}`},
		{"no criteria", security.ConfigMatch{Vulnerable: true, Unreadable: security.NoCriteria}, `{"vulnerable":true,"unreadable":"(no criteria)"}`},
		{"neither part nor marker", security.ConfigMatch{Vulnerable: true}, `{"vulnerable":true,"unreadable":"(no criteria)"}`},
		{"a vendor and no part", security.ConfigMatch{Vendor: "apache", Product: "x", Version: "1.0"}, `{"vulnerable":false,"unreadable":"(no criteria)"}`},
	} {
		if got := matchText(c.m); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	// The match marshals the same when it was built without PublishExpr.
	if got := line(t, ExprMatch{Vulnerable: true, Vendor: "apache"}); got != `{"vulnerable":true,"unreadable":"(no criteria)"}` {
		t.Errorf("an ExprMatch with no part: %s", got)
	}

	over := security.ConfigExpr{Unreadable: "over the cap of matches"}
	if got := line(t, PublishExpr(over)); got != `{"unreadable":"over the cap of matches","negate":false}` {
		t.Errorf("an unreadable expression: %s", got)
	}
	// Its reason alone, whatever else the stored expression holds.
	over = security.ConfigExpr{Unreadable: "over the cap of matches", Operator: "AND", Negate: true,
		Nodes: []security.ConfigNode{{Operator: "OR", Matches: []security.ConfigMatch{{Vulnerable: true, Part: "a"}}}}}
	if got := line(t, PublishExpr(over)); got != `{"unreadable":"over the cap of matches","negate":false}` {
		t.Errorf("an unreadable expression with more in it: %s", got)
	}
	// A node with no matches is written with an empty list; an expression with no nodes has no
	// nodes key (a reader answers "cannot say" for both).
	empty := security.ConfigExpr{Operator: "AND", Nodes: []security.ConfigNode{{Operator: "OR"}}}
	if got := line(t, PublishExpr(empty)); got != `{"operator":"AND","negate":false,"nodes":[{"operator":"OR","negate":false,"matches":[]}]}` {
		t.Errorf("a node with no matches: %s", got)
	}
	if got := line(t, PublishExpr(security.ConfigExpr{Operator: "OR", Negate: true, Nodes: []security.ConfigNode{}})); got != `{"operator":"OR","negate":true}` {
		t.Errorf("an expression with no nodes: %s", got)
	}
}

func TestEveryRowIsOneLine(t *testing.T) {
	summary := "a\nb\r \"<script>&\U0001F600\u2028\u2029"
	title := strings.Repeat("x", 100_000)
	w := NewPartWriter("cves-2024")
	if err := w.Add(CVE{ID: "CVE-2024-0001", State: "published", Title: title, Summary: summary}); err != nil {
		t.Fatal(err)
	}
	_, data, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(plain, []byte("\n")) != 1 || !bytes.HasSuffix(plain, []byte("\n")) {
		t.Fatalf("not one line ending in a newline: %d newlines", bytes.Count(plain, []byte("\n")))
	}
	if bytes.ContainsRune(plain, '\u2028') || bytes.ContainsRune(plain, '\u2029') || !bytes.Contains(plain, []byte(`\u2028\u2029`)) {
		t.Error("U+2028 or U+2029 not escaped")
	}
	if !bytes.Contains(plain, []byte("<script>&")) {
		t.Error("<, > or & escaped")
	}
	var back CVE
	if err := json.Unmarshal(plain, &back); err != nil {
		t.Fatal(err)
	}
	if back.Summary != summary || back.Title != title {
		t.Errorf("texts not given back: %q", back.Summary)
	}
}

func intp(i int) *int { return &i }

func TestARowsFieldsAreInTheContractsOrder(t *testing.T) {
	const at, day = "2026-12-15T09:00:00.000Z", "2026-12-15"
	cases := []struct {
		row  Row
		part string
		keys string
	}{
		{CVE{ID: "CVE-2024-1234", State: "published", PublishedAt: at, UpdatedAt: at, Assigner: "a", Title: "t", Summary: "s",
			CWEs: []string{"CWE-79"}, CVSSVersion: "3.1", CVSSScore: "7.5", CVSSSeverity: "HIGH", CVSSVector: "v", CVSSSource: "cna",
			SSVCExploitation: "poc", SSVCAutomatable: "no", SSVCTechnicalImpact: "partial", SSVCAt: at,
			NVDStatus: "Analyzed", NVDModifiedAt: at, NVDCVSSVersion: "3.1", NVDCVSSScore: "9.8", NVDCVSSSeverity: "CRITICAL",
			NVDCVSSVector: "v", RecordPending: true, NVDPending: true},
			"cves-2024",
			"id, state, published_at, updated_at, assigner, title, summary, cwes, cvss_version, cvss_score, cvss_severity, cvss_vector, cvss_source, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_at, nvd_status, nvd_modified_at, nvd_cvss_version, nvd_cvss_score, nvd_cvss_severity, nvd_cvss_vector, record_pending, nvd_pending"},
		{Match{CVEID: "CVE-2024-1234", Source: "nvd", Ord: 1, ConfigurationOrd: intp(0), AffectedEntry: intp(2), Part: "a", Vendor: "v",
			Product: "p", VersionForm: "value", Version: "1", Update: "u", StartIncluding: "1", StartExcluding: "2", EndIncluding: "3",
			EndExcluding: "4", Rest: "r"},
			"matches-2024",
			"cve_id, source, ord, configuration_ord, affected_entry, part, vendor, product, version_form, version, update, start_including, start_excluding, end_including, end_excluding, rest"},
		{Configuration{CVEID: "CVE-2024-1234", Source: "cna", ConfigurationOrd: 1, Container: "c",
			Configuration: Expr{Operator: "AND", Nodes: []Node{{Operator: "OR", Matches: []ExprMatch{{Part: "a"}}}}}},
			"configurations-2024",
			"cve_id, source, configuration_ord, container, configuration"},
		{Affected{CVEID: "CVE-2024-1234", Source: "adp", Ord: 1, EntryOrd: 2, Container: "c", Named: true, Vendor: "v", Product: "p",
			Platforms: []string{"Windows"}, DefaultStatus: "unaffected", Version: "1", LessThan: "2", LessThanOrEqual: "3",
			VersionType: "semver", Status: "affected", Changes: []Change{{At: "1.5", Status: "unaffected"}}},
			"affected-2024",
			"cve_id, source, ord, entry_ord, container, named, vendor, product, platforms, default_status, version, less_than, less_than_or_equal, version_type, status, changes"},
		{Refused{CVEID: "CVE-2024-1234", Source: "nvd", Ord: 0, Container: "c", Vulnerable: true, ConfigurationOrd: intp(1),
			AffectedEntry: intp(2), Criteria: "cpe:bad"},
			"refused",
			"cve_id, source, ord, container, vulnerable, configuration_ord, affected_entry, criteria"},
		{CVEName{CVEID: "CVE-2024-1234", VendorKey: "v", ProductKey: "p"},
			"cve-names-2024",
			"cve_id, vendor_key, product_key"},
		{KEV{CVEID: "CVE-2024-1234", VendorProject: "v", Product: "p", Name: "n", DateAdded: day, DueDate: day, Ransomware: true,
			ShortDescription: "s", RequiredAction: "r", Notes: "n"},
			"kev",
			"cve_id, vendor_project, product, name, date_added, due_date, ransomware, short_description, required_action, notes"},
		{EPSS{CVEID: "CVE-2024-1234", Score: "0.00043", Percentile: "0.5"},
			"epss",
			"cve_id, score, percentile"},
		{Exploit{CVEID: "CVE-2024-1234", Source: "exploitdb", SourceID: "1", Level: 2, Title: "t", URL: "u", Published: day,
			Details: json.RawMessage(`{"a": 1}`)},
			"exploits",
			"cve_id, source, source_id, level, title, url, published, details"},
		{ExploitLevel{CVEID: "CVE-2024-1234", Level: 4, Sources: []string{"kev"}, Entries: 1},
			"exploit-levels",
			"cve_id, level, sources, entries"},
		{Name{VendorKey: "v", ProductKey: "p", Vendor: "V", Product: "P", Search: "v p", CVEs: 3, HasCPE: true, HasPublisher: true},
			"names",
			"vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher"},
		{Vendor{VendorKey: "v", Vendor: "V", CVEs: 3},
			"vendors",
			"vendor_key, vendor, cves"},
		{EOLProduct{Name: "n", Label: "l", Category: "c", Link: "u"},
			"eol-products",
			"name, label, category, link"},
		{EOLCPE{Name: "n", Part: "a", Vendor: "v", Product: "p"},
			"eol-cpes",
			"name, part, vendor, product"},
		{EOLRelease{Name: "n", Ord: 1, Cycle: "c", Label: "l", ReleaseDate: day, EOLFrom: day, EOASFrom: day, IsEOL: true,
			IsMaintained: true, IsLTS: true, Latest: "1", LatestDate: day},
			"eol-releases",
			"name, ord, cycle, label, release_date, eol_from, eoas_from, is_eol, is_maintained, is_lts, latest, latest_date"},
	}
	if len(cases) != 15 {
		t.Fatalf("%d row types, want 15", len(cases))
	}
	for _, c := range cases {
		if got := c.row.PartName(); got != c.part {
			t.Errorf("%T: part %q, want %q", c.row, got, c.part)
		}
		if got := strings.Join(topKeys(t, line(t, c.row)), ", "); got != c.keys {
			t.Errorf("%T keys:\n got %s\nwant %s", c.row, got, c.keys)
		}
	}

	if got := line(t, Exploit{CVEID: "CVE-2024-1", Details: json.RawMessage("{\"a\": 1,\n \"b\": \"<\"}")}); !strings.HasSuffix(got, `"details":{"a":1,"b":"<"}}`) {
		t.Errorf("details not compacted: %s", got)
	}
	if got := line(t, Match{CVEID: "CVE-2024-1234"}); strings.Contains(got, "configuration_ord") || strings.Contains(got, "affected_entry") {
		t.Errorf("a match with no configuration: %s", got)
	}
	cve := line(t, CVE{ID: "CVE-2024-1234", State: "published"})
	if strings.Contains(cve, "published_at") {
		t.Errorf("an empty time written: %s", cve)
	}
	for _, want := range []string{`"title":""`, `"cwes":[]`, `"record_pending":false`, `"nvd_pending":false`} {
		if !strings.Contains(cve, want) {
			t.Errorf("a CVE lacks %s: %s", want, cve)
		}
	}
	if got := line(t, Affected{CVEID: "CVE-2024-1234"}); !strings.Contains(got, `"platforms":[]`) || !strings.Contains(got, `"changes":[]`) {
		t.Errorf("an affected row's lists: %s", got)
	}
	if got := line(t, ExploitLevel{CVEID: "CVE-2024-1234"}); !strings.Contains(got, `"sources":[]`) {
		t.Errorf("an exploit level's sources: %s", got)
	}
	if got := line(t, Refused{CVEID: "CVE-2024-1234", ConfigurationOrd: intp(0)}); strings.Contains(got, "affected_entry") || !strings.Contains(got, `"configuration_ord":0`) {
		t.Errorf("a refused name in a configuration: %s", got)
	}
	if got := (Match{CVEID: "CVE-24-1"}).PartName(); got != "" {
		t.Errorf("an id with no year gives part %q", got)
	}
}

func TestADecimalIsWrittenAsPostgresPrintsIt(t *testing.T) {
	type row struct {
		D Decimal `json:"d,omitempty"`
	}
	for in, want := range map[Decimal]string{"10.0": `{"d":10.0}`, "0.00043": `{"d":0.00043}`, "": `{}`, "-1": `{"d":-1}`} {
		got, err := json.Marshal(row{in})
		if err != nil || string(got) != want {
			t.Errorf("Decimal(%q): %s, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []Decimal{"1e3", "NaN", "01", ".5", "1.", "1,5", " 1"} {
		if got, err := json.Marshal(row{bad}); err == nil {
			t.Errorf("Decimal(%q) written as %s", bad, got)
		}
	}
}

func TestTheSameRowsGiveTheSameBytes(t *testing.T) {
	rows := make([]Match, 1000)
	for i := range rows {
		rows[i] = Match{CVEID: fmt.Sprintf("CVE-2024-%04d", i), Source: "nvd", Ord: i % 7, Part: "a", Vendor: "v", Product: "p",
			VersionForm: "any", ConfigurationOrd: intp(i % 3)}
	}
	write := func() (PartRef, []byte) {
		w := NewPartWriter("matches-2024")
		for _, r := range rows {
			if err := w.Add(r); err != nil {
				t.Fatal(err)
			}
		}
		ref, data, err := w.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return ref, data
	}
	ref, data := write()
	_, again := write()
	if !bytes.Equal(data, again) {
		t.Error("the same rows gave other bytes")
	}
	sum := sha256.Sum256(data)
	if ref != (PartRef{Name: "matches-2024", SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data)), Rows: 1000}) {
		t.Errorf("ref %+v", ref)
	}
	if data[3] != 0 || !bytes.Equal(data[4:8], []byte{0, 0, 0, 0}) {
		t.Errorf("gzip header carries a name, a comment or a time: % x", data[:10])
	}
	var lines []string
	n, err := ReadPart(data, func(l []byte) error { lines = append(lines, string(l)); return nil })
	if err != nil || n != 1000 || len(lines) != 1000 {
		t.Fatalf("ReadPart: %d rows, %d lines, %v", n, len(lines), err)
	}
	for i, l := range lines {
		if want := line(t, rows[i]); l != want {
			t.Fatalf("line %d: %s, want %s", i, l, want)
		}
	}

	w := NewPartWriter("matches-2024")
	if err := w.Add(Match{CVEID: "CVE-2023-0001"}); err == nil {
		t.Error("a writer of matches-2024 took a row of matches-2023")
	}
	if err := w.Add(Match{CVEID: "CVE-1"}); err == nil {
		t.Error("a writer took a row whose CVE id has no year")
	}
	if err := w.Add(KEV{CVEID: "CVE-2024-0001"}); err == nil {
		t.Error("a writer of matches-2024 took a KEV row")
	}
	if _, _, err := w.Finish(); err == nil {
		t.Error("a part with no row was made")
	}
	w = NewPartWriter("epss")
	if err := w.Add(EPSS{CVEID: "CVE-2024-0001", Score: "1e3"}); err == nil {
		t.Error("a bad decimal was written")
	}
	if _, _, err := w.Finish(); err == nil {
		t.Error("a part made of a refused row")
	}
}

func TestYearOf(t *testing.T) {
	for id, want := range map[string]string{"CVE-2024-1234": "2024", "CVE-1999-0001": "1999", "CVE-2024-1234567": "2024"} {
		if y, ok := YearOf(id); !ok || y != want {
			t.Errorf("YearOf(%q) = %q, %v", id, y, ok)
		}
	}
	for _, id := range []string{"", "CVE-24-1234", "CVE-2024-123", "cve-2024-1234", "CVE-2024-12a4", "CVE-20245-1234", "GHSA-2024-1234"} {
		if y, ok := YearOf(id); ok {
			t.Errorf("YearOf(%q) = %q", id, y)
		}
	}
}

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("0123456789abcdef", 4)
)

func validPointer() Pointer {
	f := func(v string) Feed { return Feed{Version: v, ImportedAt: "2026-12-15T06:00:00.000Z"} }
	return Pointer{
		Format: Format,
		MadeAt: "2026-12-15T09:00:00.000Z",
		Feeds: Feeds{CVEList: f("cvelist-v"), NVD: f("nvd-v"), KEV: Feed{Version: "kev-v", ImportedAt: "2026-12-15T07:00:00.123Z"},
			EPSS: f("epss-v"), ExploitDB: f("exploitdb-v"), Metasploit: f("metasploit-v"), PoCGitHub: f("pocgithub-v"),
			EOL: Feed{Version: strings.Repeat("0e0f", 16), ImportedAt: "2026-12-15T06:07:00.000Z"}},
		NamesBuiltAt: "2026-12-15T08:00:00.000Z",
		Parts: []PartRef{
			{Name: "cves-2024", SHA256: hashA, Bytes: 1234, Rows: 39924},
			{Name: "epss", SHA256: hashB, Bytes: 10, Rows: 2},
			{Name: "kev", SHA256: hashA, Bytes: 11, Rows: 3},
			{Name: "matches-2024", SHA256: hashB, Bytes: 1234, Rows: 250000},
		},
	}
}

func TestThePointerIsStrict(t *testing.T) {
	p := validPointer()
	shuffled := p
	shuffled.Parts = []PartRef{p.Parts[3], p.Parts[1], p.Parts[0], p.Parts[2]}
	raw, err := shuffled.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if want := line(t, p); string(raw) != want {
		t.Errorf("Marshal:\n got %s\nwant %s", raw, want)
	}
	if shuffled.Parts[0].Name != "matches-2024" {
		t.Error("Marshal sorted the caller's parts in place")
	}
	back, err := ParsePointer(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, p) {
		t.Errorf("ParsePointer(Marshal(p)) = %+v", back)
	}

	text := string(raw)
	edits := map[string]string{
		"an extra top-level field":   strings.TrimSuffix(text, "}") + `,"extra":1}`,
		"an extra field in a part":   strings.Replace(text, `"rows":39924}`, `"rows":39924,"x":1}`, 1),
		"a second JSON value":        "{} {}",
		"a second value after":       text + "{}",
		"parts out of order in text": line(t, shuffled),
	}
	for name, s := range edits {
		if s == text {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if _, err := ParsePointer([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An unknown field is refused as one, before the text is compared with what Marshal writes.
	for _, s := range []string{edits["an extra top-level field"], edits["an extra field in a part"]} {
		if _, err := ParsePointer([]byte(s)); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("an extra field: %v", err)
		}
	}

	values := map[string]func(*Pointer){
		"format v3":         func(p *Pointer) { p.Format = "pulsarcatalog-security/v3" },
		"format v1":         func(p *Pointer) { p.Format = FormatV1 },
		"a part secrets":    func(p *Pointer) { p.Parts[1].Name = "secrets" },
		"a part cves-24":    func(p *Pointer) { p.Parts[1].Name = "cves-24" },
		"two parts kev":     func(p *Pointer) { p.Parts[1].Name = "kev" },
		"sha256 of 63":      func(p *Pointer) { p.Parts[0].SHA256 = hashA[:63] },
		"sha256 upper case": func(p *Pointer) { p.Parts[0].SHA256 = "A" + hashA[1:] },
		"sha256 not hex":    func(p *Pointer) { p.Parts[0].SHA256 = "g" + hashA[1:] },
	}
	for name, change := range values {
		q := validPointer()
		change(&q)
		if _, err := q.Marshal(); err == nil {
			t.Errorf("%s: Marshal accepted", name)
		}
		if _, err := ParsePointer([]byte(line(t, q))); err == nil {
			t.Errorf("%s: ParsePointer accepted", name)
		}
	}

	// A pointer that is whole in every other way but over MaxPointer.
	big := validPointer()
	big.Parts = nil
	for y := range 10000 {
		big.Parts = append(big.Parts, PartRef{Name: fmt.Sprintf("cves-%04d", y), SHA256: hashA, Bytes: 1, Rows: 1})
	}
	if err := big.Validate(); err != nil {
		t.Fatalf("the big pointer is not whole: %v", err)
	}
	bigText := line(t, big)
	if len(bigText) <= MaxPointer {
		t.Fatalf("the big pointer has %d bytes", len(bigText))
	}
	if _, err := ParsePointer([]byte(bigText)); err == nil {
		t.Error("a text over MaxPointer accepted")
	}
	if _, err := big.Marshal(); err == nil {
		t.Error("Marshal made a pointer over MaxPointer")
	}
	// A text over MaxPointer is refused by its size, before it is decoded.
	if _, err := ParsePointer(bytes.Repeat([]byte(" "), MaxPointer+1)); err == nil || !strings.Contains(err.Error(), "over the cap") {
		t.Errorf("a text over MaxPointer: %v", err)
	}
}

func TestAPointerThatIsNotWholeIsRefused(t *testing.T) {
	valid := line(t, validPointer())
	if _, err := ParsePointer([]byte(valid)); err != nil {
		t.Fatalf("the valid pointer: %v", err)
	}
	feed := func(name, version, at string) string {
		return fmt.Sprintf(`%q:{"version":%q,"imported_at":%q}`, name, version, at)
	}
	cut := func(s, part string) string { return strings.Replace(s, part, "", 1) }

	cases := []struct {
		name   string
		text   string         // the valid text with one change, when it cannot be built as a value
		change func(*Pointer) // the change as a value; its text is the value written
	}{
		{name: "feeds without epss", text: cut(valid, feed("epss", "epss-v", "2026-12-15T06:00:00.000Z")+","),
			change: func(p *Pointer) { p.Feeds.EPSS = Feed{} }},
		{name: "nvd version empty", change: func(p *Pointer) { p.Feeds.NVD.Version = "" }},
		{name: "kev imported_at empty", change: func(p *Pointer) { p.Feeds.KEV.ImportedAt = "" }},
		{name: "kev imported_at yesterday", change: func(p *Pointer) { p.Feeds.KEV.ImportedAt = "yesterday" }},
		{name: "kev imported_at without milliseconds", change: func(p *Pointer) { p.Feeds.KEV.ImportedAt = "2026-12-15T07:00:00Z" }},
		{name: "kev imported_at with an offset", change: func(p *Pointer) { p.Feeds.KEV.ImportedAt = "2026-12-15T08:00:00.123+01:00" }},
		{name: "made_at missing", text: cut(valid, `"made_at":"2026-12-15T09:00:00.000Z",`),
			change: func(p *Pointer) { p.MadeAt = "" }},
		{name: "made_at empty", change: func(p *Pointer) { p.MadeAt = "" }},
		{name: "made_at a date", change: func(p *Pointer) { p.MadeAt = "2026-12-15" }},
		{name: "made_at with an offset", change: func(p *Pointer) { p.MadeAt = "2026-12-15T10:00:00.000+01:00" }},
		{name: "names_built_at missing", text: cut(valid, `"names_built_at":"2026-12-15T08:00:00.000Z",`),
			change: func(p *Pointer) { p.NamesBuiltAt = "" }},
		{name: "names_built_at not a time", change: func(p *Pointer) { p.NamesBuiltAt = "now" }},
		{name: "parts missing", text: valid[:strings.Index(valid, `,"parts"`)] + "}"},
		{name: "parts null", change: func(p *Pointer) { p.Parts = nil }},
		{name: "parts empty", change: func(p *Pointer) { p.Parts = []PartRef{} }},
		{name: "no cves part", change: func(p *Pointer) { p.Parts = []PartRef{p.Parts[1], p.Parts[2]} }},
		{name: "bytes 0", change: func(p *Pointer) { p.Parts[1].Bytes = 0 }},
		{name: "bytes -1", change: func(p *Pointer) { p.Parts[1].Bytes = -1 }},
		{name: "rows 0", change: func(p *Pointer) { p.Parts[1].Rows = 0 }},
		{name: "no rows", text: cut(valid, `,"rows":2`)},
		{name: "no sha256", text: cut(valid, `"sha256":"`+hashB+`",`), change: func(p *Pointer) { p.Parts[1].SHA256 = "" }},
		{name: "Format", text: strings.Replace(valid, `"format"`, `"Format"`, 1)},
		{name: "made_at twice", text: strings.Replace(valid, `"made_at":"2026-12-15T09:00:00.000Z"`,
			`"made_at":"2026-12-15T09:00:00.000Z","made_at":"2026-12-15T09:00:00.000Z"`, 1)},
		{name: "a space after a colon", text: strings.Replace(valid, `"format":`, `"format": `, 1)},
		{name: "a trailing newline", text: valid + "\n"},
		{name: "keys in another order", text: strings.Replace(valid,
			`{"format":"pulsarcatalog-security/v2","made_at":"2026-12-15T09:00:00.000Z",`,
			`{"made_at":"2026-12-15T09:00:00.000Z","format":"pulsarcatalog-security/v2",`, 1)},
	}
	for _, c := range cases {
		text := c.text
		if c.change != nil {
			q := validPointer()
			c.change(&q)
			if _, err := q.Marshal(); err == nil {
				t.Errorf("%s: Marshal accepted", c.name)
			}
			if text == "" {
				text = line(t, q)
			}
		}
		if text == valid {
			t.Fatalf("%s: the text is the valid one", c.name)
		}
		if _, err := ParsePointer([]byte(text)); err == nil {
			t.Errorf("%s: ParsePointer accepted %s", c.name, text)
		}
	}

	// The comparison with what Marshal writes says where the text first differs.
	at := strings.Index(valid, `"format":`) + len(`"format":`)
	if _, err := ParsePointer([]byte(strings.Replace(valid, `"format":`, `"format": `, 1))); err == nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("at byte %d", at)) {
		t.Errorf("a space after a colon: %v, want the error at byte %d", err, at)
	}

	// Each of the eight lists is checked: an empty version, and an imported_at that is not a time.
	lists := map[string]func(*Pointer) *Feed{
		"cvelist":    func(p *Pointer) *Feed { return &p.Feeds.CVEList },
		"nvd":        func(p *Pointer) *Feed { return &p.Feeds.NVD },
		"kev":        func(p *Pointer) *Feed { return &p.Feeds.KEV },
		"epss":       func(p *Pointer) *Feed { return &p.Feeds.EPSS },
		"exploitdb":  func(p *Pointer) *Feed { return &p.Feeds.ExploitDB },
		"metasploit": func(p *Pointer) *Feed { return &p.Feeds.Metasploit },
		"pocgithub":  func(p *Pointer) *Feed { return &p.Feeds.PoCGitHub },
		"eol":        func(p *Pointer) *Feed { return &p.Feeds.EOL },
	}
	if len(lists) != 8 {
		t.Fatalf("%d lists", len(lists))
	}
	for name, feed := range lists {
		for what, change := range map[string]func(*Feed){
			"an empty version":            func(f *Feed) { f.Version = "" },
			"a version that is not UTF-8": func(f *Feed) { f.Version = "a\xffb" },
			"an imported_at not a time":   func(f *Feed) { f.ImportedAt = "2026-12-15" },
		} {
			q := validPointer()
			change(feed(&q))
			want := "feeds." + name
			if _, err := q.Marshal(); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s with %s: Marshal: %v", name, what, err)
			}
			if what == "a version that is not UTF-8" {
				// The decoder reads the byte as U+FFFD, so the text is refused as not the one
				// Marshal writes; written raw, as in the encoder's \ufffd, both are refused.
				raw := strings.Replace(valid, `"`+name+`":{"version":"`, `"`+name+`":{"version":"a`+"\xff", 1)
				if raw == valid {
					t.Fatalf("%s: the edit changed nothing", name)
				}
				for _, text := range []string{raw, line(t, q)} {
					if _, err := ParsePointer([]byte(text)); err == nil {
						t.Errorf("%s with %s: ParsePointer accepted %q", name, what, text)
					}
				}
				continue
			}
			if _, err := ParsePointer([]byte(line(t, q))); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s with %s: ParsePointer: %v", name, what, err)
			}
		}
	}

	for _, name := range []string{"cves-2024", "cves-1999", "matches-2026", "configurations-2024", "affected-2024", "cve-names-2024",
		"kev", "epss", "exploits", "exploit-levels", "names", "refused", "vendors",
		"eol-products", "eol-cpes", "eol-releases"} {
		if !KnownPart(name) {
			t.Errorf("KnownPart(%q) is false", name)
		}
	}
	for _, name := range []string{"kev-2024", "refused-2024", "cves-", "cves-24", "cves-20245", "cves-2o24", "secrets", "", "cves", "names-2024", "cve-names",
		"eol", "eol-products-2024", "eol-release"} {
		if KnownPart(name) {
			t.Errorf("KnownPart(%q) is true", name)
		}
	}
}

func TestSameInputs(t *testing.T) {
	p, q := validPointer(), validPointer()
	q.MadeAt, q.Parts = "2026-12-16T09:00:00.000Z", q.Parts[:1]
	if !p.SameInputs(q) {
		t.Error("the same feeds and names build are not the same inputs")
	}
	q.Feeds.EPSS.ImportedAt = "2026-12-16T06:00:00.000Z"
	if p.SameInputs(q) {
		t.Error("another EPSS import is the same inputs")
	}
	q = validPointer()
	q.NamesBuiltAt = "2026-12-16T08:00:00.000Z"
	if p.SameInputs(q) {
		t.Error("another names build is the same inputs")
	}
}

func TestAWriterOfNoKnownPartIsRefused(t *testing.T) {
	for _, name := range []string{"", "secrets", "cves-24"} {
		w := NewPartWriter(name)
		if err := w.Add(Match{CVEID: "nonsense"}); err == nil {
			t.Errorf("a writer of %q took a row", name)
		}
		if _, _, err := w.Finish(); err == nil {
			t.Errorf("a writer of %q made a part", name)
		}
	}
}

// gz compresses text as one gzip member, as the writer does.
func gz(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAPartIsReadAsStrictlyAsItIsWritten(t *testing.T) {
	none := func([]byte) error { return nil }
	if n, err := ReadPart(gz(t, "{}\n{\"a\":1}\n"), none); err != nil || n != 2 {
		t.Fatalf("a good part: %d, %v", n, err)
	}
	for name, data := range map[string][]byte{
		"white space before the newline": gz(t, "{} \n"),
		"white space inside":             gz(t, "{\"a\": 1}\n"),
		"a carriage return":              gz(t, "{}\r\n"),
		"an empty line":                  gz(t, "{}\n\n{}\n"),
		"a last line with no newline":    gz(t, "{}\n{}"),
		"not an object":                  gz(t, "[]\n"),
		"not JSON":                       gz(t, "{\n"),
		"no rows":                        gz(t, ""),
		"two gzip members":               append(gz(t, "{}\n"), gz(t, "{}\n")...),
		"bytes after the member":         append(gz(t, "{}\n"), 0),
		"not gzip":                       []byte("{}\n"),
	} {
		if _, err := ReadPart(data, none); err == nil {
			t.Errorf("%s: read", name)
		}
	}

	// Whatever the writer writes is read: the texts a row can hold, details as given.
	w := NewPartWriter("exploits")
	rows := []Exploit{
		{CVEID: "CVE-2024-0001", Title: "a\nb\r\t\"<&>\u2028\u2029\U0001F600\x00\xff", Details: json.RawMessage("{\"x\": \"\u2028\",\n \"y\": [1, 2]}")},
		{CVEID: "CVE-2024-0002", Details: json.RawMessage(`{}`)},
		{CVEID: "CVE-2024-0003", Details: json.RawMessage("{\"z\": \"\xff\\n\"}")},
		{CVEID: "CVE-2024-0004"},
	}
	for _, r := range rows {
		if err := w.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	_, data, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if n, err := ReadPart(data, none); err != nil || n != int64(len(rows)) {
		t.Errorf("the writer's own part: %d, %v", n, err)
	}
}

func TestTheEOLRowsAreWrittenAsTheContractSays(t *testing.T) {
	for _, c := range []struct {
		row  Row
		part string
		want string
	}{
		{EOLProduct{Name: "acme-widget", Label: "Acme <Widget> & Co", Category: "app", Link: "https://endoflife.date/acme-widget"},
			"eol-products",
			`{"name":"acme-widget","label":"Acme <Widget> & Co","category":"app","link":"https://endoflife.date/acme-widget"}`},
		{EOLCPE{Name: "acme-widget", Part: "a", Vendor: "acme", Product: "widget"},
			"eol-cpes",
			`{"name":"acme-widget","part":"a","vendor":"acme","product":"widget"}`},
		{EOLRelease{Name: "acme-widget", Ord: 0, Cycle: "3", Label: "3", ReleaseDate: "2025-03-01", EOLFrom: "2099-01-01",
			EOASFrom: "2027-06-01", IsMaintained: true, IsLTS: true, Latest: "3.4.1", LatestDate: "2026-11-20"},
			"eol-releases",
			`{"name":"acme-widget","ord":0,"cycle":"3","label":"3","release_date":"2025-03-01","eol_from":"2099-01-01","eoas_from":"2027-06-01","is_eol":false,"is_maintained":true,"is_lts":true,"latest":"3.4.1","latest_date":"2026-11-20"}`},
		{EOLRelease{Name: "acme-widget", Ord: 2, Cycle: "1", Label: "1", IsEOL: true},
			"eol-releases",
			`{"name":"acme-widget","ord":2,"cycle":"1","label":"1","is_eol":true,"is_maintained":false,"is_lts":false,"latest":""}`},
	} {
		if got := line(t, c.row); got != c.want {
			t.Errorf("%T:\n got %s\nwant %s", c.row, got, c.want)
		}
		if got := c.row.PartName(); got != c.part {
			t.Errorf("%T: part %q, want %q", c.row, got, c.part)
		}
	}
}

func TestTheEOLPartsAreKnown(t *testing.T) {
	for _, name := range []string{"eol-products", "eol-cpes", "eol-releases"} {
		if !KnownPart(name) {
			t.Errorf("KnownPart(%q) is false", name)
		}
	}
	for _, name := range []string{"eol", "eol-products-2024", "eol-release"} {
		if KnownPart(name) {
			t.Errorf("KnownPart(%q) is true", name)
		}
	}
}

func TestAPointerWithoutEOLIsNotWhole(t *testing.T) {
	p := validPointer()
	p.Feeds.EOL = Feed{}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "feeds.eol has no version") {
		t.Errorf("Validate: %v", err)
	}
}

func TestIsOlderFormat(t *testing.T) {
	v1 := `{"format":"pulsarcatalog-security/v1","made_at":"2026-12-15T09:11:00.000Z","feeds":{"cvelist":{"version":"a","imported_at":"2026-12-15T09:00:00.000Z"},"nvd":{"version":"b","imported_at":"2026-12-15T09:01:00.000Z"},"kev":{"version":"c","imported_at":"2026-12-15T09:02:00.000Z"},"epss":{"version":"d","imported_at":"2026-12-15T09:03:00.000Z"},"exploitdb":{"version":"e","imported_at":"2026-12-15T09:04:00.000Z"},"metasploit":{"version":"f","imported_at":"2026-12-15T09:05:00.000Z"},"pocgithub":{"version":"g","imported_at":"2026-12-15T09:06:00.000Z"}},"names_built_at":"2026-12-15T09:10:00.000Z","parts":[{"name":"cves-2024","sha256":"%s","bytes":10,"rows":1}]}`
	v1 = fmt.Sprintf(v1, strings.Repeat("a", 64))
	for text, want := range map[string]bool{
		`{"format":"pulsarcatalog-security/v1"}`: true,
		v1:                                       true,
		`{"format":"pulsarcatalog-security/v2"}`: false,
		`{"format":"pulsarcatalog-security/v3"}`: false,
		`{"format":1}`:                           false,
		`{}`:                                     false,
		`[]`:                                     false,
		`not json`:                               false,
		``:                                       false,
	} {
		if got := IsOlderFormat([]byte(text)); got != want {
			t.Errorf("IsOlderFormat(%.40q) = %v, want %v", text, got, want)
		}
	}
}
