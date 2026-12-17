package catalog_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/exploitdb"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/kev"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/metasploit"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// securityAt is the fixed time of the security set's fixture: every list is imported at it or
// a few minutes after it, and the fixture's set is made at securityMadeAt.
var (
	securityAt     = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	securityMadeAt = securityAt.Add(30 * time.Minute)
)

// The CVEs whose rows fillSecurity marks as not read since the last upgrade (amendment 3), after
// the names were built: the record of the first, the NVD item of the second.
const (
	pendingRecord = "CVE-2025-1000"
	pendingNVD    = "CVE-2099-1002"
)

// fixtureRecords are the records of the CVE list the fixture holds beside the files of
// internal/security/testdata: two real CVE ids the KEV and the exploit lists name (their texts
// shortened), and three of the year 2099: one whose names are written in every odd way the
// contract carries, one whose expressions take every shape, and one of five digits with no
// dates and texts that need JSON's escapes.
var fixtureRecords = []string{
	`{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2021-44228","assignerShortName":"apache","state":"PUBLISHED","datePublished":"2021-12-10T00:00:00.000Z","dateUpdated":"2021-12-14T00:00:00.000Z"},
 "containers":{"cna":{"providerMetadata":{"shortName":"apache"},"title":"Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints",
  "descriptions":[{"lang":"en","value":"Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints (fixture text, shortened)."}],
  "problemTypes":[{"descriptions":[{"type":"CWE","cweId":"CWE-502","lang":"en","description":"CWE-502 Deserialization of Untrusted Data"}]}],
  "affected":[{"vendor":"Apache Software Foundation","product":"Apache Log4j2","versions":[
   {"version":"2.0-beta9","lessThan":"2.3.1","status":"affected","versionType":"custom"},
   {"version":"2.4","lessThan":"2.12.2","status":"affected","versionType":"custom"},
   {"version":"2.13.0","lessThan":"2.15.0","status":"affected","versionType":"custom"}]}]}}}`,
	`{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2013-4011","assignerShortName":"ibm","state":"PUBLISHED","datePublished":"2013-07-31T00:00:00.000Z","dateUpdated":"2013-08-01T00:00:00.000Z"},
 "containers":{"cna":{"providerMetadata":{"shortName":"ibm"},
  "descriptions":[{"lang":"en","value":"ibstat in IBM AIX trusts the PATH, which lets a local user gain privileges (fixture text, shortened)."}],
  "affected":[{"vendor":"IBM","product":"AIX","versions":[{"version":"6.1","status":"affected"},{"version":"7.1","status":"affected"}]}]}}}`,
	`{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2099-1007","assignerShortName":"acme","state":"PUBLISHED","datePublished":"2099-01-01T00:00:00.000Z","dateUpdated":"2099-01-02T00:00:00.000Z"},
 "containers":{"cna":{"providerMetadata":{"shortName":"acme"},"title":"Router firmware named in odd ways",
  "descriptions":[{"lang":"en","value":"A flaw in the Router's firmware, whose names are written in every odd way a reader must carry."}],
  "affected":[{"vendor":"Acme","product":"Router","defaultStatus":"unaffected","versions":[{"version":"1.0","status":"affected"}]}],
  "cpeApplicability":[{"operator":"AND","nodes":[
   {"operator":"OR","negate":false,"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:h:acme:router:-:*:*:*:*:*:*:*"},
    {"vulnerable":true,"criteria":"cpe:2.3:o:acme:router_firmware:1.*:*:*:*:*:*:*:*"},
    {"vulnerable":true,"criteria":"cpe:2.3:o:acme:router_firmware:1.0\\+build:*:*:*:*:*:*:*"},
    {"vulnerable":true}]},
   {"operator":"OR","negate":false,"cpeMatch":[
    {"vulnerable":false,"criteria":"cpe:2.3:o:*:bootloader:2.0:*:*:*:*:*:*:*"}]}]}]}}}`,
	`{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2099-1008","assignerShortName":"acme","state":"PUBLISHED","datePublished":"2099-01-01T00:00:00.000Z","dateUpdated":"2099-01-02T00:00:00.000Z"},
 "containers":{"cna":{"providerMetadata":{"shortName":"acme"},"title":"Expressions of every shape",
  "descriptions":[{"lang":"en","value":"A flaw whose applicability is written in every shape an expression takes."}],
  "affected":[{"vendor":"n/a","product":"n/a","cpes":["cpe:2.3:a:acme:anonymous_tool:*:*:*:*:*:*:*:*"],"versions":[{"version":"1.0","status":"affected"}]}],
  "cpeApplicability":[
   {"operator":"XOR","nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:xor_tool:1.0:*:*:*:*:*:*:*"}]}]},
   {"operator":"OR","negate":true,"nodes":[]},
   {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[]},
    {"operator":"AND","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:pair_client:2.0:*:*:*:*:*:*:*"},
     {"vulnerable":true,"criteria":"cpe:2.3:a:acme:pair_server:2.0:*:*:*:*:*:*:*"}]}]},
   {"operator":"AND","negate":true,"nodes":[
    {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:suite:3.0:*:*:*:*:*:*:*"}]},
    {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:-:*:*:*:*:*:*:*"}]}]},
   {"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget\\+plus:2.0:*:*:*:*:*:*:*"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:*:nameless:*:*:*:*:*:*:*:*"}]}]}]}}}`,
	`{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2099-10000","assignerShortName":"acme","state":"PUBLISHED"},
 "containers":{"cna":{"providerMetadata":{"shortName":"acme"},"title":"A \"quoted\" title with a back\\slash",
  "descriptions":[{"lang":"en","value":"A summary on two lines,\nwith Caf\u00e9, \u00fcn\u00efc\u00f6d\u00e9 and <script>& as written."}],
  "problemTypes":[{"descriptions":[{"type":"CWE","cweId":"CWE-79","lang":"en","description":"Cross-site Scripting"},
   {"type":"CWE","cweId":"CWE-116","lang":"en","description":"Improper Encoding or Escaping of Output"}]}]}}}`,
}

// fixtureNVD is the NVD's items of two CVEs of 2099: one with a plain kept configuration, one
// (pendingNVD) whose kept configuration also holds a refused requirement; and of pendingRecord,
// a plain OR (not kept: its match has neither link) that stays while the record is pending.
const fixtureNVD = `{"resultsPerPage":2,"startIndex":0,"totalResults":2,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-15T00:00:00.000","vulnerabilities":[
 {"cve":{"id":"CVE-2099-1002","published":"2099-01-01T00:00:00.000","lastModified":"2099-01-03T04:05:06.789","vulnStatus":"Analyzed",
  "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","baseScore":7.5,"baseSeverity":"HIGH"}}]},
  "configurations":[{"operator":"AND","nodes":[
   {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"1.19.2","matchCriteriaId":"F1"}]},
   {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*","matchCriteriaId":"F2"},
    {"vulnerable":false,"criteria":"cpe:2.3:o:*:linux:*:*:*:*:*:*:*:*","matchCriteriaId":"F3"}]}]}]}},
 {"cve":{"id":"CVE-2099-1004","published":"2099-01-01T00:00:00.000","lastModified":"2099-01-03T00:00:00.000","vulnStatus":"Analyzed",
  "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"operator":"AND","nodes":[
   {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:gadget:*:*:*:*:*:*:*:*","versionEndExcluding":"4.2","matchCriteriaId":"G1"}]},
   {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*","matchCriteriaId":"G2"}]}]}]}},
 {"cve":{"id":"CVE-2025-1000","published":"2025-03-01T00:00:00.000","lastModified":"2025-03-05T00:00:00.000","vulnStatus":"Analyzed",
  "metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H","baseScore":10.0,"baseSeverity":"CRITICAL"}}]},
  "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:node.js:*:*",
   "versionStartExcluding":"1.0","versionEndIncluding":"1.9","matchCriteriaId":"H1"}]}]}]}}]}`

// fixtureEPSS is the EPSS list of the fixture (CVE-2024-0001 is not in the CVE list: left out).
var fixtureEPSS = []security.EPSSScore{
	{CVE: "CVE-2021-44228", Score: "0.94400", Percentile: "1.00000"},
	{CVE: "CVE-2024-0001", Score: "0.00100", Percentile: "0.30000"},
	{CVE: "CVE-2024-3400", Score: "0.94326", Percentile: "0.99920"},
	{CVE: "CVE-2024-6387", Score: "0.43512", Percentile: "0.97340"},
	{CVE: "CVE-2099-1001", Score: "0.00043", Percentile: "0.12000"},
}

// fixturePoC is the PoC-in-GitHub list of the fixture, as its reader gives a repository.
var fixturePoC = []security.Exploit{{CVE: "CVE-2024-6387", SourceID: "example/cve-2024-6387-poc", Title: "example/cve-2024-6387-poc",
	URL: "https://github.com/example/cve-2024-6387-poc", Published: "2024-07-01", Level: security.LevelUnverified,
	Details: json.RawMessage(`{"id":1,"full_name":"example/cve-2024-6387-poc","html_url":"https://github.com/example/cve-2024-6387-poc","created_at":"2024-07-01T18:00:00Z","description":"A <proof> & a check"}`)},
	{CVE: "CVE-2099-10000", SourceID: "example/line-separators", Title: "example/line-separators", URL: "https://github.com/example/line-separators",
		Level: security.LevelUnverified, Details: json.RawMessage(`{"id":2,"full_name":"example/line-separators","html_url":"https://github.com/example/line-separators","description":"a line\u2028separator, a paragraph\u2029separator, a \"quote\", a back\\slash, a new\nline, Caf\u00e9, <script>&"}`)}}

// securityTestdata is the path of a file of internal/security/testdata.
func securityTestdata(elem ...string) string {
	return filepath.Join(append([]string{"..", "security", "testdata"}, elem...)...)
}

// serveFile serves the bytes of path on a server of the test (the readers fetch their lists).
func serveFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

// fixtureEOL is the end-of-life list of the set's fixture: a product with two CPE names, three
// releases (all four dates and LTS; no date, end-of-life, no latest; a release date only) and a
// product with no link and no CPE name.
var fixtureEOL = []security.EOLProduct{
	{Name: "acme-widget", Label: "Acme Widget", Category: "app", Link: "https://endoflife.date/acme-widget",
		CPEs: []security.EOLCPE{{Part: "a", Vendor: "acme", Product: "widget"}, {Part: "a", Vendor: "acme", Product: "widget_pro"}},
		Releases: []security.EOLRelease{
			{Cycle: "3", Label: "3", ReleaseDate: "2025-03-01", EOLFrom: "2099-01-01", EOASFrom: "2027-06-01",
				IsMaintained: true, IsLTS: true, Latest: "3.4.1", LatestDate: "2026-11-20"},
			{Cycle: "2", Label: "2 (Legacy)", ReleaseDate: "2022-01-15", EOLFrom: "2024-01-15", IsEOL: true,
				Latest: "2.9.9", LatestDate: "2023-12-01"},
			{Cycle: "1", Label: "1", IsEOL: true},
		}},
	{Name: "orphan-os", Label: "Orphan OS", Category: "os",
		Releases: []security.EOLRelease{
			{Cycle: "2026.1", Label: "2026.1", ReleaseDate: "2026-01-10", IsMaintained: true, Latest: "2026.1.3"},
		}},
}

// fillSecurity fills e's database the way the imports do, every list at a fixed time from at on:
// the CVE list (internal/security/testdata's cve-conditions and cve records, and
// fixtureRecords) at at, the NVD (nvd-2024.json and fixtureNVD) at +1m, both through SaveSecFeed,
// which closes the two marks the migration opened; KEV (kev.json, through its reader) at +2m,
// EPSS (fixtureEPSS) at +3m, Exploit-DB and Metasploit (exploitdb.csv, metasploit.json, through
// their readers) at +4m and +5m, PoC-in-GitHub (fixturePoC) at +6m, end-of-life (fixtureEOL) at +7m; the names at +10m. Then the
// record of pendingRecord and the NVD item of pendingNVD are marked as not read since the last
// upgrade (their hashes emptied), so their names stay in the set while their rows leave it.
func fillSecurity(t *testing.T, e *env, at time.Time) {
	t.Helper()
	ctx := t.Context()
	var recs []security.CVE
	for _, dir := range []string{"cve-conditions", "cve"} {
		files, err := filepath.Glob(securityTestdata(dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v (%d files)", dir, err, len(files))
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			c, _, err := cvelist.Parse(b)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			recs = append(recs, c)
		}
	}
	for _, raw := range fixtureRecords {
		c, _, err := cvelist.Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, c)
	}
	if err := e.st.WriteCVEs(ctx, recs); err != nil {
		t.Fatal(err)
	}
	var items []security.NVDItem
	collect := func(it security.NVDItem) error { items = append(items, it); return nil }
	f, err := os.Open(securityTestdata("nvd-2024.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := nvd.Read(f, collect); err != nil {
		t.Fatal(err)
	}
	if _, _, err := nvd.Read(strings.NewReader(fixtureNVD), collect); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.WriteNVD(ctx, items); err != nil {
		t.Fatal(err)
	}
	for _, feed := range []store.SecFeed{{Name: "cvelist", Version: "2026-12-15_all_CVEs_at_midnight.zip.zip", ImportedAt: at},
		{Name: "nvd", Version: "2026-12-14T23:00:00.000Z", ImportedAt: at.Add(time.Minute)}} {
		if err := e.st.SaveSecFeed(ctx, feed); err != nil {
			t.Fatal(err)
		}
	}

	version, entries, skipped, err := kev.Fetch(ctx, http.DefaultClient, serveFile(t, securityTestdata("kev.json")))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceKEV(ctx, version, entries, skipped, at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceEPSS(ctx, "2026-12-14", fixtureEPSS, at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for i, list := range []struct {
		feed  security.Feed
		fetch func() (string, []security.Exploit, security.ExploitStats, error)
	}{
		{security.ExploitDB, func() (string, []security.Exploit, security.ExploitStats, error) {
			return exploitdb.Fetch(ctx, http.DefaultClient, serveFile(t, securityTestdata("exploitdb.csv")))
		}},
		{security.Metasploit, func() (string, []security.Exploit, security.ExploitStats, error) {
			return metasploit.Fetch(ctx, http.DefaultClient, serveFile(t, securityTestdata("metasploit.json")))
		}},
		{security.PoCGitHub, func() (string, []security.Exploit, security.ExploitStats, error) {
			return "pocgithub-fixture-1", fixturePoC, security.ExploitStats{Entries: len(fixturePoC)}, nil
		}},
	} {
		version, rows, stats, err := list.fetch()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.st.ReplaceExploits(ctx, list.feed, version, rows, stats, at.Add(time.Duration(4+i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.ReplaceEOL(ctx, strings.Repeat("0e0f", 16), fixtureEOL, 0, 0, at.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.BuildSecNames(ctx, at.Add(10*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	// after the names build: the names of these rows stay in the set, the rows leave it
	e.exec(`UPDATE sec_cves SET record_hash = '' WHERE id = $1`, pendingRecord)
	e.exec(`UPDATE sec_nvd SET item_hash = '' WHERE cve_id = $1`, pendingNVD)
}

// securitySvc is the service with a clock the test moves.
func (e *env) securitySvc(at *time.Time) *catalog.Service {
	return catalog.New(e.st, func() time.Time { return *at }, catalog.WithLog(e.logf))
}

// makeSecurity makes the set and wants want as made, no wait and no error.
func makeSecurity(t *testing.T, svc *catalog.Service, want bool) {
	t.Helper()
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	if err != nil || waits != "" || made != want {
		t.Fatalf("MakeSecuritySet = %v, %q, %v; want made %v", made, waits, err, want)
	}
}

// storedSecurity is the stored set; the test fails when none is stored.
func (e *env) storedSecurity() store.SecSet {
	e.t.Helper()
	set, ok, err := e.st.SecuritySet(e.t.Context())
	if err != nil || !ok {
		e.t.Fatalf("the stored set: %v (%v)", ok, err)
	}
	return set
}

// securityRows is the stored set's state, every column as text: the row of sec_set and the
// rows of sec_set_parts by SHA-256 (their bytes as hex).
func (e *env) securityRows() (set string, parts map[string]string) {
	e.t.Helper()
	ctx := e.t.Context()
	if err := e.d.QueryRowContext(ctx, `SELECT COALESCE((SELECT concat_ws('|', pointer, made_at::text, maker, left_out_records, left_out_nvd)
		FROM sec_set), '')`).Scan(&set); err != nil {
		e.t.Fatal(err)
	}
	rows, err := e.d.QueryContext(ctx, `SELECT sha256, concat_ws('|', name, bytes, rows, encode(data, 'hex'), made_at::text) FROM sec_set_parts`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	parts = map[string]string{}
	for rows.Next() {
		var sha, row string
		if err := rows.Scan(&sha, &row); err != nil {
			e.t.Fatal(err)
		}
		parts[sha] = row
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return set, parts
}

// kindOf is the kind of a part's name ("matches-2099" → "matches").
func kindOf(name string) string {
	if i := strings.LastIndexByte(name, '-'); i > 0 {
		if _, ok := secset.YearOf("CVE-" + name[i+1:] + "-0000"); ok {
			return name[:i]
		}
	}
	return name
}

// The row types of the parts that hold decimals, with each decimal read as the number it is
// written as (secset.Decimal only writes).
type (
	decodedCVE struct {
		secset.CVE
		CVSSScore    json.Number `json:"cvss_score,omitempty"`
		NVDCVSSScore json.Number `json:"nvd_cvss_score,omitempty"`
	}
	decodedEPSS struct {
		secset.EPSS
		Score      json.Number `json:"score,omitempty"`
		Percentile json.Number `json:"percentile,omitempty"`
	}
)

// strict decodes line into a T, refusing a field T does not have and anything after the object.
func strict[T any](line []byte) (T, error) {
	var v T
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, err
	}
	if dec.More() {
		return v, errors.New("data after the row")
	}
	return v, nil
}

// decodeRow decodes a line of a part of kind into its row type.
func decodeRow(kind string, line []byte) (secset.Row, error) {
	switch kind {
	case "cves":
		d, err := strict[decodedCVE](line)
		r := d.CVE
		r.CVSSScore, r.NVDCVSSScore = secset.Decimal(d.CVSSScore), secset.Decimal(d.NVDCVSSScore)
		return r, err
	case "matches":
		return strict[secset.Match](line)
	case "configurations":
		return strict[secset.Configuration](line)
	case "affected":
		return strict[secset.Affected](line)
	case "cve-names":
		return strict[secset.CVEName](line)
	case "kev":
		return strict[secset.KEV](line)
	case "epss":
		d, err := strict[decodedEPSS](line)
		r := d.EPSS
		r.Score, r.Percentile = secset.Decimal(d.Score), secset.Decimal(d.Percentile)
		return r, err
	case "exploits":
		return strict[secset.Exploit](line)
	case "exploit-levels":
		return strict[secset.ExploitLevel](line)
	case "names":
		return strict[secset.Name](line)
	case "refused":
		return strict[secset.Refused](line)
	case "vendors":
		return strict[secset.Vendor](line)
	case "eol-products":
		return strict[secset.EOLProduct](line)
	case "eol-cpes":
		return strict[secset.EOLCPE](line)
	case "eol-releases":
		return strict[secset.EOLRelease](line)
	}
	return nil, fmt.Errorf("no row type for the kind %q", kind)
}

// marshalRow writes a row as a part's line is written: <, > and & as they are, no newline.
func marshalRow(r secset.Row) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// decodePart checks a part's bytes against its reference (SHA-256, size, rows) and gives its
// lines and its rows, each line decoded strictly into the part's row type and written again to
// the same bytes.
func decodePart(t *testing.T, ref secset.PartRef, data []byte) (lines [][]byte, rows []secset.Row) {
	t.Helper()
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != ref.SHA256 || int64(len(data)) != ref.Bytes {
		t.Fatalf("part %s: %d bytes with SHA-256 %x, the pointer says %d and %s", ref.Name, len(data), sum, ref.Bytes, ref.SHA256)
	}
	n, err := secset.ReadPart(data, func(line []byte) error {
		r, err := decodeRow(kindOf(ref.Name), line)
		if err != nil {
			return fmt.Errorf("%s: %w", line, err)
		}
		if r.PartName() != ref.Name {
			return fmt.Errorf("%s: a row of %q", line, r.PartName())
		}
		again, err := marshalRow(r)
		if err != nil || !bytes.Equal(again, line) {
			return fmt.Errorf("the line %s is written again as %s (%v)", line, again, err)
		}
		lines = append(lines, slices.Clone(line))
		rows = append(rows, r)
		return nil
	})
	if err != nil {
		t.Fatalf("part %s: %v", ref.Name, err)
	}
	if n != ref.Rows {
		t.Fatalf("part %s: %d rows, the pointer says %d", ref.Name, n, ref.Rows)
	}
	return lines, rows
}

// storedParts reads every part the stored set names, checked against its reference and
// decoded (decodePart), by name.
func (e *env) storedParts(set store.SecSet) (lines map[string][][]byte, rows map[string][]secset.Row) {
	e.t.Helper()
	lines, rows = map[string][][]byte{}, map[string][]secset.Row{}
	for _, ref := range set.Pointer.Parts {
		data, ok, err := e.st.SecurityPartData(e.t.Context(), ref.SHA256)
		if err != nil || !ok {
			e.t.Fatalf("part %s (%s) is not stored: %v", ref.Name, ref.SHA256, err)
		}
		lines[ref.Name], rows[ref.Name] = decodePart(e.t, ref, data)
	}
	return lines, rows
}

// partRef is the reference of the part name in p; ok is false when p names none.
func partRef(p secset.Pointer, name string) (secset.PartRef, bool) {
	for _, ref := range p.Parts {
		if ref.Name == name {
			return ref, true
		}
	}
	return secset.PartRef{}, false
}

func TestAMakeStoresTheSet(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	set := e.storedSecurity()
	if _, err := secset.ParsePointer([]byte(set.Raw)); err != nil {
		t.Fatalf("the stored pointer: %v", err)
	}
	if set.Pointer.MadeAt != "2026-12-15T00:30:00.000Z" || !set.MadeAt.Equal(securityMadeAt) || set.Maker != secset.Maker {
		t.Errorf("made_at %q (%v), maker %d", set.Pointer.MadeAt, set.MadeAt, set.Maker)
	}
	in, err := e.st.SecuritySetInputs(t.Context(), namekey.Version)
	if err != nil {
		t.Fatal(err)
	}
	if set.Pointer.Feeds != in.Feeds || set.Pointer.NamesBuiltAt != in.NamesBuiltAt || set.Pointer.NamesBuiltAt != "2026-12-15T00:10:00.000Z" {
		t.Errorf("the pointer's inputs %+v %q, the store's %+v %q", set.Pointer.Feeds, set.Pointer.NamesBuiltAt, in.Feeds, in.NamesBuiltAt)
	}
	if set.LeftOutRecords != 1 || set.LeftOutNVD != 1 {
		t.Errorf("left out: %d records, %d NVD items; want 1 and 1", set.LeftOutRecords, set.LeftOutNVD)
	}
	for _, ref := range set.Pointer.Parts {
		var name string
		var size, rows int64
		if err := e.d.QueryRowContext(t.Context(), `SELECT name, bytes, rows FROM sec_set_parts WHERE sha256 = $1`, ref.SHA256).Scan(&name, &size, &rows); err != nil {
			t.Fatalf("part %s: %v", ref.Name, err)
		}
		if name != ref.Name || size != ref.Bytes || rows != ref.Rows {
			t.Errorf("part %s is stored as %s, %d bytes, %d rows; the pointer says %+v", ref.Name, name, size, rows, ref)
		}
	}
	_, parts := e.storedParts(set)
	if len(parts) != len(set.Pointer.Parts) || len(parts) < 15 {
		t.Errorf("%d parts", len(parts))
	}
	if n := e.count(`SELECT count(*) FROM sec_set_parts`); n != len(set.Pointer.Parts) {
		t.Errorf("%d parts are stored, the pointer names %d", n, len(set.Pointer.Parts))
	}
	var size int64
	for _, ref := range set.Pointer.Parts {
		size += ref.Bytes
	}
	if want := fmt.Sprintf("security set: made at 2026-12-15T00:30:00.000Z: %d parts, %d bytes\n", len(set.Pointer.Parts), size); e.logged() != want {
		t.Errorf("the log:\n got %q\nwant %q", e.logged(), want)
	}
}

func TestTheEOLRowsOfTheSet(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	_, parts := e.storedParts(e.storedSecurity())
	wantProducts := []secset.Row{
		secset.EOLProduct{Name: "acme-widget", Label: "Acme Widget", Category: "app", Link: "https://endoflife.date/acme-widget"},
		secset.EOLProduct{Name: "orphan-os", Label: "Orphan OS", Category: "os"},
	}
	wantCPEs := []secset.Row{
		secset.EOLCPE{Name: "acme-widget", Part: "a", Vendor: "acme", Product: "widget"},
		secset.EOLCPE{Name: "acme-widget", Part: "a", Vendor: "acme", Product: "widget_pro"},
	}
	wantReleases := []secset.Row{
		secset.EOLRelease{Name: "acme-widget", Ord: 0, Cycle: "3", Label: "3", ReleaseDate: "2025-03-01", EOLFrom: "2099-01-01",
			EOASFrom: "2027-06-01", IsMaintained: true, IsLTS: true, Latest: "3.4.1", LatestDate: "2026-11-20"},
		secset.EOLRelease{Name: "acme-widget", Ord: 1, Cycle: "2", Label: "2 (Legacy)", ReleaseDate: "2022-01-15", EOLFrom: "2024-01-15",
			IsEOL: true, Latest: "2.9.9", LatestDate: "2023-12-01"},
		secset.EOLRelease{Name: "acme-widget", Ord: 2, Cycle: "1", Label: "1", IsEOL: true},
		secset.EOLRelease{Name: "orphan-os", Ord: 0, Cycle: "2026.1", Label: "2026.1", ReleaseDate: "2026-01-10", IsMaintained: true,
			Latest: "2026.1.3"},
	}
	for name, want := range map[string][]secset.Row{"eol-products": wantProducts, "eol-cpes": wantCPEs, "eol-releases": wantReleases} {
		if !reflect.DeepEqual(parts[name], want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, parts[name], want)
		}
	}
}

// Product names are ordered byte by byte (COLLATE "C"): "red-hat-x" comes before "redhat-x",
// which a locale's order, that skips the hyphen, reverses. A label that JSON escapes (a quote,
// and a "<" it writes as it is) is read back as written. The shared fixture is not changed: the
// list is the fixture's and two products more.
func TestTheEOLProductsAreInByteOrderAndTheirTextsSurviveJSON(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	var collate string
	if err := e.d.QueryRowContext(t.Context(), `SELECT datcollate FROM pg_database WHERE datname = current_database()`).Scan(&collate); err != nil {
		t.Fatal(err)
	}
	t.Logf("the tests' database: lc_collate %q", collate)
	label := `Red "Hat" <X> & \ co`
	more := append(slices.Clone(fixtureEOL),
		security.EOLProduct{Name: "redhat-x", Label: "Redhat X", Category: "os"},
		security.EOLProduct{Name: "red-hat-x", Label: label, Category: "os",
			Releases: []security.EOLRelease{{Cycle: `9"<`, Label: label}}})
	if err := e.st.ReplaceEOL(t.Context(), strings.Repeat("3e3f", 16), more, 0, 0, securityAt.Add(8*time.Minute)); err != nil {
		t.Fatal(err)
	}
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	lines, parts := e.storedParts(e.storedSecurity())
	var names []string
	for _, r := range parts["eol-products"] {
		names = append(names, r.(secset.EOLProduct).Name)
	}
	if want := []string{"acme-widget", "orphan-os", "red-hat-x", "redhat-x"}; !slices.Equal(names, want) {
		t.Errorf("eol-products in the order %v, want %v", names, want)
	}
	if got := parts["eol-products"][2].(secset.EOLProduct); got.Label != label {
		t.Errorf("the label is %q, written %q", got.Label, label)
	}
	var rel secset.EOLRelease
	for _, r := range parts["eol-releases"] {
		if r := r.(secset.EOLRelease); r.Name == "red-hat-x" {
			rel = r
		}
	}
	if rel.Cycle != `9"<` || rel.Label != label {
		t.Errorf("the release is %+v", rel)
	}
	// on the wire: the quote and the backslash are escaped, the "<" and the "&" are not
	if !slices.ContainsFunc(lines["eol-products"], func(l []byte) bool {
		return bytes.Contains(l, []byte(`"label":"Red \"Hat\" <X> & \\ co"`))
	}) {
		t.Errorf("the line of red-hat-x is not as JSON writes it: %q", lines["eol-products"])
	}
}

func TestAnotherEndOfLifeAnswerKeepsTheOtherParts(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	old := e.storedSecurity()
	again := slices.Clone(fixtureEOL)
	again[0].Releases = slices.Clone(again[0].Releases)
	again[0].Releases[0].Latest = "3.4.2"
	if err := e.st.ReplaceEOL(t.Context(), strings.Repeat("1e1f", 16), again, 0, 0, securityAt.Add(8*time.Minute)); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	makeSecurity(t, svc, true)
	set := e.storedSecurity()
	if set.Pointer.Feeds.EOL.Version != strings.Repeat("1e1f", 16) {
		t.Errorf("feeds.eol %+v", set.Pointer.Feeds.EOL)
	}
	for _, ref := range old.Pointer.Parts {
		now, ok := partRef(set.Pointer, ref.Name)
		if !ok {
			t.Errorf("part %s is gone", ref.Name)
			continue
		}
		if changed := now.SHA256 != ref.SHA256; changed != (ref.Name == "eol-releases") {
			t.Errorf("part %s: changed %v", ref.Name, changed)
		}
	}
}

func TestASetWithoutEndOfLifeRowsHasNoEOLParts(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	if err := e.st.ReplaceEOL(t.Context(), strings.Repeat("2e2f", 16), nil, 0, 0, securityAt.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	set := e.storedSecurity()
	if err := set.Pointer.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, ref := range set.Pointer.Parts {
		if strings.HasPrefix(ref.Name, "eol-") {
			t.Errorf("part %s", ref.Name)
		}
	}
}

func TestASecondMakeDoesNothing(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	reads := 0
	defer catalog.SetSecurityBeforeRead(func() { reads++ })()
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	if reads != 1 {
		t.Fatalf("the first make read the set %d times", reads)
	}
	before, beforeParts := e.securityRows()
	at = at.Add(time.Hour)
	makeSecurity(t, svc, false)
	if reads != 1 {
		t.Errorf("the second make read the set: %d reads", reads)
	}
	if after, afterParts := e.securityRows(); after != before || !maps.Equal(afterParts, beforeParts) {
		t.Error("the second make changed the stored set")
	}
}

func TestAMakeFollowsAnImport(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	old := e.storedSecurity()
	scores := slices.Clone(fixtureEPSS)
	scores[3].Score = "0.51000"
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-15", scores, securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	at = at.Add(2 * time.Hour)
	makeSecurity(t, svc, true)
	set := e.storedSecurity()
	if set.Raw == old.Raw {
		t.Fatal("the pointer did not change")
	}
	oldEPSS, _ := partRef(old.Pointer, "epss")
	newEPSS, ok := partRef(set.Pointer, "epss")
	if !ok || newEPSS.SHA256 == oldEPSS.SHA256 {
		t.Errorf("epss: %s, before %s", newEPSS.SHA256, oldEPSS.SHA256)
	}
	oldCVEs, _ := partRef(old.Pointer, "cves-2099")
	if newCVEs, ok := partRef(set.Pointer, "cves-2099"); !ok || newCVEs != oldCVEs {
		t.Errorf("cves-2099: %+v, before %+v", newCVEs, oldCVEs)
	}
	if _, kept, err := e.st.SecurityPartData(t.Context(), oldEPSS.SHA256); err != nil || kept {
		t.Errorf("the old epss part is still stored: %v (%v)", kept, err)
	}
	if set.Pointer.MadeAt != "2026-12-15T02:30:00.000Z" || set.Pointer.Feeds.EPSS.Version != "2026-12-15" {
		t.Errorf("made_at %s, epss %+v", set.Pointer.MadeAt, set.Pointer.Feeds.EPSS)
	}
	_, parts := e.storedParts(set)
	for _, r := range parts["epss"] {
		if s := r.(secset.EPSS); s.CVEID == "CVE-2024-6387" && s.Score != "0.51000" {
			t.Errorf("epss of CVE-2024-6387: %+v", s)
		}
	}
}

func TestAMakeFollowsTheMaker(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	e.exec(`UPDATE sec_set SET maker = 0`)
	makeSecurity(t, svc, true)
	if set := e.storedSecurity(); set.Maker != secset.Maker {
		t.Errorf("maker %d, want %d", set.Maker, secset.Maker)
	}
}

// A stored pointer that no longer parses (a release tightened the format) is made again, not
// left as it is.
func TestAMakeReplacesAPointerThatDoesNotParse(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	want := e.storedSecurity().Raw
	e.exec(`UPDATE sec_set SET pointer = replace(pointer, '"format":', '"format" :')`)
	if _, _, err := e.st.SecuritySet(t.Context()); err == nil {
		t.Fatal("the pointer made unparseable still parses")
	}
	makeSecurity(t, svc, true)
	if set := e.storedSecurity(); set.Raw != want {
		t.Errorf("the set made again is %s, want %s", set.Raw, want)
	}
	if !strings.Contains(e.logged(), "the stored security set") {
		t.Errorf("the log says %q", e.logged())
	}
}

func TestNoMakeWhileTheDatabaseIsNotWhole(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	before, beforeParts := e.securityRows()
	e.exec(`UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
	in, err := e.st.SecuritySetInputs(t.Context(), namekey.Version)
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	if err != nil || made || waits != in.NotReady || waits != "the list cvelist has had no complete import since the last upgrade" {
		t.Errorf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if after, afterParts := e.securityRows(); after != before || !maps.Equal(afterParts, beforeParts) {
		t.Error("the stored set changed")
	}
}

func TestNoMakeAfterAnImportThatDidNotFinish(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	before, beforeParts := e.securityRows()

	if err := e.st.OpenSecImport(ctx, "nvd", securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	late := security.NVDItem{ID: "CVE-2099-1003", Status: "Analyzed", Hash: "late", Matches: []security.CPEMatch{
		{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "3.0"},
		{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget_pro", Version: "2.0"}}}
	if _, err := e.st.WriteNVD(ctx, []security.NVDItem{late}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceEPSS(ctx, "2026-12-15", fixtureEPSS[:2], securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	made, waits, err := svc.MakeSecuritySet(ctx, "test")
	if err != nil || made || waits != "an import of the list nvd is running or did not finish" {
		t.Fatalf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if after, afterParts := e.securityRows(); after != before || !maps.Equal(afterParts, beforeParts) {
		t.Fatal("the stored set or its parts changed")
	}

	if err := e.st.SaveSecFeed(ctx, store.SecFeed{Name: "nvd", Version: "2026-12-15T01:00:00.000Z", ImportedAt: securityAt.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.BuildSecNames(ctx, securityAt.Add(70*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	makeSecurity(t, svc, true)
	_, parts := e.storedParts(e.storedSecurity())
	var got []string
	for _, r := range parts["matches-2099"] {
		if m := r.(secset.Match); m.CVEID == "CVE-2099-1003" && m.Source == "nvd" {
			got = append(got, m.Product)
		}
	}
	if !slices.Equal(got, []string{"widget", "widget_pro"}) {
		t.Errorf("the NVD's matches of CVE-2099-1003: %v", got)
	}
}

func TestTwoMakesGiveTheSameBytes(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	first := e.storedSecurity().Raw
	e.exec(`DELETE FROM sec_set`)
	e.exec(`DELETE FROM sec_set_parts`)
	makeSecurity(t, svc, true)
	if again := e.storedSecurity().Raw; again != first {
		t.Errorf("the second make gave %s, the first %s", again, first)
	}
}

var errAfterThird = errors.New("the third part was kept")

func TestAMakeThatFailsLeavesTheSet(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	old := e.storedSecurity()
	before, beforeParts := e.securityRows()
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-15", fixtureEPSS[:2], securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	kept := 0
	reset := catalog.SetSecurityAfterPart(func(n int) error {
		kept = n
		if n == 3 {
			return errAfterThird
		}
		return nil
	})
	at = at.Add(time.Hour)
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	reset()
	if !errors.Is(err, errAfterThird) || made || waits != "" || kept != 3 {
		t.Fatalf("MakeSecuritySet = %v, %q, %v after %d parts", made, waits, err, kept)
	}
	after, afterParts := e.securityRows()
	if after != before {
		t.Errorf("the stored set changed: %s", after)
	}
	for _, ref := range old.Pointer.Parts {
		if afterParts[ref.SHA256] != beforeParts[ref.SHA256] {
			t.Errorf("the part %s changed", ref.Name)
		}
	}
	makeSecurity(t, svc, true)
	if set := e.storedSecurity(); set.Raw == old.Raw {
		t.Error("the next make did not make the set")
	}
}

// A row of a CVE whose id has no year has no part: the make fails, naming it, and stores nothing.
func TestARowWithNoPartFailsTheMake(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	e.exec(`ALTER TABLE sec_cves DROP CONSTRAINT sec_cves_id_check`)
	e.exec(`INSERT INTO sec_cves (id, state, record_hash) VALUES ('CVE-99-1', 'published', 'h')`)
	e.exec(`UPDATE sec_set SET maker = 0`) // so that a make is needed
	before, _ := e.securityRows()
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	if err == nil || made || waits != "" || !strings.Contains(err.Error(), "CVE-99-1") {
		t.Fatalf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if after, _ := e.securityRows(); after != before {
		t.Errorf("the stored set changed: %s", after)
	}
}

func TestOnlyOneMakeRuns(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	l, taken, err := e.st.TryLockSecurityMake(t.Context())
	if err != nil || !taken {
		t.Fatalf("the test's lock: %v (%v)", taken, err)
	}
	defer l.Release()
	reads := 0
	defer catalog.SetSecurityBeforeRead(func() { reads++ })()
	at := securityMadeAt
	made, waits, err := e.securitySvc(&at).MakeSecuritySet(t.Context(), "test")
	if made || waits != "" || err != nil || reads != 0 {
		t.Errorf("MakeSecuritySet = %v, %q, %v with %d reads", made, waits, err, reads)
	}
	if _, ok, err := e.st.SecuritySet(t.Context()); ok || err != nil {
		t.Errorf("a set is stored: %v (%v)", ok, err)
	}
}

// The pointer, the stored counts and the parts are those of the make's own read, not of the
// inputs read before it: a list that moves between the two is in the set.
func TestAMakeTakesTheInputsOfItsRead(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	e.exec(`UPDATE sec_set SET maker = 0`) // so that a make is needed
	scores := slices.Clone(fixtureEPSS)
	scores[3].Score = "0.51000"
	moved := false
	defer catalog.SetSecurityBeforeRead(func() {
		if moved {
			return
		}
		moved = true
		if err := e.st.ReplaceEPSS(t.Context(), "2026-12-16", scores, securityAt.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE sec_cves SET record_hash = '' WHERE id = 'CVE-2099-1001'`)
	})()
	makeSecurity(t, svc, true)
	set := e.storedSecurity()
	if set.Pointer.Feeds.EPSS.Version != "2026-12-16" || set.Pointer.Feeds.EPSS.ImportedAt != "2026-12-15T01:00:00.000Z" {
		t.Errorf("feeds.epss %+v, want the version imported during the make", set.Pointer.Feeds.EPSS)
	}
	if set.LeftOutRecords != 2 || set.LeftOutNVD != 1 {
		t.Errorf("left out: %d records, %d NVD items; want the read's 2 and 1", set.LeftOutRecords, set.LeftOutNVD)
	}
	_, parts := e.storedParts(set)
	found := false
	for _, r := range parts["epss"] {
		if s := r.(secset.EPSS); s.CVEID == "CVE-2024-6387" {
			found = s.Score == "0.51000"
		}
	}
	if !found {
		t.Errorf("the epss part does not hold the score imported during the make: %+v", parts["epss"])
	}
	makeSecurity(t, svc, false)
}

// A list that moves between the inputs and the read so that the set cannot be made: the make
// waits, and stores nothing.
func TestAMakeWaitsWhenAListMovesDuringIt(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	defer catalog.SetSecurityBeforeRead(func() {
		if err := e.st.SaveSecFeed(t.Context(), store.SecFeed{Name: "cvelist", Version: "2026-12-16_all_CVEs_at_midnight.zip.zip",
			ImportedAt: securityAt.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	})()
	at := securityMadeAt
	made, waits, err := e.securitySvc(&at).MakeSecuritySet(t.Context(), "test")
	if made || err != nil || waits != "the names for search are older than the lists" {
		t.Errorf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if set, parts := e.securityRows(); set != "" || len(parts) != 0 {
		t.Errorf("stored: set %q, %d parts", set, len(parts))
	}
}

// killSecurityMakeLock ends the session holding the make lock (key 7050246: classid 0, objid
// the key) and waits until it has ended.
func (e *env) killSecurityMakeLock() {
	e.t.Helper()
	if n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid, 10000) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND classid::bigint = 0 AND objid::bigint = 7050246 AND objsubid = 1
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`); n != 1 {
		e.t.Errorf("%d make lock sessions ended", n)
	}
}

func TestALostLockStoresNothing(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	old := e.storedSecurity()
	before, beforeParts := e.securityRows()
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-16", fixtureEPSS[:2], securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	killed := false
	defer catalog.SetSecurityAfterPart(func(int) error {
		if !killed {
			killed = true
			e.killSecurityMakeLock()
		}
		return nil
	})()
	at = at.Add(time.Hour)
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	if err == nil || made || waits != "" || !killed {
		t.Fatalf("MakeSecuritySet = %v, %q, %v (lock killed: %v)", made, waits, err, killed)
	}
	after, afterParts := e.securityRows()
	if after != before {
		t.Errorf("the stored set changed: %s", after)
	}
	for _, ref := range old.Pointer.Parts {
		if afterParts[ref.SHA256] != beforeParts[ref.SHA256] {
			t.Errorf("the part %s changed", ref.Name)
		}
	}
}

// Each part is kept as soon as its rows are written, while the read goes on: one part's rows
// and bytes are held at a time.
func TestAMakeKeepsOnePartAtATime(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	type call struct {
		n, kept  int
		readOpen bool
	}
	var calls []call
	defer catalog.SetSecurityAfterPart(func(n int) error {
		calls = append(calls, call{n, e.count(`SELECT count(*) FROM sec_set_parts`),
			e.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND backend_type = 'client backend'
				AND pid <> pg_backend_pid() AND xact_start IS NOT NULL`) == 1})
		return nil
	})()
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	parts := len(e.storedSecurity().Pointer.Parts)
	if len(calls) != parts {
		t.Fatalf("%d calls for %d parts", len(calls), parts)
	}
	for i, c := range calls {
		if c.n != i+1 || c.kept != c.n {
			t.Errorf("call %d: %d parts made, %d kept", i+1, c.n, c.kept)
		}
		// the last part is finished when the read has ended
		if last := i == len(calls)-1; c.readOpen == last {
			t.Errorf("call %d of %d: the read is open: %v", i+1, len(calls), c.readOpen)
		}
	}
}

// Rows of a part that come after the part was finished fail the make: a part is made once.
func TestRowsThatDoNotComeTogetherFailTheMake(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	e.exec(`UPDATE sec_set SET maker = 0`) // so that a make is needed
	before, _ := e.securityRows()
	defer catalog.SetSecurityRead(func(ctx context.Context, st *store.Store, rule int, each func(secset.Row) error) (store.SecSetInputs, error) {
		var first secset.Row
		again := false
		return st.ReadSecuritySet(ctx, rule, func(r secset.Row) error {
			if first == nil {
				first = r
			}
			if err := each(r); err != nil {
				return err
			}
			if r.PartName() == "kev" && !again {
				again = true
				return each(first)
			}
			return nil
		})
	})()
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	if err == nil || made || waits != "" || !strings.Contains(err.Error(), "the rows of the part cves-2013 did not come together") {
		t.Fatalf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if after, _ := e.securityRows(); after != before {
		t.Errorf("the stored set changed: %s", after)
	}
}

// A make whose context ended while it read the stored set returns that, and does not take the
// failure for a set that must be made again.
func TestAMakeWhoseContextEndsReturnsIt(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer catalog.SetSecurityBeforeNeeded(cancel)()
	made, waits, err := svc.MakeSecuritySet(ctx, "test")
	if !errors.Is(err, context.Canceled) || made || waits != "" {
		t.Errorf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if strings.Contains(e.logged(), "made again") {
		t.Errorf("the log says %q", e.logged())
	}
}

// An error of the database on the read of the stored set (not a pointer that does not parse) is
// the make's error: nothing is made.
func TestAMakeReturnsAnErrorOfTheDatabaseOnTheStoredSet(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	before, beforeParts := e.securityRows()
	reads := 0
	defer catalog.SetSecurityBeforeRead(func() { reads++ })()
	reset := catalog.SetSecurityBeforeNeeded(func() { e.exec(`ALTER TABLE sec_set RENAME TO sec_set_away`) })
	at = at.Add(time.Hour)
	made, waits, err := svc.MakeSecuritySet(t.Context(), "test")
	reset()
	e.exec(`ALTER TABLE sec_set_away RENAME TO sec_set`)
	if err == nil || errors.Is(err, store.ErrSecuritySetUnreadable) || made || waits != "" {
		t.Fatalf("MakeSecuritySet = %v, %q, %v", made, waits, err)
	}
	if reads != 0 {
		t.Errorf("the make read the set's rows %d times", reads)
	}
	if after, afterParts := e.securityRows(); after != before || !maps.Equal(afterParts, beforeParts) {
		t.Error("the stored set changed")
	}
	if strings.Contains(e.logged(), "made again") {
		t.Errorf("the log says %q", e.logged())
	}
}

// partCtids is where each kept part's row is, by SHA-256: a row rewritten moves.
func (e *env) partCtids() map[string]string {
	e.t.Helper()
	rows, err := e.d.QueryContext(e.t.Context(), `SELECT sha256, ctid::text FROM sec_set_parts`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sha, ctid string
		if err := rows.Scan(&sha, &ctid); err != nil {
			e.t.Fatal(err)
		}
		out[sha] = ctid
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// A make that fails after it began reading drops every part that neither the stored pointer
// names nor it kept: the table holds the stored set's parts and that make's own. The same failure
// again rewrites nothing; a failure with other rows replaces the earlier failed make's parts. A
// make that lost its lock, waits or is not needed drops nothing. The stored set and its parts stay
// byte for byte throughout.
func TestAFailedMakeLeavesOnlyItsOwnPartsBesideTheSet(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	makeSecurity(t, svc, true)
	setRow, storedParts := e.securityRows()
	theSet := func(what string) {
		t.Helper()
		set, parts := e.securityRows()
		if set != setRow {
			t.Errorf("%s: the stored set changed: %s", what, set)
		}
		for sha, row := range storedParts {
			if parts[sha] != row {
				t.Errorf("%s: a part of the stored set changed or went", what)
			}
		}
	}
	// own is the kept parts the stored pointer does not name, by SHA-256, with their rows
	own := func() map[string]string {
		t.Helper()
		_, parts := e.securityRows()
		out := map[string]string{}
		for sha, row := range parts {
			if _, ok := storedParts[sha]; !ok {
				out[sha] = row
			}
		}
		return out
	}

	// a make that is not needed drops nothing
	w := secset.NewPartWriter("kev")
	if err := w.Add(secset.KEV{CVEID: "CVE-2099-0001"}); err != nil {
		t.Fatal(err)
	}
	ref, data, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.KeepSecurityPart(t.Context(), ref, data, securityAt); err != nil {
		t.Fatal(err)
	}
	makeSecurity(t, svc, false)
	if got := own(); len(got) != 1 || got[ref.SHA256] == "" {
		t.Errorf("after a make that was not needed the parts beside the set are %d, want the one kept", len(got))
	}
	theSet("a make that was not needed")

	// the first three parts are cves-2013, cves-2021 and cves-2024: a title of each made new makes
	// them new parts; a new EPSS list makes a make needed
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-16", fixtureEPSS, securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fail := func(round string, before func(n int)) map[string]string {
		t.Helper()
		e.exec(`UPDATE sec_cves SET title = $1 WHERE id IN ('CVE-2013-4011', 'CVE-2021-44228', 'CVE-2024-3400')`, round)
		reset := catalog.SetSecurityAfterPart(func(n int) error {
			if before != nil {
				before(n)
			}
			if n == 3 {
				return errAfterThird
			}
			return nil
		})
		defer reset()
		if made, waits, err := svc.MakeSecuritySet(t.Context(), "test"); !errors.Is(err, errAfterThird) || made || waits != "" {
			t.Fatalf("%s: MakeSecuritySet = %v, %q, %v", round, made, waits, err)
		}
		theSet(round)
		return own()
	}
	first := fail("first", nil)
	if len(first) != 3 || first[ref.SHA256] != "" {
		t.Errorf("first: %d parts beside the set, want the failed make's 3", len(first))
	}
	ctids := e.partCtids()
	again := fail("first", nil)
	if !maps.Equal(again, first) {
		t.Error("the same failure again: the parts beside the set changed")
	}
	if now := e.partCtids(); !maps.Equal(now, ctids) {
		t.Error("the same failure again rewrote a part")
	}
	second := fail("second", nil)
	if len(second) != 3 {
		t.Errorf("second: %d parts beside the set, want the failed make's 3", len(second))
	}
	for sha := range first {
		if _, ok := second[sha]; ok {
			t.Errorf("a part of the earlier failed make is still kept: %s", first[sha])
		}
	}

	// a make that lost its lock drops nothing, not even the earlier failed make's parts
	killed := false
	lost := fail("third", func(int) {
		if !killed {
			killed = true
			e.killSecurityMakeLock()
		}
	})
	if len(lost) != 6 {
		t.Errorf("after a make that lost its lock %d parts are beside the set, want the 3 before and its own 3", len(lost))
	}
	for sha, row := range second {
		if lost[sha] != row {
			t.Error("a make that lost its lock dropped or changed a part it did not keep")
		}
	}

	// a make that waits drops nothing
	e.exec(`UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
	if made, waits, err := svc.MakeSecuritySet(t.Context(), "test"); err != nil || made || waits == "" {
		t.Fatalf("MakeSecuritySet = %v, %q, %v; want a wait", made, waits, err)
	}
	if got := own(); !maps.Equal(got, lost) {
		t.Error("a make that waited dropped or changed a part")
	}
	theSet("a make that waited")
}

// securityFixture is the folder of the security set's fixture.
func securityFixture(elem ...string) string {
	return testdata.Path(append([]string{"published-security"}, elem...)...)
}

// fixtureParts is the names of the part files in the fixture's folder.
func fixtureParts(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(securityFixture("parts", "*.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range files {
		out = append(out, filepath.Base(f))
	}
	slices.Sort(out)
	return out
}

// TestTheSecurityFixtureIsWhatTheMakeGives makes the set of fillSecurity at the fixed time and
// compares it with testdata/published-security/ (with PC_UPDATE_SECURITY_FIXTURE=1, make
// security-fixture, it writes the folder instead), and checks the set holds every case of the
// contract a reader must handle.
func TestTheSecurityFixtureIsWhatTheMakeGives(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	makeSecurity(t, e.securitySvc(&at), true)
	set := e.storedSecurity()
	lines, parts := e.storedParts(set)
	checkContract(t, e, set, parts)

	var names []string
	for _, ref := range set.Pointer.Parts {
		names = append(names, ref.SHA256+".jsonl.gz")
	}
	slices.Sort(names)
	if os.Getenv("PC_UPDATE_SECURITY_FIXTURE") == "1" {
		if t.Failed() {
			t.Fatal("the folder is not written: the set lacks a case of the contract")
		}
		if err := os.MkdirAll(securityFixture("parts"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(securityFixture("latest.json"), []byte(set.Raw), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, ref := range set.Pointer.Parts {
			data, _, err := e.st.SecurityPartData(t.Context(), ref.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(securityFixture("parts", ref.SHA256+".jsonl.gz"), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range fixtureParts(t) {
			if !slices.Contains(names, f) {
				if err := os.Remove(securityFixture("parts", f)); err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Logf("wrote %s: %d parts", securityFixture(), len(names))
	}

	raw, err := os.ReadFile(securityFixture("latest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != set.Raw {
		t.Errorf("latest.json is not the pointer the make gives (make security-fixture builds it again):\nfixture %s\nmade    %s", raw, set.Raw)
	}
	if files := fixtureParts(t); !slices.Equal(files, names) {
		t.Errorf("the part files are %v, the pointer names %v", files, names)
	}
	fixture, err := secset.ParsePointer(raw)
	if err != nil {
		t.Fatalf("latest.json: %v", err)
	}
	for _, ref := range fixture.Parts {
		data, err := os.ReadFile(securityFixture("parts", ref.SHA256+".jsonl.gz"))
		if err != nil {
			t.Errorf("part %s: %v", ref.Name, err)
			continue
		}
		got, _ := decodePart(t, ref, data)
		if want := lines[ref.Name]; len(got) != len(want) {
			t.Errorf("part %s: %d lines in the fixture, the make gives %d", ref.Name, len(got), len(want))
		} else {
			for i := range got {
				if !bytes.Equal(got[i], want[i]) {
					t.Errorf("part %s, line %d:\nfixture %s\nmade    %s", ref.Name, i+1, got[i], want[i])
				}
			}
		}
	}
}

// checkContract checks that the set holds every case of the contract a reader must handle, each
// where the fixture's README says it is.
func checkContract(t *testing.T, e *env, set store.SecSet, parts map[string][]secset.Row) {
	t.Helper()
	kinds := map[string]bool{}
	years := map[string]bool{}
	for name := range parts {
		kinds[kindOf(name)] = true
		if kindOf(name) == "cves" {
			years[strings.TrimPrefix(name, "cves-")] = true
		}
	}
	for _, k := range []string{"cves", "matches", "configurations", "affected", "cve-names", "kev", "epss", "exploits",
		"exploit-levels", "names", "refused", "vendors", "eol-products", "eol-cpes", "eol-releases"} {
		if !kinds[k] {
			t.Errorf("no part of the kind %s", k)
		}
	}
	if len(kinds) != 15 {
		t.Errorf("%d kinds of part", len(kinds))
	}
	if !years["2024"] || !years["2099"] || len(years) < 2 {
		t.Errorf("the years of cves: %v", slices.Sorted(maps.Keys(years)))
	}

	cves := map[string]secset.CVE{}
	var matches []secset.Match
	var configs []secset.Configuration
	var affected []secset.Affected
	var refused []secset.Refused
	var kevs []secset.KEV
	var names []secset.CVEName
	var exploitRows []secset.Exploit
	exploits := map[string]string{} // source → CVE
	eolProducts := map[string]bool{}
	var eolCPENames, eolReleaseNames []string
	eolReleaseKeys := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		for _, r := range parts[name] {
			switch v := r.(type) {
			case secset.CVE:
				cves[v.ID] = v
			case secset.Match:
				matches = append(matches, v)
			case secset.Configuration:
				configs = append(configs, v)
			case secset.Affected:
				affected = append(affected, v)
			case secset.Refused:
				refused = append(refused, v)
			case secset.KEV:
				kevs = append(kevs, v)
			case secset.CVEName:
				names = append(names, v)
			case secset.Exploit:
				exploitRows = append(exploitRows, v)
				if exploits[v.Source] == "" {
					exploits[v.Source] = v.CVEID
				}
				if bytes.Contains(v.Details, []byte("<proof> & a check")) {
					exploits["<, > and & as they are"] = v.CVEID
				}
			case secset.EOLProduct:
				eolProducts[v.Name] = true
			case secset.EOLCPE:
				eolCPENames = append(eolCPENames, v.Name)
			case secset.EOLRelease:
				eolReleaseNames = append(eolReleaseNames, v.Name)
				if key := fmt.Sprintf("%s/%d", v.Name, v.Ord); eolReleaseKeys[key] {
					t.Errorf("eol-releases: (name, ord) %s twice", key)
				} else {
					eolReleaseKeys[key] = true
				}
			case secset.EPSS, secset.ExploitLevel, secset.Name, secset.Vendor:
			default:
				t.Errorf("%s: a row of type %T", name, r)
			}
		}
	}
	// the contract's two promises on the end-of-life rows: every name of an eol-cpes and an
	// eol-releases row is the name of an eol-products row of the same set, and (name, ord) is
	// unique among the eol-releases rows (checked as the rows are read)
	for _, n := range eolCPENames {
		if !eolProducts[n] {
			t.Errorf("eol-cpes: name %q is no eol-products row", n)
		}
	}
	for _, n := range eolReleaseNames {
		if !eolProducts[n] {
			t.Errorf("eol-releases: name %q is no eol-products row", n)
		}
	}
	// where each case is: the README's table says the same
	want := func(what, got, at string) {
		t.Helper()
		if got != at {
			t.Errorf("%s: %q, the README says %q", what, got, at)
		}
	}
	first := func(ok func(i int) bool, n int, id func(i int) string) string {
		for i := range n {
			if ok(i) {
				return id(i)
			}
		}
		return ""
	}
	matchWhere := func(ok func(m secset.Match) bool) string {
		return first(func(i int) bool { return ok(matches[i]) }, len(matches), func(i int) string { return matches[i].CVEID })
	}
	for form, at := range map[string]string{"any": "CVE-2024-6387", "na": "CVE-2099-1007", "value": "CVE-2024-6387", "pattern": "CVE-2099-1007"} {
		want("a match whose version_form is "+form, matchWhere(func(m secset.Match) bool { return m.VersionForm == form }), at)
	}
	want("a value decoded from an escaped version", matchWhere(func(m secset.Match) bool { return m.VersionForm == "value" && m.Version == "1.0+build" }), "CVE-2099-1007")
	want("a match with configuration_ord", matchWhere(func(m secset.Match) bool { return m.ConfigurationOrd != nil }), "CVE-2024-6387")
	want("a match with affected_entry", matchWhere(func(m secset.Match) bool { return m.AffectedEntry != nil }), "CVE-2024-6387")

	configWhere := func(ok func(c secset.Configuration) bool) string {
		return first(func(i int) bool { return ok(configs[i]) }, len(configs), func(i int) string { return configs[i].CVEID })
	}
	anyMatch := func(c secset.Configuration, ok func(m secset.ExprMatch) bool) bool {
		for _, n := range c.Configuration.Nodes {
			if slices.ContainsFunc(n.Matches, ok) {
				return true
			}
		}
		return false
	}
	want("a kept configuration with an AND and a match that is not vulnerable", configWhere(func(c secset.Configuration) bool {
		return c.Configuration.Operator == "AND" && anyMatch(c, func(m secset.ExprMatch) bool { return !m.Vulnerable && m.Part != "" })
	}), "CVE-2099-1004")
	want("a kept configuration with an unreadable match", configWhere(func(c secset.Configuration) bool {
		return anyMatch(c, func(m secset.ExprMatch) bool { return m.Unreadable != "" && m.Unreadable != security.NoCriteria })
	}), "CVE-2024-6387")
	want("a kept configuration with a match whose unreadable is (no criteria)", configWhere(func(c secset.Configuration) bool {
		return anyMatch(c, func(m secset.ExprMatch) bool { return m.Unreadable == security.NoCriteria })
	}), "CVE-2099-1007")
	want("a kept configuration with a negated node", configWhere(func(c secset.Configuration) bool {
		return slices.ContainsFunc(c.Configuration.Nodes, func(n secset.Node) bool { return n.Negate })
	}), "CVE-2024-6387")

	refusedWhere := func(ok func(r secset.Refused) bool) string {
		return first(func(i int) bool { return ok(refused[i]) }, len(refused), func(i int) string { return refused[i].CVEID })
	}
	want("a refused name that stood in a configuration", refusedWhere(func(r secset.Refused) bool { return r.ConfigurationOrd != nil && r.Vulnerable }), "CVE-2024-6387")
	want("a refused name of an affected entry's list", refusedWhere(func(r secset.Refused) bool { return r.AffectedEntry != nil }), "CVE-2024-6387")
	want("a refused name that was only a requirement", refusedWhere(func(r secset.Refused) bool { return !r.Vulnerable }), "CVE-2099-1007")
	want("a refused name with no criteria", refusedWhere(func(r secset.Refused) bool { return r.Criteria == security.NoCriteria }), "CVE-2099-1007")

	affectedWhere := func(ok func(a secset.Affected) bool) string {
		return first(func(i int) bool { return ok(affected[i]) }, len(affected), func(i int) string { return affected[i].CVEID })
	}
	want("an affected row with named false", affectedWhere(func(a secset.Affected) bool { return !a.Named }), "CVE-2099-1003")
	want("an affected row of an ADP", affectedWhere(func(a secset.Affected) bool { return a.Source == "adp" }), "CVE-2099-1003")
	want("an affected row with platforms", affectedWhere(func(a secset.Affected) bool { return len(a.Platforms) > 0 }), "CVE-2099-1001")
	want("an affected row with changes", affectedWhere(func(a secset.Affected) bool { return len(a.Changes) > 0 }), "CVE-2099-1001")

	cveWhere := func(ok func(c secset.CVE) bool) string {
		ids := slices.Sorted(maps.Keys(cves))
		return first(func(i int) bool { return ok(cves[ids[i]]) }, len(ids), func(i int) string { return ids[i] })
	}
	want("a rejected CVE", cveWhere(func(c secset.CVE) bool { return c.State == "rejected" }), "CVE-2024-0002")
	want("a CVE with SSVC", cveWhere(func(c secset.CVE) bool { return c.SSVCExploitation != "" }), "CVE-2024-3400")
	want("a CVE with an NVD score", cveWhere(func(c secset.CVE) bool { return c.NVDCVSSScore != "" }), "CVE-2024-6387")
	want("a CVE with a score of its record's ADP", cveWhere(func(c secset.CVE) bool { return c.CVSSSource == "adp" && c.CVSSScore != "" }), "CVE-2025-1000")
	want("a CVE with record_pending", cveWhere(func(c secset.CVE) bool { return c.RecordPending }), pendingRecord)
	want("a CVE with nvd_pending", cveWhere(func(c secset.CVE) bool { return c.NVDPending }), pendingNVD)
	pending := 0
	for _, c := range cves {
		if c.RecordPending || c.NVDPending {
			pending++
		}
	}
	if pending != 2 || set.LeftOutRecords != 1 || set.LeftOutNVD != 1 {
		t.Errorf("%d CVEs pending; the set counts %d records and %d NVD items", pending, set.LeftOutRecords, set.LeftOutNVD)
	}

	// the pending CVEs' rows of that source are in the database and in no part; their names stay
	rowsOf := func(id string, ofSource func(string) bool) int {
		n := 0
		for _, m := range matches {
			if m.CVEID == id && ofSource(m.Source) {
				n++
			}
		}
		for _, c := range configs {
			if c.CVEID == id && ofSource(c.Source) {
				n++
			}
		}
		for _, a := range affected {
			if a.CVEID == id && ofSource(a.Source) {
				n++
			}
		}
		for _, r := range refused {
			if r.CVEID == id && ofSource(r.Source) {
				n++
			}
		}
		return n
	}
	record := func(s string) bool { return s == "cna" || s == "adp" }
	item := func(s string) bool { return s == "nvd" }
	if n := rowsOf(pendingRecord, record); n != 0 {
		t.Errorf("%s (record pending) has %d rows of its record in the set", pendingRecord, n)
	}
	if n := rowsOf(pendingNVD, item); n != 0 {
		t.Errorf("%s (NVD item pending) has %d rows of its NVD item in the set", pendingNVD, n)
	}
	if rowsOf(pendingNVD, record) == 0 {
		t.Errorf("%s lost the rows of its record", pendingNVD)
	}
	for _, c := range []struct {
		id, sources string
		min         int
	}{{pendingRecord, "'cna', 'adp'", 3}, {pendingNVD, "'nvd'", 3}} {
		if n := e.count(`SELECT (SELECT count(*) FROM sec_cpe_matches WHERE cve_id = $1 AND source IN (`+c.sources+`))
			+ (SELECT count(*) FROM sec_cpe_configurations WHERE cve_id = $1 AND source IN (`+c.sources+`))
			+ (SELECT count(*) FROM sec_cna_affected WHERE cve_id = $1 AND source IN (`+c.sources+`))
			+ (SELECT count(*) FROM sec_cpe_refused WHERE cve_id = $1 AND source IN (`+c.sources+`))`, c.id); n < c.min {
			t.Errorf("%s has %d rows of %s in the database: the fixture shows nothing left out", c.id, n, c.sources)
		}
	}
	if !slices.ContainsFunc(names, func(n secset.CVEName) bool { return n.CVEID == pendingRecord }) {
		t.Errorf("%s has no name in the set: its names come from its pending record's rows", pendingRecord)
	}

	var due, noDue string
	for _, k := range kevs {
		if k.DueDate != "" && due == "" {
			due = k.CVEID
		}
		if k.DueDate == "" && noDue == "" {
			noDue = k.CVEID
		}
	}
	want("a KEV entry with due_date", due, "CVE-2024-6387")
	want("a KEV entry without due_date", noDue, "CVE-2021-44228")
	want("an exploit of exploitdb", exploits["exploitdb"], "CVE-2021-44228")
	want("an exploit of metasploit", exploits["metasploit"], "CVE-2013-4011")
	want("an exploit of pocgithub", exploits["pocgithub"], "CVE-2024-6387")
	want("details with <, > and & as they are", exploits["<, > and & as they are"], "CVE-2024-6387")

	// the shapes of the expressions
	sameConfig := func(cve, source string, ord *int) func(c secset.Configuration) bool {
		return func(c secset.Configuration) bool {
			return ord != nil && c.CVEID == cve && c.Source == source && c.ConfigurationOrd == *ord
		}
	}
	want("an unreadable expression whose matches point at it", configWhere(func(c secset.Configuration) bool {
		x := c.Configuration
		return x.Unreadable != "" && x.Operator == "" && !x.Negate && x.Nodes == nil &&
			slices.ContainsFunc(matches, func(m secset.Match) bool { return sameConfig(m.CVEID, m.Source, m.ConfigurationOrd)(c) })
	}), "CVE-2099-1008")
	want("an expression with no nodes", configWhere(func(c secset.Configuration) bool {
		return c.Configuration.Unreadable == "" && c.Configuration.Nodes == nil
	}), "CVE-2099-1008")
	want("a node with no matches", configWhere(func(c secset.Configuration) bool {
		return slices.ContainsFunc(c.Configuration.Nodes, func(n secset.Node) bool { return n.Matches != nil && len(n.Matches) == 0 })
	}), "CVE-2099-1008")
	want("an AND inside one node", configWhere(func(c secset.Configuration) bool {
		return slices.ContainsFunc(c.Configuration.Nodes, func(n secset.Node) bool { return n.Operator == "AND" })
	}), "CVE-2099-1008")
	want("negate on an expression with nodes", configWhere(func(c secset.Configuration) bool {
		return c.Configuration.Negate && len(c.Configuration.Nodes) > 0
	}), "CVE-2099-1008")
	want("a refused name whose configuration_ord names no stored configuration", refusedWhere(func(r secset.Refused) bool {
		return r.ConfigurationOrd != nil && !slices.ContainsFunc(configs, sameConfig(r.CVEID, r.Source, r.ConfigurationOrd))
	}), "CVE-2099-1008")
	want("a match of the NVD with neither configuration_ord nor affected_entry", matchWhere(func(m secset.Match) bool {
		return m.Source == "nvd" && m.ConfigurationOrd == nil && m.AffectedEntry == nil
	}), "CVE-2025-1000")
	want("a match with rest", matchWhere(func(m secset.Match) bool { return m.Rest != "" }), "CVE-2025-1000")
	want("a match with start_excluding", matchWhere(func(m secset.Match) bool { return m.StartExcluding != "" }), "CVE-2025-1000")
	want("a match with end_including", matchWhere(func(m secset.Match) bool { return m.EndIncluding != "" }), "CVE-2025-1000")
	want("a match whose product a CPE name escapes", matchWhere(func(m secset.Match) bool { return m.Product == "widget+plus" }), "CVE-2099-1008")
	want("an affected row of the publisher with named false", affectedWhere(func(a secset.Affected) bool { return !a.Named && a.Source == "cna" }), "CVE-2099-1008")
	if rowsOf(pendingRecord, item) == 0 {
		t.Errorf("%s (record pending) lost the rows of its NVD item", pendingRecord)
	}

	// the CVE rows' odd texts and numbers
	want("a CVE with no published_at and no updated_at", cveWhere(func(c secset.CVE) bool { return c.PublishedAt == "" && c.UpdatedAt == "" }), "CVE-2099-10000")
	want("a CVE whose texts need JSON's escapes", cveWhere(func(c secset.CVE) bool {
		return strings.Contains(c.Title, `"`) && strings.Contains(c.Title, `\`) && strings.Contains(c.Summary, "\n") &&
			strings.Contains(c.Summary, "é") && strings.Contains(c.Summary, "<script>&")
	}), "CVE-2099-10000")
	want("a CVE with more than one CWE", cveWhere(func(c secset.CVE) bool { return len(c.CWEs) > 1 }), "CVE-2099-10000")
	want("a decimal 10.0", cveWhere(func(c secset.CVE) bool { return c.NVDCVSSScore == "10.0" }), "CVE-2025-1000")
	var ids []string
	for _, r := range parts["cves-2099"] {
		ids = append(ids, r.(secset.CVE).ID)
	}
	if i, j := slices.Index(ids, "CVE-2099-10000"), slices.Index(ids, "CVE-2099-1001"); i < 0 || j < 0 || i > j {
		t.Errorf("cves-2099 is not in byte order: %v", ids)
	}
	exploitWhere := func(ok func(x secset.Exploit) bool) string {
		return first(func(i int) bool { return ok(exploitRows[i]) }, len(exploitRows), func(i int) string { return exploitRows[i].CVEID })
	}
	want("an exploit without published", exploitWhere(func(x secset.Exploit) bool { return x.Published == "" }), "CVE-2099-10000")
	want("details holding U+2028 and U+2029 as they are", exploitWhere(func(x secset.Exploit) bool {
		return bytes.Contains(x.Details, []byte("\u2028")) && bytes.Contains(x.Details, []byte("\u2029"))
	}), "CVE-2099-10000")

	// every row names a CVE of a cves part, and the lists' rows of other CVEs are left out
	for name, rows := range parts {
		for _, r := range rows {
			var id string
			switch v := r.(type) {
			case secset.Match:
				id = v.CVEID
			case secset.Configuration:
				id = v.CVEID
			case secset.Affected:
				id = v.CVEID
			case secset.CVEName:
				id = v.CVEID
			case secset.KEV:
				id = v.CVEID
			case secset.EPSS:
				id = v.CVEID
			case secset.Exploit:
				id = v.CVEID
			case secset.ExploitLevel:
				id = v.CVEID
			case secset.Refused:
				id = v.CVEID
			default:
				continue
			}
			if _, ok := cves[id]; !ok {
				t.Errorf("%s: a row of %s, which no cves part holds", name, id)
			}
		}
	}
	for _, stray := range []string{"sec_nvd WHERE cve_id = 'CVE-2024-0001'", "sec_epss WHERE cve_id = 'CVE-2024-0001'",
		"sec_exploits WHERE cve_id = 'CVE-2021-45046'", "sec_exploits WHERE cve_id = 'CVE-2007-4387'"} {
		if e.count(`SELECT count(*) FROM `+stray) == 0 {
			t.Errorf("no row in %s: the fixture shows no row left out for its CVE", stray)
		}
	}
}
