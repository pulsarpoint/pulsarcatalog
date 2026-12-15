package catalog_test

import (
	"bytes"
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
// internal/security/testdata: two real CVEs the KEV and the exploit lists name (their texts
// shortened), and one of the year 2099 whose names are written in every odd way the contract
// carries.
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
}

// fixtureNVD is the NVD's items of two CVEs of 2099: one with a plain kept configuration, one
// (pendingNVD) whose kept configuration also holds a refused requirement.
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
   {"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*","matchCriteriaId":"G2"}]}]}]}}]}`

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
	Details: json.RawMessage(`{"id":1,"full_name":"example/cve-2024-6387-poc","html_url":"https://github.com/example/cve-2024-6387-poc","created_at":"2024-07-01T18:00:00Z","description":"A <proof> & a check"}`)}}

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

// fillSecurity fills e's database the way the imports do, every list at a fixed time from at on:
// the CVE list (internal/security/testdata's cve-conditions and cve records, and
// fixtureRecords) at at, the NVD (nvd-2024.json and fixtureNVD) at +1m, both through SaveSecFeed,
// which closes the two marks the migration opened; KEV (kev.json, through its reader) at +2m,
// EPSS (fixtureEPSS) at +3m, Exploit-DB and Metasploit (exploitdb.csv, metasploit.json, through
// their readers) at +4m and +5m, PoC-in-GitHub (fixturePoC) at +6m; the names at +10m. Then the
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
	made, waits, err := svc.MakeSecuritySet(t.Context())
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
	if len(parts) != len(set.Pointer.Parts) || len(parts) < 12 {
		t.Errorf("%d parts", len(parts))
	}
	if n := e.count(`SELECT count(*) FROM sec_set_parts`); n != len(set.Pointer.Parts) {
		t.Errorf("%d parts are stored, the pointer names %d", n, len(set.Pointer.Parts))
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
	made, waits, err := svc.MakeSecuritySet(t.Context())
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
	made, waits, err := svc.MakeSecuritySet(ctx)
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
	made, waits, err := svc.MakeSecuritySet(t.Context())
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
	made, waits, err := svc.MakeSecuritySet(t.Context())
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
	made, waits, err := e.securitySvc(&at).MakeSecuritySet(t.Context())
	if made || waits != "" || err != nil || reads != 0 {
		t.Errorf("MakeSecuritySet = %v, %q, %v with %d reads", made, waits, err, reads)
	}
	if _, ok, err := e.st.SecuritySet(t.Context()); ok || err != nil {
		t.Errorf("a set is stored: %v (%v)", ok, err)
	}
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
		"exploit-levels", "names", "refused", "vendors"} {
		if !kinds[k] {
			t.Errorf("no part of the kind %s", k)
		}
	}
	if len(kinds) != 12 {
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
	exploits := map[string]string{} // source → CVE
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
				if exploits[v.Source] == "" {
					exploits[v.Source] = v.CVEID
				}
				if bytes.Contains(v.Details, []byte("<proof> & a check")) {
					exploits["<, > and & as they are"] = v.CVEID
				}
			case secset.EPSS, secset.ExploitLevel, secset.Name, secset.Vendor:
			default:
				t.Errorf("%s: a row of type %T", name, r)
			}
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
