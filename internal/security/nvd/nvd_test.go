package nvd

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../testdata/nvd-2024.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func readAll(t *testing.T, text string) ([]security.NVDItem, int, error) {
	t.Helper()
	var items []security.NVDItem
	refused, _, err := Read(strings.NewReader(text), func(it security.NVDItem) error {
		items = append(items, it)
		return nil
	})
	return items, refused, err
}

func TestReadGivesEveryItem(t *testing.T) {
	items, refused, err := readAll(t, fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || refused != 1 {
		t.Fatalf("%d items, %d refused", len(items), refused)
	}
	a := items[0]
	if a.ID != "CVE-2024-6387" || a.Status != "Analyzed" {
		t.Fatalf("item 0 %+v", a)
	}
	if want := time.Date(2025, 9, 30, 13, 52, 23, 540_000_000, time.UTC); !a.Modified.Equal(want) || a.Modified.Location() != time.UTC {
		t.Fatalf("modified %v", a.Modified)
	}
	wantCVSS := security.CVSS{Version: "3.1", Score: 8.1, Severity: "high", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	if a.CVSS != wantCVSS {
		t.Fatalf("cvss %+v", a.CVSS)
	}
	wantMatches := []security.CPEMatch{
		{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", StartIncluding: "8.5", EndExcluding: "9.8"},
		{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", Version: "4.4", Update: "p1"},
		{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "ignored_negated", Version: "1.0"},
	}
	// the one configuration is kept (a name that is only a requirement, and a negated node), and
	// every match came from it
	zero := 0
	for i := range wantMatches {
		wantMatches[i].ConfigurationOrd = &zero
	}
	if !reflect.DeepEqual(a.Matches, wantMatches) {
		t.Fatalf("matches %+v", a.Matches)
	}
	if len(a.Configurations) != 1 || a.Configurations[0].Source != "nvd" || a.Configurations[0].Ord != 0 {
		t.Fatalf("configurations %+v", a.Configurations)
	}
	if items[1].CVSS.Version != "" || len(items[1].Matches) != 0 {
		t.Fatalf("item 1 %+v", items[1])
	}
	if items[2].Status != "Rejected" || len(items[2].Matches) != 0 {
		t.Fatalf("item 2 %+v", items[2])
	}

	again, _, err := readAll(t, fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		if items[i].Hash == "" || items[i].Hash != again[i].Hash {
			t.Fatalf("hash %d: %q vs %q", i, items[i].Hash, again[i].Hash)
		}
	}
	edited, _, err := readAll(t, strings.Replace(fixture(t), "No data yet.", "Some data.", 1))
	if err != nil {
		t.Fatal(err)
	}
	if edited[0].Hash != items[0].Hash || edited[1].Hash == items[1].Hash || edited[2].Hash != items[2].Hash {
		t.Fatal("editing item 1 must change only its hash")
	}
}

func TestAnItemWithOnlyVersion2IsScored(t *testing.T) {
	text := `{"vulnerabilities":[{"cve":{"id":"CVE-2010-0001","published":"2010-01-01T00:00:00.000","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N/AC:M/Au:N/C:C/I:C/A:C","baseScore":9.3},"baseSeverity":"HIGH"}]}}}]}`
	items, _, err := readAll(t, text)
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %d", err, len(items))
	}
	want := security.CVSS{Version: "2.0", Score: 9.3, Severity: "high", Vector: "AV:N/AC:M/Au:N/C:C/I:C/A:C"}
	if items[0].CVSS != want {
		t.Fatalf("cvss %+v", items[0].CVSS)
	}
}

// The database refuses U+0000 in a text: an item holding one is left out and counted, and the
// items around it are read as usual, so one such item never stops a year.
func TestAnItemWithUPlus0000InATextIsSkipped(t *testing.T) {
	text := `{"vulnerabilities":[` +
		`{"cve":{"id":"CVE-2010-0001","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed"}},` +
		`{"cve":{"id":"CVE-2010-0002","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N\u0000","baseScore":9.3}}]}}},` +
		`{"cve":{"id":"CVE-2010-0003","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Rejected","metrics":{"cvssMetricV2":[{"type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N\u0000","baseScore":1}}]}}},` +
		`{"cve":{"id":"CVE-2010-0004","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed"}}]}`
	var ids []string
	refused, skipped, err := Read(strings.NewReader(text), func(it security.NVDItem) error {
		ids = append(ids, it.ID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"CVE-2010-0001", "CVE-2010-0004"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("items passed on: %v, want %v", ids, want)
	}
	if skipped != 2 || refused != 0 {
		t.Fatalf("skipped %d, refused %d; want 2 and 0", skipped, refused)
	}
}

func TestATruncatedYearIsAnError(t *testing.T) {
	text := fixture(t)
	cut := strings.Index(text, `{"cve":{"id":"CVE-2024-0002"`) + 40
	n := 0
	_, _, err := Read(strings.NewReader(text[:cut]), func(security.NVDItem) error { n++; return nil })
	if err == nil {
		t.Fatal("a cut file must be an error")
	}
	if n != 2 {
		t.Fatalf("fn called %d times, want 2 (whole items only)", n)
	}
}

func serve(t *testing.T, gz []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "pulsarcatalog" {
			http.Error(w, "agent", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/nvdcve-2.0-2024.meta":
			_, _ = w.Write([]byte("lastModifiedDate:2026-12-10T08:00:00-05:00\r\nsize:100\r\nzipSize:50\r\ngzSize:50\r\nsha256:ABCDEF0123\r\n"))
		case "/nvdcve-2.0-2024.json.gz":
			_, _ = w.Write(gz)
		case "/nvdcve-2.0-modified.meta":
			_, _ = w.Write([]byte("lastModifiedDate:2026-12-17T16:00:06-05:00\r\nsize:100\r\nzipSize:50\r\ngzSize:50\r\nsha256:FEDCBA9876\r\n"))
		case "/nvdcve-2.0-modified.json.gz":
			_, _ = w.Write(gz)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func gzipped(t *testing.T, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMetaOverItsCapFailsNamingTheCap(t *testing.T) {
	old := maxMeta
	maxMeta = 40 // the fixture's .meta is 104 bytes; its sha256 line is past the cap
	t.Cleanup(func() { maxMeta = old })
	srv := serve(t, gzipped(t, fixture(t)))
	_, err := Meta(t.Context(), srv.Client(), srv.URL, 2024)
	if err == nil || !strings.Contains(err.Error(), "cap of 40 bytes") {
		t.Fatalf("meta over the cap: %v", err)
	}
}

func TestMetaAndOpen(t *testing.T) {
	srv := serve(t, gzipped(t, fixture(t)))
	sum, err := Meta(t.Context(), srv.Client(), srv.URL, 2024)
	if err != nil || sum != "ABCDEF0123" {
		t.Fatalf("meta %q %v", sum, err)
	}
	rc, err := Open(t.Context(), srv.Client(), srv.URL, 2024, sha(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	items, _, err := readAll2(rc)
	if err != nil || len(items) != 3 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	_, err = Meta(t.Context(), srv.Client(), srv.URL, 2025)
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "2025") {
		t.Fatalf("meta 404: %v", err)
	}
	_, err = Open(t.Context(), srv.Client(), srv.URL, 2025, "AB")
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "2025") {
		t.Fatalf("open 404: %v", err)
	}

	// ModifiedFeed meta parses sha256 and lastModifiedDate in UTC, and OpenFeed reads it.
	fm, err := MetaInfo(t.Context(), srv.Client(), srv.URL, ModifiedFeed)
	if err != nil {
		t.Fatal(err)
	}
	wantMod := time.Date(2026, 12, 17, 21, 0, 6, 0, time.UTC)
	if fm.SHA256 != "FEDCBA9876" || !fm.LastModified.Equal(wantMod) {
		t.Fatalf("modified meta %+v, want sha=FEDCBA9876 mod=%v", fm, wantMod)
	}
	rcMod, err := OpenFeed(t.Context(), srv.Client(), srv.URL, ModifiedFeed, sha(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer rcMod.Close()
	modItems, _, err := readAll2(rcMod)
	if err != nil || len(modItems) != 3 {
		t.Fatalf("modified items %d, %v", len(modItems), err)
	}
}

func sha(text string) string {
	sum := sha256.Sum256([]byte(text))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// The .meta's sha256 is the hash of the unpacked JSON (measured on NVD's 2003 file, 2026-12-11).
// The stream is hashed as it is read, to its end (a line end after the JSON too); a year whose
// hash is not its .meta's fails saying so, after its items were passed on.
func TestAYearIsCheckedAgainstItsMeta(t *testing.T) {
	text := fixture(t) + "\n"
	srv := serve(t, gzipped(t, text))
	for _, tc := range []struct {
		name, sum string
		ok        bool
	}{{"the .meta's hash", sha(text), true}, {"in lower case", strings.ToLower(sha(text)), true},
		{"another hash", sha(text + " "), false}, {"the hash without the line end", sha(strings.TrimSuffix(text, "\n")), false}} {
		rc, err := Open(t.Context(), srv.Client(), srv.URL, 2024, tc.sum)
		if err != nil {
			t.Fatal(err)
		}
		items, _, err := readAll2(rc)
		rc.Close()
		if len(items) != 3 {
			t.Errorf("%s: %d items passed on", tc.name, len(items))
		}
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "nvd 2024: the file's sha256 is not the one its .meta gives")) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func readAll2(r interface{ Read([]byte) (int, error) }) ([]security.NVDItem, int, error) {
	var items []security.NVDItem
	refused, _, err := Read(r, func(it security.NVDItem) error { items = append(items, it); return nil })
	return items, refused, err
}

func TestAYearOverTheCapIsRefused(t *testing.T) {
	old := maxUnpacked
	maxUnpacked = 200
	t.Cleanup(func() { maxUnpacked = old })
	srv := serve(t, gzipped(t, fixture(t)))
	rc, err := Open(t.Context(), srv.Client(), srv.URL, 2024, sha(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	_, _, err = readAll2(rc)
	if err == nil || !strings.Contains(err.Error(), "cap of 200 bytes") {
		t.Fatalf("err %v", err)
	}
}

func conditions(t *testing.T) (map[string]security.NVDItem, int) {
	t.Helper()
	b, err := os.ReadFile("../testdata/nvd-conditions.json")
	if err != nil {
		t.Fatal(err)
	}
	items, refused, err := readAll(t, string(b))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]security.NVDItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	return byID, refused
}

func TestAConditionIsKeptWithItsMatches(t *testing.T) {
	items, refused := conditions(t)
	it := items["CVE-2099-0001"]
	if refused != 0 || len(it.Matches) != 1 || it.Matches[0].ConfigurationOrd == nil || *it.Matches[0].ConfigurationOrd != 0 {
		t.Fatalf("refused %d, matches %+v", refused, it.Matches)
	}
	if len(it.Configurations) != 1 {
		t.Fatalf("configurations %+v", it.Configurations)
	}
	c := it.Configurations[0]
	if c.Source != "nvd" || c.Ord != 0 || c.Container != "" || c.Expr.Operator != "AND" || len(c.Expr.Nodes) != 2 {
		t.Fatalf("configuration %+v", c)
	}
}

func TestEachRangeKeepsItsOwnEnvironment(t *testing.T) {
	items, _ := conditions(t)
	it := items["CVE-2099-0002"]
	if len(it.Matches) != 2 || it.Matches[0].EndExcluding != "2.4.60" || it.Matches[1].EndExcluding != "2.4.55" {
		t.Fatalf("matches %+v", it.Matches)
	}
	for i, m := range it.Matches {
		if m.ConfigurationOrd == nil || *m.ConfigurationOrd != i {
			t.Fatalf("match %d ConfigurationOrd %v", i, m.ConfigurationOrd)
		}
	}
	if len(it.Configurations) != 2 {
		t.Fatalf("configurations %+v", it.Configurations)
	}
	for i, product := range []string{"windows", "linux_kernel"} {
		got := it.Configurations[i].Expr.Nodes[1].Matches
		if it.Configurations[i].Ord != i || len(got) != 1 || got[0].Product != product || got[0].Vulnerable {
			t.Fatalf("configuration %d: %+v", i, it.Configurations[i])
		}
	}
}

func TestAPlainListHasNoConfiguration(t *testing.T) {
	items, _ := conditions(t)
	it := items["CVE-2099-0003"]
	if len(it.Matches) != 2 || len(it.Configurations) != 0 {
		t.Fatalf("matches %+v, configurations %+v", it.Matches, it.Configurations)
	}
	for _, m := range it.Matches {
		if m.ConfigurationOrd != nil {
			t.Fatalf("ConfigurationOrd %d, want nil", *m.ConfigurationOrd)
		}
	}
}

func TestANegatedNodeAndAnUnknownOperatorAreStored(t *testing.T) {
	items, _ := conditions(t)
	it := items["CVE-2099-0004"]
	if len(it.Configurations) != 2 {
		t.Fatalf("configurations %+v", it.Configurations)
	}
	if nodes := it.Configurations[0].Expr.Nodes; len(nodes) != 1 || !nodes[0].Negate {
		t.Fatalf("first configuration %+v", it.Configurations[0])
	}
	if it.Configurations[1].Ord != 1 || it.Configurations[1].Expr.Unreadable != `operator "XOR"` {
		t.Fatalf("second configuration %+v", it.Configurations[1])
	}
	if len(it.Matches) != 2 {
		t.Fatalf("matches %+v", it.Matches)
	}
	for i, m := range it.Matches {
		if m.ConfigurationOrd == nil || *m.ConfigurationOrd != i {
			t.Fatalf("match %d ConfigurationOrd %v", i, m.ConfigurationOrd)
		}
	}
}

// CVE-2099-0005 of the fixture is rejected and still carries a configuration.
func TestARejectedItemHasNoConfigurations(t *testing.T) {
	items, refused := conditions(t)
	it, ok := items["CVE-2099-0005"]
	if !ok || it.Status != "Rejected" || refused != 0 || len(it.Matches) != 0 || len(it.Configurations) != 0 {
		t.Fatalf("%+v (refused %d)", it, refused)
	}
}

// An operator that is not a string never costs its item, nor its year: the item is passed on
// with its configuration kept as unreadable, between the two ordinary items around it.
func TestAnOperatorThatIsNotAStringIsUnreadableNotFatal(t *testing.T) {
	text := `{"vulnerabilities":[` +
		`{"cve":{"id":"CVE-2010-0001","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed"}},` +
		`{"cve":{"id":"CVE-2010-0002","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed","configurations":[` +
		`{"operator":{"x":1},"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"}]}]}]}},` +
		`{"cve":{"id":"CVE-2010-0003","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed"}}]}`
	items, refused, err := readAll(t, text)
	if err != nil || refused != 0 {
		t.Fatalf("%v (refused %d)", err, refused)
	}
	if len(items) != 3 || items[0].ID != "CVE-2010-0001" || items[2].ID != "CVE-2010-0003" {
		t.Fatalf("items %+v", items)
	}
	it := items[1]
	if it.ID != "CVE-2010-0002" || len(it.Configurations) != 1 || it.Configurations[0].Expr.Unreadable != `operator "{\"x\":1}"` {
		t.Fatalf("odd item %+v", it)
	}
	if len(it.Matches) != 1 || it.Matches[0].ConfigurationOrd == nil || *it.Matches[0].ConfigurationOrd != 0 {
		t.Fatalf("matches %+v", it.Matches)
	}
}

// A name the cpe package refuses is handed on with the configuration it stood in.
func TestARefusedNameIsHandedOn(t *testing.T) {
	text := `{"vulnerabilities":[` +
		`{"cve":{"id":"CVE-2010-0004","lastModified":"2010-01-02T00:00:00.000","vulnStatus":"Analyzed","configurations":[` +
		`{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"}]}]},` +
		`{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:gadget:1.0:*:*:*:*:*:*:*"},` +
		`{"vulnerable":true,"criteria":"cpe:2.3:x:bad"}]}]}]}}]}`
	items, refused, err := readAll(t, text)
	if err != nil || refused != 1 || len(items) != 1 {
		t.Fatalf("%v (refused %d, %d items)", err, refused, len(items))
	}
	it := items[0]
	if len(it.Refused) != 1 {
		t.Fatalf("refused %+v", it.Refused)
	}
	if r := it.Refused[0]; r.Source != "nvd" || r.Ord != 0 || r.Container != "" || !r.Vulnerable || r.ConfigurationOrd == nil ||
		*r.ConfigurationOrd != 1 || r.AffectedEntry != nil || r.Criteria != "cpe:2.3:x:bad" {
		t.Errorf("refused %+v", r)
	}
	if len(it.Matches) != 2 || len(it.Configurations) != 0 {
		t.Errorf("matches %+v configurations %+v", it.Matches, it.Configurations)
	}
}
