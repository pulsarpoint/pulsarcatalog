package store_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var namesBuiltAt = time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)

// secRows writes rows straight into the two "affected" tables and sec_cves.
type secRows struct {
	t *testing.T
	d *sql.DB
}

func (r secRows) exec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.d.ExecContext(r.t.Context(), q, args...); err != nil {
		r.t.Fatal(err)
	}
}

func (r secRows) cve(id, state string) {
	r.t.Helper()
	r.exec(`INSERT INTO sec_cves (id, state) VALUES ($1, $2)`, id, state)
}

// publisher writes one sec_cna_affected row of the CVE, at the next ord.
func (r secRows) publisher(cve, vendor, product, status, defaultStatus, version string) {
	r.t.Helper()
	r.exec(`INSERT INTO sec_cna_affected (cve_id, ord, vendor, product, status, default_status, version)
		VALUES ($1, COALESCE((SELECT max(ord) + 1 FROM sec_cna_affected WHERE cve_id = $1), 0), $2, $3, $4, $5, $6)`,
		cve, vendor, product, status, defaultStatus, version)
}

// cpe writes one sec_cpe_matches row of the NVD for the CVE, at the next ord.
func (r secRows) cpe(cve, vendor, product string) {
	r.t.Helper()
	r.exec(`INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product)
		VALUES ($1, 'nvd', COALESCE((SELECT max(ord) + 1 FROM sec_cpe_matches WHERE cve_id = $1 AND source = 'nvd'), 0), 'a', $2, $3)`,
		cve, vendor, product)
}

// strings reads a one-column query's rows.
func (r secRows) strings(q string) []string {
	r.t.Helper()
	rows, err := r.d.QueryContext(r.t.Context(), q)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func (r secRows) pairs() []string {
	r.t.Helper()
	return r.strings(`SELECT vendor_key || '|' || product_key || '|' || cve_id FROM sec_cve_names
		ORDER BY vendor_key COLLATE "C", product_key COLLATE "C", cve_id`)
}

type secName struct {
	Vendor, Product, Search string
	CVEs                    int
	HasCPE, HasPublisher    bool
}

// names is sec_names by "vendor_key|product_key".
func (r secRows) names() map[string]secName {
	r.t.Helper()
	rows, err := r.d.QueryContext(r.t.Context(), `SELECT vendor_key || '|' || product_key, vendor, product, search, cves, has_cpe, has_publisher FROM sec_names`)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]secName{}
	for rows.Next() {
		var k string
		var n secName
		if err := rows.Scan(&k, &n.Vendor, &n.Product, &n.Search, &n.CVEs, &n.HasCPE, &n.HasPublisher); err != nil {
			r.t.Fatal(err)
		}
		out[k] = n
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// vendors is sec_vendors as "vendor_key|vendor|cves".
func (r secRows) vendors() []string {
	r.t.Helper()
	return r.strings(`SELECT vendor_key || '|' || vendor || '|' || cves FROM sec_vendors ORDER BY vendor_key COLLATE "C"`)
}

func buildNames(t *testing.T, st *store.Store) (store.SecNamesBuild, []string) {
	t.Helper()
	var steps []string
	b, err := st.BuildSecNames(t.Context(), namesBuiltAt, func(s string) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	return b, steps
}

func namesCounts(t *testing.T, raw json.RawMessage) map[string]int {
	t.Helper()
	var c map[string]int
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("counts %s: %v", raw, err)
	}
	return c
}

func TestTheBuildWritesPairsNamesAndVendors(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Fortinet, Inc.", "FortiOS", "affected", "", "7.0.0")
	r.publisher("CVE-2026-0001", "Fortinet, Inc.", "FortiOS", "affected", "", "7.2.0")
	r.cpe("CVE-2026-0001", "fortinet", "fortios")
	r.cve("CVE-2026-0002", "published")
	r.cpe("CVE-2026-0002", "fortinet", "fortios")
	r.cve("CVE-2026-0003", "published")
	r.publisher("CVE-2026-0003", "Fortinet", "FortiManager", "affected", "", "")

	b, steps := buildNames(t, st)

	if got, want := r.pairs(), []string{"fortinet|fortimanager|CVE-2026-0003", "fortinet|fortios|CVE-2026-0001", "fortinet|fortios|CVE-2026-0002"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %q, want %q", got, want)
	}
	names := r.names()
	if got, want := names["fortinet|fortios"], (secName{Vendor: "Fortinet", Product: "FortiOS", Search: "fortinet fortios", CVEs: 2, HasCPE: true, HasPublisher: true}); got != want {
		t.Errorf("fortios %+v, want %+v", got, want)
	}
	if got, want := names["fortinet|fortimanager"], (secName{Vendor: "Fortinet", Product: "FortiManager", Search: "fortinet fortimanager", CVEs: 1, HasPublisher: true}); got != want {
		t.Errorf("fortimanager %+v, want %+v", got, want)
	}
	if len(names) != 2 {
		t.Errorf("names %v", names)
	}
	if got, want := r.vendors(), []string{"fortinet|Fortinet|3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vendors %q, want %q", got, want)
	}
	if got, want := namesCounts(t, b.Counts), map[string]int{"vendors": 1, "names": 2, "pairs": 3, "skipped": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("counts %v, want %v", got, want)
	}
	if want := []string{"reading the names", "writing the pairs", "writing the names", "cleaning up"}; !reflect.DeepEqual(steps, want) {
		t.Errorf("steps %q, want %q", steps, want)
	}
}

func TestTheShownSpellingIsThePublishersMostUsed(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005"} {
		r.cve(id, "published")
		r.cpe(id, "paloaltonetworks", "pan-os")
	}
	r.publisher("CVE-2026-0001", "Palo Alto Networks", "PAN-OS", "affected", "", "")
	r.publisher("CVE-2026-0002", "Palo Alto Networks", "PAN-OS", "affected", "", "")
	r.publisher("CVE-2026-0003", "Palo Alto Networks, Inc.", "PAN-OS", "affected", "", "")
	// one CVE with 300 rows of one spelling: rows are not counted, CVEs are
	r.exec(`INSERT INTO sec_cna_affected (cve_id, ord, vendor, product, status, version)
		SELECT 'CVE-2026-0004', g, 'PALO ALTO NETWORKS', 'PAN-OS', 'affected', g::text FROM generate_series(0, 299) g`)

	r.cve("CVE-2026-0010", "published")
	r.publisher("CVE-2026-0010", "Acme", "Widget", "affected", "", "")
	r.cve("CVE-2026-0011", "published")
	r.publisher("CVE-2026-0011", "ACME", "Widget", "affected", "", "")

	r.cve("CVE-2026-0020", "published")
	r.cpe("CVE-2026-0020", "initech", "tps_reports")

	buildNames(t, st)

	if got, want := r.vendors(), []string{"acme|ACME|2", "initech|initech|1", "paloaltonetworks|Palo Alto Networks|5"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vendors %q, want %q", got, want)
	}
	names := r.names()
	if got, want := names["paloaltonetworks|pan-os"], (secName{Vendor: "Palo Alto Networks", Product: "PAN-OS", Search: "palo alto networks pan-os", CVEs: 5, HasCPE: true, HasPublisher: true}); got != want {
		t.Errorf("pan-os %+v, want %+v", got, want)
	}
	if got, want := names["initech|tps reports"], (secName{Vendor: "initech", Product: "tps_reports", Search: "initech tps reports", CVEs: 1, HasCPE: true}); got != want {
		t.Errorf("tps reports %+v, want %+v", got, want)
	}
	if got := names["acme|widget"]; got.Vendor != "ACME" || got.CVEs != 2 {
		t.Errorf("widget %+v", got)
	}
}

func TestUnaffectedRowsAreNoNames(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Red Hat", "Red Hat Enterprise Linux 8", "unaffected", "", "")
	r.publisher("CVE-2026-0001", "Red Hat", "Red Hat Enterprise Linux 9", "", "unaffected", "")
	r.publisher("CVE-2026-0001", "Red Hat", "OpenShift", "affected", "unaffected", "")
	r.publisher("CVE-2026-0001", "Red Hat", "Satellite", "unknown", "", "")

	buildNames(t, st)

	if got, want := r.pairs(), []string{"redhat|openshift|CVE-2026-0001", "redhat|satellite|CVE-2026-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %q, want %q", got, want)
	}
	if names := r.names(); len(names) != 2 {
		t.Errorf("names %v", names)
	}
}

// A row stored only for its entry's CPE names (named false) names nothing: the build and the
// spellings read only the rows the table held before such rows were stored.
func TestRowsThatAreNotNamedAreNotInTheNames(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	ctx := t.Context()
	rec := security.CVE{ID: "CVE-2026-0001", State: "published", Hash: "h1", Affected: []security.NameAffected{
		{Vendor: "zzcorp", Product: "zzwidget", Status: "affected", ForMatchOnly: true},
	}}
	if err := st.WriteCVEs(ctx, []security.CVE{rec}); err != nil {
		t.Fatal(err)
	}
	if n := r.strings(`SELECT cve_id FROM sec_cna_affected WHERE NOT named`); len(n) != 1 {
		t.Fatalf("rows not named: %q", n)
	}

	buildNames(t, st)

	if got := r.strings(`SELECT vendor_key || '|' || product_key FROM sec_cve_names WHERE cve_id = 'CVE-2026-0001'`); len(got) != 0 {
		t.Errorf("pairs %q", got)
	}
	q := dbq.New(d)
	vendors, err := q.SecVendorSpellingsInUse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	products, err := q.SecProductSpellingsInUse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(vendors, "zzcorp") || slices.Contains(products, "zzwidget") {
		t.Errorf("spellings in use: vendors %q, products %q", vendors, products)
	}
}

// A row that is not named names nothing even when its spellings are in use elsewhere: CVE-2026-0001
// names zzcorp / zzwidget, CVE-2026-0002 has only a row that is not named with the same spellings.
// CVE-2026-0003 and -0004 have only rows that are not named with another spelling of the same keys
// (ZZCorp / ZZWidget), in use through a named row of a rejected CVE (the spellings are read from
// every CVE, the names from the published ones). Read as if named, the build would give the pairs
// of -0002 to -0004, count 4 CVEs, and show ZZCorp / ZZWidget (2 CVEs each spelling, equal counts
// by byte order); as it is, one pair, one CVE, and the named row's spellings.
func TestRowsThatAreNotNamedAreNotInTheNamesOfASpellingInUse(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	ctx := t.Context()
	notNamed := func(vendor, product string) []security.NameAffected {
		return []security.NameAffected{{Vendor: vendor, Product: product, Status: "affected", ForMatchOnly: true}}
	}
	recs := []security.CVE{
		{ID: "CVE-2026-0001", State: "published", Hash: "h1", Affected: []security.NameAffected{
			{Vendor: "zzcorp", Product: "zzwidget", Status: "affected"},
		}},
		{ID: "CVE-2026-0002", State: "published", Hash: "h2", Affected: notNamed("zzcorp", "zzwidget")},
		{ID: "CVE-2026-0003", State: "published", Hash: "h3", Affected: notNamed("ZZCorp", "ZZWidget")},
		{ID: "CVE-2026-0004", State: "published", Hash: "h4", Affected: notNamed("ZZCorp", "ZZWidget")},
	}
	if err := st.WriteCVEs(ctx, recs); err != nil {
		t.Fatal(err)
	}
	r.cve("CVE-2026-0005", "rejected")
	r.publisher("CVE-2026-0005", "ZZCorp", "ZZWidget", "affected", "", "")

	buildNames(t, st)

	if got, want := r.pairs(), []string{"zzcorp|zzwidget|CVE-2026-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %q, want %q", got, want)
	}
	if got, want := r.vendors(), []string{"zzcorp|zzcorp|1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vendors %q, want %q", got, want)
	}
	want := map[string]secName{
		"zzcorp|zzwidget": {Vendor: "zzcorp", Product: "zzwidget", Search: "zzcorp zzwidget", CVEs: 1, HasPublisher: true},
	}
	if got := r.names(); !reflect.DeepEqual(got, want) {
		t.Errorf("names %+v, want %+v", got, want)
	}
}

// On a CVE's page a publisher's row that does not count names nothing: its keys are empty, so the
// page shows it without links (the list behind a link would not hold the CVE). The rows that
// count carry their keys.
func TestAnUnaffectedRowOnTheCVEPageHasNoKeys(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Red Hat", "Red Hat Enterprise Linux 8", "unaffected", "", "")
	r.publisher("CVE-2026-0001", "Red Hat", "Red Hat Enterprise Linux 9", "", "unaffected", "")
	r.publisher("CVE-2026-0001", "Red Hat", "OpenShift", "affected", "unaffected", "")
	r.publisher("CVE-2026-0001", "Red Hat", "Satellite", "unknown", "", "")
	rows, _, _, err := st.CVEAffected(t.Context(), "CVE-2026-0001", 1)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range rows {
		got = append(got, a.Product+": "+a.VendorKey+"|"+a.ProductKey)
	}
	want := []string{"Red Hat Enterprise Linux 8: |", "Red Hat Enterprise Linux 9: |", "OpenShift: redhat|openshift", "Satellite: redhat|satellite"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows %q, want %q", got, want)
	}
}

// The rule of the rows that count is one SQL function; the planner inlines it, so a statement
// that calls it plans as if the condition were written in it.
func TestTheRuleOfTheRowsThatCountIsInlined(t *testing.T) {
	_, d := newStoreDB(t)
	r := secRows{t, d}
	plan := strings.Join(r.strings(`EXPLAIN (VERBOSE, COSTS OFF) SELECT a.cve_id FROM sec_cna_affected a WHERE sec_affected_counts(a.status, a.default_status)`), "\n")
	if strings.Contains(plan, "sec_affected_counts") || !strings.Contains(plan, "'unaffected'") {
		t.Errorf("not inlined:\n%s", plan)
	}
}

func TestPlaceholdersAreNoNames(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "n/a", "n/a", "affected", "", "")
	r.publisher("CVE-2026-0001", "n/a", "Widget", "affected", "", "")
	r.cve("CVE-2026-0002", "published")
	r.publisher("CVE-2026-0002", "Unknown", "Gadget", "affected", "", "")
	r.cve("CVE-2026-0003", "published")
	r.publisher("CVE-2026-0003", "Acme", "unspecified", "affected", "", "")
	if n := r.strings(`SELECT vendor FROM sec_cna_affected WHERE vendor = '' UNION ALL SELECT vendor FROM sec_cpe_matches WHERE vendor = ''`); len(n) != 0 {
		t.Fatalf("a row with an empty vendor: %q", n)
	}

	buildNames(t, st)

	if got, want := r.pairs(), []string{"|gadget|CVE-2026-0002", "|widget|CVE-2026-0001", "acme||CVE-2026-0003"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %q, want %q", got, want)
	}
	names := r.names()
	want := map[string]secName{
		"|widget": {Vendor: "", Product: "Widget", Search: "widget", CVEs: 1, HasPublisher: true},
		"|gadget": {Vendor: "", Product: "Gadget", Search: "gadget", CVEs: 1, HasPublisher: true},
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("names %+v, want %+v", names, want)
	}
	if got, want := r.vendors(), []string{"acme|Acme|1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vendors %q, want %q", got, want)
	}
}

func TestRejectedCVEsHaveNoNames(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "rejected")
	r.cpe("CVE-2026-0001", "acme", "widget")
	// a CVE the NVD knows and the CVE list does not: no published CVE, no pair
	r.cpe("CVE-2026-0002", "acme", "gadget")

	b, _ := buildNames(t, st)

	if got := r.pairs(); len(got) != 0 {
		t.Errorf("pairs %q", got)
	}
	if got := r.vendors(); len(got) != 0 {
		t.Errorf("vendors %q", got)
	}
	if got := namesCounts(t, b.Counts); got["pairs"] != 0 || got["names"] != 0 || got["vendors"] != 0 {
		t.Errorf("counts %v", got)
	}
}

func TestTheBuildRecordsTheVersionsItRead(t *testing.T) {
	st, _ := newStoreDB(t)
	ctx := t.Context()
	if _, ok, err := st.SecNamesBuild(ctx); err != nil || ok {
		t.Fatalf("before a build: ok=%v err=%v", ok, err)
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "cvelist", Version: "a", ImportedAt: namesBuiltAt.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	built, _ := buildNames(t, st)
	b, ok, err := st.SecNamesBuild(ctx)
	if err != nil || !ok {
		t.Fatalf("after a build: ok=%v err=%v", ok, err)
	}
	if b.CVEListVersion != "a" || b.NVDVersion != "" || !b.BuiltAt.Equal(namesBuiltAt) || b.BuiltAt.Location() != time.UTC || b.Rule != namekey.Version {
		t.Errorf("build %+v", b)
	}
	if built.CVEListVersion != b.CVEListVersion || built.NVDVersion != b.NVDVersion || !built.BuiltAt.Equal(b.BuiltAt) || built.Rule != b.Rule ||
		!reflect.DeepEqual(namesCounts(t, built.Counts), namesCounts(t, b.Counts)) {
		t.Errorf("returned %+v, stored %+v", built, b)
	}
}

func TestASecondBuildReplacesTheFirst(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Acme", "Widget", "affected", "", "")
	r.cve("CVE-2026-0002", "published")
	r.publisher("CVE-2026-0002", "Acme", "Widget", "affected", "", "")
	r.publisher("CVE-2026-0002", "Initech", "TPS", "affected", "", "")
	r.cpe("CVE-2026-0002", "initech", "tps")

	buildNames(t, st)
	if got := r.pairs(); len(got) != 3 {
		t.Fatalf("first build: pairs %q", got)
	}

	r.exec(`DELETE FROM sec_cpe_matches WHERE cve_id = 'CVE-2026-0002'`)
	r.exec(`DELETE FROM sec_cves WHERE id = 'CVE-2026-0002'`) // its sec_cna_affected rows go with it
	b, _ := buildNames(t, st)

	if got, want := r.pairs(), []string{"acme|widget|CVE-2026-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %q, want %q", got, want)
	}
	if names := r.names(); len(names) != 1 || names["acme|widget"].CVEs != 1 {
		t.Errorf("names %+v", names)
	}
	if got, want := r.vendors(), []string{"acme|Acme|1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("vendors %q, want %q", got, want)
	}
	if got, want := namesCounts(t, b.Counts), map[string]int{"vendors": 1, "names": 1, "pairs": 1, "skipped": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("counts %v, want %v", got, want)
	}
	var builds int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM sec_names_build`).Scan(&builds); err != nil || builds != 1 {
		t.Errorf("sec_names_build rows %d (%v)", builds, err)
	}
}

func TestTheBuildOnEmptyTablesWritesNothing(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	b, _ := buildNames(t, st)
	if got := r.pairs(); len(got) != 0 {
		t.Errorf("pairs %q", got)
	}
	if got := r.names(); len(got) != 0 {
		t.Errorf("names %v", got)
	}
	if got := r.vendors(); len(got) != 0 {
		t.Errorf("vendors %q", got)
	}
	if got, want := namesCounts(t, b.Counts), map[string]int{"vendors": 0, "names": 0, "pairs": 0, "skipped": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("counts %v, want %v", got, want)
	}
}

// randomText is n characters drawn from [lo, hi] by a fixed sequence: text a compressor cannot
// shrink, so an index entry holds all its bytes.
func randomText(n int, lo, hi rune) string {
	var b strings.Builder
	x := uint32(2026)
	for range n {
		x = x*1664525 + 1013904223
		b.WriteRune(lo + rune(x>>8)%(hi-lo+1))
	}
	return b.String()
}

// A name too long for an index entry is left out and counted; it does not stop the build. The
// longest name of the real lists (a product of 2,048 ASCII bytes) is kept.
func TestALongNameDoesNotStopTheBuild(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	longProduct := randomText(2048, 0x20000, 0x2A6DF) // CJK extension B: four bytes each, 8,192 bytes
	longVendor := randomText(512, 0x4E00, 0x9FFF)     // CJK: three bytes each, 1,536 bytes
	asciiProduct := randomText(2048, 'a', 'z')
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Acme", "Widget", "affected", "", "")
	r.publisher("CVE-2026-0001", "Acme", longProduct, "affected", "", "")
	r.publisher("CVE-2026-0001", longVendor, "Gadget", "affected", "", "")
	r.cpe("CVE-2026-0001", "acme", asciiProduct)

	b, _ := buildNames(t, st)

	if got, want := r.pairs(), []string{"acme|" + asciiProduct + "|CVE-2026-0001", "acme|widget|CVE-2026-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %d: %.80q", len(got), got)
	}
	if names := r.names(); len(names) != 2 || names["acme|widget"].Product != "Widget" || names["acme|"+asciiProduct].Product != asciiProduct {
		t.Errorf("names %d", len(names))
	}
	if got, want := namesCounts(t, b.Counts), map[string]int{"vendors": 1, "names": 2, "pairs": 2, "skipped": 2}; !reflect.DeepEqual(got, want) {
		t.Errorf("counts %v, want %v", got, want)
	}
}

// On a CVE's page a row whose vendor or product the build leaves out (a spelling or a key over
// its byte limit) names nothing: both its keys are empty, as the row gives no pair, so its links
// would lead to lists without the CVE. A spelling over the limit whose key is short ("Acme" and
// 600 dots: the key is acme) is left out too.
func TestALongNameOnTheCVEPageHasNoKeys(t *testing.T) {
	st, d := newStoreDB(t)
	r := secRows{t, d}
	longProduct := randomText(2048, 0x20000, 0x2A6DF) // 8,192 bytes
	longVendor := randomText(512, 0x4E00, 0x9FFF)     // 1,536 bytes
	dotted := "Acme" + strings.Repeat(".", 600)
	asciiProduct := randomText(2048, 'a', 'z')
	longCPE := randomText(2200, 'm', 'z') // over 2,147 bytes, and still within sec_cpe_matches' index
	r.cve("CVE-2026-0001", "published")
	r.publisher("CVE-2026-0001", "Acme", "Widget", "affected", "", "")
	r.publisher("CVE-2026-0001", "Acme", longProduct, "affected", "", "")
	r.publisher("CVE-2026-0001", longVendor, "Gadget", "affected", "", "")
	r.publisher("CVE-2026-0001", dotted, "Gizmo", "affected", "", "")
	r.cpe("CVE-2026-0001", "acme", asciiProduct)
	r.cpe("CVE-2026-0001", "acme", longCPE)

	affected, _, _, err := st.CVEAffected(t.Context(), "CVE-2026-0001", 1)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range affected {
		got = append(got, fmt.Sprintf("%.10s/%.10s: %.10s|%.10s", a.Vendor, a.Product, a.VendorKey, a.ProductKey))
	}
	want := []string{"Acme/Widget: acme|widget", fmt.Sprintf("Acme/%.10s: |", longProduct), fmt.Sprintf("%.10s/Gadget: |", longVendor), "Acme....../Gizmo: |"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("affected %q, want %q", got, want)
	}
	matches, _, _, err := st.CVEMatches(t.Context(), "CVE-2026-0001", 1)
	if err != nil {
		t.Fatal(err)
	}
	got = []string{}
	for _, m := range matches {
		got = append(got, fmt.Sprintf("%.10s: %.10s|%.10s", m.Product, m.VendorKey, m.ProductKey))
	}
	want = []string{fmt.Sprintf("%.10s: acme|%.10s", asciiProduct, asciiProduct), fmt.Sprintf("%.10s: |", longCPE)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("matches %q, want %q", got, want)
	}

	// the build agrees: only the two rows with keys give pairs
	buildNames(t, st)
	if got, want := r.pairs(), []string{"acme|" + asciiProduct + "|CVE-2026-0001", "acme|widget|CVE-2026-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pairs %d: %.80q", len(got), got)
	}
}
