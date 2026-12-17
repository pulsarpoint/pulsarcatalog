package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/nvd"
)

// secDay is midnight UTC of a YYYY-MM-DD day.
func secDay(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// securityFixture writes the vulnerabilities the list tests read, on top of the catalogue of
// catalogue(t): a catalogue product (returned) gets the application CPE openbsd:openssh, and
//
//	CVE-2024-6387  published 2024-07-01; the record's score 8.1 high (CNA), NVD's 9.1 critical;
//	               NVD matches a openbsd:openssh and o redhat:enterprise_linux; in KEV; EPSS 0.61234
//	CVE-2025-1000  published 2025-03-01; the record's score 9.8 critical from an ADP; no NVD item;
//	               a CNA match a acme:widget; EPSS 0.00100
//	CVE-2025-2000  published 2025-06-01; no score, no matches, no EPSS
//	CVE-2024-0002  rejected
//
// It also writes the two end-of-life products of fixtureEOL (nginx, almalinux) and gives a
// second catalogue product (nginxProduct) the application CPE f5:nginx.
func securityFixture(t *testing.T, st *Store) ProductRef {
	t.Helper()
	ctx := t.Context()
	var p ProductRef
	if err := st.db.QueryRowContext(ctx, `SELECT key, name FROM products WHERE retired_at IS NULL ORDER BY key LIMIT 1`).Scan(&p.Key, &p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('openbsd', 'openssh', $1, 'test')`, p.Key); err != nil {
		t.Fatal(err)
	}
	cves := []security.CVE{
		{ID: "CVE-2024-6387", State: "published", Published: secDay(t, "2024-07-01"), Updated: time.Date(2024, 7, 9, 12, 30, 0, 0, time.UTC),
			Assigner: "redhat", Title: "regreSSHion", Summary: "A signal handler race condition in sshd.", CWEs: []string{"CWE-364"},
			CVSS:       security.CVSS{Version: "3.1", Score: 8.1, Severity: "high", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			CVSSSource: "cna",
			Affected: []security.NameAffected{
				{Vendor: "OpenBSD", Product: "OpenSSH", DefaultStatus: "unaffected", Version: "8.5p1", LessThan: "9.8p1", VersionType: "custom", Status: "affected"},
				{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 9", DefaultStatus: "affected", Version: "0", LessThanOrEqual: "9.4", VersionType: "rpm", Status: "affected"},
			},
			Hash: "h6387"},
		{ID: "CVE-2025-1000", State: "published", Published: secDay(t, "2025-03-01"), Title: "Widget overflow",
			CVSS:       security.CVSS{Version: "3.1", Score: 9.8, Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			CVSSSource: "adp",
			CPEs:       []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "acme", Product: "widget", Version: "1.0"}},
			Hash:       "h1000"},
		{ID: "CVE-2025-2000", State: "published", Published: secDay(t, "2025-06-01"), Title: "Not scored yet", Hash: "h2000"},
		{ID: "CVE-2024-0002", State: "rejected", Published: secDay(t, "2024-01-05"), Hash: "h0002"},
	}
	if err := st.WriteCVEs(ctx, cves); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: "CVE-2024-6387", Status: "Analyzed", Modified: time.Date(2024, 9, 30, 8, 0, 0, 0, time.UTC),
		CVSS: security.CVSS{Version: "3.1", Score: 9.1, Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		Matches: []security.CPEMatch{
			{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", StartIncluding: "8.5", EndExcluding: "9.8"},
			{Source: "nvd", Part: "o", Vendor: "redhat", Product: "enterprise_linux", Version: "9.0"},
		}, Hash: "n6387"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKEV(ctx, "2026.12.10", []security.KEVEntry{{CVE: "CVE-2024-6387", VendorProject: "OpenBSD", Product: "OpenSSH",
		Name: "OpenBSD OpenSSH Signal Handler Race Condition Vulnerability", DateAdded: "2024-07-02", DueDate: "2024-07-23",
		ShortDescription: "A race condition in sshd.", RequiredAction: "Apply the update.", Notes: "https://www.openssh.com/txt/release-9.8"}}, 0, at); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "2026-12-10", []security.EPSSScore{{CVE: "CVE-2024-6387", Score: "0.61234", Percentile: "0.98123"},
		{CVE: "CVE-2025-1000", Score: "0.00100", Percentile: "0.21000"}}, at); err != nil {
		t.Fatal(err)
	}
	nginx, alma := fixtureEOL()
	if err := st.ReplaceEOL(ctx, "h1", []security.EOLProduct{nginx, alma}, 0, 0, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source)
		SELECT 'f5', 'nginx', key, 'test' FROM products WHERE retired_at IS NULL AND key <> $1 ORDER BY key LIMIT 1`, p.Key); err != nil {
		t.Fatal(err)
	}
	return p
}

// fixtureEOL is the two end-of-life products of securityFixture: nginx (CPEs a:f5:nginx and
// a:f5:nginx_plus; releases 1.31 maintained, 1.28 end of life) and almalinux (CPE o:almalinux:almalinux, release 9).
func fixtureEOL() (nginx, alma security.EOLProduct) {
	nginx = security.EOLProduct{Name: "nginx", Label: "nginx", Category: "server-app", Link: "https://endoflife.date/nginx",
		CPEs: []security.EOLCPE{{Part: "a", Vendor: "f5", Product: "nginx"}, {Part: "a", Vendor: "f5", Product: "nginx_plus"}},
		Releases: []security.EOLRelease{
			{Cycle: "1.31", Label: "1.31", ReleaseDate: "2026-05-13", IsMaintained: true, Latest: "1.31.11", LatestDate: "2026-12-09"},
			{Cycle: "1.28", Label: "1.28", ReleaseDate: "2025-04-23", EOLFrom: "2026-04-21", IsEOL: true, Latest: "1.28.3", LatestDate: "2026-03-10"}}}
	alma = security.EOLProduct{Name: "almalinux", Label: "AlmaLinux OS", Category: "os", Link: "https://endoflife.date/almalinux",
		CPEs:     []security.EOLCPE{{Part: "o", Vendor: "almalinux", Product: "almalinux"}},
		Releases: []security.EOLRelease{{Cycle: "9", Label: "9", ReleaseDate: "2022-05-26", EOLFrom: "2032-05-31", IsMaintained: true}}}
	return nginx, alma
}

// nginxProduct is the catalogue product that securityFixture gave the CPE f5:nginx.
func nginxProduct(t *testing.T, st *Store) ProductRef {
	t.Helper()
	var p ProductRef
	if err := st.db.QueryRowContext(t.Context(), `SELECT p.key, p.name FROM products p JOIN product_cpes c ON c.product_key = p.key
		WHERE c.cpe_vendor = 'f5' AND c.cpe_product = 'nginx'`).Scan(&p.Key, &p.Name); err != nil {
		t.Fatal(err)
	}
	return p
}

// cveIDs lists the first page's ids for the filter and checks that the count agrees.
func cveIDs(t *testing.T, st *Store, f CVEFilter) []string {
	t.Helper()
	rows, _, err := st.CVEs(t.Context(), f, 1)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	n, err := st.CountCVEs(t.Context(), f)
	if err != nil || n != int64(len(ids)) {
		t.Errorf("%+v: count %d (%v), the list has %d", f, n, err, len(ids))
	}
	return ids
}

func TestCVEsAreListedNewestFirst(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	if got, want := cveIDs(t, st, CVEFilter{}), []string{"CVE-2025-2000", "CVE-2025-1000", "CVE-2024-6387"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// A text that every CVE id starts with ("C" up to "CVE-") is no condition: the list is the whole
// one, read by the statement of the whole list, not by a range of all ids (which a generic plan
// sorts whole: 1.5 s on the full data of 2026-12-10).
func TestCVEQueryEveryIDStartsWithIsNoCondition(t *testing.T) {
	for _, q := range []string{"c", "CV", " cve ", "CVE-"} {
		if got, err := (CVEFilter{Query: q}).check(); err != nil || got != (cveQuery{}) {
			t.Errorf("%q: %+v, %v; want no condition", q, got, err)
		}
	}
	if got, _ := (CVEFilter{Query: "CVE-2"}).check(); got != (cveQuery{prefix: "CVE-2"}) {
		t.Errorf("CVE-2: %+v", got)
	}
	if got, _ := (CVEFilter{Query: "CVEX"}).check(); !got.none {
		t.Errorf("CVEX: %+v, want none", got)
	}
}

func TestCVEFilters(t *testing.T) {
	st := catalogue(t)
	p := securityFixture(t, st)
	const a, b, c = "CVE-2024-6387", "CVE-2025-1000", "CVE-2025-2000"
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Query: "CVE-2025"}, []string{c, b}},
		{CVEFilter{Query: "cve-2024-6387"}, []string{a}},
		{CVEFilter{Query: " 2024-6387 "}, []string{a}},
		{CVEFilter{Query: "2024"}, []string{a}},
		{CVEFilter{Query: "CVE-"}, []string{c, b, a}},
		{CVEFilter{Query: "cve"}, []string{c, b, a}},
		{CVEFilter{Query: " C "}, []string{c, b, a}},
		{CVEFilter{Query: "CVE-", Sort: "epss"}, []string{a, b, c}},
		{CVEFilter{Query: "CVEX"}, []string{}},
		{CVEFilter{Query: "openssh"}, []string{}},
		{CVEFilter{Query: "CVE-2024-6387%"}, []string{}},
		{CVEFilter{Severity: "critical"}, []string{b, a}},
		{CVEFilter{Severity: "high"}, []string{}},
		{CVEFilter{Severity: "unscored"}, []string{c}},
		{CVEFilter{Severity: "none"}, []string{}},
		{CVEFilter{KEV: true}, []string{a}},
		{CVEFilter{Linked: true}, []string{a}},
		{CVEFilter{Product: p.Key}, []string{a}},
		{CVEFilter{Product: "no-such"}, []string{}},
		{CVEFilter{Sort: "epss"}, []string{a, b, c}},
		// several filters: the first in the dispatch order drives, the others are conditions
		{CVEFilter{Product: p.Key, KEV: true, Severity: "critical", Query: "2024", Sort: "epss"}, []string{a}},
		{CVEFilter{Query: "CVE-2025", KEV: true}, []string{}},
		{CVEFilter{Query: "CVE-2025", Severity: "unscored"}, []string{c}},
		{CVEFilter{Query: "CVE-2025", Sort: "epss"}, []string{b, c}},
		{CVEFilter{KEV: true, Severity: "high"}, []string{}},
		{CVEFilter{Linked: true, Sort: "epss"}, []string{a}},
		{CVEFilter{Severity: "critical", Sort: "epss"}, []string{a, b}},
		{CVEFilter{Severity: "unscored", Sort: "epss"}, []string{c}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
	for _, f := range []CVEFilter{{Severity: "urgent"}, {Sort: "name"}} {
		if _, _, err := st.CVEs(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: list %v, want ErrBadFilter", f, err)
		}
		if _, err := st.CountCVEs(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: count %v, want ErrBadFilter", f, err)
		}
	}
}

// genericPlans is a dbq.DBTX on one connection that, before running a query, prepares it and
// explains its generic plan (the plan a statement the driver keeps prepared falls to). The
// pattern of ranges_test.go's genericPlanner, in this package so the store's own dispatch runs.
type genericPlans struct {
	c     *sql.Conn
	t     *testing.T
	n     int
	plans []string
}

func (p *genericPlans) explain(ctx context.Context, q string, a ...any) {
	p.n++
	name := fmt.Sprintf("generic_cves_%d", p.n)
	if _, err := p.c.ExecContext(ctx, "PREPARE "+name+" AS "+q); err != nil {
		p.t.Fatalf("prepare: %v\n%s", err, q)
	}
	lits := make([]string, len(a))
	for i, v := range a {
		switch x := v.(type) {
		case string:
			lits[i] = "'" + strings.ReplaceAll(x, "'", "''") + "'"
		case json.RawMessage:
			lits[i] = "'" + strings.ReplaceAll(string(x), "'", "''") + "'"
		case bool, int32, int64, int:
			lits[i] = fmt.Sprint(x)
		default:
			p.t.Fatalf("an argument of type %T", v)
		}
	}
	rows, err := p.c.QueryContext(ctx, "EXPLAIN EXECUTE "+name+"("+strings.Join(lits, ", ")+")")
	if err != nil {
		p.t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			p.t.Fatal(err)
		}
		lines = append(lines, l)
	}
	p.plans = append(p.plans, strings.Join(lines, "\n"))
}
func (p *genericPlans) ExecContext(ctx context.Context, q string, a ...any) (sql.Result, error) {
	return p.c.ExecContext(ctx, q, a...)
}
func (p *genericPlans) PrepareContext(ctx context.Context, q string) (*sql.Stmt, error) {
	return p.c.PrepareContext(ctx, q)
}
func (p *genericPlans) QueryContext(ctx context.Context, q string, a ...any) (*sql.Rows, error) {
	p.explain(ctx, q, a...)
	return p.c.QueryContext(ctx, q, a...)
}
func (p *genericPlans) QueryRowContext(ctx context.Context, q string, a ...any) *sql.Row {
	p.explain(ctx, q, a...)
	return p.c.QueryRowContext(ctx, q, a...)
}

// Each list statement, and its count, reaches its rows through the intended index or driving
// table in the generic plan (sequential scans off, so a plan that can use an index does): the
// two whole-table lists walk their index in order with no sort, a CVE id prefix is a range of
// the text_pattern_ops index, KEV, exploit evidence (with linked, from the catalogue products'
// CPEs) and a product start from their own table and reach sec_cves by its key, and vendors and
// a name start from sec_cve_names' key, with every other filter too; the exploit evidence, a
// condition of a driven statement, never drives it.
func TestCVEsUseIndexesInAGenericPlan(t *testing.T) {
	st := catalogue(t)
	p := securityFixture(t, st)
	ctx := t.Context()
	// 2,000 more published CVEs, each with an EPSS score and half with an NVD item, so that the
	// tables are not tiny when they are analysed
	var more []security.CVE
	var items []security.NVDItem
	scores := []security.EPSSScore{{CVE: "CVE-2024-6387", Score: "0.61234", Percentile: "0.98123"},
		{CVE: "CVE-2025-1000", Score: "0.00100", Percentile: "0.21000"}}
	for i := range 2000 {
		id := fmt.Sprintf("CVE-2023-%d", 10000+i)
		more = append(more, security.CVE{ID: id, State: "published", Published: secDay(t, "2023-01-01").Add(time.Duration(i) * time.Hour),
			CVSS: security.CVSS{Version: "3.1", Score: float64(i%100) / 10, Severity: "medium"}, CVSSSource: "cna", Hash: id})
		scores = append(scores, security.EPSSScore{CVE: id, Score: fmt.Sprintf("0.%05d", i), Percentile: "0.50000"})
		if i%2 == 0 {
			items = append(items, security.NVDItem{ID: id, Status: "Analyzed", CVSS: security.CVSS{Version: "3.1", Score: 7.5, Severity: "high"},
				Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "vendor", Product: fmt.Sprintf("product%d", i%50)}}, Hash: id})
		}
	}
	if err := st.WriteCVEs(ctx, more); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, items); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", scores, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildSecNames(ctx, at, nil); err != nil {
		t.Fatal(err)
	}
	// a level for every fifth of them
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sec_exploit_levels (cve_id, level, sources, entries)
		SELECT id, 1 + substr(id, 10)::int % 4, '{exploitdb}', 1 FROM sec_cves WHERE id LIKE 'CVE-2023-1%' AND substr(id, 10)::int % 5 = 0`); err != nil {
		t.Fatal(err)
	}
	// 20,000 more published CVEs without a level, their ids between those with one (CVE-2023-100000
	// sorts after CVE-2023-10000): on 2,003 CVEs a walk of sec_cves costs less than 134 reads of a
	// CVE by its key, so the planner hashes or merges the whole table where the full import reads
	// each CVE by its key
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sec_cves (id, state, published_at, record_hash)
		SELECT 'CVE-2023-' || (10000 + g / 10) || (g % 10), 'published', '2021-01-01'::timestamptz + g * interval '1 minute', 'h'
		FROM generate_series(0, 19999) g`); err != nil {
		t.Fatal(err)
	}
	c, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{`SET plan_cache_mode = force_generic_plan`, `SET enable_seqscan = off`,
		`ANALYZE sec_cves`, `ANALYZE sec_nvd`, `ANALYZE sec_cpe_matches`, `ANALYZE sec_kev`, `ANALYZE sec_epss`, `ANALYZE product_cpes`,
		`ANALYZE sec_cve_names`, `VACUUM ANALYZE sec_exploit_levels`} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	pl := &genericPlans{c: c, t: t}
	ps := &Store{db: st.db, q: dbq.New(pl)}
	driven := []string{"sec_cves_published", "sec_epss_score", "~>=~"} // never in a driven statement
	// the exploit pair joins the levels to the CVEs: the levels by "level >= $1", each CVE by its
	// key; a walk of sec_cves that probes the levels for each row (the optional form "($1 = 0 OR
	// EXISTS ...)", a hashed SubPlan) has no read of a CVE by x.cve_id
	exploitPlan := []string{"on sec_exploit_levels x", "Index Cond: (level >= $1)", "Index Cond: (id = x.cve_id)"}
	// the per-row join to sec_nvd is an index lookup, by the primary key or by the id-prefix index (text_pattern_ops
	// serves an equality too); never a scan of the table ("re:" is a regular expression)
	nvdLookup := `re:Index (Only )?Scan using (sec_nvd_pkey|sec_nvd_id_prefix) on sec_nvd n`
	exploitAbsent := append(driven, "sec_cpe_matches", "hashed SubPlan")
	for _, tc := range []struct {
		name                string
		f                   CVEFilter
		list, count, absent []string
	}{
		{"newest first", CVEFilter{}, []string{"Index Scan using sec_cves_published on sec_cves c"}, []string{"on sec_cves c"}, []string{"Sort Key"}},
		{"epss", CVEFilter{Sort: "epss"}, []string{"sec_epss_score on sec_epss e", "Index Cond: (id = e.cve_id)"}, []string{"on sec_cves c"}, []string{"Sort Key"}},
		{"oldest first", CVEFilter{Dir: "asc"}, []string{"Index Scan Backward using sec_cves_published on sec_cves c"}, []string{"on sec_cves c"}, []string{"Sort Key"}},
		{"epss, lowest first", CVEFilter{Sort: "epss", Dir: "asc"}, []string{"Backward using sec_epss_score on sec_epss e", "Index Cond: (id = e.cve_id)"},
			[]string{"on sec_cves c"}, []string{"Sort Key"}},
		// a sort of every published CVE: only ids and keys are sorted, and the page's rows are read by their keys after the limit
		{"severity", CVEFilter{Sort: "severity"}, []string{"Index Cond: (id = pc.id)", nvdLookup, "Index Cond: (cve_id = c.id)"},
			[]string{"on sec_cves c"}, []string{"sec_epss_score", "Hash Cond: (e.cve_id", "Seq Scan on sec_nvd"}},
		{"cve", CVEFilter{Sort: "cve", Dir: "asc"}, []string{"Index Cond: (id = pc.id)", nvdLookup, "Index Cond: (cve_id = c.id)"},
			[]string{"on sec_cves c"}, []string{"sec_epss_score", "Hash Cond: (e.cve_id", "Seq Scan on sec_nvd"}},
		{"id prefix", CVEFilter{Query: "CVE-2023-1"}, []string{"sec_cves_id_prefix", "Index Cond: ((id ~>=~ $1) AND (id ~<~ $2))"},
			[]string{"sec_cves_id_prefix", "Index Cond: ((id ~>=~ $1) AND (id ~<~ $2))"}, []string{"sec_cves_published", "sec_epss_score"}},
		{"kev", CVEFilter{KEV: true}, []string{"on sec_kev kv", "Index Cond: (id = kv.cve_id)"}, []string{"on sec_kev kv", "Index Cond: (id = kv.cve_id)"}, driven},
		{"kev with exploit", CVEFilter{KEV: true, Exploit: 2}, []string{"on sec_kev kv", "Index Cond: (id = kv.cve_id)"},
			[]string{"on sec_kev kv", "Index Cond: (id = kv.cve_id)"}, append(driven, "Index Cond: (id = x.cve_id)")},
		// the generic plan reads "level >= $1" from sec_exploit_levels_level (estimated at a third
		// of the levels) and each CVE by its key, as on the full import (security.sql). The pin
		// tells this join from a walk of sec_cves; it cannot tell it from a plain (not optional)
		// EXISTS over sec_cves, which the planner turns into the same join.
		{"exploit", CVEFilter{Exploit: 2}, exploitPlan, exploitPlan, exploitAbsent},
		{"exploit with severity", CVEFilter{Exploit: 3, Severity: "high", Sort: "epss", Dir: "asc"}, exploitPlan, exploitPlan, exploitAbsent},
		// linked has the exploit statement's linked pair: from the catalogue products' CPEs, each
		// CVE's level and the CVE by key
		{"exploit, linked", CVEFilter{Exploit: 2, Linked: true}, []string{"on sec_cpe_matches lm", "on sec_exploit_levels x", "Index Cond: (id = lm.cve_id)"},
			[]string{"on sec_cpe_matches lm", "on sec_exploit_levels x", "Index Cond: (id = lm.cve_id)"}, append(driven, "sec_cves_pkey")},
		{"exploit, linked, with the other filters", CVEFilter{Exploit: 3, Severity: "high", Linked: true, Sort: "epss", Dir: "asc"},
			[]string{"on sec_cpe_matches lm", "on sec_exploit_levels x", "Index Cond: (id = lm.cve_id)"},
			[]string{"on sec_cpe_matches lm", "on sec_exploit_levels x", "Index Cond: (id = lm.cve_id)"}, append(driven, "sec_cves_pkey")},
		{"id prefix with exploit", CVEFilter{Query: "CVE-2023-1", Exploit: 2}, []string{"sec_cves_id_prefix", "Index Cond: ((id ~>=~ $1) AND (id ~<~ $2))"},
			[]string{"sec_cves_id_prefix", "Index Cond: ((id ~>=~ $1) AND (id ~<~ $2))"}, []string{"sec_cves_published", "sec_epss_score", "Index Cond: (id = x.cve_id)"}},
		{"product", CVEFilter{Product: p.Key}, []string{"Index Cond: (product_key = $1)", "Index Cond: (id = m.cve_id)"},
			[]string{"Index Cond: (product_key = $1)", "Index Cond: (id = m.cve_id)"}, driven},
		{"vendors", CVEFilter{Vendors: []string{"vendor", "openbsd"}}, []string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: (vendor_key = ANY ("},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: (vendor_key = ANY ("}, append(driven, "Seq Scan on sec_cve_names")},
		{"vendors with the other filters", CVEFilter{Vendors: []string{"vendor"}, Product: p.Key, Query: "CVE-2023", KEV: true, Severity: "high", Linked: true, Sort: "epss"},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: (vendor_key = ANY ("},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: (vendor_key = ANY ("}, append(driven, "Seq Scan on sec_cve_names")},
		{"name", CVEFilter{Vendors: []string{"vendor"}, VProduct: "product1"},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: ((vendor_key = $1) AND (product_key = $2))", "Index Cond: (id = cn.cve_id)"},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: ((vendor_key = $1) AND (product_key = $2))", "Index Cond: (id = cn.cve_id)"},
			append(driven, "Seq Scan on sec_cve_names")},
		{"name with the other filters", CVEFilter{VProduct: "product1", Product: p.Key, Query: "CVE-2023", KEV: true, Severity: "high", Linked: true, Sort: "epss"},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: ((vendor_key = $1) AND (product_key = $2))"},
			[]string{"sec_cve_names_pkey on sec_cve_names cn", "Index Cond: ((vendor_key = $1) AND (product_key = $2))"},
			append(driven, "Seq Scan on sec_cve_names")},
	} {
		check := func(what, plan string, want, absent []string) {
			for _, w := range want {
				if re, ok := strings.CutPrefix(w, "re:"); ok {
					if !regexp.MustCompile(re).MatchString(plan) {
						t.Errorf("%s: the %s's generic plan does not match %q:\n%s", tc.name, what, re, plan)
					}
				} else if !strings.Contains(plan, w) {
					t.Errorf("%s: the %s's generic plan has no %q:\n%s", tc.name, what, w, plan)
				}
			}
			for _, w := range absent {
				if strings.Contains(plan, w) {
					t.Errorf("%s: the %s's generic plan has %q:\n%s", tc.name, what, w, plan)
				}
			}
		}
		pl.plans = nil
		if _, _, err := ps.CVEs(ctx, tc.f, 1); err != nil || len(pl.plans) == 0 {
			t.Fatalf("%s: %v, %d plans", tc.name, err, len(pl.plans))
		}
		check("list", pl.plans[0], tc.list, tc.absent)
		pl.plans = nil
		if _, err := ps.CountCVEs(ctx, tc.f); err != nil || len(pl.plans) != 1 {
			t.Fatalf("%s count: %v, %d plans", tc.name, err, len(pl.plans))
		}
		countAbsent := []string{"Seq Scan on sec_cve_names"}
		if tc.f.Exploit > 0 {
			// the exploit filter never makes the count walk the published CVEs in a generic plan
			countAbsent = append(countAbsent, "sec_cves_published")
		}
		check("count", pl.plans[0], tc.count, countAbsent)
	}
}

func TestACVERowSaysWhereItsScoreIsFrom(t *testing.T) {
	st := catalogue(t)
	p := securityFixture(t, st)
	rows, _, err := st.CVEs(t.Context(), CVEFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CVERow{}
	for _, r := range rows {
		by[r.ID] = r
	}
	a := by["CVE-2024-6387"]
	if a.Score == nil || *a.Score != 9.1 || a.Severity != "critical" || a.ScoreSource != "nvd" || !a.KEV ||
		a.EPSS == nil || *a.EPSS != 0.61234 || !reflect.DeepEqual(a.Products, []ProductRef{p}) {
		t.Errorf("6387: %+v", a)
	}
	if a.PublishedAt == nil || !a.PublishedAt.Equal(secDay(t, "2024-07-01")) || a.PublishedAt.Location() != time.UTC ||
		a.Title != "regreSSHion" || a.Summary != "A signal handler race condition in sshd." {
		t.Errorf("6387: %+v", a)
	}
	b := by["CVE-2025-1000"]
	if b.Score == nil || *b.Score != 9.8 || b.Severity != "critical" || b.ScoreSource != "adp" || b.KEV ||
		b.EPSS == nil || *b.EPSS != 0.001 || b.Products == nil || len(b.Products) != 0 {
		t.Errorf("1000: %+v", b)
	}
	c := by["CVE-2025-2000"]
	if c.Score != nil || c.Severity != "" || c.ScoreSource != "" || c.EPSS != nil || c.Products == nil || len(c.Products) != 0 {
		t.Errorf("2000: %+v", c)
	}
}

func TestCVEsArePaged(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	var cves []security.CVE
	var scores []security.EPSSScore
	for i := range PageSize + 1 {
		id := fmt.Sprintf("CVE-2025-%d", 10000+i)
		cves = append(cves, security.CVE{ID: id, State: "published", Published: secDay(t, "2025-01-01").Add(time.Duration(i) * time.Hour), Hash: id})
		if i > 0 { // the oldest has no EPSS score: with sort=epss it is the last
			scores = append(scores, security.EPSSScore{CVE: id, Score: fmt.Sprintf("0.%05d", i), Percentile: "0.5"})
		}
	}
	if err := st.WriteCVEs(ctx, cves); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", scores, at); err != nil {
		t.Fatal(err)
	}
	for _, sort := range []string{"", "epss"} {
		f := CVEFilter{Sort: sort}
		rows, more, err := st.CVEs(ctx, f, 1)
		if err != nil || len(rows) != PageSize || !more {
			t.Fatalf("sort %q page 1: %d rows, more %v (%v)", sort, len(rows), more, err)
		}
		if rows[0].ID != "CVE-2025-10050" {
			t.Errorf("sort %q: page 1 starts with %s", sort, rows[0].ID)
		}
		rows, more, err = st.CVEs(ctx, f, 2)
		if err != nil || len(rows) != 1 || more || rows[0].ID != "CVE-2025-10000" {
			t.Fatalf("sort %q page 2: %+v, more %v (%v)", sort, rows, more, err)
		}
		if rows, more, err = st.CVEs(ctx, f, 3); err != nil || len(rows) != 0 || more {
			t.Fatalf("sort %q page 3: %+v, more %v (%v)", sort, rows, more, err)
		}
	}
}

func TestCVESummary(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	ctx := t.Context()
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "cvelist", ImportedAt: at, Counts: []byte(`{"records":5,"published":7}`)}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "nvd", ImportedAt: at, Counts: []byte(`{"items":9,"with_cpe":5}`)}); err != nil {
		t.Fatal(err)
	}
	s, err := st.CVESummary(ctx)
	// CVE-2024-6387 is in KEV: level 4
	if err != nil || s != (CVESummary{Published: 7, WithCPE: 5, InKEV: 1, Linked: 1, WithExploit: 1}) {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestCVEDetail(t *testing.T) {
	st := catalogue(t)
	p := securityFixture(t, st)
	ctx := t.Context()
	d, err := st.CVE(ctx, "CVE-2024-6387")
	if err != nil {
		t.Fatal(err)
	}
	if d.ID != "CVE-2024-6387" || d.State != "published" || d.Assigner != "redhat" || !reflect.DeepEqual(d.CWEs, []string{"CWE-364"}) ||
		d.UpdatedAt == nil || !d.UpdatedAt.Equal(time.Date(2024, 7, 9, 12, 30, 0, 0, time.UTC)) || d.UpdatedAt.Location() != time.UTC {
		t.Errorf("%+v", d)
	}
	if d.Record == nil || *d.Record != (RecordScoreView{CVSSView: CVSSView{Version: "3.1", Score: 8.1, Severity: "high", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}, Source: "cna"}) {
		t.Errorf("record %+v", d.Record)
	}
	if d.NVD == nil || *d.NVD != (CVSSView{Version: "3.1", Score: 9.1, Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}) {
		t.Errorf("nvd %+v", d.NVD)
	}
	if d.NVDStatus != "Analyzed" || d.NVDModifiedAt == nil || !d.NVDModifiedAt.Equal(time.Date(2024, 9, 30, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("nvd status %q at %v", d.NVDStatus, d.NVDModifiedAt)
	}
	if d.KEVEntry == nil || d.KEVEntry.DateAdded != "2024-07-02" || d.KEVEntry.DueDate == nil || *d.KEVEntry.DueDate != "2024-07-23" ||
		d.KEVEntry.VendorProject != "OpenBSD" || d.KEVEntry.RequiredAction != "Apply the update." {
		t.Errorf("kev %+v", d.KEVEntry)
	}
	if d.EPSSPercentile == nil || *d.EPSSPercentile != 0.98123 || d.EPSS == nil || *d.EPSS != 0.61234 {
		t.Errorf("epss %v %v", d.EPSS, d.EPSSPercentile)
	}
	if d.Score == nil || *d.Score != 9.1 || d.ScoreSource != "nvd" || !d.KEV || !reflect.DeepEqual(d.Products, []ProductRef{p}) {
		t.Errorf("row %+v", d.CVERow)
	}

	ms, more, total, err := st.CVEMatches(ctx, "CVE-2024-6387", 1)
	if err != nil || len(ms) != 2 || more || total != 2 {
		t.Fatalf("matches %+v more %v total %d (%v)", ms, more, total, err)
	}
	want := []CPEMatchRow{
		{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", StartIncluding: "8.5", EndExcluding: "9.8", Owner: &p,
			VendorKey: "openbsd", ProductKey: "openssh"},
		{Source: "nvd", Part: "o", Vendor: "redhat", Product: "enterprise_linux", Version: "9.0", VendorKey: "redhat", ProductKey: "enterprise linux"},
	}
	if !reflect.DeepEqual(ms, want) {
		t.Errorf("matches %+v", ms)
	}
	as, more, total, err := st.CVEAffected(ctx, "CVE-2024-6387", 1)
	if err != nil || more || total != 2 || !reflect.DeepEqual(as, []AffectedRow{
		{Vendor: "OpenBSD", Product: "OpenSSH", DefaultStatus: "unaffected", Version: "8.5p1", LessThan: "9.8p1", VersionType: "custom", Status: "affected",
			VendorKey: "openbsd", ProductKey: "openssh", Source: "cna", Platforms: []string{}, Changes: []security.StatusChange{}},
		{Vendor: "Red Hat", Product: "Red Hat Enterprise Linux 9", DefaultStatus: "affected", Version: "0", LessThanOrEqual: "9.4", VersionType: "rpm", Status: "affected",
			VendorKey: "redhat", ProductKey: "red hat enterprise linux 9", Source: "cna", Platforms: []string{}, Changes: []security.StatusChange{}},
	}) {
		t.Errorf("affected %+v more %v total %d (%v)", as, more, total, err)
	}

	b, err := st.CVE(ctx, "CVE-2025-1000")
	if err != nil || b.NVD != nil || b.KEVEntry != nil || b.Record == nil || b.Record.Score != 9.8 || b.Record.Source != "adp" || b.NVDModifiedAt != nil ||
		b.CWEs == nil || len(b.CWEs) != 0 {
		t.Errorf("1000: %+v (%v)", b, err)
	}
	if ms, _, total, err := st.CVEMatches(ctx, "CVE-2025-1000", 1); err != nil || total != 1 || len(ms) != 1 || ms[0].Source != "cna" || ms[0].Owner != nil {
		t.Errorf("1000 matches %+v total %d (%v)", ms, total, err)
	}
	if c, err := st.CVE(ctx, "CVE-2025-2000"); err != nil || c.Record != nil || c.EPSSPercentile != nil || c.Products == nil {
		t.Errorf("2000: %+v (%v)", c, err)
	}
	r, err := st.CVE(ctx, "CVE-2024-0002")
	if err != nil || r.State != "rejected" {
		t.Errorf("rejected: %+v (%v)", r, err)
	}
	if _, err := st.CVE(ctx, "CVE-1999-9999"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

func TestVulnerabilitiesOnAnEmptyDatabase(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, f := range []CVEFilter{{}, {Sort: "epss"}, {KEV: true}, {Query: "CVE-2024"}, {Product: "x"}, {Vendors: []string{"a"}},
		{Vendors: []string{"a"}, VProduct: "b"}, {VProduct: "b"}} {
		rows, more, err := st.CVEs(ctx, f, 1)
		if err != nil || rows == nil || len(rows) != 0 || more {
			t.Errorf("%+v: %v more %v (%v)", f, rows, more, err)
		}
		if n, err := st.CountCVEs(ctx, f); err != nil || n != 0 {
			t.Errorf("%+v: count %d (%v)", f, n, err)
		}
	}
	if rows, _, err := st.CVEs(ctx, CVEFilter{Sort: "epss"}, 4); err != nil || len(rows) != 0 {
		t.Errorf("epss page 4: %v (%v)", rows, err)
	}
	if s, err := st.CVESummary(ctx); err != nil || s != (CVESummary{}) {
		t.Errorf("summary %+v (%v)", s, err)
	}
}

// setExploitLevels replaces sec_exploit_levels with the levels given, by hand: the rebuild
// derives a level from what the lists say, and these tests need levels no list would give (a
// CVE in KEV without one, a level of a CVE the CVE list does not hold).
func setExploitLevels(t *testing.T, st *Store, levels map[string]int) {
	t.Helper()
	if _, err := st.db.ExecContext(t.Context(), `DELETE FROM sec_exploit_levels`); err != nil {
		t.Fatal(err)
	}
	for id, l := range levels {
		if _, err := st.db.ExecContext(t.Context(), `INSERT INTO sec_exploit_levels (cve_id, level, sources, entries)
			VALUES ($1, $2, '{exploitdb}', 1)`, id, l); err != nil {
			t.Fatal(err)
		}
	}
}

// The CVEs of exploitFixture: securityFixture's three published ones and two more.
const (
	xA = "CVE-2024-6387" // level 4; in KEV; critical (9.1); EPSS 0.61234; of the product; 2024-07-01
	xB = "CVE-2025-1000" // level 3; critical (9.8); EPSS 0.001; 2025-03-01
	xC = "CVE-2025-2000" // level 2; no score, no EPSS; 2025-06-01
	xD = "CVE-2023-0001" // level 1; of the product; 2023-05-01
	xE = "CVE-2023-0002" // no level; in KEV; of the product; 2023-06-01
)

// exploitFixture writes securityFixture, then xD and xE, each with NVD's match a
// openbsd:openssh (the returned catalogue product's CPE, and the names' vendor openbsd and
// product openssh), puts xE in KEV beside xA, builds the names and sets the levels of the
// constants above by hand; the rejected CVE-2024-0002 and CVE-2020-0001, which the CVE list
// does not hold, get level 4.
func exploitFixture(t *testing.T, st *Store) ProductRef {
	t.Helper()
	ctx := t.Context()
	p := securityFixture(t, st)
	if err := st.WriteCVEs(ctx, []security.CVE{
		{ID: xD, State: "published", Published: secDay(t, "2023-05-01"), Hash: "xd"},
		{ID: xE, State: "published", Published: secDay(t, "2023-06-01"), Hash: "xe"},
	}); err != nil {
		t.Fatal(err)
	}
	var items []security.NVDItem
	for _, id := range []string{xD, xE} {
		items = append(items, security.NVDItem{ID: id, Status: "Analyzed", Hash: "n" + id,
			Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh"}}})
	}
	if _, err := st.WriteNVD(ctx, items); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKEV(ctx, "v", []security.KEVEntry{{CVE: xA, DateAdded: "2024-07-02"}, {CVE: xE, DateAdded: "2024-07-02"},
		{CVE: "CVE-2024-0002", DateAdded: "2024-07-02"}}, 0, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildSecNames(ctx, at, nil); err != nil {
		t.Fatal(err)
	}
	setExploitLevels(t, st, map[string]int{xA: 4, xB: 3, xC: 2, xD: 1, "CVE-2024-0002": 4, "CVE-2020-0001": 4})
	return p
}

// The exploit filter keeps the CVEs at its level or stronger, through its own statement and as
// a condition of every driven one; each case with another filter is narrowed by the level.
func TestTheExploitFilter(t *testing.T) {
	st := catalogue(t)
	p := exploitFixture(t, st)
	openbsd := []string{"openbsd"}
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{}, []string{xC, xB, xA, xE, xD}},
		{CVEFilter{Exploit: 1}, []string{xC, xB, xA, xD}},
		{CVEFilter{Exploit: 2}, []string{xC, xB, xA}},
		{CVEFilter{Exploit: 3}, []string{xB, xA}},
		{CVEFilter{Exploit: 4}, []string{xA}},
		// KEV drives (xA, xE)
		{CVEFilter{KEV: true}, []string{xA, xE}},
		{CVEFilter{KEV: true, Exploit: 1}, []string{xA}},
		// a condition of the exploit statement (critical: xB, xA); at level 2 the severity leaves
		// out xC, which has no score
		{CVEFilter{Severity: "critical", Exploit: 2}, []string{xB, xA}},
		// linked (xA, xE, xD) goes through the exploit statement's linked pair: each level, each
		// order over xA and xD, and severity (xD has no score)
		{CVEFilter{Linked: true, Exploit: 1}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 2}, []string{xA}},
		{CVEFilter{Linked: true, Exploit: 3}, []string{xA}},
		{CVEFilter{Linked: true, Exploit: 4}, []string{xA}},
		{CVEFilter{Linked: true, Exploit: 1, Dir: "asc"}, []string{xD, xA}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "severity"}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "severity", Dir: "asc"}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "epss"}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "epss", Dir: "asc"}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "cve"}, []string{xA, xD}},
		{CVEFilter{Linked: true, Exploit: 1, Sort: "cve", Dir: "asc"}, []string{xD, xA}},
		{CVEFilter{Linked: true, Exploit: 1, Severity: "critical"}, []string{xA}},
		{CVEFilter{Linked: true, Exploit: 1, Severity: "unscored"}, []string{xD}},
		{CVEFilter{Linked: true, Exploit: 2, Severity: "unscored"}, []string{}},
		// a catalogue product drives (xA, xE, xD)
		{CVEFilter{Product: p.Key, Exploit: 1}, []string{xA, xD}},
		{CVEFilter{Product: p.Key, Exploit: 1, Sort: "cve", Dir: "asc"}, []string{xD, xA}},
		// a vendor drives (xA, xE, xD), and a vendor's product
		{CVEFilter{Vendors: openbsd, Exploit: 4}, []string{xA}},
		{CVEFilter{Vendors: openbsd, VProduct: "openssh", Exploit: 1}, []string{xA, xD}},
		// a CVE id prefix drives
		{CVEFilter{Query: "CVE-2025", Exploit: 3}, []string{xB}},
		{CVEFilter{Query: "2023", Exploit: 1}, []string{xD}},
		// each order of the exploit statement over xC, xB, xA
		{CVEFilter{Exploit: 2, Dir: "asc"}, []string{xA, xB, xC}},
		{CVEFilter{Exploit: 2, Sort: "severity"}, []string{xB, xA, xC}},
		{CVEFilter{Exploit: 2, Sort: "severity", Dir: "asc"}, []string{xA, xB, xC}},
		{CVEFilter{Exploit: 2, Sort: "epss"}, []string{xA, xB, xC}},
		{CVEFilter{Exploit: 2, Sort: "epss", Dir: "asc"}, []string{xB, xA, xC}},
		{CVEFilter{Exploit: 2, Sort: "cve"}, []string{xC, xB, xA}},
		{CVEFilter{Exploit: 2, Sort: "cve", Dir: "asc"}, []string{xA, xB, xC}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

// A rejected CVE is neither listed nor counted at any level, though it has one and is in KEV;
// nor is a level of a CVE the CVE list does not hold.
func TestTheExploitFilterLeavesOutRejectedCVEs(t *testing.T) {
	st := catalogue(t)
	exploitFixture(t, st)
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Exploit: 4}, []string{xA}},
		{CVEFilter{Exploit: 4, Sort: "severity"}, []string{xA}},
		{CVEFilter{Exploit: 4, Sort: "epss", Dir: "asc"}, []string{xA}},
		{CVEFilter{Exploit: 1, KEV: true}, []string{xA}},
		{CVEFilter{Exploit: 1, Query: "CVE-2024"}, []string{xA}},
		{CVEFilter{Exploit: 1, Query: "CVE-2020"}, []string{}},
		{CVEFilter{Exploit: 4, Linked: true}, []string{xA}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestTheExploitFilterOnAnEmptyDatabase(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, f := range []CVEFilter{{Exploit: 1}, {Exploit: 4}, {Exploit: 2, Sort: "severity"}, {Exploit: 2, Sort: "epss"},
		{Exploit: 2, KEV: true}, {Exploit: 2, Query: "CVE-2024"}, {Exploit: 2, Product: "x"}, {Exploit: 2, Vendors: []string{"a"}},
		{Exploit: 2, VProduct: "b"}, {Exploit: 2, Linked: true}, {Exploit: 4, Linked: true, Sort: "epss", Dir: "asc"}} {
		rows, more, err := st.CVEs(ctx, f, 1)
		if err != nil || rows == nil || len(rows) != 0 || more {
			t.Errorf("%+v: %v more %v (%v)", f, rows, more, err)
		}
		if n, err := st.CountCVEs(ctx, f); err != nil || n != 0 {
			t.Errorf("%+v: count %d (%v)", f, n, err)
		}
	}
	for _, f := range []CVEFilter{{Exploit: 5}, {Exploit: -1}, {Exploit: 5, KEV: true}} {
		if _, _, err := st.CVEs(ctx, f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: list %v, want ErrBadFilter", f, err)
		}
		if _, err := st.CountCVEs(ctx, f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: count %v, want ErrBadFilter", f, err)
		}
		if _, err := st.FilterNames(ctx, f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: names %v, want ErrBadFilter", f, err)
		}
	}
}

// WithExploit counts the published CVEs at level 2 or more: xA, xB and xC, not xD (level 1),
// the rejected CVE nor the level of a CVE the CVE list does not hold.
func TestTheSummaryCountsPublicExploits(t *testing.T) {
	st := catalogue(t)
	exploitFixture(t, st)
	s, err := st.CVESummary(t.Context())
	if err != nil || s != (CVESummary{InKEV: 2, Linked: 3, WithExploit: 3}) {
		t.Fatalf("%+v %v", s, err)
	}
}

// Exploits counts the product's published CVEs at level 2 or more: of xA (3), xD (1) and xE
// (none) only xA; xB's level 4 is not the product's.
func TestAnEntryCountsItsExploits(t *testing.T) {
	st := catalogue(t)
	p := exploitFixture(t, st)
	setExploitLevels(t, st, map[string]int{xA: 3, xD: 1, xB: 4, "CVE-2024-0002": 4})
	got, err := st.EntrySecurity(t.Context(), p.Key)
	if err != nil || got.CVEs != 3 || got.KEV != 2 || got.Exploits != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := st.EntrySecurity(t.Context(), nginxProduct(t, st).Key); err != nil || got.Exploits != 0 {
		t.Fatalf("nginx: %+v %v", got, err)
	}
}

func TestEntrySecurity(t *testing.T) {
	st := catalogue(t)
	ssh := securityFixture(t, st)
	nginx := nginxProduct(t, st)
	got, err := st.EntrySecurity(t.Context(), ssh.Key)
	if err != nil {
		t.Fatal(err)
	}
	if got.CVEs != 1 || got.KEV != 1 || len(got.Newest) != 1 || got.Newest[0].ID != "CVE-2024-6387" || !got.Newest[0].KEV ||
		got.EOL == nil || len(got.EOL) != 0 {
		t.Fatalf("openssh: %+v", got)
	}
	got, err = st.EntrySecurity(t.Context(), nginx.Key)
	if err != nil {
		t.Fatal(err)
	}
	if got.CVEs != 0 || got.KEV != 0 || got.Newest == nil || len(got.Newest) != 0 || len(got.EOL) != 1 {
		t.Fatalf("nginx: %+v", got)
	}
	e := got.EOL[0]
	if e.Name != "nginx" || e.Label != "nginx" || e.Link != "https://endoflife.date/nginx" || len(e.Releases) != 2 ||
		e.Releases[0].Cycle != "1.31" || e.Releases[1].Cycle != "1.28" {
		t.Fatalf("eol %+v", e)
	}
	r := e.Releases[1]
	if r.ReleaseDate == nil || *r.ReleaseDate != "2025-04-23" || r.EOLFrom == nil || *r.EOLFrom != "2026-04-21" || r.EOASFrom != nil ||
		!r.IsEOL || r.IsMaintained || r.Latest != "1.28.3" || r.LatestDate == nil || *r.LatestDate != "2026-03-10" {
		t.Fatalf("release %+v", r)
	}
	if _, err := st.EntrySecurity(t.Context(), "no-such"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key: %v", err)
	}
}

func TestEntrySecurityCountsEveryCVEAndShowsTheNewest(t *testing.T) {
	st := catalogue(t)
	p := securityFixture(t, st)
	var cves []security.CVE
	var matches []security.NVDItem
	for i := range newestCVEs + 1 {
		id := fmt.Sprintf("CVE-2023-%04d", 1000+i)
		cves = append(cves, security.CVE{ID: id, State: "published", Published: secDay(t, "2023-01-01").AddDate(0, 0, i), Hash: "x" + id})
		matches = append(matches, security.NVDItem{ID: id, Status: "Analyzed", Hash: "n" + id,
			Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh"}}})
	}
	if err := st.WriteCVEs(t.Context(), cves); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(t.Context(), matches); err != nil {
		t.Fatal(err)
	}
	got, err := st.EntrySecurity(t.Context(), p.Key)
	if err != nil {
		t.Fatal(err)
	}
	if got.CVEs != newestCVEs+2 || got.KEV != 1 || len(got.Newest) != newestCVEs {
		t.Fatalf("CVEs %d, KEV %d, newest %d", got.CVEs, got.KEV, len(got.Newest))
	}
	// 2024-07-01 (CVE-2024-6387) is newer than every 2023 CVE
	if got.Newest[0].ID != "CVE-2024-6387" || got.Newest[1].ID != "CVE-2023-1010" || got.Newest[newestCVEs-1].ID != "CVE-2023-1002" {
		t.Fatalf("order %s %s ... %s", got.Newest[0].ID, got.Newest[1].ID, got.Newest[newestCVEs-1].ID)
	}
}

func TestEntrySecurityOnAnEmptyDatabase(t *testing.T) {
	st := catalogue(t)
	var key string
	if err := st.db.QueryRowContext(t.Context(), `SELECT key FROM products ORDER BY key LIMIT 1`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	got, err := st.EntrySecurity(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if got.CVEs != 0 || got.KEV != 0 || got.Newest == nil || len(got.Newest) != 0 || got.EOL == nil || len(got.EOL) != 0 {
		t.Fatalf("%+v", got)
	}
}

func eolNames(rows []EOLProductRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Name)
	}
	return out
}

func TestEOLProducts(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	nginx := nginxProduct(t, st)
	rows, err := st.EOLProducts(t.Context(), eolToday)
	if err != nil || !reflect.DeepEqual(eolNames(rows), []string{"almalinux", "nginx"}) {
		t.Fatalf("%v %v", eolNames(rows), err)
	}
	a, n := rows[0], rows[1]
	if n.Label != "nginx" || n.Category != "server-app" || n.Link != "https://endoflife.date/nginx" || n.Releases != 2 ||
		!reflect.DeepEqual(n.CPEs, []string{"a:f5:nginx", "a:f5:nginx_plus"}) || !reflect.DeepEqual(n.Products, []ProductRef{nginx}) {
		t.Errorf("nginx %+v", n)
	}
	if a.Releases != 1 || a.Products == nil || len(a.Products) != 0 || !reflect.DeepEqual(a.CPEs, []string{"o:almalinux:almalinux"}) {
		t.Errorf("almalinux %+v", a)
	}
	// nginx: 1.31 has no date and is not end of life, 1.28 is; almalinux 9 ends 2032-05-31
	if n.Supported != 1 || n.NextEOL != nil {
		t.Errorf("nginx supported %d next %v", n.Supported, n.NextEOL)
	}
	if a.Supported != 1 || a.NextEOL == nil || *a.NextEOL != "2032-05-31" {
		t.Errorf("almalinux supported %d next %v", a.Supported, a.NextEOL)
	}
}

var eolToday = time.Date(2026, 12, 17, 15, 4, 5, 0, time.UTC)

// Supported counts the releases that are not end of life today (is_eol, or eol_from on or before
// the UTC day, ends them); next_eol is the soonest eol_from after today among those.
func TestEOLSupportedAndNextEOL(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	rel := func(cycle, eol string, isEOL bool) security.EOLRelease {
		return security.EOLRelease{Cycle: cycle, Label: cycle, EOLFrom: eol, IsEOL: isEOL, IsMaintained: !isEOL}
	}
	prods := []security.EOLProduct{
		{Name: "both", Label: "Both", Releases: []security.EOLRelease{
			rel("1", "2025-01-01", false),  // date passed, flag not set: end of life
			rel("2", "2026-12-17", false),  // today: end of life
			rel("3", "2026-12-18", false),  // tomorrow: supported, the soonest
			rel("4", "2030-01-01", false),  // supported
			rel("5", "", false),            // no date: supported, no next
			rel("6", "2026-12-20", true)}}, // flagged: end of life, not the next
		{Name: "dateless", Label: "Dateless", Releases: []security.EOLRelease{rel("1", "", false), rel("2", "", true)}},
		{Name: "empty", Label: "Empty"},
	}
	if err := st.ReplaceEOL(ctx, "h", prods, 0, 0, eolToday); err != nil {
		t.Fatal(err)
	}
	rows, err := st.EOLProducts(ctx, eolToday)
	if err != nil || len(rows) != 3 {
		t.Fatalf("%+v %v", rows, err)
	}
	type want struct {
		supported int
		next      string
	}
	for i, w := range map[string]want{"both": {3, "2026-12-18"}, "dateless": {1, ""}, "empty": {0, ""}} {
		var r *EOLProductRow
		for j := range rows {
			if rows[j].Name == i {
				r = &rows[j]
			}
		}
		if r == nil || r.Supported != w.supported || (w.next == "") != (r.NextEOL == nil) || (w.next != "" && *r.NextEOL != w.next) {
			t.Errorf("%s: %+v, want %+v", i, r, w)
		}
	}
	// the same rule at the end of the next day, and the detail's product agrees
	tomorrow := eolToday.AddDate(0, 0, 1)
	rows, _ = st.EOLProducts(ctx, tomorrow)
	for _, r := range rows {
		if r.Name == "both" && (r.Supported != 2 || *r.NextEOL != "2030-01-01") {
			t.Errorf("tomorrow: %+v", r)
		}
	}
	p, _, err := st.EOLProduct(ctx, "both", eolToday)
	if err != nil || p.Supported != 3 || p.NextEOL == nil || *p.NextEOL != "2026-12-18" {
		t.Errorf("detail %+v %v", p, err)
	}
}

// A release whose support is not known (not flagged, no date, not marked maintained) is neither supported nor
// end of life: it is counted as unknown. Maintained without a date, and a future date without the mark, are supported.
func TestEOLUnknownSupport(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	prods := []security.EOLProduct{
		{Name: "p", Label: "P", Releases: []security.EOLRelease{
			{Cycle: "1", Label: "1"},                                            // unknown
			{Cycle: "2", Label: "2", IsMaintained: true},                        // maintained, no date: supported
			{Cycle: "3", Label: "3", EOLFrom: "2030-01-01"},                     // future date, not marked: supported
			{Cycle: "4", Label: "4", EOLFrom: "2020-01-01", IsMaintained: true}, // date passed: end of life, whatever the mark
			{Cycle: "5", Label: "5", IsEOL: true, IsMaintained: true}}},         // flagged: end of life
		{Name: "q", Label: "Q", Releases: []security.EOLRelease{{Cycle: "1", Label: "1"}, {Cycle: "2", Label: "2"}}},
	}
	if err := st.ReplaceEOL(ctx, "h", prods, 0, 0, eolToday); err != nil {
		t.Fatal(err)
	}
	rows, err := st.EOLProducts(ctx, eolToday)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%+v %v", rows, err)
	}
	if r := rows[0]; r.Releases != 5 || r.Supported != 2 || r.Unknown != 1 || r.NextEOL == nil || *r.NextEOL != "2030-01-01" {
		t.Errorf("p: %+v", r)
	}
	if r := rows[1]; r.Releases != 2 || r.Supported != 0 || r.Unknown != 2 || r.NextEOL != nil {
		t.Errorf("q: %+v", r)
	}
	if p, _, err := st.EOLProduct(ctx, "p", eolToday); err != nil || p.Supported != 2 || p.Unknown != 1 {
		t.Errorf("detail: %+v %v", p, err)
	}
}

// One rule: a product holding the CPE in product_cpes is linked, retired or not. The chip, the
// linked filter and the count agree.
func TestARetiredProductWithTheCPEIsLinkedEverywhere(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	nginx := nginxProduct(t, st)
	if _, err := st.db.ExecContext(t.Context(), `UPDATE products SET retired_at = now() WHERE key = $1`, nginx.Key); err != nil {
		t.Fatal(err)
	}
	rows, err := st.EOLProducts(t.Context(), eolToday)
	if err != nil || !reflect.DeepEqual(eolNames(rows), []string{"almalinux", "nginx"}) || !reflect.DeepEqual(rows[1].Products, []ProductRef{nginx}) || len(rows[0].Products) != 0 {
		t.Fatalf("linked: %+v %v", rows, err)
	}
	if p, _, err := st.EOLProduct(t.Context(), "nginx", eolToday); err != nil || !reflect.DeepEqual(p.Products, []ProductRef{nginx}) {
		t.Errorf("the product's page %+v %v", p, err)
	}
}

func TestEOLProduct(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	p, rels, err := st.EOLProduct(t.Context(), "nginx", eolToday)
	if err != nil || p.Name != "nginx" || p.Releases != 2 || len(rels) != 2 || rels[0].Cycle != "1.31" || !rels[0].IsMaintained ||
		rels[0].EOLFrom != nil || len(p.Products) != 1 {
		t.Fatalf("%+v %+v %v", p, rels, err)
	}
	if _, _, err := st.EOLProduct(t.Context(), "nope", eolToday); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// namesFixture writes the CVEs the name filter tests read, on top of the catalogue of
// catalogue(t), and builds the names: a catalogue product (returned) gets the application CPE
// fortra:goanywhere_mft, and
//
//	CVE-2026-0001  published 2026-01-10; the publisher's "Fortinet, Inc." FortiOS; NVD's match
//	               a fortinet:fortios and score 9.8 critical; in KEV; EPSS 0.10000
//	CVE-2026-0002  published 2026-02-10; the publisher's Fortinet FortiManager and n/a Widget (no
//	               CPE row); the record's score 7.5 high; EPSS 0.90000
//	CVE-2026-0003  published 2026-03-10; the publisher's "Fortra, LLC" "GoAnywhere MFT" and
//	               Fortinet FortiOS; NVD's match a fortra:goanywhere_mft (linked) and score 9.1
//	               critical; no EPSS
//	CVE-2026-0009  rejected; the publisher's Fortinet FortiOS
func namesFixture(t *testing.T, st *Store) ProductRef {
	t.Helper()
	ctx := t.Context()
	var p ProductRef
	if err := st.db.QueryRowContext(ctx, `SELECT key, name FROM products WHERE retired_at IS NULL ORDER BY key LIMIT 1`).Scan(&p.Key, &p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('fortra', 'goanywhere_mft', $1, 'test')`, p.Key); err != nil {
		t.Fatal(err)
	}
	affected := func(vendor, product string) security.NameAffected {
		return security.NameAffected{Vendor: vendor, Product: product, Version: "1.0", Status: "affected"}
	}
	if err := st.WriteCVEs(ctx, []security.CVE{
		{ID: "CVE-2026-0001", State: "published", Published: secDay(t, "2026-01-10"), Affected: []security.NameAffected{affected("Fortinet, Inc.", "FortiOS")}, Hash: "n1"},
		{ID: "CVE-2026-0002", State: "published", Published: secDay(t, "2026-02-10"),
			CVSS: security.CVSS{Version: "3.1", Score: 7.5, Severity: "high"}, CVSSSource: "cna",
			Affected: []security.NameAffected{affected("Fortinet", "FortiManager"), affected("n/a", "Widget")}, Hash: "n2"},
		{ID: "CVE-2026-0003", State: "published", Published: secDay(t, "2026-03-10"),
			Affected: []security.NameAffected{affected("Fortra, LLC", "GoAnywhere MFT"), affected("Fortinet", "FortiOS")}, Hash: "n3"},
		{ID: "CVE-2026-0009", State: "rejected", Published: secDay(t, "2026-01-01"), Affected: []security.NameAffected{affected("Fortinet", "FortiOS")}, Hash: "n9"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, []security.NVDItem{
		{ID: "CVE-2026-0001", Status: "Analyzed", CVSS: security.CVSS{Version: "3.1", Score: 9.8, Severity: "critical"},
			Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "fortinet", Product: "fortios"}}, Hash: "v1"},
		{ID: "CVE-2026-0003", Status: "Analyzed", CVSS: security.CVSS{Version: "3.1", Score: 9.1, Severity: "critical"},
			Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "fortra", Product: "goanywhere_mft"}}, Hash: "v3"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKEV(ctx, "v", []security.KEVEntry{{CVE: "CVE-2026-0001", DateAdded: "2026-01-11"}}, 0, at); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceEPSS(ctx, "v", []security.EPSSScore{{CVE: "CVE-2026-0001", Score: "0.10000", Percentile: "0.5"},
		{CVE: "CVE-2026-0002", Score: "0.90000", Percentile: "0.9"}}, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildSecNames(ctx, at, nil); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	nameA = "CVE-2026-0001"
	nameB = "CVE-2026-0002"
	nameC = "CVE-2026-0003"
)

func TestCVEsOfAVendor(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		// CVE-2026-0002 is named by its publisher only
		{CVEFilter{Vendors: []string{"fortinet"}}, []string{nameC, nameB, nameA}},
		{CVEFilter{Vendors: []string{"fortra"}}, []string{nameC}},
		// CVE-2026-0003 is of both: once
		{CVEFilter{Vendors: []string{"fortinet", "fortra"}}, []string{nameC, nameB, nameA}},
		{CVEFilter{Vendors: []string{"fortra", "nosuchvendor"}}, []string{nameC}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestCVEsOfAName(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios"}, []string{nameC, nameA}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortimanager"}, []string{nameB}},
		{CVEFilter{Vendors: []string{"fortra"}, VProduct: "goanywhere mft"}, []string{nameC}},
		// no vendor: the names without one ("n/a")
		{CVEFilter{VProduct: "widget"}, []string{nameB}},
		{CVEFilter{VProduct: "fortios"}, []string{}},
		{CVEFilter{Vendors: []string{"fortra"}, VProduct: "fortios"}, []string{}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

// Every other filter is a condition over a name filter's set; each list below is the vendor's
// (C, B, A) or the name's (C, A) narrowed by hand.
func TestNameFiltersCombine(t *testing.T) {
	st := catalogue(t)
	p := namesFixture(t, st)
	fortinet := []string{"fortinet"}
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Vendors: fortinet, KEV: true}, []string{nameA}},
		{CVEFilter{Vendors: fortinet, Severity: "critical"}, []string{nameC, nameA}},
		{CVEFilter{Vendors: fortinet, Severity: "high"}, []string{nameB}},
		{CVEFilter{Vendors: fortinet, Severity: "unscored"}, []string{}},
		{CVEFilter{Vendors: fortinet, Linked: true}, []string{nameC}},
		{CVEFilter{Vendors: fortinet, Product: p.Key}, []string{nameC}},
		{CVEFilter{Vendors: fortinet, Product: "no-such"}, []string{}},
		{CVEFilter{Vendors: fortinet, Query: "CVE-2026"}, []string{nameC, nameB, nameA}},
		{CVEFilter{Vendors: fortinet, Query: "2026-0002"}, []string{nameB}},
		{CVEFilter{Vendors: fortinet, Query: "CVE-2025"}, []string{}},
		{CVEFilter{Vendors: fortinet, Query: "openssh"}, []string{}},
		// the scored CVEs by score, then those without one, newest first
		{CVEFilter{Vendors: fortinet, Sort: "epss"}, []string{nameB, nameA, nameC}},
		{CVEFilter{Vendors: fortinet, Severity: "critical", Sort: "epss"}, []string{nameA, nameC}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios", KEV: true}, []string{nameA}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios", Linked: true}, []string{nameC}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios", Severity: "critical", Query: "2026-0003"}, []string{nameC}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios", Sort: "epss"}, []string{nameA, nameC}},
		{CVEFilter{Vendors: []string{"fortra"}, VProduct: "goanywhere mft", Product: p.Key, Linked: true}, []string{nameC}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

// Between an import that rejects a CVE and the next names build, the pairs still hold it: the
// list and its count leave it out all the same.
func TestARejectedCVEWithOldPairsIsNotListed(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	if _, err := st.db.ExecContext(t.Context(), `UPDATE sec_cves SET state = 'rejected' WHERE id = $1`, nameA); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		f    CVEFilter
		want []string
	}{
		{CVEFilter{Vendors: []string{"fortinet"}}, []string{nameC, nameB}},
		{CVEFilter{Vendors: []string{"fortinet"}, Sort: "epss"}, []string{nameB, nameC}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios"}, []string{nameC}},
	} {
		if got := cveIDs(t, st, tc.f); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestBadNameFilters(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	ctx := t.Context()
	for _, f := range []CVEFilter{
		{Vendors: []string{""}}, {Vendors: []string{"fortinet", ""}}, {Vendors: []string{"a", "b"}, VProduct: "x"},
		{Vendors: []string{"\x00"}}, {Vendors: []string{"fortinet", "a\x00b"}}, {Vendors: []string{"fortinet"}, VProduct: "\x00"},
		{VProduct: "x\x00"}, {Product: "\x00"},
		{Query: "\xff"}, {Product: "a\xc3"}, {Vendors: []string{"\xff"}}, {Vendors: []string{"fortinet"}, VProduct: "\xfe"}, {Sort: "\xff"},
	} {
		if _, _, err := st.CVEs(ctx, f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: list %v, want ErrBadFilter", f, err)
		}
		if _, err := st.CountCVEs(ctx, f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: count %v, want ErrBadFilter", f, err)
		}
		if _, err := st.FilterNames(ctx, f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: names %v, want ErrBadFilter", f, err)
		}
	}
	if got := cveIDs(t, st, CVEFilter{Vendors: []string{"nosuchvendor"}}); len(got) != 0 {
		t.Errorf("an unknown vendor: %v", got)
	}
	// the same key twice counts once, for a vendor and for a name's vendor
	if got, want := cveIDs(t, st, CVEFilter{Vendors: []string{"fortinet", "fortinet"}}), cveIDs(t, st, CVEFilter{Vendors: []string{"fortinet"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("twice: %v, once: %v", got, want)
	}
	if got := cveIDs(t, st, CVEFilter{Vendors: []string{"fortinet", "fortinet"}, VProduct: "fortios"}); !reflect.DeepEqual(got, []string{nameC, nameA}) {
		t.Errorf("a name's vendor twice: %v", got)
	}
}

func TestFilterNames(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	for _, tc := range []struct {
		f    CVEFilter
		want FilterNames
	}{
		{CVEFilter{}, FilterNames{Built: true, Vendors: []VendorLabel{}}},
		{CVEFilter{KEV: true, Product: "x"}, FilterNames{Built: true, Vendors: []VendorLabel{}}},
		// the publisher's spelling most CVEs use
		{CVEFilter{Vendors: []string{"fortinet"}}, FilterNames{Built: true, Vendors: []VendorLabel{{Key: "fortinet", Name: "Fortinet"}}}},
		// in the filter's order, each once; a key the tables do not hold is shown as itself
		{CVEFilter{Vendors: []string{"fortra", "nosuchvendor", "fortinet", "fortra"}}, FilterNames{Built: true, Vendors: []VendorLabel{
			{Key: "fortra", Name: "Fortra, LLC"}, {Key: "nosuchvendor", Name: "nosuchvendor"}, {Key: "fortinet", Name: "Fortinet"}}}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "fortios"}, FilterNames{Built: true, Vendors: []VendorLabel{{Key: "fortinet", Name: "Fortinet"}},
			Product: &NameLabel{VendorKey: "fortinet", Vendor: "Fortinet", ProductKey: "fortios", Product: "FortiOS"}}},
		{CVEFilter{Vendors: []string{"fortra"}, VProduct: "goanywhere mft"}, FilterNames{Built: true, Vendors: []VendorLabel{{Key: "fortra", Name: "Fortra, LLC"}},
			Product: &NameLabel{VendorKey: "fortra", Vendor: "Fortra, LLC", ProductKey: "goanywhere mft", Product: "GoAnywhere MFT"}}},
		{CVEFilter{VProduct: "widget"}, FilterNames{Built: true, Vendors: []VendorLabel{},
			Product: &NameLabel{VendorKey: "", Vendor: "", ProductKey: "widget", Product: "Widget"}}},
		{CVEFilter{Vendors: []string{"fortinet"}, VProduct: "nosuchproduct"}, FilterNames{Built: true, Vendors: []VendorLabel{{Key: "fortinet", Name: "Fortinet"}},
			Product: &NameLabel{VendorKey: "fortinet", Vendor: "Fortinet", ProductKey: "nosuchproduct", Product: "nosuchproduct"}}},
		{CVEFilter{Vendors: []string{"nosuchvendor"}, VProduct: "nosuchproduct"}, FilterNames{Built: true, Vendors: []VendorLabel{{Key: "nosuchvendor", Name: "nosuchvendor"}},
			Product: &NameLabel{VendorKey: "nosuchvendor", Vendor: "nosuchvendor", ProductKey: "nosuchproduct", Product: "nosuchproduct"}}},
	} {
		got, err := st.FilterNames(t.Context(), tc.f)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%+v: %+v (%v), want %+v", tc.f, got, err, tc.want)
			if got.Product != nil {
				t.Logf("product %+v", *got.Product)
			}
		}
	}
}

// Before the first build the list's answer says the names are not built, whatever the filter.
func TestFilterNamesBeforeTheFirstBuild(t *testing.T) {
	st := catalogue(t)
	for _, f := range []CVEFilter{{}, {Vendors: []string{"fortinet"}}, {VProduct: "widget"}} {
		got, err := st.FilterNames(t.Context(), f)
		if err != nil || got.Built {
			t.Errorf("%+v: %+v (%v)", f, got, err)
		}
	}
}

func TestACVEsRowsCarryTheirKeys(t *testing.T) {
	st := catalogue(t)
	namesFixture(t, st)
	ctx := t.Context()
	for _, id := range []string{nameA, nameB, nameC} {
		ms, _, _, err := st.CVEMatches(ctx, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if m.VendorKey != namekey.VendorKey(m.Vendor) || m.ProductKey != namekey.ProductKey(m.Product) {
				t.Errorf("%s match %+v", id, m)
			}
		}
		as, _, _, err := st.CVEAffected(ctx, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			if a.VendorKey != namekey.VendorKey(a.Vendor) || a.ProductKey != namekey.ProductKey(a.Product) {
				t.Errorf("%s affected %+v", id, a)
			}
		}
	}
	ms, _, _, err := st.CVEMatches(ctx, nameC, 1)
	if err != nil || len(ms) != 1 || ms[0].VendorKey != "fortra" || ms[0].ProductKey != "goanywhere mft" {
		t.Errorf("C's match %+v (%v)", ms, err)
	}
	as, _, _, err := st.CVEAffected(ctx, nameB, 1)
	if err != nil || len(as) != 2 || as[0].VendorKey != "fortinet" || as[0].ProductKey != "fortimanager" ||
		as[1].Vendor != "n/a" || as[1].VendorKey != "" || as[1].ProductKey != "widget" {
		t.Errorf("B's affected %+v (%v)", as, err)
	}
}

// writeNVDFixture writes the items of internal/security/testdata/nvd-conditions.json.
func writeNVDFixture(t *testing.T, st *Store) {
	t.Helper()
	f, err := os.Open("../security/testdata/nvd-conditions.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var items []security.NVDItem
	if _, _, err := nvd.Read(f, func(it security.NVDItem) error { items = append(items, it); return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(t.Context(), items); err != nil {
		t.Fatal(err)
	}
}

// writeCVEFixture writes a record of internal/security/testdata/cve-conditions.
func writeCVEFixture(t *testing.T, st *Store, id string) {
	t.Helper()
	b, err := os.ReadFile("../security/testdata/cve-conditions/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cvelist.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WriteCVEs(t.Context(), []security.CVE{c}); err != nil {
		t.Fatal(err)
	}
}

// writeExpr writes an NVD item whose one match row (acme:widget) belongs to the expression expr
// stored as configuration 0 (none stored when expr is nil, the row still pointing at it).
func writeExpr(t *testing.T, st *Store, id string, ord int, expr *security.ConfigExpr) {
	t.Helper()
	it := security.NVDItem{ID: id, Status: "Analyzed", Hash: "h-" + id,
		Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0", ConfigurationOrd: &ord}}}
	if expr != nil {
		it.Configurations = []security.Configuration{{Source: "nvd", Ord: ord, Expr: *expr}}
	}
	if _, err := st.WriteNVD(t.Context(), []security.NVDItem{it}); err != nil {
		t.Fatal(err)
	}
}

func widgetExpr(second ...security.ConfigMatch) security.ConfigExpr {
	return security.ConfigExpr{Operator: "AND", Nodes: []security.ConfigNode{
		{Operator: "OR", Matches: []security.ConfigMatch{{Vulnerable: true, Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0"}}},
		{Operator: "OR", Matches: second},
	}}
}

func TestAMatchShowsWhatItRequires(t *testing.T) {
	st := catalogue(t)
	writeNVDFixture(t, st)
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2099-0001", 1)
	if err != nil || len(ms) != 1 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	c := ms[0].Condition
	if c == nil || c.Unclear || len(c.Groups) != 1 || c.Groups[0].More != 0 || len(c.Groups[0].Names) != 2 ||
		c.Groups[0].Names[0].Product != "windows_10" || c.Groups[0].Names[1].Product != "windows_11" ||
		c.Groups[0].Names[0].Vendor != "microsoft" || c.Groups[0].Names[0].Part != "o" || c.Groups[0].Names[0].Version != "-" {
		t.Errorf("condition %+v", c)
	}
	if ms[0].AffectedEntry != nil {
		t.Errorf("affected_entry %v", *ms[0].AffectedEntry)
	}
}

func TestAGroupListsTenNamesAndCountsTheRest(t *testing.T) {
	st := catalogue(t)
	var names []security.ConfigMatch
	for i := range 13 {
		names = append(names, security.ConfigMatch{Part: "o", Vendor: "microsoft", Product: fmt.Sprintf("windows_%02d", i)})
	}
	expr := widgetExpr(names...)
	writeExpr(t, st, "CVE-2026-0001", 0, &expr)
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2026-0001", 1)
	if err != nil || len(ms) != 1 || ms[0].Condition == nil || len(ms[0].Condition.Groups) != 1 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	g := ms[0].Condition.Groups[0]
	if len(g.Names) != 10 || g.More != 3 || g.Names[0].Product != "windows_00" || g.Names[9].Product != "windows_09" {
		t.Errorf("group %+v", g)
	}
}

func TestAMatchWhoseConfigurationIsMissingIsUnclear(t *testing.T) {
	st := catalogue(t)
	writeExpr(t, st, "CVE-2026-0001", 3, nil)
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2026-0001", 1)
	if err != nil || len(ms) != 1 || !reflect.DeepEqual(ms[0].Condition, &Condition{Groups: []ConditionGroup{}, Unclear: true}) {
		t.Fatalf("%+v (%v)", ms, err)
	}
	b, _ := json.Marshal(ms[0].Condition)
	if string(b) != `{"groups":[],"unclear":true}` {
		t.Errorf("json %s", b)
	}
}

func TestANegatedExpressionIsUnclear(t *testing.T) {
	st := catalogue(t)
	expr := widgetExpr(security.ConfigMatch{Part: "o", Vendor: "microsoft", Product: "windows"})
	expr.Negate = true
	writeExpr(t, st, "CVE-2026-0001", 0, &expr)
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2026-0001", 1)
	if err != nil || len(ms) != 1 || !reflect.DeepEqual(ms[0].Condition, &Condition{Groups: []ConditionGroup{}, Unclear: true}) {
		t.Fatalf("%+v (%v)", ms, err)
	}
}

// A configuration whose other node holds a criteria that is empty is read as the importer reads
// it and written by WriteNVD: the row's condition is unclear, never an empty name.
func TestARequiredNameWithNoCriteriaIsUnclear(t *testing.T) {
	st := catalogue(t)
	const id = "CVE-2026-0103"
	widget := security.RawMatch{Vulnerable: true, Criteria: "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", EndExcluding: "2.0"}
	raw := security.RawConfig{Operator: "AND", Nodes: []security.RawNode{
		{Operator: "OR", Matches: []security.RawMatch{widget}},
		{Operator: "OR", Matches: []security.RawMatch{{Criteria: ""}}},
	}}
	ms, expr, keep, refused := security.ReadConfiguration("nvd", raw)
	if !keep || refused != 1 || len(ms) != 1 {
		t.Fatalf("keep=%v refused=%d matches=%d", keep, refused, len(ms))
	}
	zero := 0
	ms[0].ConfigurationOrd = &zero
	if _, err := st.WriteNVD(t.Context(), []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h-" + id, Matches: ms,
		Configurations: []security.Configuration{{Source: "nvd", Ord: 0, Expr: expr}}}}); err != nil {
		t.Fatal(err)
	}
	rows, _, _, err := st.CVEMatches(t.Context(), id, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%+v (%v)", rows, err)
	}
	if want := (&Condition{Groups: []ConditionGroup{}, Unclear: true}); !reflect.DeepEqual(rows[0].Condition, want) {
		t.Errorf("condition %+v", rows[0].Condition)
	}
	// the marker is stored, not only kept in memory
	var stored string
	if err := st.db.QueryRowContext(t.Context(), `SELECT configuration::text FROM sec_cpe_configurations WHERE cve_id = $1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored, `"unreadable": "(no criteria)"`) {
		t.Errorf("stored %s", stored)
	}
}

// pendingFixture writes a CVE with a publisher's and an ADP's match row and two affected rows
// (the publisher's and an ADP's) through WriteCVEs, and an NVD match row through WriteNVD, all
// with a hash: every row is read since the upgrade.
func pendingFixture(t *testing.T, st *Store, id string) {
	t.Helper()
	ctx := t.Context()
	if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "published", Hash: "r-" + id,
		Affected: []security.NameAffected{{Vendor: "Acme", Product: "Widget", Version: "1.0", LessThan: "2.0", Status: "affected", Source: "cna"},
			{Vendor: "Acme", Product: "Widget", Version: "1.0", Status: "affected", Source: "adp", Container: "CISA-ADP"}},
		CPEs: []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "acme", Product: "widget"},
			{Source: "adp", Part: "a", Vendor: "acme", Product: "gadget"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h-" + id,
		Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0"}}}}); err != nil {
		t.Fatal(err)
	}
}

// A match row of a record or an NVD item not read since the upgrade (its hash empty, or no row
// of it at all) is pending: it may lack its conditions and its entry, and the page must not read
// it as unrestricted.
func TestAMatchNotReadSinceTheUpgradeIsPending(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0201"
	pendingFixture(t, st, id)
	exec := func(q string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, q, id); err != nil {
			t.Fatal(err)
		}
	}
	pending := func(step string, want map[string]bool) {
		t.Helper()
		ms, _, _, err := st.CVEMatches(ctx, id, 1)
		if err != nil || len(ms) != len(want) {
			t.Fatalf("%s: %+v (%v)", step, ms, err)
		}
		for _, m := range ms {
			if m.Pending != want[m.Source] {
				t.Errorf("%s: the %s row pending=%v, want %v", step, m.Source, m.Pending, want[m.Source])
			}
			b, _ := json.Marshal(m)
			if !strings.Contains(string(b), fmt.Sprintf(`"pending":%v`, want[m.Source])) {
				t.Errorf("%s: json %s", step, b)
			}
		}
	}
	pending("both read", map[string]bool{"cna": false, "adp": false, "nvd": false})
	exec(`UPDATE sec_cves SET record_hash = '' WHERE id = $1`)
	pending("record not read", map[string]bool{"cna": true, "adp": true, "nvd": false})
	exec(`UPDATE sec_cves SET record_hash = 'r' WHERE id = $1`)
	exec(`UPDATE sec_nvd SET item_hash = '' WHERE cve_id = $1`)
	pending("item not read", map[string]bool{"cna": false, "adp": false, "nvd": true})
	exec(`UPDATE sec_nvd SET item_hash = 'h' WHERE cve_id = $1`)
	pending("both read again", map[string]bool{"cna": false, "adp": false, "nvd": false})
	exec(`DELETE FROM sec_nvd WHERE cve_id = $1`)
	pending("no item", map[string]bool{"cna": false, "adp": false, "nvd": true})
}

// An affected row is the record's: pending when the record is not read since the upgrade,
// whatever the NVD's item.
func TestAnAffectedRowNotReadSinceTheUpgradeIsPending(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0202"
	pendingFixture(t, st, id)
	exec := func(q string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, q, id); err != nil {
			t.Fatal(err)
		}
	}
	pending := func(step string, want bool) {
		t.Helper()
		as, _, _, err := st.CVEAffected(ctx, id, 1)
		if err != nil || len(as) != 2 {
			t.Fatalf("%s: %+v (%v)", step, as, err)
		}
		for _, a := range as {
			if a.Pending != want {
				t.Errorf("%s: the %s row pending=%v, want %v", step, a.Source, a.Pending, want)
			}
			b, _ := json.Marshal(a)
			if !strings.Contains(string(b), fmt.Sprintf(`"pending":%v`, want)) {
				t.Errorf("%s: json %s", step, b)
			}
		}
	}
	pending("read", false)
	exec(`UPDATE sec_nvd SET item_hash = '' WHERE cve_id = $1`)
	pending("item not read", false)
	exec(`DELETE FROM sec_nvd WHERE cve_id = $1`)
	pending("no item", false)
	exec(`UPDATE sec_cves SET record_hash = '' WHERE id = $1`)
	pending("record not read", true)
	exec(`UPDATE sec_cves SET record_hash = 'r' WHERE id = $1`)
	pending("record read again", false)
}

// The record itself says whether it was read since the upgrade, whether it has affected rows or
// not: the publisher's card says so even when it lists no row.
func TestARecordNotReadSinceTheUpgradeIsPending(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const withRows, withoutRows = "CVE-2026-0203", "CVE-2026-0204"
	pendingFixture(t, st, withRows)
	if err := st.WriteCVEs(ctx, []security.CVE{{ID: withoutRows, State: "published", Hash: "r-" + withoutRows}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{withRows, withoutRows} {
		check := func(step string, want bool) {
			t.Helper()
			d, err := st.CVE(ctx, id)
			if err != nil {
				t.Fatalf("%s %s: %v", id, step, err)
			}
			if d.RecordPending != want {
				t.Errorf("%s %s: record pending %v, want %v", id, step, d.RecordPending, want)
			}
			b, _ := json.Marshal(d)
			if !strings.Contains(string(b), fmt.Sprintf(`"record_pending":%v`, want)) {
				t.Errorf("%s %s: json %s", id, step, b)
			}
		}
		check("read", false)
		if _, err := st.db.ExecContext(ctx, `UPDATE sec_cves SET record_hash = '' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		check("not read", true)
		if _, err := st.db.ExecContext(ctx, `UPDATE sec_cves SET record_hash = 'r' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		check("read again", false)
	}
}

func TestACVEWithoutConditions(t *testing.T) {
	st := catalogue(t)
	securityFixture(t, st)
	ctx := t.Context()
	for _, id := range []string{"CVE-2024-6387", "CVE-2025-1000"} {
		ms, _, _, err := st.CVEMatches(ctx, id, 1)
		if err != nil || len(ms) == 0 {
			t.Fatalf("%s: %+v (%v)", id, ms, err)
		}
		for _, m := range ms {
			if m.Condition != nil || m.AffectedEntry != nil {
				t.Errorf("%s: %+v", id, m)
			}
			b, _ := json.Marshal(m)
			if !strings.Contains(string(b), `"condition":null`) || !strings.Contains(string(b), `"affected_entry":null`) {
				t.Errorf("json %s", b)
			}
		}
	}
	as, _, _, err := st.CVEAffected(ctx, "CVE-2024-6387", 1)
	if err != nil || len(as) != 2 {
		t.Fatalf("%+v (%v)", as, err)
	}
	for _, a := range as {
		b, _ := json.Marshal(a)
		if a.Platforms == nil || a.Changes == nil || !strings.Contains(string(b), `"platforms":[]`) || !strings.Contains(string(b), `"changes":[]`) {
			t.Errorf("row %+v json %s", a, b)
		}
	}
}

func TestAMatchFromAnEntrySaysWhichEntry(t *testing.T) {
	st := catalogue(t)
	writeCVEFixture(t, st, "CVE-2099-1002")
	writeNVDFixture(t, st)
	ctx := t.Context()
	ms, _, _, err := st.CVEMatches(ctx, "CVE-2099-1002", 1)
	if err != nil || len(ms) != 1 || ms[0].Source != "cna" || ms[0].Vendor != "acme" || ms[0].Product != "widget" ||
		ms[0].AffectedEntry == nil || *ms[0].AffectedEntry != 1 || ms[0].Condition != nil {
		t.Fatalf("%+v (%v)", ms, err)
	}
	as, _, _, err := st.CVEAffected(ctx, "CVE-2099-1002", 1)
	if err != nil || len(as) != 1 || as[0].EntryOrd != 1 || as[0].Source != "cna" || as[0].LessThan != "1.19.2" {
		t.Fatalf("%+v (%v)", as, err)
	}
	nm, _, _, err := st.CVEMatches(ctx, "CVE-2099-0001", 1)
	if err != nil || len(nm) != 1 || nm[0].AffectedEntry != nil {
		t.Fatalf("%+v (%v)", nm, err)
	}
}

func TestTheAffectedCardListsEveryRowThePublishersFirst(t *testing.T) {
	st := catalogue(t)
	writeCVEFixture(t, st, "CVE-2099-1003")
	as, more, total, err := st.CVEAffected(t.Context(), "CVE-2099-1003", 1)
	if err != nil || more || total != 3 || len(as) != 3 {
		t.Fatalf("%+v more %v total %d (%v)", as, more, total, err)
	}
	if as[0].Source != "cna" || as[0].Vendor != "Acme" || as[0].VendorKey != "acme" || as[0].ProductKey != "widget" {
		t.Errorf("publisher's row %+v", as[0])
	}
	for i, container := range []string{"CISA-ADP", "redhat-SADP"} {
		a := as[i+1]
		if a.Source != "adp" || a.Container != container || a.EntryOrd != i || a.VendorKey != "" || a.ProductKey != "" {
			t.Errorf("adp row %d: %+v", i, a)
		}
	}
}

// One CVE with an NVD configuration 0 and a publisher's configuration 0, the same vulnerable name
// in both, each requiring something else: each row shows its own source's expression. The pairing
// is by source and number, never by the number alone.
func TestAMatchIsPairedWithItsOwnSourcesConfiguration(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0101"
	zero := 0
	widget := security.CPEMatch{Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0", ConfigurationOrd: &zero}
	nvdMatch, cnaMatch := widget, widget
	nvdMatch.Source, cnaMatch.Source = "nvd", "cna"
	windows := security.ConfigMatch{Part: "o", Vendor: "microsoft", Product: "windows"}
	linux := security.ConfigMatch{Part: "o", Vendor: "linux", Product: "linux_kernel"}
	if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h-" + id,
		Matches:        []security.CPEMatch{nvdMatch},
		Configurations: []security.Configuration{{Source: "nvd", Ord: 0, Expr: widgetExpr(windows)}}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "published", Hash: "r-" + id,
		CPEs:           []security.CPEMatch{cnaMatch},
		Configurations: []security.Configuration{{Source: "cna", Ord: 0, Container: "acme", Expr: widgetExpr(linux)}}}}); err != nil {
		t.Fatal(err)
	}
	ms, _, _, err := st.CVEMatches(ctx, id, 1)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	want := map[string]string{"nvd": "windows", "cna": "linux_kernel"}
	for _, m := range ms {
		c := m.Condition
		if c == nil || c.Unclear || len(c.Groups) != 1 || len(c.Groups[0].Names) != 1 || c.Groups[0].Names[0].Product != want[m.Source] {
			t.Errorf("%s row: condition %+v, want one group of %s", m.Source, c, want[m.Source])
		}
		delete(want, m.Source)
	}
	if len(want) != 0 {
		t.Errorf("no row of %v", want)
	}
}

// Two rows of one source on one page that belong to different configurations (0 and 1 of the
// fixture's CVE-2099-0002) each show their own configuration's group.
func TestRowsOfTwoConfigurationsEachShowTheirOwn(t *testing.T) {
	st := catalogue(t)
	writeNVDFixture(t, st)
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2099-0002", 1)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	want := map[string]string{"2.4.60": "windows", "2.4.55": "linux_kernel"}
	for _, m := range ms {
		c := m.Condition
		if m.Source != "nvd" || c == nil || c.Unclear || len(c.Groups) != 1 || len(c.Groups[0].Names) != 1 ||
			c.Groups[0].Names[0].Product != want[m.EndExcluding] {
			t.Errorf("row before %s: condition %+v, want one group of %q", m.EndExcluding, c, want[m.EndExcluding])
		}
		delete(want, m.EndExcluding)
	}
	if len(want) != 0 {
		t.Errorf("no row before %v", want)
	}
}

// The publisher's AND configuration of CVE-2099-1004, read by the CVE list's reader: the gadget
// row applies only on Windows; the widget row (a plain list, not stored) applies as it stands.
func TestThePublishersConditionShowsOnItsRow(t *testing.T) {
	st := catalogue(t)
	writeCVEFixture(t, st, "CVE-2099-1004")
	ms, _, _, err := st.CVEMatches(t.Context(), "CVE-2099-1004", 1)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	for _, m := range ms {
		switch m.Product {
		case "widget":
			if m.Source != "cna" || m.Condition != nil {
				t.Errorf("widget row %+v condition %+v", m, m.Condition)
			}
		case "gadget":
			want := &Condition{Groups: []ConditionGroup{{Names: []ConditionName{{Part: "o", Vendor: "microsoft", Product: "windows", Version: "-"}}}}}
			if m.Source != "cna" || m.EndExcluding != "4.2" || !reflect.DeepEqual(m.Condition, want) {
				t.Errorf("gadget row %+v condition %+v", m, m.Condition)
			}
		default:
			t.Errorf("row %+v", m)
		}
	}
}

// Platforms and changes read back as written.
func TestPlatformsAndChangesReadBack(t *testing.T) {
	st := catalogue(t)
	writeCVEFixture(t, st, "CVE-2099-1001")
	as, _, _, err := st.CVEAffected(t.Context(), "CVE-2099-1001", 1)
	if err != nil || len(as) != 1 {
		t.Fatalf("%+v (%v)", as, err)
	}
	if !reflect.DeepEqual(as[0].Platforms, []string{"Windows", "Linux"}) {
		t.Errorf("platforms %q", as[0].Platforms)
	}
	if want := []security.StatusChange{{At: "1.5", Status: "unaffected"}, {At: "1.8", Status: "affected"}}; !reflect.DeepEqual(as[0].Changes, want) {
		t.Errorf("changes %+v", as[0].Changes)
	}
}

// Stored changes that do not decode never read as "no changes", which would show the version's
// status as settled: they are the one unknown change the CVE list's reader writes for changes it
// cannot read. Platforms that do not decode are none.
func TestChangesThatDoNotDecodeAreUnknown(t *testing.T) {
	st := catalogue(t)
	writeCVEFixture(t, st, "CVE-2099-1001")
	if _, err := st.db.ExecContext(t.Context(), `UPDATE sec_cna_affected SET changes = '{"x":1}', platforms = '{"x":1}' WHERE cve_id = 'CVE-2099-1001'`); err != nil {
		t.Fatal(err)
	}
	as, _, _, err := st.CVEAffected(t.Context(), "CVE-2099-1001", 1)
	if err != nil || len(as) != 1 {
		t.Fatalf("%+v (%v)", as, err)
	}
	if want := []security.StatusChange{{At: "", Status: "unknown"}}; !reflect.DeepEqual(as[0].Changes, want) {
		t.Errorf("changes %+v", as[0].Changes)
	}
	if !reflect.DeepEqual(as[0].Platforms, []string{}) {
		t.Errorf("platforms %q", as[0].Platforms)
	}
}

// WriteNVD replaces only the NVD's configurations, so every configuration it writes is the
// NVD's, whatever Source the item's configurations carry.
func TestWriteNVDStoresEveryConfigurationAsTheNVDs(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0102"
	zero, one := 0, 1
	match := func(ord *int) security.CPEMatch {
		return security.CPEMatch{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0", ConfigurationOrd: ord}
	}
	expr := widgetExpr(security.ConfigMatch{Part: "o", Vendor: "microsoft", Product: "windows"})
	if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h-" + id,
		Matches:        []security.CPEMatch{match(&zero), match(&one)},
		Configurations: []security.Configuration{{Source: "", Ord: 0, Expr: expr}, {Source: "cna", Ord: 1, Expr: expr}}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.db.QueryContext(ctx, `SELECT source FROM sec_cpe_configurations WHERE cve_id = $1 ORDER BY configuration_ord`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var sources []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sources, []string{"nvd", "nvd"}) {
		t.Errorf("sources %q", sources)
	}
	ms, _, _, err := st.CVEMatches(ctx, id, 1)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%+v (%v)", ms, err)
	}
	for i, m := range ms {
		if m.Condition == nil || m.Condition.Unclear || len(m.Condition.Groups) != 1 {
			t.Errorf("row %d: condition %+v", i, m.Condition)
		}
	}
}

// The whole of a CVE's page is one view of the database: revision 2 of a CVE, written and
// committed by another connection after the page's match rows are read and before their
// configurations are, is wholly out of it (the rows keep revision 1's condition, the affected
// rows revision 1's versions); the next read of the page shows revision 2.
func TestTheCVEPageIsOneView(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0301"
	zero := 0
	widget := security.CPEMatch{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0", ConfigurationOrd: &zero}
	windows := security.ConfigMatch{Part: "o", Vendor: "microsoft", Product: "windows"}
	linux := security.ConfigMatch{Part: "o", Vendor: "linux", Product: "linux_kernel"}
	revision := func(n int, requires security.ConfigMatch, lessThan string) {
		t.Helper()
		if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "published", Hash: fmt.Sprintf("r%d", n),
			Affected: []security.NameAffected{{Vendor: "Acme", Product: "Widget", Version: "1.0", LessThan: lessThan, Status: "affected"}}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: fmt.Sprintf("h%d", n),
			Matches:        []security.CPEMatch{widget},
			Configurations: []security.Configuration{{Source: "nvd", Ord: 0, Expr: widgetExpr(requires)}}}}); err != nil {
			t.Fatal(err)
		}
	}
	revision(1, windows, "2.0")

	requires := func(ms []CPEMatchRow) string {
		if len(ms) != 1 || ms[0].Condition == nil || ms[0].Condition.Unclear || len(ms[0].Condition.Groups) != 1 ||
			len(ms[0].Condition.Groups[0].Names) != 1 {
			return fmt.Sprintf("%+v", ms)
		}
		return ms[0].Condition.Groups[0].Names[0].Product
	}
	written := false
	cveMatchesAfterRows = func() {
		if written {
			return
		}
		written = true
		revision(2, linux, "3.0")
	}
	t.Cleanup(func() { cveMatchesAfterRows = nil })

	var ms []CPEMatchRow
	var as []AffectedRow
	err := st.CVEPageView(ctx, func(v *Store) error {
		if _, err := v.CVE(ctx, id); err != nil {
			return err
		}
		var err error
		if ms, _, _, err = v.CVEMatches(ctx, id, 1); err != nil {
			return err
		}
		as, _, _, err = v.CVEAffected(ctx, id, 1)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if !written {
		t.Fatal("the seam never ran")
	}
	if got := requires(ms); got != "windows" {
		t.Errorf("in the view: the row requires %s, want windows (revision 1 whole)", got)
	}
	if len(as) != 1 || as[0].LessThan != "2.0" {
		t.Errorf("in the view: affected %+v, want revision 1 (less than 2.0)", as)
	}

	if err := st.CVEPageView(ctx, func(v *Store) error {
		var err error
		if ms, _, _, err = v.CVEMatches(ctx, id, 1); err != nil {
			return err
		}
		as, _, _, err = v.CVEAffected(ctx, id, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := requires(ms); got != "linux_kernel" {
		t.Errorf("read again: the row requires %s, want linux_kernel", got)
	}
	if len(as) != 1 || as[0].LessThan != "3.0" {
		t.Errorf("read again: affected %+v, want revision 2 (less than 3.0)", as)
	}
	// the methods keep working on their own
	if ms, _, _, err = st.CVEMatches(ctx, id, 1); err != nil || requires(ms) != "linux_kernel" {
		t.Errorf("on its own: %+v (%v)", ms, err)
	}
}

// refusedName is a refused name of source at ord, from the configuration cfg.
func refusedName(source string, ord int, container, criteria string, vulnerable bool) security.RefusedName {
	cfg := 0
	return security.RefusedName{Source: source, Ord: ord, Container: container, Vulnerable: vulnerable, ConfigurationOrd: &cfg, Criteria: criteria}
}

// The names the cpe package refused are written with the record or the item they came from and
// read back by CVERefused: the NVD's by source, the CVE list's by theirs, neither deleting the
// other's; a record or item written again without them loses them; a rejected record has none.
func TestRefusedNamesAreStoredAndReadBack(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0401"
	entry := 1
	adp := security.RefusedName{Source: "adp", Ord: 0, Container: "CISA-ADP", Vulnerable: true, AffectedEntry: &entry, Criteria: "not a cpe"}
	record := func(hash string, refused ...security.RefusedName) {
		t.Helper()
		if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "published", Hash: hash, Refused: refused}}); err != nil {
			t.Fatal(err)
		}
	}
	item := func(hash string, refused ...security.RefusedName) {
		t.Helper()
		if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: hash, Refused: refused}}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(step string, want []RefusedRow) {
		t.Helper()
		rows, total, err := st.CVERefused(ctx, id)
		if err != nil || total != int64(len(want)) || !reflect.DeepEqual(rows, want) {
			t.Errorf("%s: %+v total %d (%v), want %+v", step, rows, total, err, want)
		}
	}
	none, _, err := st.CVERefused(ctx, id)
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("no rows: %#v (%v)", none, err)
	}
	record("r1", refusedName("cna", 0, "acme", "cpe:2.3:x:bad", false), adp)
	item("h1", refusedName("nvd", 0, "", "cpe:2.3:x:worse", true))
	read("both written", []RefusedRow{{Source: "adp", Container: "CISA-ADP", Vulnerable: true, Criteria: "not a cpe"},
		{Source: "cna", Container: "acme", Vulnerable: false, Criteria: "cpe:2.3:x:bad"},
		{Source: "nvd", Container: "", Vulnerable: true, Criteria: "cpe:2.3:x:worse"}})
	var cfg, ae sql.NullInt32
	if err := st.db.QueryRowContext(ctx, `SELECT configuration_ord, affected_entry FROM sec_cpe_refused WHERE cve_id = $1 AND source = 'adp'`, id).
		Scan(&cfg, &ae); err != nil || cfg.Valid || !ae.Valid || ae.Int32 != 1 {
		t.Errorf("the adp row: configuration_ord %v, affected_entry %v (%v)", cfg, ae, err)
	}
	record("r2", adp) // the publisher's name is gone
	read("record again", []RefusedRow{{Source: "adp", Container: "CISA-ADP", Vulnerable: true, Criteria: "not a cpe"},
		{Source: "nvd", Container: "", Vulnerable: true, Criteria: "cpe:2.3:x:worse"}})
	item("h2") // the NVD's name is gone, the record's stay
	read("item again", []RefusedRow{{Source: "adp", Container: "CISA-ADP", Vulnerable: true, Criteria: "not a cpe"}})
	item("h3", refusedName("nvd", 0, "", "cpe:2.3:x:worse", true))
	if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "rejected", Hash: "r3"}}); err != nil { // as the reader gives a rejected record
		t.Fatal(err)
	}
	read("rejected", []RefusedRow{{Source: "nvd", Container: "", Vulnerable: true, Criteria: "cpe:2.3:x:worse"}})
}

// CVERefused lists at most 20 names, by source and order, and counts them all.
func TestCVERefusedListsTwenty(t *testing.T) {
	st := catalogue(t)
	const id = "CVE-2026-0402"
	var refused []security.RefusedName
	for i := range 25 {
		refused = append(refused, refusedName("nvd", i, "", fmt.Sprintf("bad-%02d", i), true))
	}
	if _, err := st.WriteNVD(t.Context(), []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h", Refused: refused}}); err != nil {
		t.Fatal(err)
	}
	rows, total, err := st.CVERefused(t.Context(), id)
	if err != nil || total != 25 || len(rows) != 20 {
		t.Fatalf("%d rows, total %d (%v)", len(rows), total, err)
	}
	for i, r := range rows {
		if r.Criteria != fmt.Sprintf("bad-%02d", i) {
			t.Errorf("row %d: %+v", i, r)
		}
	}
}

// The refused names are read in the page's view: a name committed after the view began is not
// in it.
func TestTheRefusedNamesAreReadInThePagesView(t *testing.T) {
	st := catalogue(t)
	ctx := t.Context()
	const id = "CVE-2026-0403"
	if err := st.WriteCVEs(ctx, []security.CVE{{ID: id, State: "published", Hash: "r"}}); err != nil {
		t.Fatal(err)
	}
	var total int64
	err := st.CVEPageView(ctx, func(v *Store) error {
		if _, err := v.CVE(ctx, id); err != nil {
			return err
		}
		if _, err := st.WriteNVD(ctx, []security.NVDItem{{ID: id, Status: "Analyzed", Hash: "h",
			Refused: []security.RefusedName{refusedName("nvd", 0, "", "cpe:2.3:x:bad", true)}}}); err != nil {
			return err
		}
		var err error
		_, total, err = v.CVERefused(ctx, id)
		return err
	})
	if err != nil || total != 0 {
		t.Errorf("in the view: total %d (%v), want 0", total, err)
	}
	if _, total, err = st.CVERefused(ctx, id); err != nil || total != 1 {
		t.Errorf("after: total %d (%v), want 1", total, err)
	}
}
