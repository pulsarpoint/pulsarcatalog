package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/cvelist"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/kev"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
)

// setAt is the clock of the set's fixtures.
var setAt = time.Date(2026, 12, 15, 9, 30, 0, 123_000_000, time.UTC)

// setKinds are the kinds of part in the order ReadSecuritySet hands them on.
var setKinds = []string{"cves", "matches", "configurations", "affected", "cve-names", "kev", "epss", "exploits",
	"exploit-levels", "names", "refused", "vendors", "eol-products", "eol-cpes", "eol-releases"}

// kindOf is the kind of a part's name ("matches-2099" → "matches").
func kindOf(name string) string {
	if i := strings.LastIndexByte(name, '-'); i > 0 {
		if _, ok := secset.YearOf("CVE-" + name[i+1:] + "-0000"); ok {
			return name[:i]
		}
	}
	return name
}

// cveOf is the CVE id a row names; ok is false for a row of names, vendors or end-of-life.
func cveOf(r secset.Row) (string, bool) {
	switch v := r.(type) {
	case secset.CVE:
		return v.ID, true
	case secset.Match:
		return v.CVEID, true
	case secset.Configuration:
		return v.CVEID, true
	case secset.Affected:
		return v.CVEID, true
	case secset.CVEName:
		return v.CVEID, true
	case secset.KEV:
		return v.CVEID, true
	case secset.EPSS:
		return v.CVEID, true
	case secset.Exploit:
		return v.CVEID, true
	case secset.ExploitLevel:
		return v.CVEID, true
	case secset.Refused:
		return v.CVEID, true
	}
	return "", false
}

// readSet reads the set and groups its rows by part. It checks how they came: the rows of one
// part together, the kinds in the order of setKinds, the parts of a yearly kind year by year.
func readSet(t *testing.T, st *Store) (SecSetInputs, map[string][]secset.Row) {
	t.Helper()
	parts := map[string][]secset.Row{}
	var seq []string
	in, err := st.ReadSecuritySet(t.Context(), namekey.Version, func(r secset.Row) error {
		name := r.PartName()
		if len(seq) == 0 || seq[len(seq)-1] != name {
			seq = append(seq, name)
		}
		parts[name] = append(parts[name], r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, name := range seq {
		if seen[name] {
			t.Errorf("the rows of %s did not come together: %v", name, seq)
		}
		seen[name] = true
		if i == 0 {
			continue
		}
		prev := seq[i-1]
		a, b := slices.Index(setKinds, kindOf(prev)), slices.Index(setKinds, kindOf(name))
		if a < 0 || b < 0 || a > b || a == b && prev > name {
			t.Errorf("%s came after %s: %v", name, prev, seq)
		}
	}
	return in, parts
}

// kevServer serves kev.json with its first entry moved to CVE-2099-1001, so it names a CVE of
// the set.
func kevServer(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../security/testdata/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte("CVE-2024-6387"), []byte("CVE-2099-1001"), 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

// importKEV imports kevServer's list through the reader.
func importKEV(t *testing.T, st *Store, extra ...security.KEVEntry) {
	t.Helper()
	version, entries, skipped, err := kev.Fetch(t.Context(), http.DefaultClient, kevServer(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKEV(t.Context(), version, append(entries, extra...), skipped, setAt); err != nil {
		t.Fatal(err)
	}
}

// fixtureCVE is a record of testdata/cve-conditions as the reader gives it, edit applied.
func fixtureCVE(t *testing.T, id string, edit func(c *security.CVE)) security.CVE {
	t.Helper()
	b, err := os.ReadFile("../security/testdata/cve-conditions/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cvelist.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&c)
	}
	return c
}

func writeCVEs(t *testing.T, st *Store, recs ...security.CVE) {
	t.Helper()
	if err := st.WriteCVEs(t.Context(), recs); err != nil {
		t.Fatal(err)
	}
}

func writeNVD(t *testing.T, st *Store, items ...security.NVDItem) {
	t.Helper()
	if _, err := st.WriteNVD(t.Context(), items); err != nil {
		t.Fatal(err)
	}
}

func intp(n int) *int { return &n }

// nvdItem is an NVD item of id with one match (acme:<product> up to 2.0) that belongs to a
// stored configuration (an AND with a platform), and one refused name.
func nvdItem(id, product string) security.NVDItem {
	expr := security.ConfigExpr{Operator: "AND", Nodes: []security.ConfigNode{
		{Operator: "OR", Matches: []security.ConfigMatch{{Vulnerable: true, Part: "a", Vendor: "acme", Product: product, EndExcluding: "2.0"}}},
		{Operator: "OR", Matches: []security.ConfigMatch{{Part: "o", Vendor: "microsoft", Product: "windows"}}}}}
	return security.NVDItem{ID: id, Status: "Analyzed", Modified: time.Date(2026, 1, 2, 3, 4, 5, 678_000_000, time.UTC),
		CVSS: security.CVSS{Version: "3.1", Score: 7.5, Severity: "high", Vector: "CVSS:3.1/AV:N"}, Hash: "h-" + id,
		Matches:        []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "acme", Product: product, EndExcluding: "2.0", ConfigurationOrd: intp(0)}},
		Configurations: []security.Configuration{{Source: "nvd", Ord: 0, Expr: expr}},
		Refused:        []security.RefusedName{refusedName("nvd", 0, "", "cpe:2.3:a:*:broken:*", true)}}
}

// cve2098 is a record of another year, with every kind of row of its own.
func cve2098() security.CVE {
	return security.CVE{ID: "CVE-2098-0001", State: "published", Hash: "h-2098", Title: "Another year",
		Affected: []security.NameAffected{{Vendor: "Globex", Product: "Gizmo", Version: "1.0", LessThan: "1.4", Status: "affected", Source: "cna"}},
		CPEs:     []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "globex", Product: "gizmo", EndExcluding: "1.4", ConfigurationOrd: intp(0)}},
		Configurations: []security.Configuration{{Source: "cna", Ord: 0, Container: "Globex", Expr: security.ConfigExpr{Operator: "AND", Nodes: []security.ConfigNode{
			{Operator: "OR", Matches: []security.ConfigMatch{{Vulnerable: true, Part: "a", Vendor: "globex", Product: "gizmo", EndExcluding: "1.4"}}},
			{Operator: "OR", Matches: []security.ConfigMatch{{Part: "o", Vendor: "linux", Product: "linux_kernel"}}}}}}}}
}

// fillSet fills a database the way the imports do: the six records of cve-conditions and
// CVE-2098-0001, NVD items of two of them and those of nvd-conditions.json (CVEs the CVE list does
// not have), the CVE list's and NVD's versions (SaveSecFeed, which closes the two marks the
// migration opened), KEV from kev.json, EPSS, the three exploit lists and the names. skip leaves
// out "epss", "names" or "eol".
func fillSet(t *testing.T, st *Store, skip ...string) {
	t.Helper()
	ctx := t.Context()
	for _, id := range conditionsIDs {
		writeCVEFixture(t, st, id)
	}
	writeCVEs(t, st, cve2098())
	writeNVDFixture(t, st)
	writeNVD(t, st, nvdItem("CVE-2099-1004", "widget"), nvdItem("CVE-2099-1002", "widget"))
	for _, f := range []SecFeed{{Name: "cvelist", Version: "2026-12-15_all_CVEs_at_midnight.zip.zip", ImportedAt: setAt},
		{Name: "nvd", Version: "nvd-v1", ImportedAt: setAt.Add(time.Minute)}} {
		if err := st.SaveSecFeed(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	importKEV(t, st)
	if !slices.Contains(skip, "epss") {
		if err := st.ReplaceEPSS(ctx, "v2026.06.15", []security.EPSSScore{{CVE: "CVE-2099-1001", Score: "0.00043", Percentile: "0.12000"},
			{CVE: "CVE-2099-1002", Score: "0.97000", Percentile: "0.99990"}}, setAt); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []struct {
		feed security.Feed
		row  security.Exploit
	}{
		{security.ExploitDB, security.Exploit{CVE: "CVE-2099-1001", SourceID: "50000", Level: 2, Title: "Widget RCE", URL: "https://www.exploit-db.com/exploits/50000", Published: "2099-02-03"}},
		{security.Metasploit, security.Exploit{CVE: "CVE-2099-1002", SourceID: "exploit/widget", Level: 3, Title: "Widget module", URL: "https://example.org/m", Details: json.RawMessage(`{"rank": "excellent", "tag": "<a&b>"}`)}},
		{security.PoCGitHub, security.Exploit{CVE: "CVE-2099-1003", SourceID: "1", Level: 1, Title: "a/poc", URL: "https://github.com/a/poc"}},
	} {
		if err := st.ReplaceExploits(ctx, x.feed, "v-"+string(x.feed), []security.Exploit{x.row}, security.ExploitStats{Entries: 1}, setAt); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(skip, "eol") {
		if err := st.ReplaceEOL(ctx, strings.Repeat("0e0f", 16), []security.EOLProduct{{Name: "widget", Label: "Widget", Category: "app",
			Link: "https://endoflife.date/widget", CPEs: []security.EOLCPE{{Part: "a", Vendor: "acme", Product: "widget"}},
			Releases: []security.EOLRelease{{Cycle: "1", Label: "1", ReleaseDate: "2025-01-02", IsMaintained: true, Latest: "1.0"}}}},
			0, 0, setAt.Add(7*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(skip, "names") {
		if _, err := st.BuildSecNames(ctx, setAt.Add(2*time.Minute), nil); err != nil {
			t.Fatal(err)
		}
	}
}

// conditionsIDs are the records of testdata/cve-conditions.
var conditionsIDs = []string{"CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1003", "CVE-2099-1004", "CVE-2099-1005", "CVE-2099-1006"}

func (s *Store) execT(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestTheSetWaitsForEndOfLife(t *testing.T) {
	st := newStore(t)
	fillSet(t, st, "eol")
	in, err := st.SecuritySetInputs(t.Context(), namekey.Version)
	if err != nil {
		t.Fatal(err)
	}
	if want := "the list eol was never imported"; in.NotReady != want {
		t.Errorf("NotReady %q, want %q", in.NotReady, want)
	}
}

func TestNoSetWhileAListIsMissing(t *testing.T) {
	for _, c := range []struct {
		name    string
		prepare func(t *testing.T, st *Store)
		rule    int
		want    string
	}{
		{"nothing imported", func(t *testing.T, st *Store) {}, 0, "the list cvelist was never imported"},
		{"epss never imported", func(t *testing.T, st *Store) { fillSet(t, st, "epss") }, 0, "the list epss was never imported"},
		{"eol never imported", func(t *testing.T, st *Store) { fillSet(t, st, "eol") }, 0, "the list eol was never imported"},
		{"the CVE list's version cleared", func(t *testing.T, st *Store) {
			fillSet(t, st)
			st.execT(t, `UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
		}, 0, "the list cvelist has had no complete import since the last upgrade"},
		{"an NVD import open", func(t *testing.T, st *Store) {
			fillSet(t, st)
			if err := st.OpenSecImport(t.Context(), "nvd", setAt); err != nil {
				t.Fatal(err)
			}
		}, 0, "an import of the list nvd is running or did not finish"},
		{"both imports open", func(t *testing.T, st *Store) {
			fillSet(t, st)
			for _, f := range []string{"nvd", "cvelist"} {
				if err := st.OpenSecImport(t.Context(), f, setAt); err != nil {
					t.Fatal(err)
				}
			}
		}, 0, "an import of the list cvelist is running or did not finish"},
		{"no names build", func(t *testing.T, st *Store) { fillSet(t, st, "names") }, 0, "the names for search were never built"},
		{"the CVE list's version emptied while its import is open", func(t *testing.T, st *Store) {
			fillSet(t, st)
			st.execT(t, `UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
			if err := st.OpenSecImport(t.Context(), "cvelist", setAt); err != nil {
				t.Fatal(err)
			}
		}, 0, "the list cvelist has had no complete import since the last upgrade"},
		{"names older than the CVE list", func(t *testing.T, st *Store) {
			fillSet(t, st)
			st.execT(t, `UPDATE sec_feeds SET version = 'x' WHERE name = 'cvelist'`)
		}, 0, "the names for search are older than the lists"},
		{"names older than the NVD", func(t *testing.T, st *Store) {
			fillSet(t, st)
			st.execT(t, `UPDATE sec_feeds SET version = 'nvd-v2' WHERE name = 'nvd'`)
		}, 0, "the names for search are older than the lists"},
		{"names of another rule", func(t *testing.T, st *Store) { fillSet(t, st) }, namekey.Version + 1, "the names for search were built by an older rule"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := newStore(t)
			c.prepare(t, st)
			rule := c.rule
			if rule == 0 {
				rule = namekey.Version
			}
			in, err := st.SecuritySetInputs(t.Context(), rule)
			if err != nil {
				t.Fatal(err)
			}
			if in.NotReady != c.want {
				t.Errorf("SecuritySetInputs: NotReady %q, want %q", in.NotReady, c.want)
			}
			called := 0
			in, err = st.ReadSecuritySet(t.Context(), rule, func(secset.Row) error { called++; return nil })
			if err != nil {
				t.Fatal(err)
			}
			if in.NotReady != c.want || called != 0 {
				t.Errorf("ReadSecuritySet: NotReady %q, each called %d times; want %q and none", in.NotReady, called, c.want)
			}
		})
	}
	t.Run("everything in place", func(t *testing.T) {
		st := newStore(t)
		fillSet(t, st)
		in, err := st.SecuritySetInputs(t.Context(), namekey.Version)
		if err != nil {
			t.Fatal(err)
		}
		if in.NotReady != "" || len(in.Open) != 0 {
			t.Errorf("inputs %+v", in)
		}
	})
}

// openFeeds is the lists with a sec_imports_open row, in key order.
func openFeeds(t *testing.T, st *Store) []string {
	t.Helper()
	rows, err := st.db.QueryContext(t.Context(), `SELECT feed FROM sec_imports_open ORDER BY feed`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

func TestTheMarkOfAnImportIsKeptAndRemovedInOneStatement(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"cvelist", "nvd"}) {
		t.Fatalf("right after migrating: open %v, want both", got)
	}
	for _, f := range []string{"cvelist", "nvd"} {
		if open, err := st.SecImportOpen(ctx, f); err != nil || !open {
			t.Fatalf("SecImportOpen(%s) = %v (%v)", f, open, err)
		}
	}
	save := func(name string) {
		t.Helper()
		if err := st.SaveSecFeed(ctx, SecFeed{Name: name, Version: "v", ImportedAt: setAt}); err != nil {
			t.Fatal(err)
		}
	}
	save("nvd")
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"cvelist"}) {
		t.Errorf("after the NVD's version: open %v, want cvelist alone", got)
	}
	save("epss")
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"cvelist"}) {
		t.Errorf("after EPSS's version: open %v, want cvelist alone", got)
	}

	first := setAt.Add(time.Hour)
	if err := st.OpenSecImport(ctx, "nvd", first); err != nil {
		t.Fatal(err)
	}
	if err := st.OpenSecImport(ctx, "nvd", first.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var opened time.Time
	if err := st.db.QueryRowContext(ctx, `SELECT opened_at FROM sec_imports_open WHERE feed = 'nvd'`).Scan(&opened); err != nil {
		t.Fatal(err)
	}
	if !opened.Equal(first) {
		t.Errorf("opened twice: opened_at %v, want the first, %v", opened, first)
	}
	if open, err := st.SecImportOpen(ctx, "nvd"); err != nil || !open {
		t.Errorf("SecImportOpen(nvd) = %v (%v)", open, err)
	}
	if err := st.OpenSecImport(ctx, "kev", first); err == nil {
		t.Error("a mark of KEV was taken")
	}

	// a SaveSecFeed that does not commit leaves the mark
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.q.WithTx(tx).SaveSecFeed(ctx, dbq.SaveSecFeedParams{Name: "nvd", Version: "v2", ImportedAt: setAt, Counts: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"cvelist", "nvd"}) {
		t.Errorf("after a rolled back save: open %v", got)
	}
	// a SaveSecFeed that fails leaves the mark and the version
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "nvd", Version: "v3", ImportedAt: setAt, Counts: json.RawMessage(`{"bad"`)}); err == nil {
		t.Fatal("a save with counts that are not JSON did not fail")
	}
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"cvelist", "nvd"}) {
		t.Errorf("after a failed save: open %v", got)
	}
	if f, _, err := st.SecFeed(ctx, "nvd"); err != nil || f.Version != "v" {
		t.Errorf("after the failed saves the version is %q (%v), want v", f.Version, err)
	}
	save("nvd")
	save("cvelist")
	if got := openFeeds(t, st); len(got) != 0 {
		t.Errorf("after both versions: open %v", got)
	}
}

// A list's open mark holds the names back only when the list has rows (sec_cves for the CVE
// list, sec_nvd for the NVD); the lists come cvelist before nvd.
func TestTheMarksThatHoldTheNamesBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	holding := func(when string, want ...string) {
		t.Helper()
		got, err := st.SecImportsHoldingNames(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	exec := func(q string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	holding("both marks open, both tables empty")
	exec(`INSERT INTO sec_nvd (cve_id) VALUES ('CVE-2026-0001')`)
	holding("the NVD has a row", "nvd")
	exec(`INSERT INTO sec_cves (id, state) VALUES ('CVE-2026-0001', 'published')`)
	holding("both have rows", "cvelist", "nvd")
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "cvelist", Version: "v", ImportedAt: setAt}); err != nil {
		t.Fatal(err)
	}
	holding("the CVE list's mark closed", "nvd")
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "nvd", Version: "v", ImportedAt: setAt}); err != nil {
		t.Fatal(err)
	}
	holding("both marks closed")
}

// pauseBefore makes the next statement of the kind on table wait, inside its transaction, on a
// lock the test holds; resume lets it go on. The pause is taken once.
func pauseBefore(t *testing.T, st *Store, table, event string, key int64) (waiting func() bool, resume func()) {
	t.Helper()
	return pauseAt(t, st, "BEFORE", table, event, key)
}

// pauseAt is pauseBefore with the trigger's timing (BEFORE or AFTER the statement).
func pauseAt(t *testing.T, st *Store, when, table, event string, key int64) (waiting func() bool, resume func()) {
	t.Helper()
	ctx := t.Context()
	conn, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		t.Fatal(err)
	}
	name := "test_pause_" + strings.ReplaceAll(table, "_", "")
	st.execT(t, fmt.Sprintf(`CREATE OR REPLACE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_advisory_xact_lock(%[2]d); RETURN NULL; END $$;
		CREATE TRIGGER %[1]s %[5]s %[3]s ON %[4]s FOR EACH STATEMENT EXECUTE FUNCTION %[1]s()`, name, key, event, table, when))
	waiting = func() bool {
		var w bool
		if err := st.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND objid::bigint = $1)`, key).Scan(&w); err != nil {
			t.Fatal(err)
		}
		return w
	}
	resume = func() {
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		st.execT(t, fmt.Sprintf(`DROP TRIGGER %s ON %s`, name, table))
	}
	return waiting, resume
}

func TestTheSmallListsRecordTheirVersionWithTheirRows(t *testing.T) {
	type state struct {
		version string
		rows    string
	}
	exploit := func(feed security.Feed, n int) []security.Exploit {
		out := make([]security.Exploit, n)
		for i := range out {
			out[i] = security.Exploit{CVE: fmt.Sprintf("CVE-2099-%04d", 1000+i), SourceID: fmt.Sprint(i), Level: 1}
		}
		return out
	}
	kevRows := func(n int) []security.KEVEntry {
		out := make([]security.KEVEntry, n)
		for i := range out {
			out[i] = security.KEVEntry{CVE: fmt.Sprintf("CVE-2099-%04d", 1000+i), DateAdded: "2099-01-01"}
		}
		return out
	}
	epssRows := func(n int) []security.EPSSScore {
		out := make([]security.EPSSScore, n)
		for i := range out {
			out[i] = security.EPSSScore{CVE: fmt.Sprintf("CVE-2099-%04d", 1000+i), Score: "0.5", Percentile: "0.5"}
		}
		return out
	}
	eolRows := func(n int) []security.EOLProduct {
		out := make([]security.EOLProduct, n)
		for i := range out {
			out[i] = security.EOLProduct{Name: fmt.Sprintf("product-%d", i)}
		}
		return out
	}
	for _, c := range []struct {
		feed    string
		table   string
		rows    string // the list's rows, as one text
		replace func(st *Store, version string, n int) error
	}{
		{"kev", "sec_kev", `SELECT count(*)::text FROM sec_kev`, func(st *Store, v string, n int) error {
			return st.ReplaceKEV(context.Background(), v, kevRows(n), 0, setAt)
		}},
		{"epss", "sec_epss", `SELECT count(*)::text FROM sec_epss`, func(st *Store, v string, n int) error {
			return st.ReplaceEPSS(context.Background(), v, epssRows(n), setAt)
		}},
		{"exploitdb", "sec_exploits", `SELECT count(*)::text FROM sec_exploits WHERE source = 'exploitdb'`, func(st *Store, v string, n int) error {
			return st.ReplaceExploits(context.Background(), security.ExploitDB, v, exploit(security.ExploitDB, n), security.ExploitStats{}, setAt)
		}},
		{"metasploit", "sec_exploits", `SELECT count(*)::text FROM sec_exploits WHERE source = 'metasploit'`, func(st *Store, v string, n int) error {
			return st.ReplaceExploits(context.Background(), security.Metasploit, v, exploit(security.Metasploit, n), security.ExploitStats{}, setAt)
		}},
		{"pocgithub", "sec_exploits", `SELECT count(*)::text FROM sec_exploits WHERE source = 'pocgithub'`, func(st *Store, v string, n int) error {
			return st.ReplaceExploits(context.Background(), security.PoCGitHub, v, exploit(security.PoCGitHub, n), security.ExploitStats{}, setAt)
		}},
		{"eol", "sec_eol_products", `SELECT count(*)::text FROM sec_eol_products`, func(st *Store, v string, n int) error {
			return st.ReplaceEOL(context.Background(), v, eolRows(n), 0, 0, setAt)
		}},
	} {
		t.Run(c.feed, func(t *testing.T) {
			st := newStore(t)
			ctx := t.Context()
			// the view of a second connection: the version and the rows read together
			view := func() state {
				t.Helper()
				tx, err := st.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				var s state
				if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT version FROM sec_feeds WHERE name = $1), '')`, c.feed).Scan(&s.version); err != nil {
					t.Fatal(err)
				}
				if err := tx.QueryRowContext(ctx, c.rows).Scan(&s.rows); err != nil {
					t.Fatal(err)
				}
				return s
			}
			allowed := map[state]bool{{"", "0"}: true, {"v1", "2"}: true, {"v2", "3"}: true, {"v3", "4"}: true}
			check := func(when string) {
				t.Helper()
				if s := view(); !allowed[s] {
					t.Errorf("%s: the view holds version %q with %s rows", when, s.version, s.rows)
				}
			}
			check("before any import")
			if err := c.replace(st, "v1", 2); err != nil {
				t.Fatal(err)
			}
			check("after v1")
			// paused before the rows are written, then before the version is: a view at each
			// point holds the last whole import
			for i, pause := range []struct{ table, event string }{{c.table, "INSERT"}, {"sec_feeds", "INSERT"}} {
				version, n := fmt.Sprintf("v%d", i+2), i+3
				waiting, resume := pauseBefore(t, st, pause.table, pause.event, int64(7059910+i))
				done := make(chan error, 1)
				go func() { done <- c.replace(st, version, n) }()
				for !waiting() {
					select {
					case err := <-done:
						t.Fatalf("%s ended before its pause: %v", version, err)
					default:
					}
				}
				check(fmt.Sprintf("during %s, before %s on %s", version, pause.event, pause.table))
				resume()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				check("after " + version)
			}
			if s := view(); s != (state{"v3", "4"}) {
				t.Errorf("at the end: %+v", s)
			}
		})
	}
}

func TestTheSetHoldsEveryPart(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fillSet(t, st)
	// a refused name of the record itself (the fixtures' NVD items carry one each)
	writeCVEs(t, st, fixtureCVE(t, "CVE-2099-1005", func(c *security.CVE) {
		c.Refused = append(c.Refused, refusedName("cna", 0, "Acme", "cpe:2.3:a:acme", true))
	}))
	if _, err := st.BuildSecNames(ctx, setAt.Add(3*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	in, parts := readSet(t, st)
	if in.NotReady != "" {
		t.Fatalf("not ready: %s", in.NotReady)
	}
	kinds := map[string]bool{}
	for name := range parts {
		kinds[kindOf(name)] = true
	}
	for _, k := range setKinds {
		if !kinds[k] {
			t.Errorf("no part of kind %s (parts %v)", k, slices.Sorted(maps.Keys(parts)))
		}
	}
	for _, kind := range []string{"cves", "matches", "configurations", "affected", "cve-names"} {
		for _, year := range []string{"2098", "2099"} {
			if len(parts[kind+"-"+year]) == 0 {
				t.Errorf("no part %s-%s", kind, year)
			}
		}
	}

	// matches-2099 field by field against the admin's CVEMatches
	byCVE := map[string][]secset.Match{}
	for _, r := range parts["matches-2099"] {
		m := r.(secset.Match)
		byCVE[m.CVEID] = append(byCVE[m.CVEID], m)
	}
	if len(byCVE) == 0 {
		t.Fatal("no matches in 2099")
	}
	for id, got := range byCVE {
		want, _, _, err := st.CVEMatches(ctx, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d matches in the set, %d on the page", id, len(got), len(want))
			continue
		}
		for i, w := range want {
			g := got[i]
			form, version := secset.VersionForm(w.Version)
			if g.Source != w.Source || g.Ord != i-firstOrd(want, i) || g.Part != w.Part || g.Vendor != w.Vendor || g.Product != w.Product ||
				g.VersionForm != form || g.Version != version || g.Update != w.Update || g.StartIncluding != w.StartIncluding ||
				g.StartExcluding != w.StartExcluding || g.EndIncluding != w.EndIncluding || g.EndExcluding != w.EndExcluding ||
				g.Rest != w.Rest || !reflect.DeepEqual(g.AffectedEntry, w.AffectedEntry) {
				t.Errorf("%s row %d: set %+v, page %+v", id, i, g, w)
			}
		}
	}
	// configuration_ord (and affected_entry) as stored, NULL left out
	for _, r := range append(parts["matches-2099"], parts["matches-2098"]...) {
		m := r.(secset.Match)
		var cfg, entry sql.NullInt32
		if err := st.db.QueryRowContext(ctx, `SELECT configuration_ord, affected_entry FROM sec_cpe_matches WHERE cve_id = $1 AND source = $2 AND ord = $3`,
			m.CVEID, m.Source, m.Ord).Scan(&cfg, &entry); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(m.ConfigurationOrd, nullInt(cfg)) || !reflect.DeepEqual(m.AffectedEntry, nullInt(entry)) {
			t.Errorf("%s %s %d: configuration_ord %v, affected_entry %v; stored %v, %v", m.CVEID, m.Source, m.Ord,
				m.ConfigurationOrd, m.AffectedEntry, cfg, entry)
		}
	}
	// the NVD's match of CVE-2099-1004 stands in its kept configuration 0
	inKept := false
	for _, r := range parts["matches-2099"] {
		if m := r.(secset.Match); m.CVEID == "CVE-2099-1004" && m.Source == "nvd" {
			inKept = m.ConfigurationOrd != nil && *m.ConfigurationOrd == 0
		}
	}
	if !inKept {
		t.Error("the NVD's match of CVE-2099-1004 does not name its configuration 0")
	}
	for name, rows := range parts {
		for _, r := range rows {
			switch v := r.(type) {
			case secset.Match:
				if v.VersionForm == "" {
					t.Errorf("%s: a match with no version_form: %+v", name, v)
				}
			case secset.Exploit:
				if v.Details == nil {
					t.Errorf("%s: an exploit with nil details: %+v", name, v)
				}
			}
		}
	}

	// every configuration is the stored one, published
	for _, r := range append(parts["configurations-2099"], parts["configurations-2098"]...) {
		c := r.(secset.Configuration)
		var raw []byte
		if err := st.db.QueryRowContext(ctx, `SELECT configuration FROM sec_cpe_configurations WHERE cve_id = $1 AND source = $2 AND configuration_ord = $3`,
			c.CVEID, c.Source, c.ConfigurationOrd).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var e security.ConfigExpr
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c.Configuration, secset.PublishExpr(e)) {
			t.Errorf("%s %s %d: %+v, want %+v", c.CVEID, c.Source, c.ConfigurationOrd, c.Configuration, secset.PublishExpr(e))
		}
	}

	// the rows are the tables' values, in their published forms
	var cve secset.CVE
	for _, r := range parts["cves-2099"] {
		if c := r.(secset.CVE); c.ID == "CVE-2099-1004" {
			cve = c
		}
	}
	if cve.NVDStatus != "Analyzed" || cve.NVDModifiedAt != "2026-01-02T03:04:05.678Z" || cve.NVDCVSSScore != "7.5" ||
		cve.NVDCVSSVersion != "3.1" || cve.RecordPending || cve.NVDPending || cve.CWEs == nil {
		t.Errorf("CVE-2099-1004 %+v", cve)
	}
	if e := parts["epss"]; len(e) != 2 || e[0] != (secset.EPSS{CVEID: "CVE-2099-1001", Score: "0.00043", Percentile: "0.12000"}) {
		t.Errorf("epss %+v", e)
	}
	if k := parts["kev"]; len(k) != 1 || k[0].(secset.KEV).CVEID != "CVE-2099-1001" || k[0].(secset.KEV).DateAdded != "2024-07-02" ||
		k[0].(secset.KEV).DueDate != "2024-07-23" {
		t.Errorf("kev %+v", k)
	}
	for _, r := range parts["exploits"] {
		x := r.(secset.Exploit)
		if x.Source == "exploitdb" && x.Published != "2099-02-03" {
			t.Errorf("exploit %+v", x)
		}
		if x.Source == "metasploit" && (!json.Valid(x.Details) || !bytes.Contains(x.Details, []byte(`"<a&b>"`))) {
			t.Errorf("exploit details %s", x.Details)
		}
	}

	// the inputs are the tables'
	for _, f := range []struct {
		name string
		got  secset.Feed
	}{{"cvelist", in.Feeds.CVEList}, {"nvd", in.Feeds.NVD}, {"kev", in.Feeds.KEV}, {"epss", in.Feeds.EPSS},
		{"exploitdb", in.Feeds.ExploitDB}, {"metasploit", in.Feeds.Metasploit}, {"pocgithub", in.Feeds.PoCGitHub}, {"eol", in.Feeds.EOL}} {
		stored, ok, err := st.SecFeed(ctx, f.name)
		if err != nil || !ok {
			t.Fatal(f.name, err)
		}
		if want := (secset.Feed{Version: stored.Version, ImportedAt: stored.ImportedAt.UTC().Format(secset.TimeFormat)}); f.got != want {
			t.Errorf("%s: %+v, want %+v", f.name, f.got, want)
		}
	}
	if in.Feeds.NVD.ImportedAt != "2026-12-15T09:31:00.123Z" {
		t.Errorf("the NVD's imported_at %q", in.Feeds.NVD.ImportedAt)
	}
	built, _, err := st.SecNamesBuild(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := built.BuiltAt.UTC().Format(secset.TimeFormat); in.NamesBuiltAt != want {
		t.Errorf("names_built_at %q, want %q", in.NamesBuiltAt, want)
	}
	if in.LeftOutRecords != 0 || in.LeftOutNVD != 0 {
		t.Errorf("left out %d records, %d NVD items", in.LeftOutRecords, in.LeftOutNVD)
	}
}

// firstOrd is the index of the first row of want with the source of row i.
func firstOrd(want []CPEMatchRow, i int) int {
	j := i
	for j > 0 && want[j-1].Source == want[i].Source {
		j--
	}
	return j
}

func TestRowsAreInByteOrder(t *testing.T) {
	st := newStore(t)
	fillSet(t, st)
	var cpes []security.CPEMatch
	var refused []security.RefusedName
	for i := range 11 {
		cpes = append(cpes, security.CPEMatch{Source: "cna", Part: "a", Vendor: "acme", Product: fmt.Sprintf("p%d", i)})
		refused = append(refused, refusedName("cna", i, "Acme", fmt.Sprintf("bad-%d", i), true))
	}
	cpes = append(cpes, security.CPEMatch{Source: "adp", Part: "a", Vendor: "acme", Product: "adp"})
	writeCVEs(t, st,
		security.CVE{ID: "CVE-2099-9999", State: "published", Hash: "h9"},
		security.CVE{ID: "CVE-2099-10000", State: "published", Hash: "h10"},
		security.CVE{ID: "CVE-2099-3000", State: "published", Hash: "h3", CPEs: cpes, Refused: refused})
	writeNVD(t, st, security.NVDItem{ID: "CVE-2099-3000", Status: "Analyzed", Hash: "n3",
		Matches: []security.CPEMatch{{Source: "nvd", Part: "a", Vendor: "acme", Product: "nvd"}}})

	// Under a collation that is not byte order (ICU's, case first ignored) the keys of the names,
	// the vendors, the pairs and the exploits still come byte by byte: "Bx" before "ax".
	for _, col := range []string{"sec_names.vendor_key", "sec_vendors.vendor_key", "sec_cve_names.vendor_key", "sec_exploits.source_id"} {
		table, column, _ := strings.Cut(col, ".")
		st.execT(t, fmt.Sprintf(`ALTER TABLE %s ALTER COLUMN %s TYPE text COLLATE "en-x-icu"`, table, column))
	}
	st.execT(t, `INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher) VALUES
		('ax', 'p', 'ax', 'p', 'ax p', 1, true, false), ('Bx', 'p', 'Bx', 'p', 'bx p', 1, true, false)`)
	st.execT(t, `INSERT INTO sec_vendors (vendor_key, vendor, cves) VALUES ('ax', 'ax', 1), ('Bx', 'Bx', 1)`)
	st.execT(t, `INSERT INTO sec_cve_names (vendor_key, product_key, cve_id) VALUES ('ax', 'p', 'CVE-2099-3000'), ('Bx', 'p', 'CVE-2099-3000')`)
	st.execT(t, `INSERT INTO sec_exploits (cve_id, source, source_id, level) VALUES ('CVE-2099-3000', 'exploitdb', 'ax', 1), ('CVE-2099-3000', 'exploitdb', 'Bx', 1)`)

	_, parts := readSet(t, st)
	var ids []string
	for _, r := range parts["cves-2099"] {
		ids = append(ids, r.(secset.CVE).ID)
	}
	if i, j := slices.Index(ids, "CVE-2099-10000"), slices.Index(ids, "CVE-2099-9999"); i < 0 || j < 0 || i > j {
		t.Errorf("cves-2099: %v", ids)
	}
	if !slices.IsSorted(ids) {
		t.Errorf("cves-2099 not in byte order: %v", ids)
	}
	var got []string
	for _, r := range parts["matches-2099"] {
		if m := r.(secset.Match); m.CVEID == "CVE-2099-3000" {
			got = append(got, fmt.Sprintf("%s%d", m.Source, m.Ord))
		}
	}
	want := []string{"adp0"}
	for i := range 11 {
		want = append(want, fmt.Sprintf("cna%d", i))
	}
	want = append(want, "nvd0")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("matches of CVE-2099-3000: %v, want %v", got, want)
	}
	got = nil
	for _, r := range parts["refused"] {
		if x := r.(secset.Refused); x.CVEID == "CVE-2099-3000" {
			got = append(got, fmt.Sprintf("%s%d", x.Source, x.Ord))
		}
	}
	if want := want[1:12]; !reflect.DeepEqual(got, want) {
		t.Errorf("refused of CVE-2099-3000: %v, want %v", got, want)
	}

	keys := func(part string, key func(secset.Row) string) []string {
		var out []string
		for _, r := range parts[part] {
			if k := key(r); k == "ax" || k == "Bx" {
				out = append(out, k)
			}
		}
		return out
	}
	bytesFirst := []string{"Bx", "ax"}
	for part, key := range map[string]func(secset.Row) string{
		"names":          func(r secset.Row) string { return r.(secset.Name).VendorKey },
		"vendors":        func(r secset.Row) string { return r.(secset.Vendor).VendorKey },
		"cve-names-2099": func(r secset.Row) string { return r.(secset.CVEName).VendorKey },
		"exploits":       func(r secset.Row) string { return r.(secset.Exploit).SourceID },
	} {
		if got := keys(part, key); !reflect.DeepEqual(got, bytesFirst) {
			t.Errorf("%s: %v, want %v (byte order)", part, got, bytesFirst)
		}
	}
}

func TestRowsNotReadSinceTheUpgradeAreLeftOut(t *testing.T) {
	st := newStore(t)
	fillSet(t, st)
	// a refused name of each: the record's (cna) for the first, the NVD's for the second (the
	// item already has one), and one of a third CVE
	writeCVEs(t, st,
		fixtureCVE(t, "CVE-2099-1004", func(c *security.CVE) {
			c.Refused = append(c.Refused, refusedName("cna", len(c.Refused), "Acme", "first", true))
		}),
		fixtureCVE(t, "CVE-2099-1001", func(c *security.CVE) {
			c.Refused = append(c.Refused, refusedName("cna", len(c.Refused), "Acme", "third", true))
		}))
	if _, err := st.BuildSecNames(t.Context(), setAt.Add(3*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	st.execT(t, `UPDATE sec_cves SET record_hash = '' WHERE id = 'CVE-2099-1004'`)
	st.execT(t, `UPDATE sec_nvd SET item_hash = '' WHERE cve_id = 'CVE-2099-1002'`)

	in, parts := readSet(t, st)
	if in.NotReady != "" {
		t.Fatal(in.NotReady)
	}
	rowsOf := func(id string) map[string]int {
		out := map[string]int{}
		for name, rows := range parts {
			for _, r := range rows {
				var source string
				switch v := r.(type) {
				case secset.Match:
					source = v.Source
				case secset.Configuration:
					source = v.Source
				case secset.Affected:
					source = v.Source
				case secset.Refused:
					source = v.Source
				default:
					continue
				}
				if c, _ := cveOf(r); c == id {
					out[kindOf(name)+" "+source]++
				}
			}
		}
		return out
	}
	first := rowsOf("CVE-2099-1004")
	for _, k := range []string{"matches cna", "configurations cna", "affected cna", "refused cna", "matches adp", "affected adp"} {
		if first[k] != 0 {
			t.Errorf("CVE-2099-1004 (record pending) has %d rows %s", first[k], k)
		}
	}
	for _, k := range []string{"matches nvd", "configurations nvd", "refused nvd"} {
		if first[k] != 1 {
			t.Errorf("CVE-2099-1004 has %d rows %s, want its NVD item's 1 (%v)", first[k], k, first)
		}
	}
	second := rowsOf("CVE-2099-1002")
	for _, k := range []string{"matches nvd", "configurations nvd", "refused nvd"} {
		if second[k] != 0 {
			t.Errorf("CVE-2099-1002 (NVD item pending) has %d rows %s", second[k], k)
		}
	}
	if second["matches cna"] == 0 || second["affected cna"] == 0 {
		t.Errorf("CVE-2099-1002 lost its record's rows: %v", second)
	}
	if third := rowsOf("CVE-2099-1001"); third["refused cna"] != 1 {
		t.Errorf("CVE-2099-1001's refused name: %v", third)
	}
	for _, r := range parts["cves-2099"] {
		c := r.(secset.CVE)
		wantRecord, wantNVD := c.ID == "CVE-2099-1004", c.ID == "CVE-2099-1002"
		if c.RecordPending != wantRecord || c.NVDPending != wantNVD {
			t.Errorf("%s: record_pending %v, nvd_pending %v", c.ID, c.RecordPending, c.NVDPending)
		}
	}
	found := 0
	for _, r := range parts["cves-2099"] {
		if id := r.(secset.CVE).ID; id == "CVE-2099-1004" || id == "CVE-2099-1002" || id == "CVE-2099-1005" {
			found++ // CVE-2099-1005 has no NVD item: both marks false
		}
	}
	if found != 3 {
		t.Errorf("%d of the three CVEs are in cves-2099", found)
	}
	if in.LeftOutRecords != 1 || in.LeftOutNVD != 1 {
		t.Errorf("left out: %d records, %d NVD items; want 1 and 1", in.LeftOutRecords, in.LeftOutNVD)
	}
}

func TestEveryRowNamesACVEOfTheSet(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fillSet(t, st)
	const stray = "CVE-2097-0001"
	writeNVD(t, st, nvdItem(stray, "stray"))
	importKEV(t, st, security.KEVEntry{CVE: stray, DateAdded: "2097-01-01"})
	if err := st.ReplaceEPSS(ctx, "v2026.06.16", []security.EPSSScore{{CVE: "CVE-2099-1001", Score: "0.00043", Percentile: "0.12000"},
		{CVE: stray, Score: "0.5", Percentile: "0.5"}}, setAt); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceExploits(ctx, security.PoCGitHub, "v2", []security.Exploit{{CVE: "CVE-2099-1003", SourceID: "1", Level: 1},
		{CVE: stray, SourceID: "2", Level: 2}}, security.ExploitStats{}, setAt); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuildSecNames(ctx, setAt.Add(3*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	// the stray CVE is in each table the set is made from
	for _, q := range []string{`sec_cpe_matches`, `sec_cpe_configurations`, `sec_cpe_refused`, `sec_kev`, `sec_epss`, `sec_exploits`, `sec_exploit_levels`} {
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM `+q+` WHERE cve_id = $1`, stray).Scan(&n); err != nil || n == 0 {
			t.Fatalf("%s holds %d rows of %s (%v)", q, n, stray, err)
		}
	}
	in, parts := readSet(t, st)
	if in.NotReady != "" {
		t.Fatal(in.NotReady)
	}
	ids := map[string]bool{}
	for name, rows := range parts {
		if kindOf(name) == "cves" {
			for _, r := range rows {
				ids[r.(secset.CVE).ID] = true
			}
		}
	}
	for name, rows := range parts {
		if strings.HasSuffix(name, "-2097") {
			t.Errorf("a part %s", name)
		}
		for _, r := range rows {
			id, ok := cveOf(r)
			if !ok {
				continue
			}
			if !ids[id] {
				t.Errorf("%s: a row of %s, which no cves part holds: %+v", name, id, r)
			}
		}
	}
}

func TestARowKeptOnlyForMatchingSaysSo(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fillSet(t, st)
	_, parts := readSet(t, st)
	type stored struct {
		entryOrd  int
		container string
		platforms string
		changes   string
	}
	rows, err := st.db.QueryContext(ctx, `SELECT entry_ord, container, platforms::text, changes::text FROM sec_cna_affected
		WHERE cve_id = 'CVE-2099-1003' AND source = 'adp' ORDER BY ord`)
	if err != nil {
		t.Fatal(err)
	}
	var want []stored
	for rows.Next() {
		var s stored
		if err := rows.Scan(&s.entryOrd, &s.container, &s.platforms, &s.changes); err != nil {
			t.Fatal(err)
		}
		want = append(want, s)
	}
	rows.Close()
	if len(want) == 0 {
		t.Fatal("the fixture has no ADP entry")
	}
	var adp []secset.Affected
	publisher := 0
	for _, r := range parts["affected-2099"] {
		a := r.(secset.Affected)
		if a.CVEID != "CVE-2099-1003" {
			continue
		}
		if a.Source == "adp" {
			adp = append(adp, a)
		} else if !a.Named {
			t.Errorf("a publisher's row of CVE-2099-1003 is not named: %+v", a)
		} else {
			publisher++
		}
	}
	if publisher == 0 {
		t.Error("no publisher's row of CVE-2099-1003")
	}
	if len(adp) != len(want) {
		t.Fatalf("%d ADP rows in the set, %d stored", len(adp), len(want))
	}
	for i, a := range adp {
		platforms, _ := json.Marshal(a.Platforms)
		changes, _ := json.Marshal(a.Changes)
		var wp, wc any
		var gp, gc any
		_ = json.Unmarshal([]byte(want[i].platforms), &wp)
		_ = json.Unmarshal([]byte(want[i].changes), &wc)
		_ = json.Unmarshal(platforms, &gp)
		_ = json.Unmarshal(changes, &gc)
		if a.Named || a.EntryOrd != want[i].entryOrd || a.Container != want[i].container || !reflect.DeepEqual(gp, wp) || !reflect.DeepEqual(gc, wc) {
			t.Errorf("ADP row %d: %+v, stored %+v", i, a, want[i])
		}
	}
}

func TestTheSetIsOneView(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	fillSet(t, st)
	const late = "CVE-2099-7777"
	written := false
	has := func(parts map[string][]secset.Row) bool {
		for _, rows := range parts {
			for _, r := range rows {
				if id, _ := cveOf(r); id == late {
					return true
				}
			}
		}
		return false
	}
	parts := map[string][]secset.Row{}
	if _, err := st.ReadSecuritySet(ctx, namekey.Version, func(r secset.Row) error {
		if !written && kindOf(r.PartName()) == "cves" {
			written = true
			if err := st.WriteCVEs(ctx, []security.CVE{{ID: late, State: "published", Hash: "late",
				CPEs: []security.CPEMatch{{Source: "cna", Part: "a", Vendor: "acme", Product: "late"}}}}); err != nil {
				return err
			}
		}
		parts[r.PartName()] = append(parts[r.PartName()], r)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !written {
		t.Fatal("the write never ran")
	}
	if has(parts) {
		t.Error("a CVE written during the read is in it")
	}
	if _, again := readSet(t, st); !has(again) {
		t.Error("the CVE is not in the next read")
	}
}

// testPart is a part of name made of rows.
func testPart(t *testing.T, name string, rows ...secset.Row) (secset.PartRef, []byte) {
	t.Helper()
	w := secset.NewPartWriter(name)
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

// testPointer is a whole pointer naming parts.
func testPointer(parts ...secset.PartRef) secset.Pointer {
	f := secset.Feed{Version: "v", ImportedAt: "2026-12-15T09:30:00.000Z"}
	return secset.Pointer{Format: secset.Format, MadeAt: "2026-12-15T10:00:00.000Z", NamesBuiltAt: "2026-12-15T09:45:00.000Z",
		Feeds: secset.Feeds{CVEList: f, NVD: f, KEV: f, EPSS: f, ExploitDB: f, Metasploit: f, PoCGitHub: f, EOL: f}, Parts: parts}
}

func TestKeepingAndSavingTheSet(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a1, a1Data := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0001", State: "published"})
	b1, b1Data := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0002", State: "published"})
	shared, sharedData := testPart(t, "kev", secset.KEV{CVEID: "CVE-2099-0001"})
	lost, _ := testPart(t, "cves-2098", secset.CVE{ID: "CVE-2098-0001", State: "published"})
	count := func() int {
		t.Helper()
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM sec_set_parts`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	keep := func(ref secset.PartRef, data []byte) {
		t.Helper()
		if err := st.KeepSecurityPart(ctx, ref, data, setAt); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := st.SecuritySet(ctx); err != nil || ok {
		t.Fatalf("a set before any save: %v (%v)", ok, err)
	}
	keep(a1, a1Data)
	keep(a1, a1Data)
	if n := count(); n != 1 {
		t.Errorf("a part kept twice is %d rows", n)
	}
	keep(shared, sharedData)
	save := func(p secset.Pointer) (string, error) {
		t.Helper()
		raw, err := p.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw), st.SaveSecuritySet(ctx, string(raw), p, SecSetInputs{LeftOutRecords: 3, LeftOutNVD: 4}, setAt)
	}
	rawA, err := save(testPointer(a1, shared))
	if err != nil {
		t.Fatal(err)
	}
	set, ok, err := st.SecuritySet(ctx)
	if err != nil || !ok || set.Raw != rawA || !set.MadeAt.Equal(setAt.Truncate(time.Millisecond)) || set.Maker != secset.Maker ||
		set.LeftOutRecords != 3 || set.LeftOutNVD != 4 || len(set.Pointer.Parts) != 2 {
		t.Fatalf("the stored set %+v, %v (%v)", set, ok, err)
	}

	// a pointer naming a part that was not kept is refused, and nothing changes
	if _, err := save(testPointer(a1, shared, lost)); err == nil {
		t.Fatal("a pointer naming a part not kept was saved")
	}
	if set, _, _ := st.SecuritySet(ctx); set.Raw != rawA {
		t.Errorf("after the refused save the set is %s", set.Raw)
	}
	if n := count(); n != 2 {
		t.Errorf("after the refused save %d parts are kept, want 2", n)
	}

	keep(b1, b1Data)
	rawB, err := save(testPointer(b1, shared))
	if err != nil {
		t.Fatal(err)
	}
	if set, _, _ := st.SecuritySet(ctx); set.Raw != rawB {
		t.Errorf("the set %s, want %s", set.Raw, rawB)
	}
	for _, c := range []struct {
		ref  secset.PartRef
		data []byte
		kept bool
	}{{a1, nil, false}, {b1, b1Data, true}, {shared, sharedData, true}} {
		data, ok, err := st.SecurityPartData(ctx, c.ref.SHA256)
		if err != nil || ok != c.kept || (c.kept && !bytes.Equal(data, c.data)) {
			t.Errorf("part %s: kept %v (%v), want %v", c.ref.Name, ok, err, c.kept)
		}
	}
}

// errStop ends a read from its callback.
var errStop = errors.New("stop")

// A callback's error ends the read and is returned as it is.
func TestACallbacksErrorEndsTheRead(t *testing.T) {
	st := newStore(t)
	fillSet(t, st)
	n := 0
	_, err := st.ReadSecuritySet(t.Context(), namekey.Version, func(secset.Row) error { n++; return errStop })
	if !errors.Is(err, errStop) || n != 1 {
		t.Errorf("err %v after %d rows", err, n)
	}
}

// A stored configuration that does not decode is published as unreadable, never an error of
// the set; every other row is as it was.
func TestAConfigurationThatDoesNotDecodeIsUnreadable(t *testing.T) {
	st := newStore(t)
	fillSet(t, st)
	_, before := readSet(t, st)
	st.execT(t, `UPDATE sec_cpe_configurations SET configuration = '[]' WHERE cve_id = 'CVE-2099-1004' AND source = 'nvd' AND configuration_ord = 0`)
	_, after := readSet(t, st)
	changed := 0
	for name, rows := range before {
		if len(after[name]) != len(rows) {
			t.Fatalf("%s: %d rows, %d before", name, len(after[name]), len(rows))
		}
		for i, r := range rows {
			if reflect.DeepEqual(r, after[name][i]) {
				continue
			}
			changed++
			c, ok := after[name][i].(secset.Configuration)
			if !ok || c.CVEID != "CVE-2099-1004" || c.Source != "nvd" || c.ConfigurationOrd != 0 {
				t.Errorf("%s row %d changed: %+v", name, i, after[name][i])
				continue
			}
			line, err := json.Marshal(c.Configuration)
			if err != nil || string(line) != `{"unreadable":"not readable as stored","negate":false}` {
				t.Errorf("the configuration is %s (%v)", line, err)
			}
		}
	}
	if changed != 1 || len(after) != len(before) {
		t.Errorf("%d rows changed, want 1; %d parts, %d before", changed, len(after), len(before))
	}
}

// The set is read in a REPEATABLE READ, READ ONLY transaction.
func TestTheSetIsReadReadOnly(t *testing.T) {
	st := newStore(t)
	fillSet(t, st)
	var readOnly, isolation string
	readSetBegun = func(tx *sql.Tx) {
		_ = tx.QueryRowContext(t.Context(), `SELECT current_setting('transaction_read_only'), current_setting('transaction_isolation')`).Scan(&readOnly, &isolation)
	}
	t.Cleanup(func() { readSetBegun = nil })
	readSet(t, st)
	if readOnly != "on" || isolation != "repeatable read" {
		t.Errorf("read only %q, isolation %q", readOnly, isolation)
	}
}

func TestABatchOfAnImportIsWrittenOnlyWhileItsMarkIsThere(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "nvd", Version: "v", ImportedAt: setAt}); err != nil {
		t.Fatal(err)
	}
	item := nvdItem("CVE-2099-1004", "widget")
	if n, err := st.WriteNVDOfImport(ctx, []security.NVDItem{item}); !errors.Is(err, ErrImportNotOpen) || n != 0 {
		t.Fatalf("with no mark: %d written, %v", n, err)
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, table := range []string{"sec_nvd", "sec_cpe_matches", "sec_cpe_configurations", "sec_cpe_refused"} {
		if n := count(table); n != 0 {
			t.Errorf("with no mark %s has %d rows", table, n)
		}
	}
	if ErrImportNotOpen.Error() != "the import of the list is not open: another run ended it" {
		t.Errorf("the error says %q", ErrImportNotOpen)
	}
	if err := st.OpenSecImport(ctx, "nvd", setAt); err != nil {
		t.Fatal(err)
	}
	if n, err := st.WriteNVDOfImport(ctx, []security.NVDItem{item}); err != nil || n != 1 {
		t.Fatalf("with the mark: %d written, %v", n, err)
	}
	for _, table := range []string{"sec_nvd", "sec_cpe_matches", "sec_cpe_configurations", "sec_cpe_refused"} {
		if n := count(table); n != 1 {
			t.Errorf("with the mark %s has %d rows, want 1", table, n)
		}
	}
	// the same as WriteNVD: an unchanged item is not written again
	if n, err := st.WriteNVDOfImport(ctx, []security.NVDItem{item}); err != nil || n != 0 {
		t.Errorf("the item again: %d written, %v", n, err)
	}
}

func TestTheCVEListsMarkWithNoRowRefusesTheBatch(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.SaveSecFeed(ctx, SecFeed{Name: "cvelist", Version: "v", ImportedAt: setAt}); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteCVEsOfImport(ctx, []security.CVE{cve2098()}); !errors.Is(err, ErrImportNotOpen) {
		t.Fatalf("with no mark: %v", err)
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT count(*) FROM sec_cves`).Scan(&n); err != nil || n != 0 {
		t.Errorf("with no mark sec_cves has %d rows (%v)", n, err)
	}
}

// A SaveSecFeed of the list waits for a batch being written under its mark, and removes the mark
// after it: the batch is never committed without it.
func TestARecordedVersionWaitsForTheBatchUnderItsMark(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	rec := cve2098()
	rec.Refused = []security.RefusedName{refusedName("cna", 0, "Globex", "bad", true)}
	// the batch's last statement is the insert of its refused names
	waiting, resume := pauseBefore(t, st, "sec_cpe_refused", "INSERT", 7059920)
	wrote := make(chan error, 1)
	go func() { wrote <- st.WriteCVEsOfImport(ctx, []security.CVE{rec}) }()
	for !waiting() {
		select {
		case err := <-wrote:
			t.Fatalf("the batch ended before its pause: %v", err)
		default:
		}
	}
	saved := make(chan error, 1)
	go func() {
		saved <- st.SaveSecFeed(ctx, SecFeed{Name: "cvelist", Version: "v", ImportedAt: setAt})
	}()
	for blocked := false; !blocked; {
		select {
		case err := <-saved:
			t.Fatalf("SaveSecFeed returned while the batch was open: %v", err)
		default:
		}
		if err := st.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple') AND query LIKE '%DELETE FROM sec_imports_open%')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
	}
	resume()
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if got := openFeeds(t, st); !reflect.DeepEqual(got, []string{"nvd"}) {
		t.Errorf("open %v, want nvd alone", got)
	}
	var n int
	if err := st.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sec_cves WHERE id = 'CVE-2098-0001') + (SELECT count(*) FROM sec_cpe_refused)`).Scan(&n); err != nil || n != 2 {
		t.Errorf("the batch's rows: %d (%v), want 2", n, err)
	}
}

// Two saves of the set at once never leave a stored pointer naming a part that is gone.
func TestTwoSavesOfTheSetLeaveNoPartMissing(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a, aData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0001", State: "published"})
	b, bData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0002", State: "published"})
	shared, sharedData := testPart(t, "kev", secset.KEV{CVEID: "CVE-2099-0001"})
	for _, p := range []struct {
		ref  secset.PartRef
		data []byte
	}{{a, aData}, {b, bData}, {shared, sharedData}} {
		if err := st.KeepSecurityPart(ctx, p.ref, p.data, setAt); err != nil {
			t.Fatal(err)
		}
	}
	save := func(p secset.Pointer) error {
		raw, err := p.Marshal()
		if err != nil {
			return err
		}
		return st.SaveSecuritySet(ctx, string(raw), p, SecSetInputs{}, setAt)
	}
	// the first save is held right after it wrote sec_set
	waiting, resume := pauseAt(t, st, "AFTER", "sec_set", "INSERT", 7059921)
	first := make(chan error, 1)
	go func() { first <- save(testPointer(a, shared)) }()
	for !waiting() {
		select {
		case err := <-first:
			t.Fatalf("the first save ended before its pause: %v", err)
		default:
		}
	}
	second := make(chan error, 1)
	go func() { second <- save(testPointer(b, shared)) }()
	for blocked := false; !blocked; {
		select {
		case err := <-second:
			blocked = true
			second <- err
		default:
		}
		if !blocked {
			if err := st.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
				AND wait_event_type = 'Lock' AND wait_event IN ('transactionid', 'tuple') AND query LIKE '%INSERT INTO sec_set %')`).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
		}
	}
	resume()
	e1, e2 := <-first, <-second
	if e1 != nil {
		t.Errorf("the first save: %v", e1)
	}
	set, ok, err := st.SecuritySet(ctx)
	if err != nil || !ok {
		t.Fatalf("no set (%v)", err)
	}
	for _, p := range set.Pointer.Parts {
		if _, kept, err := st.SecurityPartData(ctx, p.SHA256); err != nil || !kept {
			t.Errorf("the stored pointer names %s, which is not kept (%v); second save: %v", p.Name, err, e2)
		}
	}
}

// The parts go that neither the stored pointer nor keep names; a stored pointer that is not JSON
// or has no parts names nothing, and so does no stored set.
func TestDroppingSecurityPartsKeepsTheNamedAndTheKept(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	named, namedData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0001", State: "published"})
	mine, mineData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0002", State: "published"})
	other, otherData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0003", State: "published"})
	keepAll := func() {
		t.Helper()
		for _, p := range []struct {
			ref  secset.PartRef
			data []byte
		}{{named, namedData}, {mine, mineData}, {other, otherData}} {
			if err := st.KeepSecurityPart(ctx, p.ref, p.data, setAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	stored := func() []string {
		t.Helper()
		var got []string
		rows, err := st.db.QueryContext(ctx, `SELECT sha256 FROM sec_set_parts ORDER BY sha256`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			got = append(got, s)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	drop := func(what string, keep []string, want ...secset.PartRef) {
		t.Helper()
		before := len(stored())
		n, err := st.DropSecurityPartsExcept(ctx, keep)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var shas []string
		for _, p := range want {
			shas = append(shas, p.SHA256)
		}
		slices.Sort(shas)
		if got := stored(); !slices.Equal(got, shas) || n != int64(before-len(shas)) {
			t.Errorf("%s: kept %v, dropped %d, want %v", what, got, n, shas)
		}
	}
	keepAll()
	drop("no set, nothing kept", nil)
	keepAll()
	drop("no set, one kept", []string{mine.SHA256}, mine)
	keepAll()
	p := testPointer(named)
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSecuritySet(ctx, string(raw), p, SecSetInputs{}, setAt); err != nil {
		t.Fatal(err)
	}
	keepAll()
	drop("a set, one kept", []string{mine.SHA256}, named, mine)
	keepAll()
	drop("a set, nothing kept", []string{}, named)
	keepAll()
	drop("a set, its own part kept", []string{named.SHA256}, named)
	keepAll()
	st.execT(t, `UPDATE sec_set SET pointer = 'not json'`)
	drop("a pointer that is not JSON", []string{mine.SHA256}, mine)
	keepAll()
	st.execT(t, `UPDATE sec_set SET pointer = '{"maker": 1}'`)
	drop("a pointer with no parts", nil)
}

// twoWaiting is whether two sessions of the test's database wait on a lock: the one held by its
// pause, and the one started beside it (which waits on the table lock, or on the pause when
// nothing makes it wait before).
func twoWaiting(t *testing.T, st *Store) bool {
	t.Helper()
	var n int
	if err := st.db.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
		AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n >= 2
}

// untilWaiting returns when waiting says so or done ends, whichever comes first; it fails the
// test after a while.
func untilWaiting(t *testing.T, waiting func() bool, done chan error) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); {
		select {
		case err := <-done:
			done <- err
			return
		default:
		}
		if waiting() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing waited and nothing ended")
}

// everyNamedPartIsKept fails the test when the stored pointer names a part that is not kept.
func everyNamedPartIsKept(t *testing.T, st *Store, what string) {
	t.Helper()
	set, ok, err := st.SecuritySet(t.Context())
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if !ok {
		return
	}
	for _, p := range set.Pointer.Parts {
		if _, kept, err := st.SecurityPartData(t.Context(), p.SHA256); err != nil || !kept {
			t.Errorf("%s: the stored pointer names %s, which is not kept (%v)", what, p.Name, err)
		}
	}
}

// A drop that starts while a save is open waits for it and keeps what the saved pointer names.
func TestADropBesideAnOpenSaveKeepsWhatItNames(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("a set before: %v", before), func(t *testing.T) {
			st := newStore(t)
			ctx := t.Context()
			old, oldData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0001", State: "published"})
			next, nextData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0002", State: "published"})
			save := func(p secset.Pointer) error {
				raw, err := p.Marshal()
				if err != nil {
					return err
				}
				return st.SaveSecuritySet(ctx, string(raw), p, SecSetInputs{}, setAt)
			}
			if before {
				if err := st.KeepSecurityPart(ctx, old, oldData, setAt); err != nil {
					t.Fatal(err)
				}
				if err := save(testPointer(old)); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.KeepSecurityPart(ctx, next, nextData, setAt); err != nil {
				t.Fatal(err)
			}
			// the save is held after it counted its parts, before it deletes and commits
			waiting, resume := pauseBefore(t, st, "sec_set_parts", "DELETE", 7059922)
			saved := make(chan error, 1)
			go func() { saved <- save(testPointer(next)) }()
			untilWaiting(t, waiting, saved)
			dropped := make(chan error, 1)
			go func() {
				_, err := st.DropSecurityPartsExcept(ctx, nil)
				dropped <- err
			}()
			untilWaiting(t, func() bool { return twoWaiting(t, st) }, dropped)
			resume()
			if err := <-saved; err != nil {
				t.Errorf("the save: %v", err)
			}
			if err := <-dropped; err != nil {
				t.Errorf("the drop: %v", err)
			}
			everyNamedPartIsKept(t, st, "after the save and the drop")
			if _, kept, err := st.SecurityPartData(ctx, next.SHA256); err != nil || !kept {
				t.Errorf("the saved part went (%v)", err)
			}
		})
	}
}

// A save that starts while a drop is open waits for it, then fails on its count or stores a
// pointer whose every part is kept.
func TestASaveBesideAnOpenDropNeverNamesAMissingPart(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	old, oldData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0001", State: "published"})
	next, nextData := testPart(t, "cves-2099", secset.CVE{ID: "CVE-2099-0002", State: "published"})
	save := func(p secset.Pointer) error {
		raw, err := p.Marshal()
		if err != nil {
			return err
		}
		return st.SaveSecuritySet(ctx, string(raw), p, SecSetInputs{}, setAt)
	}
	if err := st.KeepSecurityPart(ctx, old, oldData, setAt); err != nil {
		t.Fatal(err)
	}
	if err := save(testPointer(old)); err != nil {
		t.Fatal(err)
	}
	if err := st.KeepSecurityPart(ctx, next, nextData, setAt); err != nil {
		t.Fatal(err)
	}
	// the drop is held once its transaction is open, at its delete
	waiting, resume := pauseBefore(t, st, "sec_set_parts", "DELETE", 7059923)
	dropped := make(chan error, 1)
	go func() {
		_, err := st.DropSecurityPartsExcept(ctx, nil)
		dropped <- err
	}()
	untilWaiting(t, waiting, dropped)
	saved := make(chan error, 1)
	go func() { saved <- save(testPointer(next)) }()
	untilWaiting(t, func() bool { return twoWaiting(t, st) }, saved)
	resume()
	if err := <-dropped; err != nil {
		t.Errorf("the drop: %v", err)
	}
	err := <-saved
	everyNamedPartIsKept(t, st, fmt.Sprintf("after the drop and the save (%v)", err))
	set, ok, serr := st.SecuritySet(ctx)
	if serr != nil || !ok {
		t.Fatalf("no set (%v)", serr)
	}
	if err == nil && set.Pointer.Parts[0].SHA256 != next.SHA256 {
		t.Errorf("the save succeeded but the stored pointer names %s", set.Pointer.Parts[0].Name)
	}
}
