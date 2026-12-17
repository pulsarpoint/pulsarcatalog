package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// feedFixture writes the rows every list test reads, straight into the tables. Each list has a row
// that lacks the values the lists sort by (it must come last in either direction) and rows that tie.
//
//	sec_cves  CVE-2024-0001 published 2024-01-10, updated 2024-02-01, 5.0 medium
//	          CVE-2024-0010 published 2024-03-10, never updated, 9.8 critical
//	          CVE-2024-0009 published, no dates, no score
//	          CVE-2023-12345 published 2023-05-05, updated 2024-02-01, 5.0 medium
//	          CVE-2025-0002 rejected, published 2025-01-01, no score
//	sec_nvd   CVE-2024-0001 Analyzed 2024-06-01 3.1 9.0 critical; CVE-2024-0002 Awaiting Analysis, no date, no score;
//	          CVE-2023-0003 Analyzed 2024-07-01 3.0 5.0 medium; CVE-2024-0004 Rejected 2024-06-01 4.0 5.0 medium
//	sec_kev   CVE-2024-0001 Zed/alpha 2024-03-01 due 2024-03-22 ransomware; CVE-2023-0002 acme/Beta 2024-04-01 no due;
//	          CVE-2024-0003 no vendor/gamma 2024-04-01 due 2024-05-01
//	sec_epss  CVE-2024-0001 0.61234/0.98; CVE-2024-0002 0.001/0.21; CVE-2023-0003 0.12/0.80; CVE-2024-0004 0.001/0.21; CVE-2024-0006 0.05/0.5
//	sec_exploits exploitdb: CVE-2024-0001 EDB-1 (2, 2024-02-01) and EDB-2 (3, no date), CVE-2023-0002 EDB-3 (1, 2024-02-01),
//	          CVE-2024-0005 EDB-4 (2, 2023-01-01); metasploit: CVE-2024-0001 msf-1 (3)
func feedFixture(t *testing.T, st *Store) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO sec_cves (id, state, published_at, updated_at, assigner, title, cvss_score, cvss_severity) VALUES
			('CVE-2024-0001', 'published', '2024-01-10T00:00:00Z', '2024-02-01T00:00:00Z', 'redhat', 'Alpha', 5.0, 'medium'),
			('CVE-2024-0010', 'published', '2024-03-10T00:00:00Z', NULL, 'acme', 'Ten', 9.8, 'critical'),
			('CVE-2024-0009', 'published', NULL, NULL, '', 'Nine', NULL, ''),
			('CVE-2023-12345', 'published', '2023-05-05T00:00:00Z', '2024-02-01T00:00:00Z', 'acme', 'Long', 5.0, 'medium'),
			('CVE-2025-0002', 'rejected', '2025-01-01T00:00:00Z', NULL, '', '', NULL, '')`,
		`INSERT INTO sec_nvd (cve_id, status, modified_at, cvss_version, cvss_score, cvss_severity) VALUES
			('CVE-2024-0001', 'Analyzed', '2024-06-01T00:00:00Z', '3.1', 9.0, 'critical'),
			('CVE-2024-0002', 'Awaiting Analysis', NULL, '', NULL, ''),
			('CVE-2023-0003', 'Analyzed', '2024-07-01T00:00:00Z', '3.0', 5.0, 'medium'),
			('CVE-2024-0004', 'Rejected', '2024-06-01T00:00:00Z', '4.0', 5.0, 'medium')`,
		`INSERT INTO sec_kev (cve_id, vendor_project, product, name, date_added, due_date, ransomware) VALUES
			('CVE-2024-0001', 'Zed', 'alpha', 'N1 flaw', '2024-03-01', '2024-03-22', TRUE),
			('CVE-2023-0002', 'acme', 'Beta', 'Other', '2024-04-01', NULL, FALSE),
			('CVE-2024-0003', '', 'gamma', 'Third', '2024-04-01', '2024-05-01', FALSE)`,
		`INSERT INTO sec_epss (cve_id, score, percentile) VALUES ('CVE-2024-0001', 0.61234, 0.98), ('CVE-2024-0002', 0.001, 0.21),
			('CVE-2023-0003', 0.12, 0.80), ('CVE-2024-0004', 0.001, 0.21), ('CVE-2024-0006', 0.05, 0.5)`,
		`INSERT INTO sec_exploits (cve_id, source, source_id, level, title, url, published) VALUES
			('CVE-2024-0001', 'exploitdb', 'EDB-1', 2, 'Apache Struts RCE', 'https://www.exploit-db.com/exploits/1', '2024-02-01'),
			('CVE-2024-0001', 'exploitdb', 'EDB-2', 3, 'Struts second', '', NULL),
			('CVE-2023-0002', 'exploitdb', 'EDB-3', 1, 'Widget XSS', 'http://x', '2024-02-01'),
			('CVE-2024-0005', 'exploitdb', 'EDB-4', 2, 'Other', '', '2023-01-01'),
			('CVE-2024-0001', 'metasploit', 'msf-1', 3, 'Module', '', NULL)`,
	} {
		if _, err := st.db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
}

// feedKeys lists the rows of a page as "id" ("id/source_id" for an exploit row), in order.
func feedKeys(t *testing.T, p FeedListPage) []string {
	t.Helper()
	b, err := json.Marshal(p.Items)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, r := range rows {
		k := r["id"].(string)
		if s, ok := r["source_id"]; ok {
			k += "/" + s.(string)
		}
		out = append(out, k)
	}
	return out
}

// feedKeysOf is the first page of a list for a query, and checks that the total agrees with the rows.
func feedKeysOf(t *testing.T, st *Store, list string, q FeedListQuery) []string {
	t.Helper()
	p, err := st.FeedList(t.Context(), list, q, 1)
	if err != nil {
		t.Fatalf("%s %+v: %v", list, q, err)
	}
	keys := feedKeys(t, p)
	if p.Total != int64(len(keys)) || p.HasMore {
		t.Errorf("%s %+v: total %d, more %v for %d rows", list, q, p.Total, p.HasMore, len(keys))
	}
	return keys
}

type feedCase struct {
	name string
	q    FeedListQuery
	want []string
}

func runFeedCases(t *testing.T, st *Store, list string, cases []feedCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := feedKeysOf(t, st, list, c.q); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s %+v:\n got %v\nwant %v", list, c.q, got, c.want)
			}
		})
	}
}

func TestFeedListCVEList(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	f := func(name string, vals ...string) map[string][]string { return map[string][]string{name: vals} }
	runFeedCases(t, st, "cvelist", []feedCase{
		{"default is published_at desc, a row without it last", FeedListQuery{}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2024-0009"}},
		{"published_at asc", FeedListQuery{Sort: "published_at", Dir: "asc"}, []string{"CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0010", "CVE-2025-0002", "CVE-2024-0009"}},
		{"published_at desc (the walk)", FeedListQuery{Sort: "published_at", Dir: "desc"}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2024-0009"}},
		{"updated_at desc, ties by id, rows without it last", FeedListQuery{Sort: "updated_at"}, []string{"CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0009", "CVE-2024-0010", "CVE-2025-0002"}},
		{"updated_at asc", FeedListQuery{Sort: "updated_at", Dir: "asc"}, []string{"CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0009", "CVE-2024-0010", "CVE-2025-0002"}},
		{"score desc", FeedListQuery{Sort: "score", Dir: "desc"}, []string{"CVE-2024-0010", "CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0009", "CVE-2025-0002"}},
		{"score asc", FeedListQuery{Sort: "score", Dir: "asc"}, []string{"CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0010", "CVE-2024-0009", "CVE-2025-0002"}},
		{"id asc is by year then number", FeedListQuery{Sort: "id"}, []string{"CVE-2023-12345", "CVE-2024-0001", "CVE-2024-0009", "CVE-2024-0010", "CVE-2025-0002"}},
		{"id desc", FeedListQuery{Sort: "id", Dir: "desc"}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0009", "CVE-2024-0001", "CVE-2023-12345"}},
		{"two levels: score desc then published_at asc", FeedListQuery{Sort: "score", Then: "published_at", ThenDir: "asc"},
			[]string{"CVE-2024-0010", "CVE-2023-12345", "CVE-2024-0001", "CVE-2025-0002", "CVE-2024-0009"}},
		{"two levels: score desc then published_at desc", FeedListQuery{Sort: "score", Then: "published_at"},
			[]string{"CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2025-0002", "CVE-2024-0009"}},
		{"two levels from the default first level", FeedListQuery{Then: "score", ThenDir: "asc"}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2024-0009"}},
		{"facet state", FeedListQuery{Facets: f("state", "rejected")}, []string{"CVE-2025-0002"}},
		{"facet severity: several values are any of them", FeedListQuery{Facets: f("severity", "critical", "medium")}, []string{"CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345"}},
		{"facets together", FeedListQuery{Facets: map[string][]string{"state": {"published"}, "severity": {"medium"}}, Sort: "id"}, []string{"CVE-2023-12345", "CVE-2024-0001"}},
		{"facet that no row has", FeedListQuery{Facets: f("severity", "low")}, []string{}},
		{"a facet chosen with a sort", FeedListQuery{Facets: f("severity", "medium"), Sort: "published_at", Dir: "asc"}, []string{"CVE-2023-12345", "CVE-2024-0001"}},
		{"search: the id by prefix", FeedListQuery{Q: "CVE-2024-00"}, []string{"CVE-2024-0010", "CVE-2024-0001", "CVE-2024-0009"}},
		{"search: a year-number form gets CVE- put before it, trimmed, any case", FeedListQuery{Q: " 2023-1 "}, []string{"CVE-2023-12345"}},
		{"search: lower case", FeedListQuery{Q: "cve-2025"}, []string{"CVE-2025-0002"}},
		{"search with a sort and a facet", FeedListQuery{Q: "CVE-2024", Sort: "id", Dir: "desc", Facets: f("state", "published")}, []string{"CVE-2024-0010", "CVE-2024-0009", "CVE-2024-0001"}},
		{"search: every id starts with CVE-", FeedListQuery{Q: "CVE-"}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2024-0009"}},
		{"search: a C is no condition", FeedListQuery{Q: "C"}, []string{"CVE-2025-0002", "CVE-2024-0010", "CVE-2024-0001", "CVE-2023-12345", "CVE-2024-0009"}},
		{"search: a text that is no id matches nothing", FeedListQuery{Q: "alpha"}, []string{}},
		{"search: the title is not searched", FeedListQuery{Q: "Alpha"}, []string{}},
	})
	p, err := st.FeedList(t.Context(), "cvelist", FeedListQuery{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{
		"state":    {{"published", 4}, {"rejected", 1}},
		"severity": {{"critical", 1}, {"high", 0}, {"medium", 2}, {"low", 0}, {"none", 0}},
	}) {
		t.Errorf("facets: %+v", p.Facets)
	}
	// the facets count the whole list, not the filtered rows
	p, _ = st.FeedList(t.Context(), "cvelist", FeedListQuery{Facets: f("state", "rejected")}, 1)
	if p.Facets["state"][0].Count != 4 {
		t.Errorf("facets of a filtered list: %+v", p.Facets)
	}
	// the row as the contract has it
	p, _ = st.FeedList(t.Context(), "cvelist", FeedListQuery{Q: "CVE-2024-0001"}, 1)
	b, _ := json.Marshal(p.Items)
	if want := `[{"id":"CVE-2024-0001","state":"published","published_at":"2024-01-10T00:00:00Z","updated_at":"2024-02-01T00:00:00Z","assigner":"redhat","severity":"medium","score":5,"title":"Alpha"}]`; string(b) != want {
		t.Errorf("row %s, want %s", b, want)
	}
	p, _ = st.FeedList(t.Context(), "cvelist", FeedListQuery{Q: "CVE-2024-0009"}, 1)
	b, _ = json.Marshal(p.Items)
	if want := `[{"id":"CVE-2024-0009","state":"published","published_at":null,"updated_at":null,"assigner":"","severity":null,"score":null,"title":"Nine"}]`; string(b) != want {
		t.Errorf("row %s, want %s", b, want)
	}
}

func TestFeedListNVD(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	f := func(name string, vals ...string) map[string][]string { return map[string][]string{name: vals} }
	runFeedCases(t, st, "nvd", []feedCase{
		{"default is modified_at desc", FeedListQuery{}, []string{"CVE-2023-0003", "CVE-2024-0001", "CVE-2024-0004", "CVE-2024-0002"}},
		{"modified_at asc, a row without it last", FeedListQuery{Sort: "modified_at", Dir: "asc"}, []string{"CVE-2024-0001", "CVE-2024-0004", "CVE-2023-0003", "CVE-2024-0002"}},
		{"score desc", FeedListQuery{Sort: "score"}, []string{"CVE-2024-0001", "CVE-2023-0003", "CVE-2024-0004", "CVE-2024-0002"}},
		{"score asc", FeedListQuery{Sort: "score", Dir: "asc"}, []string{"CVE-2023-0003", "CVE-2024-0004", "CVE-2024-0001", "CVE-2024-0002"}},
		{"id asc", FeedListQuery{Sort: "id"}, []string{"CVE-2023-0003", "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004"}},
		{"id desc", FeedListQuery{Sort: "id", Dir: "desc"}, []string{"CVE-2024-0004", "CVE-2024-0002", "CVE-2024-0001", "CVE-2023-0003"}},
		{"two levels: score asc then modified_at desc", FeedListQuery{Sort: "score", Dir: "asc", Then: "modified_at"}, []string{"CVE-2023-0003", "CVE-2024-0004", "CVE-2024-0001", "CVE-2024-0002"}},
		{"two levels: modified_at asc then score desc", FeedListQuery{Sort: "modified_at", Dir: "asc", Then: "score", ThenDir: "desc"}, []string{"CVE-2024-0001", "CVE-2024-0004", "CVE-2023-0003", "CVE-2024-0002"}},
		{"facet status", FeedListQuery{Facets: f("status", "Analyzed")}, []string{"CVE-2023-0003", "CVE-2024-0001"}},
		{"facet status: several", FeedListQuery{Facets: f("status", "Rejected", "Awaiting Analysis")}, []string{"CVE-2024-0004", "CVE-2024-0002"}},
		{"facet severity", FeedListQuery{Facets: f("severity", "medium"), Sort: "id"}, []string{"CVE-2023-0003", "CVE-2024-0004"}},
		{"search the id by prefix", FeedListQuery{Q: "2024-000", Sort: "id", Dir: "desc"}, []string{"CVE-2024-0004", "CVE-2024-0002", "CVE-2024-0001"}},
		{"search with a facet", FeedListQuery{Q: "CVE-2024", Facets: f("status", "Analyzed")}, []string{"CVE-2024-0001"}},
		{"search: no id", FeedListQuery{Q: "analyzed"}, []string{}},
	})
	p, _ := st.FeedList(t.Context(), "nvd", FeedListQuery{}, 1)
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{
		"status":   {{"Analyzed", 2}, {"Awaiting Analysis", 1}, {"Rejected", 1}},
		"severity": {{"critical", 1}, {"high", 0}, {"medium", 2}, {"low", 0}, {"none", 0}},
	}) {
		t.Errorf("facets: %+v", p.Facets)
	}
	b, _ := json.Marshal(p.Items)
	if want := `{"id":"CVE-2024-0002","status":"Awaiting Analysis","modified_at":null,"severity":null,"score":null,"cvss_version":null}`; !strings.Contains(string(b), want) {
		t.Errorf("rows %s lack %s", b, want)
	}
	if want := `{"id":"CVE-2023-0003","status":"Analyzed","modified_at":"2024-07-01T00:00:00Z","severity":"medium","score":5,"cvss_version":"3.0"}`; !strings.Contains(string(b), want) {
		t.Errorf("rows %s lack %s", b, want)
	}
	// a status that is not present now is no error: no row, the facets as usual (an old link must not break the page)
	gone, err := st.FeedList(t.Context(), "nvd", FeedListQuery{Facets: f("status", "Deferred")}, 1)
	if err != nil || gone.Total != 0 || len(feedKeys(t, gone)) != 0 || !reflect.DeepEqual(gone.Facets, p.Facets) {
		t.Errorf("an absent status: %v %+v", err, gone)
	}
	if got := feedKeysOf(t, st, "nvd", FeedListQuery{Facets: f("status", "Deferred", "Rejected")}); !reflect.DeepEqual(got, []string{"CVE-2024-0004"}) {
		t.Errorf("an absent status with a present one: %v", got)
	}
}

func TestFeedListKEV(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	f := func(vals ...string) map[string][]string { return map[string][]string{"ransomware": vals} }
	runFeedCases(t, st, "kev", []feedCase{
		{"default is date_added desc, ties by id", FeedListQuery{}, []string{"CVE-2023-0002", "CVE-2024-0003", "CVE-2024-0001"}},
		{"date_added asc", FeedListQuery{Sort: "date_added", Dir: "asc"}, []string{"CVE-2024-0001", "CVE-2023-0002", "CVE-2024-0003"}},
		{"due_date desc, a row without it last", FeedListQuery{Sort: "due_date"}, []string{"CVE-2024-0003", "CVE-2024-0001", "CVE-2023-0002"}},
		{"due_date asc", FeedListQuery{Sort: "due_date", Dir: "asc"}, []string{"CVE-2024-0001", "CVE-2024-0003", "CVE-2023-0002"}},
		{"vendor asc, case-insensitive, a row without it last", FeedListQuery{Sort: "vendor"}, []string{"CVE-2023-0002", "CVE-2024-0001", "CVE-2024-0003"}},
		{"vendor desc, a row without it last", FeedListQuery{Sort: "vendor", Dir: "desc"}, []string{"CVE-2024-0001", "CVE-2023-0002", "CVE-2024-0003"}},
		{"product asc", FeedListQuery{Sort: "product"}, []string{"CVE-2024-0001", "CVE-2023-0002", "CVE-2024-0003"}},
		{"product desc", FeedListQuery{Sort: "product", Dir: "desc"}, []string{"CVE-2024-0003", "CVE-2023-0002", "CVE-2024-0001"}},
		{"id asc", FeedListQuery{Sort: "id"}, []string{"CVE-2023-0002", "CVE-2024-0001", "CVE-2024-0003"}},
		{"id desc", FeedListQuery{Sort: "id", Dir: "desc"}, []string{"CVE-2024-0003", "CVE-2024-0001", "CVE-2023-0002"}},
		{"two levels: date_added desc then product desc", FeedListQuery{Then: "product", ThenDir: "desc"}, []string{"CVE-2024-0003", "CVE-2023-0002", "CVE-2024-0001"}},
		{"two levels: date_added desc then vendor asc puts the empty vendor last", FeedListQuery{Then: "vendor", ThenDir: "asc"}, []string{"CVE-2023-0002", "CVE-2024-0003", "CVE-2024-0001"}},
		{"two levels: vendor then due_date", FeedListQuery{Sort: "date_added", Dir: "asc", Then: "due_date"}, []string{"CVE-2024-0001", "CVE-2024-0003", "CVE-2023-0002"}},
		{"facet ransomware known", FeedListQuery{Facets: f("known")}, []string{"CVE-2024-0001"}},
		{"facet ransomware unknown", FeedListQuery{Facets: f("unknown")}, []string{"CVE-2023-0002", "CVE-2024-0003"}},
		{"both values are any of them", FeedListQuery{Facets: f("known", "unknown"), Sort: "id"}, []string{"CVE-2023-0002", "CVE-2024-0001", "CVE-2024-0003"}},
		{"search the vendor, any case", FeedListQuery{Q: "ZED"}, []string{"CVE-2024-0001"}},
		{"search the product", FeedListQuery{Q: "beta"}, []string{"CVE-2023-0002"}},
		{"search the name", FeedListQuery{Q: "flaw"}, []string{"CVE-2024-0001"}},
		{"search the id, contains", FeedListQuery{Q: "0002"}, []string{"CVE-2023-0002"}},
		{"search with a facet", FeedListQuery{Q: "a", Facets: f("known")}, []string{"CVE-2024-0001"}},
		{"search: nothing", FeedListQuery{Q: "zzz"}, []string{}},
		{"search: a wildcard is only a character", FeedListQuery{Q: "%"}, []string{}},
	})
	p, _ := st.FeedList(t.Context(), "kev", FeedListQuery{}, 1)
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{"ransomware": {{"known", 1}, {"unknown", 2}}}) {
		t.Errorf("facets: %+v", p.Facets)
	}
	b, _ := json.Marshal(p.Items)
	for _, want := range []string{`{"id":"CVE-2024-0001","vendor":"Zed","product":"alpha","name":"N1 flaw","date_added":"2024-03-01","due_date":"2024-03-22","ransomware":true}`,
		`{"id":"CVE-2023-0002","vendor":"acme","product":"Beta","name":"Other","date_added":"2024-04-01","due_date":null,"ransomware":false}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rows %s lack %s", b, want)
		}
	}
}

func TestFeedListEPSS(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	f := func(vals ...string) map[string][]string { return map[string][]string{"band": vals} }
	runFeedCases(t, st, "epss", []feedCase{
		{"default is score desc, ties by id", FeedListQuery{}, []string{"CVE-2024-0001", "CVE-2023-0003", "CVE-2024-0006", "CVE-2024-0002", "CVE-2024-0004"}},
		{"score asc", FeedListQuery{Sort: "score", Dir: "asc"}, []string{"CVE-2024-0002", "CVE-2024-0004", "CVE-2024-0006", "CVE-2023-0003", "CVE-2024-0001"}},
		{"percentile desc", FeedListQuery{Sort: "percentile"}, []string{"CVE-2024-0001", "CVE-2023-0003", "CVE-2024-0006", "CVE-2024-0002", "CVE-2024-0004"}},
		{"percentile asc", FeedListQuery{Sort: "percentile", Dir: "asc"}, []string{"CVE-2024-0002", "CVE-2024-0004", "CVE-2024-0006", "CVE-2023-0003", "CVE-2024-0001"}},
		{"id asc", FeedListQuery{Sort: "id"}, []string{"CVE-2023-0003", "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004", "CVE-2024-0006"}},
		{"id desc", FeedListQuery{Sort: "id", Dir: "desc"}, []string{"CVE-2024-0006", "CVE-2024-0004", "CVE-2024-0002", "CVE-2024-0001", "CVE-2023-0003"}},
		{"two levels: percentile asc then id desc", FeedListQuery{Sort: "percentile", Dir: "asc", Then: "id", ThenDir: "desc"}, []string{"CVE-2024-0004", "CVE-2024-0002", "CVE-2024-0006", "CVE-2023-0003", "CVE-2024-0001"}},
		{"two levels: score desc then percentile asc", FeedListQuery{Then: "percentile", ThenDir: "asc"}, []string{"CVE-2024-0001", "CVE-2023-0003", "CVE-2024-0006", "CVE-2024-0002", "CVE-2024-0004"}},
		{"band 50", FeedListQuery{Facets: f("50")}, []string{"CVE-2024-0001"}},
		{"band 10", FeedListQuery{Facets: f("10")}, []string{"CVE-2023-0003"}},
		{"band 1", FeedListQuery{Facets: f("1")}, []string{"CVE-2024-0006"}},
		{"band 0", FeedListQuery{Facets: f("0")}, []string{"CVE-2024-0002", "CVE-2024-0004"}},
		{"bands together", FeedListQuery{Facets: f("50", "0"), Sort: "id"}, []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0004"}},
		{"search the id by prefix", FeedListQuery{Q: "2024-000", Sort: "score", Dir: "asc"}, []string{"CVE-2024-0002", "CVE-2024-0004", "CVE-2024-0006", "CVE-2024-0001"}},
		{"search with a band", FeedListQuery{Q: "CVE-2024", Facets: f("0")}, []string{"CVE-2024-0002", "CVE-2024-0004"}},
		{"search: no id", FeedListQuery{Q: "x"}, []string{}},
	})
	p, _ := st.FeedList(t.Context(), "epss", FeedListQuery{}, 1)
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{"band": {{"50", 1}, {"10", 1}, {"1", 1}, {"0", 2}}}) {
		t.Errorf("facets: %+v", p.Facets)
	}
	b, _ := json.Marshal(p.Items)
	if want := `{"id":"CVE-2024-0001","score":0.61234,"percentile":0.98}`; !strings.Contains(string(b), want) {
		t.Errorf("rows %s lack %s", b, want)
	}
}

func TestFeedListExploits(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	f := func(vals ...string) map[string][]string { return map[string][]string{"level": vals} }
	runFeedCases(t, st, "exploitdb", []feedCase{
		{"default is published desc, ties by id, a row without it last", FeedListQuery{}, []string{"CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-1", "CVE-2024-0005/EDB-4", "CVE-2024-0001/EDB-2"}},
		{"published asc", FeedListQuery{Sort: "published", Dir: "asc"}, []string{"CVE-2024-0005/EDB-4", "CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2"}},
		{"level desc, ties by id", FeedListQuery{Sort: "level"}, []string{"CVE-2024-0001/EDB-2", "CVE-2024-0001/EDB-1", "CVE-2024-0005/EDB-4", "CVE-2023-0002/EDB-3"}},
		{"level asc", FeedListQuery{Sort: "level", Dir: "asc"}, []string{"CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-1", "CVE-2024-0005/EDB-4", "CVE-2024-0001/EDB-2"}},
		{"id asc, entries of one CVE by entry", FeedListQuery{Sort: "id"}, []string{"CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2", "CVE-2024-0005/EDB-4"}},
		{"id desc", FeedListQuery{Sort: "id", Dir: "desc"}, []string{"CVE-2024-0005/EDB-4", "CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2", "CVE-2023-0002/EDB-3"}},
		{"two levels: id then level desc", FeedListQuery{Sort: "id", Then: "level"}, []string{"CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-2", "CVE-2024-0001/EDB-1", "CVE-2024-0005/EDB-4"}},
		{"two levels: level desc then published asc", FeedListQuery{Sort: "level", Then: "published", ThenDir: "asc"}, []string{"CVE-2024-0001/EDB-2", "CVE-2024-0005/EDB-4", "CVE-2024-0001/EDB-1", "CVE-2023-0002/EDB-3"}},
		{"facet level", FeedListQuery{Facets: f("2")}, []string{"CVE-2024-0001/EDB-1", "CVE-2024-0005/EDB-4"}},
		{"facet level: several", FeedListQuery{Facets: f("1", "3"), Sort: "id"}, []string{"CVE-2023-0002/EDB-3", "CVE-2024-0001/EDB-2"}},
		{"search the id by prefix", FeedListQuery{Q: "CVE-2024-0001", Sort: "level", Dir: "asc"}, []string{"CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2"}},
		{"search: a year-number form is an id", FeedListQuery{Q: "2024-0005"}, []string{"CVE-2024-0005/EDB-4"}},
		{"search: an id and a level", FeedListQuery{Q: "CVE-2024", Facets: f("3")}, []string{"CVE-2024-0001/EDB-2"}},
		{"search: any other text is searched in the title, any case", FeedListQuery{Q: "STRUTS"}, []string{"CVE-2024-0001/EDB-1", "CVE-2024-0001/EDB-2"}},
		{"search: a title and a level", FeedListQuery{Q: "struts", Facets: f("3")}, []string{"CVE-2024-0001/EDB-2"}},
		{"search: a title with a sort", FeedListQuery{Q: "struts", Sort: "level"}, []string{"CVE-2024-0001/EDB-2", "CVE-2024-0001/EDB-1"}},
		{"search: a wildcard is only a character", FeedListQuery{Q: "%"}, []string{}},
		{"search: nothing", FeedListQuery{Q: "zzz"}, []string{}},
		{"search: a text that starts like an id but is none", FeedListQuery{Q: "CVE-zzz"}, []string{}},
	})
	runFeedCases(t, st, "metasploit", []feedCase{{"the source's own rows", FeedListQuery{}, []string{"CVE-2024-0001/msf-1"}}})
	runFeedCases(t, st, "pocgithub", []feedCase{{"a list with no row", FeedListQuery{}, []string{}}})
	p, _ := st.FeedList(t.Context(), "exploitdb", FeedListQuery{}, 1)
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{"level": {{"1", 1}, {"2", 2}, {"3", 1}}}) {
		t.Errorf("facets: %+v", p.Facets)
	}
	b, _ := json.Marshal(p.Items)
	for _, want := range []string{`{"id":"CVE-2024-0001","source_id":"EDB-1","title":"Apache Struts RCE","published":"2024-02-01","level":2,"url":"https://www.exploit-db.com/exploits/1"}`,
		`{"id":"CVE-2024-0001","source_id":"EDB-2","title":"Struts second","published":null,"level":3,"url":""}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rows %s lack %s", b, want)
		}
	}
	// the levels present: a list with only level 1 offers only it
	p, _ = st.FeedList(t.Context(), "metasploit", FeedListQuery{}, 1)
	if !reflect.DeepEqual(p.Facets, map[string][]FeedFacetCount{"level": {{"3", 1}}}) {
		t.Errorf("facets of metasploit: %+v", p.Facets)
	}
}

// A page is PageSize rows; the next page follows while there are more; the total counts every match.
func TestFeedListPaging(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO sec_epss (cve_id, score, percentile) SELECT 'CVE-2025-' || lpad(i::text, 4, '0'), i / 1000.0, 0.5 FROM generate_series(1, 120) i`,
		`INSERT INTO sec_exploits (cve_id, source, source_id, level, title) SELECT 'CVE-2025-' || lpad(i::text, 4, '0'), 'pocgithub', 'r' || i, 1, 'poc ' || i FROM generate_series(1, 120) i`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		list string
		q    FeedListQuery
	}{{"epss", FeedListQuery{}}, {"epss", FeedListQuery{Sort: "id"}}, {"epss", FeedListQuery{Q: "CVE-2025"}}, {"pocgithub", FeedListQuery{Sort: "level"}}, {"pocgithub", FeedListQuery{Q: "poc"}}} {
		var all []string
		for page, wantMore := int64(1), true; wantMore; page++ {
			p, err := st.FeedList(ctx, c.list, c.q, page)
			if err != nil {
				t.Fatal(err)
			}
			keys := feedKeys(t, p)
			wantLen := min(PageSize, 120-len(all))
			if len(keys) != wantLen || p.Total != 120 || p.HasMore != (len(all)+len(keys) < 120) {
				t.Fatalf("%s %+v page %d: %d rows, more %v, total %d", c.list, c.q, page, len(keys), p.HasMore, p.Total)
			}
			all = append(all, keys...)
			wantMore = p.HasMore
		}
		seen := map[string]bool{}
		for _, k := range all {
			if seen[k] {
				t.Errorf("%s %+v: %s on two pages", c.list, c.q, k)
			}
			seen[k] = true
		}
	}
	// past the last page: no rows, no more, the total still counted
	p, err := st.FeedList(ctx, "epss", FeedListQuery{}, 9)
	if err != nil || len(feedKeys(t, p)) != 0 || p.HasMore || p.Total != 120 {
		t.Errorf("past the end: %+v, %v", p, err)
	}
	// a page number out of range is page 1
	p, _ = st.FeedList(ctx, "epss", FeedListQuery{}, 0)
	if len(feedKeys(t, p)) != PageSize {
		t.Errorf("page 0: %d rows", len(feedKeys(t, p)))
	}
}

// The lists answer a value they do not have with ErrBadFilter and a key that is no table with ErrNotFound.
func TestFeedListRefusals(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	for _, key := range []string{"nope", "eol", "", "CVELIST"} {
		if _, err := st.FeedList(t.Context(), key, FeedListQuery{}, 1); !errors.Is(err, ErrNotFound) {
			t.Errorf("list %q: %v, want ErrNotFound", key, err)
		}
	}
	bad := map[string][]FeedListQuery{
		"cvelist":   {{Sort: "vendor"}, {Sort: "score", Dir: "up"}, {Sort: "score", Then: "score"}, {Then: "published_at"}, {Then: "vendor"}, {Then: "score", ThenDir: "x"}, {Q: "CVE\x00"}, {Q: "CVE\xff"}, {Q: strings.Repeat("a", 201)}, {Facets: map[string][]string{"state": strings.Split(strings.Repeat("published,", 21), ",")[:21]}}, {Sort: "\xff"}, {Dir: "\xfe"}, {Then: "\xff"}, {Facets: map[string][]string{"state": {"draft"}}}, {Facets: map[string][]string{"severity": {"Critical"}}}, {Dir: "ASC"}},
		"nvd":       {{Sort: "published_at"}, {Facets: map[string][]string{"severity": {"unknown"}}}, {Facets: map[string][]string{"status": {"a\x00b"}}}, {Facets: map[string][]string{"status": {"\xff"}}}},
		"kev":       {{Sort: "score"}, {Sort: "vendor", Then: "vendor"}, {Facets: map[string][]string{"ransomware": {"yes"}}}, {Q: "a\x00b"}, {Q: "\xc3\x28"}},
		"epss":      {{Sort: "published"}, {Facets: map[string][]string{"band": {"5"}}}, {Facets: map[string][]string{"band": {"50", ""}}}},
		"exploitdb": {{Sort: "title"}, {Facets: map[string][]string{"level": {"4"}}}, {Facets: map[string][]string{"level": {"0"}}}, {Facets: map[string][]string{"level": {"two"}}}, {Q: "\x00"}, {Q: "\xff"}, {Facets: map[string][]string{"level": {"\xff"}}}},
	}
	for list, qs := range bad {
		for _, q := range qs {
			if _, err := st.FeedList(t.Context(), list, q, 1); !errors.Is(err, ErrBadFilter) {
				t.Errorf("%s %+v: %v, want ErrBadFilter", list, q, err)
			}
		}
	}
	// a facet of another list is not one of this list's: ignored
	if _, err := st.FeedList(t.Context(), "kev", FeedListQuery{Facets: map[string][]string{"state": {"draft"}}}, 1); err != nil {
		t.Errorf("a facet the list does not have: %v", err)
	}
	// the same value twice counts once
	if got := feedKeysOf(t, st, "cvelist", FeedListQuery{Facets: map[string][]string{"state": {"rejected", "rejected"}}}); len(got) != 1 {
		t.Errorf("a value twice: %v", got)
	}
}

// The index lists the eight keys in order with the rows each has and the version and time of its import.
func TestFeedListsIndex(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if err := st.ReplaceEPSS(t.Context(), "2026-12-10", []security.EPSSScore{{CVE: "CVE-2025-1000", Score: "0.00100", Percentile: "0.21000"}}, at); err != nil {
		t.Fatal(err)
	}
	nginx, alma := fixtureEOL()
	if err := st.ReplaceEOL(t.Context(), "h1", []security.EOLProduct{nginx, alma}, 0, 0, at); err != nil {
		t.Fatal(err)
	}
	lists, err := st.FeedLists(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range lists {
		at := "null"
		if l.ImportedAt != nil {
			at = l.ImportedAt.Format(time.RFC3339)
		}
		got = append(got, fmt.Sprintf("%s %d %q %s", l.Key, l.Rows, l.Version, at))
	}
	want := []string{`cvelist 5 "" null`, `nvd 4 "" null`, `kev 3 "" null`, `epss 1 "2026-12-10" 2026-12-10T09:30:00Z`, `exploitdb 4 "" null`, `metasploit 1 "" null`, `pocgithub 0 "" null`, `eol 2 "h1" 2026-12-10T09:30:00Z`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("index:\n got %q\nwant %q", got, want)
	}
}

// A big list's facets are kept per imported version: the same version is not counted again, a new one is.
func TestFeedListFacetsAreKeptPerVersion(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if err := st.ReplaceEPSS(ctx, "v1", []security.EPSSScore{{CVE: "CVE-2025-1000", Score: "0.90000", Percentile: "0.99000"}}, at); err != nil {
		t.Fatal(err)
	}
	p, _ := st.FeedList(ctx, "epss", FeedListQuery{}, 1)
	if p.Total != 1 || p.Facets["band"][0].Count != 1 {
		t.Fatalf("first: %+v", p)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sec_epss (cve_id, score, percentile) VALUES ('CVE-2025-1001', 0.001, 0.1)`); err != nil {
		t.Fatal(err)
	}
	if p, _ = st.FeedList(ctx, "epss", FeedListQuery{}, 1); p.Total != 1 {
		t.Errorf("the same version is not counted again: total %d", p.Total)
	}
	if p, _ = st.FeedList(ctx, "epss", FeedListQuery{Facets: map[string][]string{"band": {"0"}}}, 1); p.Total != 1 || len(feedKeys(t, p)) != 1 {
		t.Errorf("a filtered page is counted by its own statement: total %d", p.Total)
	}
	if err := st.ReplaceEPSS(ctx, "v2", []security.EPSSScore{{CVE: "CVE-2025-1000", Score: "0.90000", Percentile: "0.99000"}, {CVE: "CVE-2025-1001", Score: "0.00100", Percentile: "0.10000"}}, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, _ = st.FeedList(ctx, "epss", FeedListQuery{}, 1); p.Total != 2 || p.Facets["band"][3].Count != 1 {
		t.Errorf("a new version is counted: %+v", p)
	}
}

// The statements that walk an index (the default order of the CVE list, the NVD and EPSS, with no sort node)
// and the id prefix of each big list read their index in a generic plan (the plan a prepared statement settles
// on after a few runs), with sequential scans off so that what an index can answer is answered by one. The
// tables are small here: the plans, not the times, are what is checked.
func TestFeedListsReadTheirIndexes(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO sec_cves (id, state, published_at) SELECT 'CVE-' || (2000 + i % 25) || '-' || lpad(i::text, 5, '0'), 'published', now() - i * interval '1 hour' FROM generate_series(1, 5000) i`,
		`INSERT INTO sec_nvd (cve_id, status, modified_at) SELECT 'CVE-' || (2000 + i % 25) || '-' || lpad(i::text, 5, '0'), 'Analyzed', now() - i * interval '1 hour' FROM generate_series(1, 5000) i`,
		`INSERT INTO sec_epss (cve_id, score, percentile) SELECT 'CVE-' || (2000 + i % 25) || '-' || lpad(i::text, 5, '0'), (i % 1000) / 1000.0, 0.5 FROM generate_series(1, 5000) i`,
		`INSERT INTO sec_exploits (cve_id, source, source_id, level, title) SELECT 'CVE-' || (2000 + i % 25) || '-' || lpad(i::text, 5, '0'), 'exploitdb', 'e' || i, 1, 't' FROM generate_series(1, 5000) i`,
		`ANALYZE sec_cves`, `ANALYZE sec_nvd`, `ANALYZE sec_epss`, `ANALYZE sec_exploits`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	c, err := st.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{`SET plan_cache_mode = force_generic_plan`, `SET enable_seqscan = off`} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	pl := &genericPlans{c: c, t: t}
	q := dbq.New(pl)
	none := json.RawMessage(`[]`)
	desc := func(sort string, run func() error) string {
		t.Helper()
		pl.plans = nil
		if err := run(); err != nil || len(pl.plans) != 1 {
			t.Fatalf("%s: %v, %d plans", sort, err, len(pl.plans))
		}
		return pl.plans[0]
	}
	walk := func(name, index string, run func() error) {
		t.Helper()
		if p := desc(name, run); !strings.Contains(p, index) || strings.Contains(p, "Sort") || strings.Contains(p, "Seq Scan") {
			t.Errorf("%s: want a walk of %s with no sort:\n%s", name, index, p)
		}
	}
	prefix := func(name, index string, run func() error) {
		t.Helper()
		if p := desc(name, run); !strings.Contains(p, index) || strings.Contains(p, "Seq Scan") {
			t.Errorf("%s: want a range of %s:\n%s", name, index, p)
		}
	}
	walk("the CVE list's default order", "sec_cves_listed", func() error {
		_, err := q.FeedCVEsListWalk(ctx, dbq.FeedCVEsListWalkParams{States: none, Severities: none, PageLimit: 51})
		return err
	})
	walk("the NVD's default order", "sec_nvd_modified", func() error {
		_, err := q.FeedNVDListWalk(ctx, dbq.FeedNVDListWalkParams{Statuses: none, Severities: none, PageLimit: 51})
		return err
	})
	walk("the EPSS default order", "sec_epss_score", func() error {
		_, err := q.FeedEPSSListWalk(ctx, dbq.FeedEPSSListWalkParams{Bands: none, PageLimit: 51})
		return err
	})
	prefix("the CVE list's id prefix", "sec_cves_id_prefix", func() error {
		_, err := q.FeedCVEsListByPrefix(ctx, dbq.FeedCVEsListByPrefixParams{IDFrom: "CVE-2010-0", IDTo: "CVE-2010-1", States: none, Severities: none, Sort: "score", Sign: -1, PageLimit: 51})
		return err
	})
	prefix("the NVD's id prefix", "sec_nvd_id_prefix", func() error {
		_, err := q.FeedNVDListByPrefix(ctx, dbq.FeedNVDListByPrefixParams{IDFrom: "CVE-2010-0", IDTo: "CVE-2010-1", Statuses: none, Severities: none, Sort: "score", Sign: -1, PageLimit: 51})
		return err
	})
	prefix("the EPSS id prefix", "sec_epss_id_prefix", func() error {
		_, err := q.FeedEPSSListByPrefix(ctx, dbq.FeedEPSSListByPrefixParams{IDFrom: "CVE-2010-0", IDTo: "CVE-2010-1", Bands: none, Sort: "score", Sign: -1, PageLimit: 51})
		return err
	})
	prefix("an exploit list's id prefix", "sec_exploits_id_prefix", func() error {
		_, err := q.FeedExploitListByPrefix(ctx, dbq.FeedExploitListByPrefixParams{Source: "exploitdb", IDFrom: "CVE-2010-0", IDTo: "CVE-2010-1", Levels: none, Sort: "published", Sign: -1, PageLimit: 51})
		return err
	})
	prefix("the CVE list's id prefix count", "sec_cves_id_prefix", func() error {
		_, err := q.FeedCVEsCountByPrefix(ctx, dbq.FeedCVEsCountByPrefixParams{IDFrom: "CVE-2010-0", IDTo: "CVE-2010-1", States: none, Severities: none})
		return err
	})
}

// A big list's counts are recomputed when older than five minutes, by the store's clock, though the version and
// the import time are the same (an import that failed half-way changes rows without changing them).
func TestFeedListCountsExpire(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if err := st.ReplaceEPSS(ctx, "v1", []security.EPSSScore{{CVE: "CVE-2025-1000", Score: "0.90000", Percentile: "0.99000"}}, at); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.FeedList(ctx, "epss", FeedListQuery{}, 1); p.Total != 1 {
		t.Fatalf("first: %d", p.Total)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sec_epss (cve_id, score, percentile) VALUES ('CVE-2025-1001', 0.001, 0.1)`); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4*time.Minute + 59*time.Second)
	if p, _ := st.FeedList(ctx, "epss", FeedListQuery{}, 1); p.Total != 1 {
		t.Errorf("inside five minutes the count is kept: %d", p.Total)
	}
	now = now.Add(2 * time.Second)
	if p, _ := st.FeedList(ctx, "epss", FeedListQuery{}, 1); p.Total != 2 || p.Facets["band"][3].Count != 1 {
		t.Errorf("after five minutes it is counted again: %+v", p)
	}
}

// A text of 200 bytes is taken, one of 201 is not; 20 values of a facet are taken (the same value twice counts
// once), 21 are not.
func TestFeedListCaps(t *testing.T) {
	st := newStore(t)
	feedFixture(t, st)
	ctx := t.Context()
	if _, err := st.FeedList(ctx, "kev", FeedListQuery{Q: strings.Repeat("a", 200)}, 1); err != nil {
		t.Errorf("200 bytes: %v", err)
	}
	if _, err := st.FeedList(ctx, "kev", FeedListQuery{Q: strings.Repeat("a", 201)}, 1); !errors.Is(err, ErrBadFilter) {
		t.Errorf("201 bytes: %v", err)
	}
	many := func(n int) []string { return append([]string{"published"}, make([]string, n-1)...) }
	twenty := many(20)
	for i := 1; i < 20; i++ {
		twenty[i] = "published"
	}
	if got := feedKeysOf(t, st, "cvelist", FeedListQuery{Facets: map[string][]string{"state": twenty}, Sort: "id"}); len(got) != 4 {
		t.Errorf("20 values: %v", got)
	}
	if _, err := st.FeedList(ctx, "cvelist", FeedListQuery{Facets: map[string][]string{"state": append(twenty, "published")}}, 1); !errors.Is(err, ErrBadFilter) {
		t.Errorf("21 values: %v", err)
	}
	for _, f := range []CVEFilter{{Query: strings.Repeat("1", 201)}, {Product: strings.Repeat("a", 201)}, {Vendors: []string{strings.Repeat("a", 201)}},
		{Vendors: append(twenty, "x")}} {
		if _, err := st.CountCVEs(ctx, f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%.30v: %v", f, err)
		}
	}
	if _, err := st.SearchSecNames(ctx, strings.Repeat("a", 201)); !errors.Is(err, ErrBadFilter) {
		t.Errorf("names: %v", err)
	}
	// 20 equal vendors are one
	if _, err := st.CountCVEs(ctx, CVEFilter{Vendors: twenty}); err != nil {
		t.Errorf("20 vendors: %v", err)
	}
}

// A count that failed (the request ended) is not kept; two requests that find a list cold count it once; a count
// of one list does not wait for the count of another.
func TestFeedListCountLocks(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if err := st.ReplaceEPSS(ctx, "v1", []security.EPSSScore{{CVE: "CVE-2025-1000", Score: "0.90000", Percentile: "0.99000"}}, at); err != nil {
		t.Fatal(err)
	}
	var counts atomic.Int32
	st.beforeFeedCount = func(key string) { counts.Add(1) }
	// the first count fails: the request ends right before it
	cctx, cancel := context.WithCancel(ctx)
	st.beforeFeedCount = func(key string) { counts.Add(1); cancel() }
	if _, err := st.FeedList(cctx, "epss", FeedListQuery{}, 1); err == nil {
		t.Fatal("a cancelled count answered")
	}
	st.beforeFeedCount = func(key string) { counts.Add(1); time.Sleep(300 * time.Millisecond) }
	if p, err := st.FeedList(ctx, "epss", FeedListQuery{}, 1); err != nil || p.Total != 1 {
		t.Fatalf("after the failure: %+v %v", p, err)
	}
	if n := counts.Load(); n != 2 {
		t.Errorf("a failed count was kept: %d counts, want 2", n)
	}
	// two cold requests count once
	st.feeds = &feedCache{}
	counts.Store(0)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p, err := st.FeedList(ctx, "epss", FeedListQuery{}, 1); err != nil || p.Total != 1 {
				t.Errorf("%+v %v", p, err)
			}
		}()
	}
	wg.Wait()
	if n := counts.Load(); n != 1 {
		t.Errorf("two cold requests counted %d times, want 1", n)
	}
	// another list is not held up by a slow count of this one
	st.feeds = &feedCache{}
	started, release := make(chan struct{}), make(chan struct{})
	st.beforeFeedCount = func(key string) {
		if key == "epss" {
			close(started)
			<-release
		}
	}
	done := make(chan struct{})
	go func() { _, _ = st.FeedList(ctx, "epss", FeedListQuery{}, 1); close(done) }()
	<-started
	finished := make(chan struct{})
	go func() { _, _ = st.FeedList(ctx, "cvelist", FeedListQuery{}, 1); close(finished) }()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Error("the CVE list waited for the EPSS count")
	}
	close(release)
	<-done
}
