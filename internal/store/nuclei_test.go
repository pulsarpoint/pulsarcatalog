package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

func hexSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// tmpl is a template whose check is body and whose file is content (its sha256 follows).
func tmpl(path, body, content string, helpers ...string) nuclei.Template {
	return nuclei.Template{
		Path: path, ID: strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".yaml"), Name: "Name of " + path,
		Severity: "high", Authors: []string{"ann", "bob"}, Tags: []string{"wp", "cve"}, CVEs: []string{"CVE-2026-0001"},
		Verified: true, Runs: []string{"http"}, UnknownKeys: []string{}, SHA256: hexSum(content), Body: hexSum(body),
		Helpers: helpers, Info: []byte(`{"name":"Name of ` + path + `"}`), Content: []byte(content),
	}
}

func helperFile(path, content string) nuclei.File {
	return nuclei.File{Path: path, Kind: "helper", SHA256: hexSum(content), Content: []byte(content)}
}

// feed returns a read that delivers the templates two at a time, then the files, then report.
func feed(templates []nuclei.Template, files []nuclei.File, rep nuclei.Report) func(nuclei.Sink) (nuclei.Report, error) {
	return func(sink nuclei.Sink) (nuclei.Report, error) {
		for i := 0; i < len(templates); i += 2 {
			if err := sink.Templates(templates[i:min(i+2, len(templates))]); err != nil {
				return rep, err
			}
		}
		for _, f := range files {
			if err := sink.File(f); err != nil {
				return rep, err
			}
		}
		return rep, nil
	}
}

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func writeRead(t *testing.T, s *Store, commit string, at time.Time, confirm bool, read func(nuclei.Sink) (nuclei.Report, error)) (NucleiCounts, error) {
	t.Helper()
	src, err := s.NucleiSource(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	return s.WriteNucleiRead(t.Context(), NucleiWrite{Source: src, Commit: commit, At: at, Confirm: confirm}, read)
}

func mustWrite(t *testing.T, s *Store, commit string, at time.Time, read func(nuclei.Sink) (nuclei.Report, error)) NucleiCounts {
	t.Helper()
	c, err := writeRead(t, s, commit, at, false, read)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type tplRow struct {
	Fingerprint, Missing string
	CheckChanged         time.Time
	ChangedInRead        bool
}

func rowOf(t *testing.T, s *Store, path string) tplRow {
	t.Helper()
	var r tplRow
	err := s.db.QueryRowContext(t.Context(), `SELECT fingerprint, array_to_string(missing_helpers, ','), check_changed_at, changed_in_read
		FROM sec_nuclei_templates WHERE source_id = 2 AND path = $1`, path).Scan(&r.Fingerprint, &r.Missing, &r.CheckChanged, &r.ChangedInRead)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return r
}

func paths(t *testing.T, s *Store) string {
	t.Helper()
	var got string
	if err := s.db.QueryRowContext(t.Context(), `SELECT coalesce(string_agg(path, ',' ORDER BY path), '') FROM sec_nuclei_templates WHERE source_id = 2`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTheSeededSources(t *testing.T) {
	s := newStore(t)
	got, err := s.NucleiSources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Slug != "official" || got[1].Slug != "wordpress" {
		t.Fatalf("sources %+v", got)
	}
	off, wp := got[0], got[1]
	if off.Name != "Official" || off.Repository != "projectdiscovery/nuclei-templates" || off.Branch != "main" || off.Folder != "" ||
		off.RunsMode != "hold_listed" || strings.Join(off.Runs, ",") != "code,headless,javascript,file" ||
		strings.Join(off.HoldTags, ",") != "intrusive" || strings.Join(off.HoldFolders, ",") != "dast/" ||
		strings.Join(off.HelperFolders, ",") != "helpers/" {
		t.Errorf("official %+v", off)
	}
	if wp.Name != "WordPress (Wordfence)" || wp.Repository != "topscoder/nuclei-wordfence-cve" || wp.Branch != "main" ||
		wp.Folder != "nuclei-templates/" || wp.RunsMode != "hold_unlisted" || strings.Join(wp.Runs, ",") != "http" ||
		len(wp.HoldTags) != 0 || len(wp.HoldFolders) != 0 || strings.Join(wp.HelperFolders, ",") != "helpers/" {
		t.Errorf("wordpress %+v", wp)
	}
	for _, x := range got {
		if x.AutoImport || x.Publishing || x.DefaultPublish || x.HasData || x.ImportedCommit != "" || x.SealedToken != nil {
			t.Errorf("%s: %+v", x.Slug, x)
		}
	}
	if _, err := s.NucleiSource(t.Context(), 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing source: %v", err)
	}
}

func TestAnImportIsStored(t *testing.T) {
	s := newStore(t)
	odd := "a\x00b\xffc" // a zero byte and a byte that is no UTF-8
	tpls := []nuclei.Template{tmpl("http/a.yaml", "ba", odd), tmpl("http/b.yaml", "bb", "content b"), tmpl("cves/c.yaml", "bc", "content c")}
	rep := nuclei.Report{Templates: 3, IgnoreTags: []string{"noisy"}, IgnoreFiles: []string{"http/x.yaml"}}
	counts := mustWrite(t, s, "c1", t0, feed(tpls, nil, rep))
	if !reflect.DeepEqual(counts, NucleiCounts{Templates: 3, New: 3}) {
		t.Errorf("counts %+v", counts)
	}
	src, err := s.NucleiSource(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if !src.HasData || src.ImportedCommit != "c1" || !src.ImportedAt.Equal(t0) || src.Read.Commit != "c1" ||
		strings.Join(src.Read.IgnoreTags, ",") != "noisy" || strings.Join(src.Read.IgnoreFiles, ",") != "http/x.yaml" ||
		src.Read.Folder != "nuclei-templates/" || !src.Read.ReadAt.Equal(t0) || !strings.Contains(string(src.Read.Counts), `"new": 3`) {
		t.Errorf("source %+v", src)
	}
	if first, _ := s.NucleiSource(t.Context(), 1); first.HasData {
		t.Error("another source has data")
	}
	var id, name, sev, authors, cves, runs, sha, body, info string
	var verified bool
	var bytesN int
	err = s.db.QueryRowContext(t.Context(), `SELECT template_id, name, severity, array_to_string(authors, ','), array_to_string(cve_ids, ','),
		array_to_string(runs, ','), verified, sha256, body, bytes, (SELECT info::text FROM sec_nuclei_contents c WHERE c.source_id = t.source_id AND c.path = t.path)
		FROM sec_nuclei_templates t WHERE source_id = 2 AND path = 'http/a.yaml'`).Scan(&id, &name, &sev, &authors, &cves, &runs, &verified, &sha, &body, &bytesN, &info)
	if err != nil {
		t.Fatal(err)
	}
	if id != "a" || name != "Name of http/a.yaml" || sev != "high" || authors != "ann,bob" || cves != "CVE-2026-0001" || runs != "http" ||
		!verified || sha != hexSum(odd) || body != hexSum("ba") || bytesN != len(odd) || !strings.Contains(info, "Name of http/a.yaml") {
		t.Errorf("row %s %s %s %s %s %s %v %s %s %d %s", id, name, sev, authors, cves, runs, verified, sha, body, bytesN, info)
	}
	var content []byte
	if err := s.db.QueryRowContext(t.Context(), `SELECT content FROM sec_nuclei_contents WHERE source_id = 2 AND path = 'http/a.yaml'`).Scan(&content); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, []byte(odd)) {
		t.Errorf("content %q", content)
	}
	if got := rowOf(t, s, "http/a.yaml"); got.Fingerprint != hexSum(hexSum("ba")) || !got.ChangedInRead || !got.CheckChanged.Equal(t0) {
		t.Errorf("row %+v", got)
	}
	var state, reasons string
	if err := s.db.QueryRowContext(t.Context(), `SELECT state, array_to_string(reasons, ',') FROM sec_nuclei_templates WHERE path = 'http/a.yaml'`).Scan(&state, &reasons); err != nil || state != "held" || reasons != "new" {
		t.Errorf("state %q %q %v", state, reasons, err)
	}
	var pending bool
	if err := s.db.QueryRowContext(t.Context(), `SELECT pending FROM nuclei_state`).Scan(&pending); err != nil || !pending {
		t.Errorf("pending %v %v", pending, err)
	}
}

func TestFingerprintsFollowHelpers(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{tmpl("http/a.yaml", "body", "x", "helpers/a.txt"), tmpl("http/b.yaml", "other", "y")}
	read := func(a, b string) func(nuclei.Sink) (nuclei.Report, error) {
		return feed(tpls, []nuclei.File{helperFile("helpers/a.txt", a), helperFile("helpers/b.txt", b)}, nuclei.Report{})
	}
	t1, t2, t3 := t0, t0.Add(time.Hour), t0.Add(2*time.Hour)
	c := mustWrite(t, s, "c1", t1, read("a1", "b1"))
	if c.Helpers != 2 {
		t.Errorf("helpers %d", c.Helpers)
	}
	want1 := hexSum(hexSum("body") + "\nhelpers/a.txt " + hexSum("a1"))
	if got := rowOf(t, s, "http/a.yaml"); got.Fingerprint != want1 || got.Missing != "" {
		t.Errorf("first: %+v want %s", got, want1)
	}
	// Another helper changes: this template's fingerprint and time stay.
	c = mustWrite(t, s, "c2", t2, read("a1", "b2"))
	if got := rowOf(t, s, "http/a.yaml"); got.Fingerprint != want1 || !got.CheckChanged.Equal(t1) || got.ChangedInRead {
		t.Errorf("another helper: %+v", got)
	}
	if c.ChangedCheck != 0 || c.New != 0 {
		t.Errorf("counts %+v", c)
	}
	// Its own helper changes: the fingerprint and the time move.
	c = mustWrite(t, s, "c3", t3, read("a2", "b2"))
	got := rowOf(t, s, "http/a.yaml")
	if got.Fingerprint != hexSum(hexSum("body")+"\nhelpers/a.txt "+hexSum("a2")) || !got.CheckChanged.Equal(t3) || !got.ChangedInRead {
		t.Errorf("own helper: %+v", got)
	}
	if c.ChangedCheck != 1 {
		t.Errorf("counts %+v", c)
	}
	if other := rowOf(t, s, "http/b.yaml"); other.Fingerprint != hexSum(hexSum("other")) || !other.CheckChanged.Equal(t1) {
		t.Errorf("a template with no helper: %+v", other)
	}
}

func TestAFolderOfHelpersIsHashedFileByFile(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{tmpl("http/a.yaml", "body", "x", "helpers/dir/")}
	mustWrite(t, s, "c1", t0, feed(tpls, []nuclei.File{helperFile("helpers/dir/two.txt", "2"), helperFile("helpers/dir/one.txt", "1"), helperFile("helpers/other.txt", "o")}, nuclei.Report{}))
	want := hexSum(hexSum("body") + "\nhelpers/dir/one.txt " + hexSum("1") + "\nhelpers/dir/two.txt " + hexSum("2"))
	if got := rowOf(t, s, "http/a.yaml"); got.Fingerprint != want || got.Missing != "" {
		t.Errorf("%+v want %s", got, want)
	}
}

func TestAFolderNamedWithoutASlashIsAFolder(t *testing.T) {
	s := newStore(t)
	read := func(one string) func(nuclei.Sink) (nuclei.Report, error) {
		return feed([]nuclei.Template{tmpl("http/a.yaml", "body", "x", "helpers/payloads", "helpers/a")},
			[]nuclei.File{helperFile("helpers/payloads/one.txt", one), helperFile("helpers/ab.txt", "ab")}, nuclei.Report{})
	}
	mustWrite(t, s, "c1", t0, read("1"))
	got := rowOf(t, s, "http/a.yaml")
	// helpers/a is no folder and no file: helpers/ab.txt is not under it.
	if got.Missing != "helpers/a" {
		t.Errorf("missing %q", got.Missing)
	}
	want := hexSum(hexSum("body") + "\nhelpers/a missing\nhelpers/payloads/one.txt " + hexSum("1"))
	if got.Fingerprint != want {
		t.Errorf("fingerprint %s want %s", got.Fingerprint, want)
	}
	mustWrite(t, s, "c2", t0.Add(time.Hour), read("2"))
	if again := rowOf(t, s, "http/a.yaml"); again.Fingerprint == got.Fingerprint || !again.CheckChanged.Equal(t0.Add(time.Hour)) {
		t.Errorf("a file under the folder changed: %+v", again)
	}
}

// Odd but storable text in the lists is stored and read back unchanged.
func TestOddTextInTheListsIsStoredAsItIs(t *testing.T) {
	s := newStore(t)
	odd := []string{`a "quoted" key`, "with spaces", "naïve-ключ-鍵", `back\slash`}
	tp := tmpl("http/a.yaml", "body", "x")
	tp.UnknownKeys = odd
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tp}, nil, nuclei.Report{IgnoreTags: odd, IgnoreFiles: odd}))
	var keys string
	if err := s.db.QueryRowContext(t.Context(), `SELECT to_jsonb(unknown_keys)::text FROM sec_nuclei_templates WHERE path = 'http/a.yaml'`).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	var back []string
	if err := json.Unmarshal([]byte(keys), &back); err != nil || strings.Join(back, "|") != strings.Join(odd, "|") {
		t.Errorf("unknown keys %q %v", keys, err)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	if strings.Join(src.Read.IgnoreTags, "|") != strings.Join(odd, "|") || strings.Join(src.Read.IgnoreFiles, "|") != strings.Join(odd, "|") {
		t.Errorf("ignore lists %+v", src.Read)
	}
}

func TestAMissingHelperIsRecorded(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{tmpl("http/a.yaml", "body", "x", "helpers/x.txt", "helpers/y.txt")}
	mustWrite(t, s, "c1", t0, feed(tpls, []nuclei.File{helperFile("helpers/y.txt", "y")}, nuclei.Report{}))
	got := rowOf(t, s, "http/a.yaml")
	if got.Missing != "helpers/x.txt" {
		t.Errorf("missing %q", got.Missing)
	}
	if want := hexSum(hexSum("body") + "\nhelpers/x.txt missing\nhelpers/y.txt " + hexSum("y")); got.Fingerprint != want {
		t.Errorf("fingerprint %s want %s", got.Fingerprint, want)
	}
}

func TestASecondImportCounts(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{
		tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"), tmpl("c.yaml", "bc", "c"), tmpl("d.yaml", "bd", "d"),
	}, nil, nuclei.Report{}))
	t1 := t0.Add(time.Hour)
	counts := mustWrite(t, s, "c2", t1, feed([]nuclei.Template{
		tmpl("a.yaml", "ba", "a"),      // unchanged
		tmpl("b.yaml", "bb2", "b2"),    // check changed
		tmpl("c.yaml", "bc", "c-info"), // info only
		tmpl("e.yaml", "be", "e"),      // new
	}, nil, nuclei.Report{}))
	if !reflect.DeepEqual(counts, NucleiCounts{Templates: 4, New: 1, ChangedCheck: 1, ChangedInfo: 1, Gone: 1}) {
		t.Errorf("counts %+v", counts)
	}
	for path, want := range map[string]bool{"a.yaml": false, "b.yaml": true, "c.yaml": false, "e.yaml": true} {
		got := rowOf(t, s, path)
		if got.ChangedInRead != want {
			t.Errorf("%s changed_in_read %v", path, got.ChangedInRead)
		}
		if wantAt := map[bool]time.Time{true: t1, false: t0}[want]; !got.CheckChanged.Equal(wantAt) {
			t.Errorf("%s check_changed_at %v", path, got.CheckChanged)
		}
	}
	if got := paths(t, s); got != "a.yaml,b.yaml,c.yaml,e.yaml" {
		t.Errorf("paths %s", got)
	}
}

func TestAFailedReadLeavesTheSourceAsItWas(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{IgnoreTags: []string{"old"}}))
	boom := errors.New("boom")
	_, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, func(sink nuclei.Sink) (nuclei.Report, error) {
		for _, p := range []string{"x.yaml", "y.yaml"} {
			if err := sink.Templates([]nuclei.Template{tmpl(p, "b"+p, p)}); err != nil {
				return nuclei.Report{}, err
			}
		}
		return nuclei.Report{}, boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if got := paths(t, s); got != "a.yaml,b.yaml" {
		t.Errorf("paths %s", got)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	if src.ImportedCommit != "c1" || src.Read.Commit != "c1" || strings.Join(src.Read.IgnoreTags, ",") != "old" {
		t.Errorf("source %+v", src)
	}
	var n int
	if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM sec_nuclei_contents`).Scan(&n); err != nil || n != 2 {
		t.Errorf("contents %d %v", n, err)
	}
	if n, err := s.NucleiImports(t.Context()); err != nil || n != 1 {
		t.Errorf("a failed import counted: imports %d %v", n, err)
	}
}

// lost reads a second time with b.yaml, a template before, among the rejected files.
func lost(t *testing.T, s *Store, confirm bool) (NucleiCounts, error) {
	t.Helper()
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	return writeRead(t, s, "c2", t0.Add(time.Hour), confirm, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{{Path: "b.yaml", Why: "not YAML"}, {Path: "new.yaml", Why: "no id"}}}))
}

// A stopped import's report is stored and read by the Sources page: each of its paths and
// reasons is cut to stoppedRunes, however long the archive's path or the reason.
func TestAStoppedReportIsBounded(t *testing.T) {
	s := newStore(t)
	kept := "http/" + strings.Repeat("é", 1000) + ".yaml" // a stored path: the key's index holds a few kilobytes
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl(kept, "bk", "k")}, nil, nuclei.Report{}))
	long := strings.Repeat("w", 1<<20)
	_, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{{Path: kept, Why: long}, {Path: strings.Repeat("p", 1<<20), Why: long}}}))
	if !errors.Is(err, ErrNucleiStopped) {
		t.Fatalf("err %v", err)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	var stop nucleiStop
	if err := json.Unmarshal(src.StoppedReport, &stop); err != nil || len(stop.Rejected) != 2 {
		t.Fatalf("report %v %.300s", err, src.StoppedReport)
	}
	for _, r := range stop.Rejected {
		if utf8.RuneCountInString(r.Path) > stoppedRunes || utf8.RuneCountInString(r.Why) > stoppedRunes || !strings.HasSuffix(r.Why, "…") {
			t.Errorf("not cut: %d and %d runes", utf8.RuneCountInString(r.Path), utf8.RuneCountInString(r.Why))
		}
	}
	if len(src.StoppedReport) > 2*2*stoppedRunes*4+1000 {
		t.Errorf("a report of %d bytes", len(src.StoppedReport))
	}
}

func TestALostTemplateStopsTheImport(t *testing.T) {
	s := newStore(t)
	counts, err := lost(t, s, false)
	if !errors.Is(err, ErrNucleiStopped) {
		t.Fatalf("err %v", err)
	}
	if counts.RejectedKept != 1 || counts.Rejected != 2 {
		t.Errorf("counts %+v", counts)
	}
	if got := paths(t, s); got != "a.yaml,b.yaml" {
		t.Errorf("paths %s", got)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	if src.ImportedCommit != "c1" || src.StoppedCommit != "c2" {
		t.Errorf("source %+v", src)
	}
	if r := string(src.StoppedReport); !strings.Contains(r, "b.yaml") || !strings.Contains(r, "not YAML") || !strings.Contains(r, "new.yaml") {
		t.Errorf("report %s", r)
	}
}

func TestAConfirmedImportIsApplied(t *testing.T) {
	s := newStore(t)
	if _, err := lost(t, s, false); !errors.Is(err, ErrNucleiStopped) {
		t.Fatalf("err %v", err)
	}
	counts, err := writeRead(t, s, "c2", t0.Add(time.Hour), true, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{{Path: "b.yaml", Why: "not YAML"}}}))
	if err != nil {
		t.Fatal(err)
	}
	if counts.RejectedKept != 1 || counts.Gone != 1 {
		t.Errorf("counts %+v", counts)
	}
	if got := paths(t, s); got != "a.yaml" {
		t.Errorf("paths %s", got)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	if src.ImportedCommit != "c2" || src.StoppedCommit != "" || len(src.StoppedReport) != 0 {
		t.Errorf("source %+v", src)
	}
}

func TestARejectedNewFileDoesNotStop(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	counts, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{{Path: "never.yaml", Why: "no id"}}}))
	if err != nil {
		t.Fatal(err)
	}
	if counts.Rejected != 1 || counts.RejectedKept != 0 {
		t.Errorf("counts %+v", counts)
	}
	if src, _ := s.NucleiSource(t.Context(), 2); src.ImportedCommit != "c2" {
		t.Errorf("source %+v", src)
	}
}

func TestTheNucleiLocksAreDistinct(t *testing.T) {
	seen := map[int64]bool{lockCatalogue: true, 7050240: true}
	for _, l := range []int64{lockNuclei, lockNucleiSources, lockNucleiPushes, lockNucleiMake} {
		if seen[l] {
			t.Errorf("lock %d is taken twice", l)
		}
		seen[l] = true
	}
	if lockNuclei != 7050241 {
		t.Errorf("lockNuclei %d", lockNuclei)
	}
}

// The statements of the list and of a decision on 20,000 templates, with the planner's own
// settings. Pinned: in the generic plan a prepared statement falls to, the list (queries/
// nuclei.sql, ListNucleiTemplates) reads the page's rows by sec_nuclei_templates' key after the
// limit, and neither the list nor the state counts unnest a template's tags; in the custom plans
// of the first runs the tag and CVE filters read their GIN indexes in the list, the state counts
// and the two statements of an allow or disallow by filter (NucleiFilterTemplates,
// CountNucleiTemplates); a decision's facts (NucleiFactsOfIDs) and a template's page
// (ListNucleiAlso) read the templates of an id through sec_nuclei_templates_template, generic
// plan included, with no walk of the table.
//
// Not pinned: how the generic plan finds the matching keys. A generic plan cannot know which
// filters are empty, so it walks sec_nuclei_templates for them (a Seq Scan, as measured on the
// real data, task 14); only the shape after the limit is the statement's own.
func TestTemplatesUseIndexesInAGenericPlan(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sec_nuclei_templates (source_id, path, template_id, name, severity, tags, tag_keys,
			cve_ids, runs, body, sha256, fingerprint, check_changed_at, changed_in_read, state, reasons)
		SELECT 1 + g % 2, 'p/' || g || '.yaml', 'id-' || g, 'name ' || g, (ARRAY['info','low','medium','high','critical'])[1 + g % 5],
			ARRAY['Tag' || (g % 500), 'common'], ARRAY['tag' || (g % 500), 'common'], ARRAY['CVE-2023-' || (10000 + g)],
			ARRAY['http'], 'b' || g, 's' || g, 'f' || g, now() - g * interval '1 minute', g % 7 = 0,
			(ARRAY['held','published','disallowed'])[1 + g % 3], ARRAY['new']
		FROM generate_series(1, 20000) g`); err != nil {
		t.Fatal(err)
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(ctx, `ANALYZE sec_nuclei_templates`); err != nil {
		t.Fatal(err)
	}
	pl := &genericPlans{c: c, t: t}
	ps := &Store{db: s.db, q: dbq.New(pl)}
	plans := func(mode string, f NucleiFilter, page int64) (list, counts string) {
		t.Helper()
		if _, err := c.ExecContext(ctx, `SET plan_cache_mode = `+mode); err != nil {
			t.Fatal(err)
		}
		pl.plans = nil
		if _, _, err := ps.NucleiTemplates(ctx, f, page); err != nil {
			t.Fatal(err)
		}
		if _, err := ps.NucleiStateCounts(ctx, f); err != nil {
			t.Fatal(err)
		}
		if len(pl.plans) != 2 {
			t.Fatalf("%d plans", len(pl.plans))
		}
		return pl.plans[0], pl.plans[1]
	}
	for _, tc := range []struct {
		name string
		f    NucleiFilter
		page int64
	}{
		{"no filter", NucleiFilter{}, 1},
		{"no filter, a deep page", NucleiFilter{}, 300},
		{"by change", NucleiFilter{Sort: "changed"}, 1},
		{"a source and a state", NucleiFilter{Source: "wordpress", State: "held"}, 1},
		{"a tag", NucleiFilter{Tag: "TAG7"}, 1},
		{"a CVE", NucleiFilter{CVE: "cve-2023-10007"}, 1},
		{"a folder and a severity", NucleiFilter{Folder: "p/1", Severity: "high"}, 1},
	} {
		list, counts := plans("force_generic_plan", tc.f, tc.page)
		if !strings.Contains(list, "Index Scan using sec_nuclei_templates_pkey on sec_nuclei_templates t") {
			t.Errorf("%s: the page's rows are not read by their key:\n%s", tc.name, list)
		}
		for what, p := range map[string]string{"list": list, "counts": counts} {
			if strings.Contains(p, "unnest g") { // the tags (the reason filter unnests the reasons, "unnest r")
				t.Errorf("%s: the %s's generic plan unnests the tags:\n%s", tc.name, what, p)
			}
		}
	}
	for _, tc := range []struct {
		name, index string
		f           NucleiFilter
	}{
		{"a tag", "sec_nuclei_templates_tags", NucleiFilter{Tag: "TAG7"}},
		{"a CVE", "sec_nuclei_templates_cves", NucleiFilter{CVE: "cve-2023-10007"}},
	} {
		list, counts := plans("force_custom_plan", tc.f, 1)
		// the allow or disallow of everything the filter matches reads the matches and counts them
		pl.plans = nil
		if _, err := ps.q.NucleiFilterTemplates(ctx, dbq.NucleiFilterTemplatesParams(tc.f.params())); err != nil {
			t.Fatal(err)
		}
		if _, err := ps.q.CountNucleiTemplates(ctx, tc.f.params()); err != nil {
			t.Fatal(err)
		}
		for what, p := range map[string]string{"list": list, "counts": counts, "filter": pl.plans[0], "count": pl.plans[1]} {
			if !strings.Contains(p, tc.index) {
				t.Errorf("%s: the %s's custom plan does not read %s:\n%s", tc.name, what, tc.index, p)
			}
		}
	}

	// A decision's facts and a template's other files with its id are read by the id, in the
	// generic plan too.
	if _, err := c.ExecContext(ctx, `SET plan_cache_mode = force_generic_plan`); err != nil {
		t.Fatal(err)
	}
	pl.plans = nil
	if _, err := nucleiFacts(ctx, ps.q, []int32{2}, []string{"id-7"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.q.ListNucleiAlso(ctx, dbq.ListNucleiAlsoParams{TemplateID: "id-7", SourceID: 2, Path: "p/7.yaml"}); err != nil {
		t.Fatal(err)
	}
	for i, p := range pl.plans {
		if !strings.Contains(p, "sec_nuclei_templates_template") || strings.Contains(p, "Seq Scan on sec_nuclei_templates") {
			t.Errorf("statement %d does not read the templates by their id:\n%s", i, p)
		}
	}
}
