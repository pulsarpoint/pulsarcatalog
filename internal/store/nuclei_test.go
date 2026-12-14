package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	for _, l := range []int64{lockNuclei, lockNucleiSources, lockNucleiPushes, lockNucleiMake, lockNucleiStaging} {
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

// waitFor polls cond until it holds; the bound only keeps a broken test from hanging.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !cond(); {
		if time.Now().After(end) {
			t.Fatalf("waited 30 s for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// xminOf is the transaction that last wrote a row of table (source 2, path).
func xminOf(t *testing.T, s *Store, table, path string) string {
	t.Helper()
	var x string
	if err := s.db.QueryRowContext(t.Context(), `SELECT xmin::text FROM `+table+` WHERE source_id = 2 AND path = $1`, path).Scan(&x); err != nil {
		t.Fatalf("%s %s: %v", table, path, err)
	}
	return x
}

// stagedRows counts the rows of the staging tables (any source).
func stagedRows(t *testing.T, s *Store) int {
	t.Helper()
	return countRows(t, s, `SELECT (SELECT count(*) FROM sec_nuclei_staged_templates) + (SELECT count(*) FROM sec_nuclei_staged_contents)
		+ (SELECT count(*) FROM sec_nuclei_staged_files)`)
}

// liveRows is every live row of source 2 with the transaction that wrote it, in text.
func liveRows(t *testing.T, s *Store) string {
	t.Helper()
	var got string
	if err := s.db.QueryRowContext(t.Context(), `SELECT string_agg(r, ' ' ORDER BY r) FROM (
			SELECT 't:' || path || ':' || xmin::text AS r FROM sec_nuclei_templates WHERE source_id = 2
			UNION ALL SELECT 'c:' || path || ':' || xmin::text FROM sec_nuclei_contents WHERE source_id = 2
			UNION ALL SELECT 'f:' || path || ':' || xmin::text FROM sec_nuclei_files WHERE source_id = 2
			UNION ALL SELECT 'r:' || commit || ':' || xmin::text FROM sec_nuclei_reads WHERE source_id = 2) x`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

// A decision made while an archive streams does not wait for it, whether it is about a template
// of another source or of the source being read; the import then applies on top of it.
func TestADecisionDoesNotWaitForTheArchive(t *testing.T) {
	s := newStore(t)
	importInto(t, s, 1, "o1", t0, feed([]nuclei.Template{tmpl("o.yaml", "bo", "o")}, nil, nuclei.Report{}))
	set := []nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"), tmpl("c.yaml", "bc", "c")}
	importInto(t, s, 2, "w1", t0, feed(set, nil, nuclei.Report{}))
	t1 := t0.Add(time.Hour)
	decideNow := func(id int32, path, action string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		return s.DecideNucleiTemplate(ctx, id, path, action, seenOne(t, s, id, path), "ann", t1)
	}
	streaming := false
	var other, same error
	importInto(t, s, 2, "w2", t1, func(sink nuclei.Sink) (nuclei.Report, error) {
		if err := sink.Templates(set[:1]); err != nil {
			return nuclei.Report{}, err
		}
		streaming = true
		other = decideNow(1, "o.yaml", "allow")
		same = decideNow(2, "a.yaml", "disallow")
		if err := sink.Templates(set[1:]); err != nil {
			return nuclei.Report{}, err
		}
		return nuclei.Report{}, nil
	})
	if !streaming {
		t.Fatal("the read never streamed")
	}
	if other != nil || same != nil {
		t.Fatalf("a decision while the archive streams: another source %v, the same source %v", other, same)
	}
	if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions WHERE (source_id, template_id, decision) IN ((1, 'o', 'allow'), (2, 'a', 'disallow'))`); n != 2 {
		t.Errorf("%d of the 2 decisions stored", n)
	}
	wantState(t, s, 1, "o.yaml", "published", "")
	wantState(t, s, 2, "a.yaml", "disallowed", "")
	wantState(t, s, 2, "b.yaml", "held", "new")
}

// A read again writes only what changed: an untouched template, its content and an untouched
// helper file keep the transaction that wrote them.
func TestAnUnchangedTemplateIsNotWrittenAgain(t *testing.T) {
	s := newStore(t)
	help := helperFile("helpers/x.txt", "x")
	first := feed([]nuclei.Template{
		tmpl("same.yaml", "bs", "s"), tmpl("helped.yaml", "bh", "h", "helpers/x.txt"), tmpl("check.yaml", "bc", "c"),
		tmpl("info.yaml", "bi", "i"), tmpl("gone.yaml", "bg", "g"),
	}, []nuclei.File{help}, nuclei.Report{})
	mustWrite(t, s, "c1", t0, first)
	// read again unchanged: the flag of a change in the last read falls on every template (the
	// one write a template gets that did not change)
	mustWrite(t, s, "c1", t0.Add(time.Minute), first)
	before := map[string]string{
		"t:same": xminOf(t, s, "sec_nuclei_templates", "same.yaml"), "c:same": xminOf(t, s, "sec_nuclei_contents", "same.yaml"),
		"t:helped": xminOf(t, s, "sec_nuclei_templates", "helped.yaml"), "f:x": xminOf(t, s, "sec_nuclei_files", "helpers/x.txt"),
	}
	t1 := t0.Add(time.Hour)
	counts := mustWrite(t, s, "c2", t1, feed([]nuclei.Template{
		tmpl("same.yaml", "bs", "s"), tmpl("helped.yaml", "bh", "h", "helpers/x.txt"), tmpl("check.yaml", "bc2", "c2"),
		tmpl("info.yaml", "bi", "i2"), tmpl("new.yaml", "bn", "n"),
	}, []nuclei.File{help}, nuclei.Report{}))
	if !reflect.DeepEqual(counts, NucleiCounts{Templates: 5, New: 1, ChangedCheck: 1, ChangedInfo: 1, Gone: 1, Helpers: 1}) {
		t.Errorf("counts %+v", counts)
	}
	after := map[string]string{
		"t:same": xminOf(t, s, "sec_nuclei_templates", "same.yaml"), "c:same": xminOf(t, s, "sec_nuclei_contents", "same.yaml"),
		"t:helped": xminOf(t, s, "sec_nuclei_templates", "helped.yaml"), "f:x": xminOf(t, s, "sec_nuclei_files", "helpers/x.txt"),
	}
	for k, x := range before {
		if after[k] != x {
			t.Errorf("%s was written again (xmin %s, then %s)", k, x, after[k])
		}
	}
	if got := paths(t, s); got != "check.yaml,helped.yaml,info.yaml,new.yaml,same.yaml" {
		t.Errorf("paths %s", got)
	}
	for path, want := range map[string]tplRow{
		"same.yaml":  {Fingerprint: hexSum(hexSum("bs")), CheckChanged: t0},
		"check.yaml": {Fingerprint: hexSum(hexSum("bc2")), CheckChanged: t1, ChangedInRead: true},
		"info.yaml":  {Fingerprint: hexSum(hexSum("bi")), CheckChanged: t0},
		"new.yaml":   {Fingerprint: hexSum(hexSum("bn")), CheckChanged: t1, ChangedInRead: true},
	} {
		if got := rowOf(t, s, path); got.Fingerprint != want.Fingerprint || !got.CheckChanged.Equal(want.CheckChanged) || got.ChangedInRead != want.ChangedInRead {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
	}
	var sha, content string
	if err := s.db.QueryRowContext(t.Context(), `SELECT t.sha256, convert_from(c.content, 'UTF8') FROM sec_nuclei_templates t
		JOIN sec_nuclei_contents c USING (source_id, path) WHERE t.source_id = 2 AND t.path = 'info.yaml'`).Scan(&sha, &content); err != nil {
		t.Fatal(err)
	}
	if sha != hexSum("i2") || content != "i2" {
		t.Errorf("info.yaml: sha %s, content %q", sha, content)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows after the import", n)
	}
}

// The time a template's check last changed, and the flag of a change in the last read, across
// reads again: kept while the fingerprint is the one it had, moved when it changes (its body, or
// a helper file it names), and the flag falls back once a read finds it unchanged.
func TestTheCheckTimeSurvivesAReadAgain(t *testing.T) {
	s := newStore(t)
	read := func(body, helper string) func(nuclei.Sink) (nuclei.Report, error) {
		return feed([]nuclei.Template{tmpl("plain.yaml", body, "p-"+body), tmpl("helped.yaml", "bh", "h", "helpers/x.txt")},
			[]nuclei.File{helperFile("helpers/x.txt", helper)}, nuclei.Report{})
	}
	t1, t2, t3, t4 := t0, t0.Add(time.Hour), t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	want := func(step string, at time.Time, changed bool) {
		t.Helper()
		for _, p := range []string{"plain.yaml", "helped.yaml"} {
			if got := rowOf(t, s, p); !got.CheckChanged.Equal(at) || got.ChangedInRead != changed {
				t.Errorf("%s: %s %+v, want %v %v", step, p, got, at, changed)
			}
		}
	}
	mustWrite(t, s, "c1", t1, read("b1", "x1"))
	want("the first read", t1, true)
	mustWrite(t, s, "c2", t2, read("b1", "x1"))
	want("unchanged", t1, false)
	mustWrite(t, s, "c3", t3, read("b2", "x2"))
	want("the body and the helper changed", t3, true)
	mustWrite(t, s, "c4", t4, read("b2", "x2"))
	want("unchanged again", t3, false)
}

// Whether a template's check changed in the last read does not come from the read's time: two
// reads of the same set at the same millisecond leave no template flagged.
func TestTheChangedFlagDoesNotDependOnTheClock(t *testing.T) {
	s := newStore(t)
	read := feed([]nuclei.Template{tmpl("plain.yaml", "bp", "p"), tmpl("helped.yaml", "bh", "h", "helpers/x.txt")},
		[]nuclei.File{helperFile("helpers/x.txt", "x")}, nuclei.Report{})
	mustWrite(t, s, "c1", t0, read)
	mustWrite(t, s, "c1", t0, read)
	for _, p := range []string{"plain.yaml", "helped.yaml"} {
		if got := rowOf(t, s, p); got.ChangedInRead || !got.CheckChanged.Equal(t0) {
			t.Errorf("%s after the same set again: %+v", p, got)
		}
	}
}

func TestAStoppedImportLeavesNoStagedRows(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")},
		[]nuclei.File{helperFile("helpers/x.txt", "x")}, nuclei.Report{}))
	live := liveRows(t, s)
	_, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("a.yaml", "ba2", "a2"), tmpl("n.yaml", "bn", "n")},
		[]nuclei.File{helperFile("helpers/x.txt", "x2")}, nuclei.Report{Rejected: []nuclei.Rejected{{Path: "b.yaml", Why: "not YAML"}}}))
	if !errors.Is(err, ErrNucleiStopped) {
		t.Fatalf("err %v", err)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
	if got := liveRows(t, s); got != live {
		t.Errorf("the live rows changed:\n%s\nwas\n%s", got, live)
	}
}

func TestAFailedReadLeavesNoStagedRows(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")},
		[]nuclei.File{helperFile("helpers/x.txt", "x")}, nuclei.Report{}))
	live := liveRows(t, s)
	boom := errors.New("the archive broke off")
	_, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, func(sink nuclei.Sink) (nuclei.Report, error) {
		if err := sink.Templates([]nuclei.Template{tmpl("a.yaml", "ba2", "a2")}); err != nil {
			return nuclei.Report{}, err
		}
		if err := sink.File(helperFile("helpers/x.txt", "x2")); err != nil {
			return nuclei.Report{}, err
		}
		return nuclei.Report{}, boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
	if got := liveRows(t, s); got != live {
		t.Errorf("the live rows changed:\n%s\nwas\n%s", got, live)
	}
}

// The rows that did not change leave the staging before lockNuclei is taken: under the lock only
// what changed, what is new and what is gone is left to write. A read again of the same commit
// stages nothing under the lock (measured on WordPress before: 12.2 s under lockNuclei for no
// change, 5.5 s of it comparing 95,454 templates, 2.5 s their contents).
func TestOnlyWhatChangedIsLeftForTheLock(t *testing.T) {
	s := newStore(t)
	help, licence := helperFile("helpers/x.txt", "x"), nuclei.File{Path: "LICENSE", Kind: "licence", SHA256: hexSum("l"), Content: []byte("l")}
	set := []nuclei.Template{tmpl("same.yaml", "bs", "s"), tmpl("helped.yaml", "bh", "h", "helpers/x.txt"), tmpl("check.yaml", "bc", "c"),
		tmpl("info.yaml", "bi", "i"), tmpl("gone.yaml", "bg", "g")}
	mustWrite(t, s, "c1", t0, feed(set, []nuclei.File{help, licence}, nuclei.Report{}))
	mustWrite(t, s, "c1", t0.Add(time.Minute), feed(set, []nuclei.File{help, licence}, nuclei.Report{})) // the flags of the first read fall
	var left []string
	s.beforeNucleiLock = func(tx *sql.Tx) {
		left = nil
		rows, err := tx.QueryContext(t.Context(), `SELECT 't:' || path FROM sec_nuclei_staged_templates WHERE source_id = 2
			UNION ALL SELECT 'c:' || path FROM sec_nuclei_staged_contents WHERE source_id = 2
			UNION ALL SELECT 'f:' || path FROM sec_nuclei_staged_files WHERE source_id = 2 ORDER BY 1`)
		if err != nil {
			t.Error(err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				t.Error(err)
			}
			left = append(left, p)
		}
	}
	mustWrite(t, s, "c1", t0.Add(2*time.Minute), feed(set, []nuclei.File{help, licence}, nuclei.Report{}))
	if len(left) != 0 {
		t.Errorf("the same commit read again left %v for the lock", left)
	}
	counts := mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{
		tmpl("same.yaml", "bs", "s"), tmpl("helped.yaml", "bh", "h", "helpers/x.txt"), tmpl("check.yaml", "bc2", "c2"),
		tmpl("info.yaml", "bi", "i2"), tmpl("new.yaml", "bn", "n"),
	}, []nuclei.File{helperFile("helpers/x.txt", "x"), {Path: "LICENSE", Kind: "licence", SHA256: hexSum("l2"), Content: []byte("l2")}}, nuclei.Report{}))
	if got := strings.Join(left, " "); got != "c:check.yaml c:info.yaml c:new.yaml f:LICENSE t:check.yaml t:info.yaml t:new.yaml" {
		t.Errorf("left for the lock: %s", got)
	}
	if !reflect.DeepEqual(counts, NucleiCounts{Templates: 5, New: 1, ChangedCheck: 1, ChangedInfo: 1, Gone: 1, Helpers: 1}) {
		t.Errorf("counts %+v", counts)
	}
	if got := paths(t, s); got != "check.yaml,helped.yaml,info.yaml,new.yaml,same.yaml" {
		t.Errorf("paths %s", got)
	}
	if n := countRows(t, s, `SELECT count(*) FROM sec_nuclei_contents WHERE source_id = 2 AND path = 'gone.yaml'`); n != 0 {
		t.Errorf("the gone template's content stayed")
	}
	if n := countRows(t, s, `SELECT count(*) FROM sec_nuclei_files WHERE source_id = 2 AND path = 'LICENSE' AND content = 'l2'`); n != 1 {
		t.Errorf("the licence was not replaced")
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
}

// The planner is told how many rows were staged before the difference is worked out under the
// lock. A vacuum of the staging tables after an import deleted its rows leaves them pages and no
// rows in pg_class; planned on that, the deletion of the gone rows compared every live row with
// every staged one (95,454 squared on the WordPress source: 256 s of a 263 s hold of lockNuclei,
// measured).
func TestTheStagedRowsAreCountedForThePlanner(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	for _, stmt := range []string{
		`INSERT INTO sec_nuclei_staged_templates (source_id, path, template_id, name, severity, authors, tags, tag_keys, cve_ids, verified,
			runs, unknown_keys, workflow, signature_line, sha256, body, helpers, missing_helpers, fingerprint, bytes)
		 SELECT 9, 'p' || n, 'id', 'n', 'info', '{}', '{}', '{}', '{}', false, '{}', '{}', false, false, 's', 'b', '{}', '{}', 'f', 1
		 FROM generate_series(1, 300) n`,
		`INSERT INTO sec_nuclei_staged_contents (source_id, path, content, info) SELECT 9, 'p' || n, '\x00'::bytea, '{}' FROM generate_series(1, 300) n`,
		`INSERT INTO sec_nuclei_staged_files (source_id, path, kind, sha256, bytes, content) SELECT 9, 'p' || n, 'helper', 's', 1, '\x00'::bytea FROM generate_series(1, 300) n`,
		`DELETE FROM sec_nuclei_staged_templates`, `DELETE FROM sec_nuclei_staged_contents`, `DELETE FROM sec_nuclei_staged_files`,
		`VACUUM (TRUNCATE false) sec_nuclei_staged_templates, sec_nuclei_staged_contents, sec_nuclei_staged_files`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	counted := func() string {
		t.Helper()
		var got string
		if err := s.db.QueryRowContext(ctx, `SELECT string_agg(relname || ':' || (relpages > 0)::text || ':' || reltuples::bigint::text, ' ' ORDER BY relname)
			FROM pg_class WHERE relkind = 'r' AND relname LIKE 'sec_nuclei_staged_%'`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := counted(); got != "sec_nuclei_staged_contents:true:0 sec_nuclei_staged_files:true:0 sec_nuclei_staged_templates:true:0" {
		t.Fatalf("the trap is not set: %s", got)
	}
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"), tmpl("c.yaml", "bc", "c")},
		[]nuclei.File{helperFile("helpers/x.txt", "x"), helperFile("helpers/y.txt", "y")}, nuclei.Report{}))
	if got := counted(); got != "sec_nuclei_staged_contents:true:3 sec_nuclei_staged_files:true:2 sec_nuclei_staged_templates:true:3" {
		t.Errorf("what the planner was told: %s", got)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
}

// Two sources stream at the same time, each waiting in its read until the other has staged a
// batch: both commit, and neither holds the other's rows (the same path in both included).
func TestTwoSourcesImportAtOnce(t *testing.T) {
	s := newStore(t)
	staged := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	sets := [2][]nuclei.Template{
		{tmpl("same.yaml", "b-o", "o"), tmpl("only-o.yaml", "b-oo", "oo")},
		{tmpl("same.yaml", "b-w", "w"), tmpl("only-w.yaml", "b-ww", "ww")},
	}
	errs := make(chan error, 2)
	for me := range 2 {
		src, err := s.NucleiSource(t.Context(), int32(me+1))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, err := s.WriteNucleiRead(t.Context(), NucleiWrite{Source: src, Commit: fmt.Sprint("c", me), At: t0}, func(sink nuclei.Sink) (nuclei.Report, error) {
				if err := sink.Templates(sets[me][:1]); err != nil {
					return nuclei.Report{}, err
				}
				close(staged[me])
				select {
				case <-staged[1-me]:
				case <-time.After(5 * time.Second): // the bound only keeps a broken test from hanging
					return nuclei.Report{}, fmt.Errorf("source %d: the other source staged nothing while this one streamed", me+1)
				}
				return nuclei.Report{}, sink.Templates(sets[me][1:])
			})
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	var got string
	if err := s.db.QueryRowContext(t.Context(), `SELECT string_agg(t.source_id || ':' || t.path || ':' || convert_from(c.content, 'UTF8'), ' '
		ORDER BY t.source_id, t.path) FROM sec_nuclei_templates t JOIN sec_nuclei_contents c USING (source_id, path)`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "1:only-o.yaml:oo 1:same.yaml:o 2:only-w.yaml:ww 2:same.yaml:w" {
		t.Errorf("rows %s", got)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
}

// Two reads of one source at once (the schedule's lock of the source left out): the second
// waits for the first, and what is stored is the second's set, whole.
func TestTwoReadsOfOneSourceDoNotMix(t *testing.T) {
	s := newStore(t)
	src, err := s.NucleiSource(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := s.WriteNucleiRead(t.Context(), NucleiWrite{Source: src, Commit: "c1", At: t0}, func(sink nuclei.Sink) (nuclei.Report, error) {
			if err := sink.Templates([]nuclei.Template{tmpl("same.yaml", "b1", "one"), tmpl("first.yaml", "bf", "f")}); err != nil {
				return nuclei.Report{}, err
			}
			close(started)
			<-release
			return nuclei.Report{}, sink.Templates([]nuclei.Template{tmpl("first2.yaml", "bf2", "f2")})
		})
		first <- err
	}()
	<-started
	second := make(chan error, 1)
	go func() {
		_, err := s.WriteNucleiRead(t.Context(), NucleiWrite{Source: src, Commit: "c2", At: t0.Add(time.Hour)},
			feed([]nuclei.Template{tmpl("same.yaml", "b2", "two"), tmpl("second.yaml", "bs", "s")}, nil, nuclei.Report{}))
		second <- err
	}()
	waitFor(t, "the second read to wait for the first", func() bool {
		return len(second) == 1 || countRows(t, s, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) == 1
	})
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("the first read: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("the second read: %v", err)
	}
	if got := paths(t, s); got != "same.yaml,second.yaml" {
		t.Errorf("paths %s", got)
	}
	var content string
	if err := s.db.QueryRowContext(t.Context(), `SELECT convert_from(content, 'UTF8') FROM sec_nuclei_contents WHERE source_id = 2 AND path = 'same.yaml'`).Scan(&content); err != nil || content != "two" {
		t.Errorf("same.yaml holds %q (%v)", content, err)
	}
	if src, _ := s.NucleiSource(t.Context(), 2); src.ImportedCommit != "c2" {
		t.Errorf("imported %q", src.ImportedCommit)
	}
}

// A source removed while its archive streams: the removal does not wait for the archive, and
// the import then finds no source and writes nothing.
func TestASourceRemovedWhileItsArchiveStreams(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	var removed error
	_, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, func(sink nuclei.Sink) (nuclei.Report, error) {
		if err := sink.Templates([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}); err != nil {
			return nuclei.Report{}, err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		removed = s.RemoveNucleiSource(ctx, 2)
		return nuclei.Report{}, nil
	})
	if removed != nil {
		t.Fatalf("the removal while the archive streams: %v", removed)
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("the import of a removed source: %v", err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM sec_nuclei_templates WHERE source_id = 2`); n != 0 {
		t.Errorf("%d templates of the removed source", n)
	}
	if n := stagedRows(t, s); n != 0 {
		t.Errorf("%d staged rows", n)
	}
}

// While an import is being written (lockNuclei held by another session), a decision waits at
// most nucleiWait, then says so, and nothing is written.
func TestADecisionSaysWhenAnImportIsBeingWritten(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	seen := seenOne(t, s, 2, "a.yaml")
	rev := revisionOf(t, s)
	c, err := s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ExecContext(t.Context(), `SELECT pg_advisory_lock($1)`, lockNuclei); err != nil {
		t.Fatal(err)
	}
	s.SetNucleiWait(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := s.DecideNucleiTemplate(ctx, 2, "a.yaml", "allow", seen, "ann", t0); !errors.Is(err, ErrNucleiWriting) {
		t.Fatalf("a decision while an import is written: %v", err)
	}
	if _, err := c.ExecContext(t.Context(), `SELECT pg_advisory_unlock($1)`, lockNuclei); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions`); n != 0 || revisionOf(t, s) != rev {
		t.Errorf("written: %d decisions, revision %d (was %d)", n, revisionOf(t, s), rev)
	}
	wantState(t, s, 2, "a.yaml", "held", "new")
	// once the import is written, the same decision goes through
	if err := s.DecideNucleiTemplate(t.Context(), 2, "a.yaml", "allow", seen, "ann", t0); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 2, "a.yaml", "published", "")
}

// The wait may be set while writes run on other goroutines (a test sets it after the service
// has started its pushes): run under -race, a plain field is a data race.
func TestTheWaitCanBeSetWhileWritesRun(t *testing.T) {
	s := newStore(t)
	done := make(chan error)
	go func() {
		var err error
		for range 40 {
			if _, err = s.ClearNucleiPending(t.Context(), 0, 0); err != nil {
				break
			}
		}
		done <- err
	}()
	for i := range 200 {
		s.SetNucleiWait(time.Duration(i+1) * time.Second)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A row whose only difference from the archive is a column other than the file's sha256 and the
// fingerprint (its name, the order of its tags, its tag keys) is written again by a read of the
// same set: the prune before the lock and the update under it test the same columns. The rows
// with no difference keep the transaction that wrote them.
func TestEveryReadFilledColumnIsComparedNotOnlyTheSHA(t *testing.T) {
	s := newStore(t)
	set := feed([]nuclei.Template{tmpl("named.yaml", "bn", "n"), tmpl("tagged.yaml", "bt", "t"), tmpl("keyed.yaml", "bk", "k"),
		tmpl("same.yaml", "bs", "s")}, nil, nuclei.Report{})
	mustWrite(t, s, "c1", t0, set)
	mustWrite(t, s, "c1", t0.Add(time.Minute), set) // the flags of the first read fall
	read := func(path string) string {
		t.Helper()
		var got string
		if err := s.db.QueryRowContext(t.Context(), `SELECT name || '|' || array_to_string(tags, ',') || '|' || array_to_string(tag_keys, ',')
			FROM sec_nuclei_templates WHERE source_id = 2 AND path = $1`, path).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := map[string]string{}
	for _, p := range []string{"named.yaml", "tagged.yaml", "keyed.yaml", "same.yaml"} {
		want[p] = read(p)
	}
	for _, stmt := range []string{
		`UPDATE sec_nuclei_templates SET name = 'renamed by hand' WHERE source_id = 2 AND path = 'named.yaml'`,
		`UPDATE sec_nuclei_templates SET tags = ARRAY(SELECT x FROM unnest(tags) WITH ORDINALITY AS u(x, i) ORDER BY i DESC) WHERE source_id = 2 AND path = 'tagged.yaml'`,
		`UPDATE sec_nuclei_templates SET tag_keys = '{}' WHERE source_id = 2 AND path = 'keyed.yaml'`,
	} {
		if _, err := s.db.ExecContext(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	before := map[string]string{}
	for p := range want {
		before[p] = xminOf(t, s, "sec_nuclei_templates", p)
	}
	if read("tagged.yaml") == want["tagged.yaml"] {
		t.Fatal("the tags were not reordered")
	}
	counts := mustWrite(t, s, "c1", t0.Add(time.Hour), set)
	if counts.ChangedCheck != 0 || counts.ChangedInfo != 0 || counts.New != 0 || counts.Gone != 0 {
		t.Errorf("counts %+v", counts)
	}
	for p, w := range want {
		if got := read(p); got != w {
			t.Errorf("%s: %q, the archive says %q", p, got, w)
		}
		rewritten := xminOf(t, s, "sec_nuclei_templates", p) != before[p]
		if rewritten != (p != "same.yaml") {
			t.Errorf("%s: written again %v", p, rewritten)
		}
	}
}

// F2 of the final review: a template kept before whose path the read now refuses by the path
// rule (a backslash, a control character, over 1,024 bytes) is named by the read quoted and
// cut, and matched by the sha256 of its whole path: the import stops as for any template it
// would lose.
func TestAKeptPathThePathRuleNowRefusesStopsTheImport(t *testing.T) {
	s := newStore(t)
	slash, long := `http\a.yaml`, "http/"+strings.Repeat("x", 1500)+".yaml"
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), with(tmpl(slash, "bs", "s"), func(x *nuclei.Template) { x.Info = []byte(`{}`) }),
		tmpl(long, "bl", "l")}, nil, nuclei.Report{}))
	refused := func(p string) nuclei.Rejected {
		return nuclei.Rejected{Path: fmt.Sprintf("%q", nuclei.Cut(p, 200)), Why: "the path breaks the rule", PathSHA256: hexSum(p)}
	}
	counts, err := writeRead(t, s, "c2", t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{refused(slash), refused(long), refused("never/kept\n.yaml")}}))
	if !errors.Is(err, ErrNucleiStopped) || counts.RejectedKept != 2 || counts.Rejected != 3 {
		t.Fatalf("counts %+v, err %v", counts, err)
	}
	if got := paths(t, s); got != "a.yaml,"+long+","+slash {
		t.Errorf("paths %.80s", got)
	}
}

// F6 of the final review: a stopped import's report counts the published templates that would
// leave the targets: the rejected ones that were kept and the gone ones, published, of a source
// that publishes (none while it does not: the targets get nothing of it).
func TestAStopReportCountsThePublishedTemplatesThatLeave(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"), tmpl("c.yaml", "bc", "c"),
		tmpl("d.yaml", "bd", "d")}, nil, nuclei.Report{}))
	for _, p := range []string{"a.yaml", "b.yaml", "c.yaml"} {
		decide(t, s, 2, p, "allow")
	}
	leaving := func(commit string) any {
		t.Helper()
		// b (published) and d (held) are rejected, c (published) is gone, a stays
		_, err := writeRead(t, s, commit, t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil,
			nuclei.Report{Rejected: []nuclei.Rejected{{Path: "b.yaml", Why: "not YAML"}, {Path: "d.yaml", Why: "not YAML"}}}))
		if !errors.Is(err, ErrNucleiStopped) {
			t.Fatalf("%s: %v", commit, err)
		}
		src, _ := s.NucleiSource(t.Context(), 2)
		var stop map[string]any
		if err := json.Unmarshal(src.StoppedReport, &stop); err != nil {
			t.Fatal(err)
		}
		return stop["published_leaving"]
	}
	if got := leaving("c2"); got != float64(0) {
		t.Errorf("a source that does not publish: %v", got)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	src.Publishing = true
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	if got := leaving("c3"); got != float64(2) {
		t.Errorf("a source that publishes: %v, want 2 (b rejected, c gone)", got)
	}
}

// F7(b) of the final review: a statement of an import before lockNuclei that runs past the cap
// (statement_timeout) fails the import with an error that says so, and leaves nothing staged or
// stored. Here the import's ANALYZE waits for a lock another transaction holds on the staging.
func TestAnImportThatRunsPastItsCapBeforeTheLockFails(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	s.nucleiReadTimeout = 200 * time.Millisecond
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(t.Context(), `LOCK TABLE sec_nuclei_staged_templates IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // bounds the run without a cap
	defer cancel()
	src, _ := s.NucleiSource(ctx, 2)
	_, err = s.WriteNucleiRead(ctx, NucleiWrite{Source: src, Commit: "c2", At: t0.Add(time.Hour)},
		feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	if err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "statement_timeout") || !strings.Contains(err.Error(), "nothing was stored") {
		t.Fatalf("err %v (ctx %v)", err, ctx.Err())
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT (SELECT count(*) FROM sec_nuclei_staged_templates) + (SELECT count(*) FROM sec_nuclei_staged_contents)
		+ (SELECT count(*) FROM sec_nuclei_staged_files)`); n != 0 {
		t.Errorf("%d staged rows left", n)
	}
	if got := paths(t, s); got != "a.yaml" {
		t.Errorf("paths %s", got)
	}
	if src, _ := s.NucleiSource(t.Context(), 2); src.ImportedCommit != "c1" {
		t.Errorf("the source's commit %q", src.ImportedCommit)
	}
}

// F7(b): the cap is the import's before lockNuclei only: the writes under the lock run with the
// setting back at its default.
func TestTheCapIsResetBeforeTheLock(t *testing.T) {
	s := newStore(t)
	s.nucleiReadTimeout = 200 * time.Millisecond
	reached := false
	s.beforeNucleiLock = func(tx *sql.Tx) {
		reached = true
		var same bool
		if err := tx.QueryRowContext(t.Context(), `SELECT setting = reset_val FROM pg_settings WHERE name = 'statement_timeout'`).Scan(&same); err != nil || !same {
			t.Errorf("statement_timeout at the lock is not the default: %v %v", same, err)
		}
	}
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	if !reached {
		t.Error("the hook before the lock was not reached")
	}
}
