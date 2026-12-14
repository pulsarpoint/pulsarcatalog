package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// importInto writes a read of source id.
func importInto(t *testing.T, s *Store, id int32, commit string, at time.Time, read func(nuclei.Sink) (nuclei.Report, error)) {
	t.Helper()
	src, err := s.NucleiSource(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteNucleiRead(t.Context(), NucleiWrite{Source: src, Commit: commit, At: at}, read); err != nil {
		t.Fatal(err)
	}
}

// stateOf is a template's stored state and its reasons joined by ",".
func stateOf(t *testing.T, s *Store, id int32, path string) (string, string) {
	t.Helper()
	var state, reasons string
	err := s.db.QueryRowContext(t.Context(), `SELECT state, array_to_string(reasons, ',') FROM sec_nuclei_templates
		WHERE source_id = $1 AND path = $2`, id, path).Scan(&state, &reasons)
	if err != nil {
		t.Fatalf("%d %s: %v", id, path, err)
	}
	return state, reasons
}

func wantState(t *testing.T, s *Store, id int32, path, state, reasons string) {
	t.Helper()
	if gs, gr := stateOf(t, s, id, path); gs != state || gr != reasons {
		t.Errorf("%d %s: %s [%s], want %s [%s]", id, path, gs, gr, state, reasons)
	}
}

func revisionOf(t *testing.T, s *Store) int64 {
	t.Helper()
	r, err := s.NucleiRevision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func countRows(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// seenOne is what a template's page shows: the revision, the fingerprint and the kinds.
func seenOne(t *testing.T, s *Store, id int32, path string) NucleiSeen {
	t.Helper()
	seen, err := nucleiSeenOfTemplate(t.Context(), s.q, id, path)
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

// seenList is what a list shows: the revision, the count and the reads of its sources.
func seenList(t *testing.T, s *Store, f NucleiFilter) NucleiSeen {
	t.Helper()
	seen, err := nucleiSeenOfList(t.Context(), s.q, f)
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

func decide(t *testing.T, s *Store, id int32, path, action string) {
	t.Helper()
	if err := s.DecideNucleiTemplate(t.Context(), id, path, action, seenOne(t, s, id, path), "ann", t0); err != nil {
		t.Fatalf("%s %s: %v", action, path, err)
	}
}

func with(tp nuclei.Template, change func(*nuclei.Template)) nuclei.Template {
	change(&tp)
	return tp
}

func TestStatesAfterAnImport(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{
		tmpl("http/plain.yaml", "b1", "c1"),
		with(tmpl("code/run.yaml", "b2", "c2"), func(x *nuclei.Template) { x.Runs = []string{"code"} }),
		with(tmpl("http/intr.yaml", "b3", "c3"), func(x *nuclei.Template) { x.Tags = []string{"intrusive"} }),
		tmpl("dast/x.yaml", "b4", "c4"),
		with(tmpl("http/noisy.yaml", "b5", "c5"), func(x *nuclei.Template) { x.Tags = []string{"dos"} }),
		tmpl("http/skip.yaml", "b6", "c6"),
		with(tmpl("http/odd.yaml", "b7", "c7"), func(x *nuclei.Template) { x.UnknownKeys = []string{"magic"} }),
		tmpl("http/dup.yaml", "b8", "c8"),
		tmpl("cves/dup.yaml", "b9", "c9"),
		tmpl("http/helper.yaml", "b10", "c10", "helpers/none.txt"),
		with(tmpl("workflows/w.yaml", "b11", "c11"), func(x *nuclei.Template) { x.Workflow, x.Runs = true, []string{"workflows"} }),
	}
	rep := nuclei.Report{IgnoreTags: []string{"dos"}, IgnoreFiles: []string{"http/skip.yaml"}}
	importInto(t, s, 1, "c1", t0, feed(tpls, nil, rep))

	src, err := s.NucleiSource(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	rules := nuclei.Rules{DefaultPublish: src.DefaultPublish, RunsMode: src.RunsMode, Runs: src.Runs, HoldTags: src.HoldTags,
		HoldFolders: src.HoldFolders, IgnoreTags: src.Read.IgnoreTags, IgnoreFiles: src.Read.IgnoreFiles}
	for _, tp := range tpls {
		files := 1
		if tp.ID == "dup" {
			files = 2
		}
		var missing []string
		if tp.Path == "http/helper.yaml" {
			missing = []string{"helpers/none.txt"}
		}
		state, reasons := nuclei.Decide(rules, nuclei.Decision{}, nuclei.Facts{Path: tp.Path, Runs: tp.Runs, Tags: tp.Tags,
			UnknownKeys: tp.UnknownKeys, MissingHelpers: missing, Workflow: tp.Workflow, Fingerprint: rowOf1(t, s, tp.Path), FilesWithID: files})
		wantState(t, s, 1, tp.Path, state, strings.Join(reasons, ","))
	}
	// The same, written out.
	for path, want := range map[string][2]string{
		"http/plain.yaml": {"held", "new"}, "code/run.yaml": {"held", "runs:code"}, "http/intr.yaml": {"held", "tag:intrusive"},
		"dast/x.yaml": {"held", "folder:dast/"}, "http/noisy.yaml": {"held", "ignore-tag:dos"}, "http/skip.yaml": {"held", "ignore-file"},
		"http/odd.yaml": {"held", "unknown-key:magic"}, "http/dup.yaml": {"held", "id-shared"}, "cves/dup.yaml": {"held", "id-shared"},
		"http/helper.yaml": {"held", "helper-missing:helpers/none.txt"}, "workflows/w.yaml": {"workflow", ""},
	} {
		wantState(t, s, 1, path, want[0], want[1])
	}
}

// rowOf1 is the fingerprint of a template of source 1.
func rowOf1(t *testing.T, s *Store, path string) string {
	t.Helper()
	var fp string
	if err := s.db.QueryRowContext(t.Context(), `SELECT fingerprint FROM sec_nuclei_templates WHERE source_id = 1 AND path = $1`, path).Scan(&fp); err != nil {
		t.Fatal(err)
	}
	return fp
}

func TestAllowAndDisallowOne(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "a.yaml", "held", "new")
	before := revisionOf(t, s)

	decide(t, s, 2, "a.yaml", "allow")
	wantState(t, s, 2, "a.yaml", "published", "")
	wantState(t, s, 2, "b.yaml", "held", "new")
	if got := revisionOf(t, s); got != before+1 {
		t.Errorf("revision %d after %d", got, before)
	}
	var by, kind, fp string
	var at time.Time
	if err := s.db.QueryRowContext(t.Context(), `SELECT decision, fingerprint, decided_by, decided_at FROM nuclei_decisions
		WHERE source_id = 2 AND template_id = 'a'`).Scan(&kind, &fp, &by, &at); err != nil {
		t.Fatal(err)
	}
	if kind != "allow" || fp != rowOf(t, s, "a.yaml").Fingerprint || by != "ann" || !at.Equal(t0) {
		t.Errorf("decision %s %s %s %v", kind, fp, by, at)
	}

	decide(t, s, 2, "a.yaml", "disallow")
	wantState(t, s, 2, "a.yaml", "disallowed", "")
	decide(t, s, 2, "a.yaml", "reset")
	wantState(t, s, 2, "a.yaml", "held", "new")
	if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions`); n != 0 {
		t.Errorf("%d decisions after a reset", n)
	}
	if got := revisionOf(t, s); got != before+3 {
		t.Errorf("revision %d after %d", got, before)
	}
	var pending bool
	if err := s.db.QueryRowContext(t.Context(), `SELECT pending FROM nuclei_state`).Scan(&pending); err != nil || !pending {
		t.Errorf("pending %v %v", pending, err)
	}

	if err := s.DecideNucleiTemplate(t.Context(), 2, "none.yaml", "allow", seenOne(t, s, 2, "a.yaml"), "ann", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown template: %v", err)
	}
}

func TestAWorkflowCannotBeAllowed(t *testing.T) {
	s := newStore(t)
	w := with(tmpl("w.yaml", "bw", "w"), func(x *nuclei.Template) { x.Workflow, x.Runs = true, []string{"workflows"} })
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{w}, nil, nuclei.Report{}))
	err := s.DecideNucleiTemplate(t.Context(), 2, "w.yaml", "allow", seenOne(t, s, 2, "w.yaml"), "ann", t0)
	if !errors.Is(err, ErrNucleiWorkflow) || errors.Is(err, ErrNucleiStale) || errors.Is(err, ErrNotFound) {
		t.Errorf("err %v", err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions`); n != 0 {
		t.Errorf("%d decisions", n)
	}
	decide(t, s, 2, "w.yaml", "disallow")
	wantState(t, s, 2, "w.yaml", "disallowed", "runs:workflows")
}

func TestADisallowOutlivesItsTemplate(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("http/a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	decide(t, s, 2, "http/a.yaml", "disallow")
	mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	mustWrite(t, s, "c3", t0.Add(2*time.Hour), feed([]nuclei.Template{tmpl("b.yaml", "bb", "b"), tmpl("cves/a.yaml", "ba2", "a2")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "cves/a.yaml", "disallowed", "")
}

func TestAnAllowLapsesOnAChangedCheck(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	// Only info changes: still what was allowed.
	mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba", "a with other info")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "a.yaml", "published", "")
	// The check changes: held, even in a source that publishes by default.
	src, _ := s.NucleiSource(t.Context(), 2)
	src.DefaultPublish = true
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, s, "c3", t0.Add(2*time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba2", "a2")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "a.yaml", "held", "changed")
	// A fresh allow ends it.
	decide(t, s, 2, "a.yaml", "allow")
	wantState(t, s, 2, "a.yaml", "published", "")
}

func TestAMissingHelperHolds(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{tmpl("a.yaml", "ba", "a", "helpers/x.txt")}
	mustWrite(t, s, "c1", t0, feed(tpls, []nuclei.File{helperFile("helpers/x.txt", "x")}, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	wantState(t, s, 2, "a.yaml", "published", "")
	mustWrite(t, s, "c2", t0.Add(time.Hour), feed(tpls, nil, nuclei.Report{}))
	state, reasons := stateOf(t, s, 2, "a.yaml")
	list := strings.Split(reasons, ",")
	if state != "held" || !slices.Contains(list, "helper-missing:helpers/x.txt") || !slices.Contains(list, "changed") {
		t.Errorf("%s [%s]", state, reasons)
	}
}

func TestAStaleDecisionIsRefusedWhole(t *testing.T) {
	refused := func(t *testing.T, s *Store, rev int64, err error) {
		t.Helper()
		if !errors.Is(err, ErrNucleiStale) {
			t.Fatalf("err %v", err)
		}
		if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions WHERE decision = 'allow'`); n != 0 {
			t.Errorf("%d allows written", n)
		}
		if got := revisionOf(t, s); got != rev {
			t.Errorf("revision %d, want %d", got, rev)
		}
	}
	t.Run("an import replaced the check", func(t *testing.T) {
		s := newStore(t)
		mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
		seen := seenOne(t, s, 2, "a.yaml")
		mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba2", "a2")}, nil, nuclei.Report{}))
		rev := revisionOf(t, s)
		refused(t, s, rev, s.DecideNucleiTemplate(t.Context(), 2, "a.yaml", "allow", seen, "ann", t0))
	})
	t.Run("a new kind since the page was opened", func(t *testing.T) {
		s := newStore(t)
		mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
		seen := seenOne(t, s, 2, "a.yaml")
		mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{IgnoreFiles: []string{"a.yaml"}}))
		refused(t, s, revisionOf(t, s), s.DecideNucleiTemplate(t.Context(), 2, "a.yaml", "allow", seen, "ann", t0))
	})
	for _, f := range []NucleiFilter{{Source: "wordpress"}, {}} {
		t.Run(fmt.Sprintf("an import swapped a template of the list %+v", f), func(t *testing.T) {
			s := newStore(t)
			mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
			seen := seenList(t, s, f)
			if seen.Count != 2 {
				t.Fatalf("seen %+v", seen)
			}
			mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("c.yaml", "bc", "c")}, nil, nuclei.Report{}))
			if now := seenList(t, s, f); now.Count != seen.Count || now.Revision != seen.Revision {
				t.Fatalf("the count or the revision moved: %+v %+v", seen, now)
			}
			_, _, err := s.DecideNucleiTemplates(t.Context(), f, "allow", seen, "ann", t0)
			refused(t, s, seen.Revision, err)
		})
	}
	t.Run("the same commit read again with other content", func(t *testing.T) {
		s := newStore(t)
		f := NucleiFilter{Source: "wordpress"}
		mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
		seen := seenList(t, s, f)
		mustWrite(t, s, "c1", t0.Add(time.Hour), feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("c.yaml", "bc", "c")}, nil, nuclei.Report{}))
		if now := seenList(t, s, f); now.Count != seen.Count || now.Revision != seen.Revision || !maps.Equal(now.Reads, seen.Reads) {
			t.Fatalf("the count, the revision or the reads moved: %+v %+v", seen, now)
		}
		_, _, err := s.DecideNucleiTemplates(t.Context(), f, "allow", seen, "ann", t0)
		refused(t, s, seen.Revision, err)
	})
	t.Run("another source's import changed the list", func(t *testing.T) {
		s := newStore(t)
		f := NucleiFilter{Source: "wordpress"}
		importInto(t, s, 2, "w1", t0, feed([]nuclei.Template{tmpl("same.yaml", "bs", "s"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
		seen := seenList(t, s, f)
		importInto(t, s, 1, "o1", t0, feed([]nuclei.Template{tmpl("same.yaml", "bx", "x")}, nil, nuclei.Report{}))
		wantState(t, s, 2, "same.yaml", "held", "id-in:official")
		if now := seenList(t, s, f); now.Count != seen.Count || now.Revision != seen.Revision || !maps.Equal(now.Reads, seen.Reads) {
			t.Fatalf("the count, the revision or the reads moved: %+v %+v", seen, now)
		}
		_, _, err := s.DecideNucleiTemplates(t.Context(), f, "allow", seen, "ann", t0)
		refused(t, s, seen.Revision, err)
	})
	t.Run("another admin decided", func(t *testing.T) {
		s := newStore(t)
		mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
		seen := seenOne(t, s, 2, "a.yaml")
		list := seenList(t, s, NucleiFilter{})
		decide(t, s, 2, "b.yaml", "disallow")
		rev := revisionOf(t, s)
		refused(t, s, rev, s.DecideNucleiTemplate(t.Context(), 2, "a.yaml", "allow", seen, "ann", t0))
		_, _, err := s.DecideNucleiTemplates(t.Context(), NucleiFilter{}, "allow", list, "ann", t0)
		refused(t, s, rev, err)
		if err := s.SaveNucleiSource(t.Context(), NucleiSource{ID: 2, Name: "x", RunsMode: "hold_listed"}, true, seen.Revision); !errors.Is(err, ErrNucleiStale) {
			t.Errorf("a save: %v", err)
		}
		if src, _ := s.NucleiSource(t.Context(), 2); src.Name == "x" {
			t.Error("a stale save was written")
		}
	})
	t.Run("a wrong count", func(t *testing.T) {
		s := newStore(t)
		mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a")}, nil, nuclei.Report{}))
		seen := seenList(t, s, NucleiFilter{})
		seen.Count++
		_, _, err := s.DecideNucleiTemplates(t.Context(), NucleiFilter{}, "allow", seen, "ann", t0)
		refused(t, s, seen.Revision, err)
	})
}

func importsOf(t *testing.T, s *Store) int64 {
	t.Helper()
	n, err := s.NucleiImports(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The revision is what a person decided: an import never moves it (it is published and
// compared after a restore). The import counter moves instead, once per applied import.
func TestAnImportDoesNotRaiseTheRevision(t *testing.T) {
	s := newStore(t)
	rev, imports := revisionOf(t, s), importsOf(t, s)
	step := func(what string) {
		t.Helper()
		imports++
		if got := revisionOf(t, s); got != rev {
			t.Errorf("%s: revision %d, want %d", what, got, rev)
		}
		if got := importsOf(t, s); got != imports {
			t.Errorf("%s: imports %d, want %d", what, got, imports)
		}
	}
	importInto(t, s, 2, "w1", t0, feed([]nuclei.Template{tmpl("same.yaml", "bs", "s"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	step("a first import")
	importInto(t, s, 2, "w1", t0, feed([]nuclei.Template{tmpl("same.yaml", "bs", "s"), tmpl("c.yaml", "bc", "c")}, nil, nuclei.Report{}))
	step("the same commit again")
	seen := seenOne(t, s, 2, "c.yaml")
	importInto(t, s, 1, "o1", t0, feed([]nuclei.Template{tmpl("same.yaml", "bx", "x")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "same.yaml", "held", "id-in:official")
	step("an import that changes another source's states")
	// A decision on one template is bound to its fingerprint and kinds, not to the counter.
	if err := s.DecideNucleiTemplate(t.Context(), 2, "c.yaml", "allow", seen, "ann", t0); err != nil {
		t.Errorf("a template the imports did not change: %v", err)
	}
	rev++
	// An import that stops waits for a person: it raises neither.
	_, err := writeRead(t, s, "w2", t0.Add(time.Hour), false, feed([]nuclei.Template{tmpl("same.yaml", "bs", "s")}, nil,
		nuclei.Report{Rejected: []nuclei.Rejected{{Path: "c.yaml", Why: "not YAML"}}}))
	if !errors.Is(err, ErrNucleiStopped) {
		t.Fatalf("err %v", err)
	}
	if got := revisionOf(t, s); got != rev {
		t.Errorf("a stopped import: revision %d, want %d", got, rev)
	}
	if got := importsOf(t, s); got != imports {
		t.Errorf("a stopped import: imports %d, want %d", got, imports)
	}
}

func TestAFilteredAllow(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{
		tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"),
		with(tmpl("w.yaml", "bw", "w"), func(x *nuclei.Template) { x.Workflow, x.Runs = true, []string{"workflows"} }),
		tmpl("x/dup.yaml", "b1", "d1"), tmpl("y/dup.yaml", "b2", "d2"),
	}, nil, nuclei.Report{}))
	f := NucleiFilter{Source: "wordpress"}
	seen := seenList(t, s, f)
	if seen.Count != 5 || len(seen.Reads) != 1 || seen.Reads[2] != "c1" {
		t.Fatalf("seen %+v", seen)
	}
	done, leftOut, err := s.DecideNucleiTemplates(t.Context(), f, "allow", seen, "ann", t0)
	if err != nil || done != 2 || leftOut != 3 {
		t.Fatalf("done %d left out %d err %v", done, leftOut, err)
	}
	wantState(t, s, 2, "a.yaml", "published", "")
	wantState(t, s, 2, "b.yaml", "published", "")
	wantState(t, s, 2, "w.yaml", "workflow", "runs:workflows")
	wantState(t, s, 2, "x/dup.yaml", "held", "id-shared")
	if got := revisionOf(t, s); got != seen.Revision+1 {
		t.Errorf("revision %d", got)
	}
	// A disallow of the list covers the shared id and the workflow too.
	done, leftOut, err = s.DecideNucleiTemplates(t.Context(), f, "disallow", seenList(t, s, f), "ann", t0)
	if err != nil || done != 5 || leftOut != 0 {
		t.Fatalf("disallow: done %d left out %d err %v", done, leftOut, err)
	}
	// The kinds stay beside a disallow.
	for p, kinds := range map[string]string{"a.yaml": "", "w.yaml": "runs:workflows", "x/dup.yaml": "id-shared", "y/dup.yaml": "id-shared"} {
		wantState(t, s, 2, p, "disallowed", kinds)
	}
	// Back to the rules, for what a filter names.
	done, _, err = s.DecideNucleiTemplates(t.Context(), NucleiFilter{Source: "wordpress", Query: "DU"}, "reset", seenList(t, s, NucleiFilter{Source: "wordpress", Query: "DU"}), "ann", t0)
	if err != nil || done != 2 {
		t.Fatalf("reset: done %d err %v", done, err)
	}
	wantState(t, s, 2, "x/dup.yaml", "held", "id-shared")
	wantState(t, s, 2, "a.yaml", "disallowed", "")
}

// A broad allow never quietly undoes a person's disallow: only a list of the disallowed
// templates allows them again.
func TestAFilteredAllowLeavesADisallowOut(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("dir/a.yaml", "ba", "a"), tmpl("dir/b.yaml", "bb", "b"),
		tmpl("dir/c.yaml", "bc", "c"), tmpl("other/d.yaml", "bd", "d")}, nil, nuclei.Report{}))
	decide(t, s, 2, "dir/c.yaml", "disallow")
	f := NucleiFilter{Folder: "dir/"}
	done, leftOut, err := s.DecideNucleiTemplates(t.Context(), f, "allow", seenList(t, s, f), "ann", t0)
	if err != nil || done != 2 || leftOut != 1 {
		t.Fatalf("done %d left out %d err %v", done, leftOut, err)
	}
	wantState(t, s, 2, "dir/a.yaml", "published", "")
	wantState(t, s, 2, "dir/c.yaml", "disallowed", "")
	wantState(t, s, 2, "other/d.yaml", "held", "new")
	if n := countRows(t, s, `SELECT count(*) FROM nuclei_decisions WHERE template_id = 'c' AND decision = 'disallow'`); n != 1 {
		t.Errorf("the disallow row: %d", n)
	}
	f.State = "disallowed"
	done, leftOut, err = s.DecideNucleiTemplates(t.Context(), f, "allow", seenList(t, s, f), "ann", t0)
	if err != nil || done != 1 || leftOut != 0 {
		t.Fatalf("the disallowed list: done %d left out %d err %v", done, leftOut, err)
	}
	wantState(t, s, 2, "dir/c.yaml", "published", "")
}

func TestTheFilter(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{
		with(tmpl("http/cves/CVE-2024-1.yaml", "b1", "1"), func(x *nuclei.Template) {
			x.ID, x.Name, x.Severity, x.CVEs, x.Tags = "CVE-2024-1", "Plugin X", "critical", []string{"CVE-2024-0001"}, []string{"oast"}
		}),
		with(tmpl("tcp/b.yaml", "b2", "2"), func(x *nuclei.Template) { x.Runs, x.Severity = []string{"tcp"}, "low" }),
		tmpl("http/c.yaml", "b3", "3"),
	}, nil, nuclei.Report{}))
	mustWrite(t, s, "c2", t0.Add(time.Hour), feed([]nuclei.Template{
		with(tmpl("http/cves/CVE-2024-1.yaml", "b1", "1"), func(x *nuclei.Template) {
			x.ID, x.Name, x.Severity, x.CVEs, x.Tags = "CVE-2024-1", "Plugin X", "critical", []string{"CVE-2024-0001"}, []string{"oast"}
		}),
		with(tmpl("tcp/b.yaml", "b2", "2"), func(x *nuclei.Template) { x.Runs, x.Severity = []string{"tcp"}, "low" }),
		tmpl("http/c.yaml", "b3-changed", "3"),
	}, nil, nuclei.Report{}))
	for _, tc := range []struct {
		f    NucleiFilter
		want int64
	}{
		{NucleiFilter{}, 3}, {NucleiFilter{Source: "wordpress"}, 3}, {NucleiFilter{Source: "official"}, 0}, {NucleiFilter{Source: "nope"}, 0},
		{NucleiFilter{State: "held"}, 3}, {NucleiFilter{State: "published"}, 0},
		{NucleiFilter{Reason: "runs:tcp"}, 1}, {NucleiFilter{Reason: "runs"}, 1}, {NucleiFilter{Reason: "new"}, 2}, {NucleiFilter{Reason: "ru"}, 0},
		{NucleiFilter{Severity: "critical"}, 1}, {NucleiFilter{Runs: "tcp"}, 1}, {NucleiFilter{Tag: "oast"}, 1}, {NucleiFilter{Tag: "OAST"}, 1},
		{NucleiFilter{Folder: "http/"}, 2}, {NucleiFilter{Folder: "http/cves/"}, 1}, {NucleiFilter{CVE: "cve-2024-0001"}, 1},
		{NucleiFilter{Query: "cve-2024"}, 1}, {NucleiFilter{Query: "plugin"}, 1}, {NucleiFilter{Query: "x"}, 0},
		{NucleiFilter{Changed: true}, 1},
	} {
		if got := seenList(t, s, tc.f).Count; got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.f, got, tc.want)
		}
	}
	if seen := seenList(t, s, NucleiFilter{}); len(seen.Reads) != 2 || seen.Reads[1] != "" || seen.Reads[2] != "c2" {
		t.Errorf("reads %+v", seen.Reads)
	}
}

func TestSavingRulesRebuildsStates(t *testing.T) {
	s := newStore(t)
	oast := func(p, body string) nuclei.Template {
		return with(tmpl(p, body, body), func(x *nuclei.Template) { x.Tags = []string{"oast"} })
	}
	importInto(t, s, 1, "c1", t0, feed([]nuclei.Template{oast("one.yaml", "b1"), oast("two.yaml", "b2"), tmpl("plain.yaml", "b3", "b3")}, nil, nuclei.Report{}))
	decide(t, s, 1, "one.yaml", "allow")
	wantState(t, s, 1, "one.yaml", "published", "")

	src, err := s.NucleiSource(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	src.HoldTags = append(src.HoldTags, "oast")
	src.UpdatedBy = "bob"
	rev := revisionOf(t, s)
	if err := s.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, "two.yaml", "held", "tag:oast")
	wantState(t, s, 1, "one.yaml", "held", "new-reason:tag:oast,tag:oast")
	wantState(t, s, 1, "plain.yaml", "held", "new")
	if got := revisionOf(t, s); got != rev+1 {
		t.Errorf("revision %d", got)
	}
	after, _ := s.NucleiSource(t.Context(), 1)
	if strings.Join(after.HoldTags, ",") != "intrusive,oast" || after.UpdatedBy != "bob" {
		t.Errorf("source %+v", after)
	}
}

func TestSavingASourceCannotChangeItsSlug(t *testing.T) {
	s := newStore(t)
	src, _ := s.NucleiSource(t.Context(), 2)
	rev := revisionOf(t, s)
	src.Slug, src.Name = "other", "renamed"
	if err := s.SaveNucleiSource(t.Context(), src, true, rev); !errors.Is(err, ErrBadInput) {
		t.Fatalf("err %v", err)
	}
	if got, _ := s.NucleiSource(t.Context(), 2); got.Slug != "wordpress" || got.Name != "WordPress (Wordfence)" || revisionOf(t, s) != rev {
		t.Errorf("a refused save wrote: %+v", got)
	}
	src.Slug = "" // no slug given: the stored one stays
	if err := s.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NucleiSource(t.Context(), 2); got.Slug != "wordpress" || got.Name != "renamed" {
		t.Errorf("%+v", got)
	}
}

func TestSavingASourceKeepsOrReplacesTheToken(t *testing.T) {
	s := newStore(t)
	src, _ := s.NucleiSource(t.Context(), 2)
	src.SealedToken = []byte("sealed")
	if err := s.SaveNucleiSource(t.Context(), src, false, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	src.SealedToken = nil
	src.Name = "renamed"
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NucleiSource(t.Context(), 2); string(got.SealedToken) != "sealed" || got.Name != "renamed" || got.Slug != "wordpress" {
		t.Errorf("kept: %+v", got)
	}
	if err := s.SaveNucleiSource(t.Context(), src, false, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NucleiSource(t.Context(), 2); got.SealedToken != nil {
		t.Errorf("removed: %q", got.SealedToken)
	}
	if err := s.SaveNucleiSource(t.Context(), NucleiSource{ID: 99, Name: "x", RunsMode: "hold_listed"}, true, revisionOf(t, s)); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown source: %v", err)
	}
}

func TestPreview(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{
		tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b"),
		with(tmpl("odd.yaml", "bo", "o"), func(x *nuclei.Template) { x.UnknownKeys = []string{"magic"} }),
	}, nil, nuclei.Report{}))
	decide(t, s, 2, "b.yaml", "allow") // published now, and then
	src, _ := s.NucleiSource(t.Context(), 2)
	src.Publishing = true // the preview counts what the targets get: a source that publishes
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	rev := revisionOf(t, s)
	src, _ = s.NucleiSource(t.Context(), 2)
	src.DefaultPublish = true
	now, then, err := s.PreviewNucleiRules(t.Context(), src)
	if err != nil || now != 1 || then != 2 {
		t.Errorf("now %d then %d err %v", now, then, err)
	}
	wantState(t, s, 2, "a.yaml", "held", "new")
	if got, _ := s.NucleiSource(t.Context(), 2); got.DefaultPublish || revisionOf(t, s) != rev {
		t.Errorf("the preview wrote: %+v", got)
	}
}

// F5 of the final review: the preview counts what the targets get, so a source that does not
// publish has none published, now or then: switching publishing on is all of them starting,
// switching it off all of them stopping, and a source that stays off changes nothing.
func TestThePreviewCountsThePublishingSwitch(t *testing.T) {
	s := newStore(t)
	mustWrite(t, s, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "ba", "a"), tmpl("b.yaml", "bb", "b")}, nil, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	decide(t, s, 2, "b.yaml", "allow")
	preview := func(stored, publishing bool) (int64, int64) {
		t.Helper()
		src, _ := s.NucleiSource(t.Context(), 2)
		if src.Publishing != stored {
			src.Publishing = stored
			if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
				t.Fatal(err)
			}
			src, _ = s.NucleiSource(t.Context(), 2)
		}
		src.Publishing = publishing
		now, then, err := s.PreviewNucleiRules(t.Context(), src)
		if err != nil {
			t.Fatal(err)
		}
		return now, then
	}
	for _, c := range []struct {
		name              string
		stored, switched  bool
		wantNow, wantThen int64
	}{
		{"switched on", false, true, 0, 2},
		{"switched off", true, false, 2, 0},
		{"left on", true, true, 2, 2},
		{"left off", false, false, 0, 0},
	} {
		if now, then := preview(c.stored, c.switched); now != c.wantNow || then != c.wantThen {
			t.Errorf("%s: now %d then %d, want %d %d", c.name, now, then, c.wantNow, c.wantThen)
		}
	}
}

func TestAddingASource(t *testing.T) {
	s := newStore(t)
	rev := revisionOf(t, s)
	id, err := s.AddNucleiSource(t.Context(), NucleiSource{Slug: "mine", Name: "Mine", Repository: "me/templates", Branch: "main",
		RunsMode: "hold_unlisted", Runs: []string{"http"}, HelperFolders: []string{"helpers/"}, SealedToken: []byte("sealed"), UpdatedBy: "ann"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.NucleiSource(t.Context(), id)
	if err != nil || got.Slug != "mine" || got.RunsMode != "hold_unlisted" || strings.Join(got.Runs, ",") != "http" ||
		string(got.SealedToken) != "sealed" || got.UpdatedBy != "ann" || id <= 2 {
		t.Errorf("%d %+v %v", id, got, err)
	}
	if revisionOf(t, s) != rev+1 {
		t.Error("the revision did not move")
	}
}

func TestRemovingASource(t *testing.T) {
	s := newStore(t)
	importInto(t, s, 1, "o1", t0, feed([]nuclei.Template{tmpl("same.yaml", "b1", "1")}, []nuclei.File{helperFile("helpers/x.txt", "x")}, nuclei.Report{}))
	importInto(t, s, 2, "w1", t0, feed([]nuclei.Template{tmpl("same.yaml", "b2", "2")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "same.yaml", "held", "id-in:official")
	decide(t, s, 1, "same.yaml", "disallow")
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO sec_nuclei_archives (source_id, data, made_at) VALUES (1, '\x00', now())`); err != nil {
		t.Fatal(err)
	}
	rev := revisionOf(t, s)
	if err := s.RemoveNucleiSource(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"nuclei_decisions", "sec_nuclei_templates", "sec_nuclei_contents", "sec_nuclei_files", "sec_nuclei_reads", "sec_nuclei_archives"} {
		if n := countRows(t, s, `SELECT count(*) FROM `+table+` WHERE source_id = 1`); n != 0 {
			t.Errorf("%s: %d rows", table, n)
		}
	}
	if _, err := s.NucleiSource(t.Context(), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("the source: %v", err)
	}
	wantState(t, s, 2, "same.yaml", "held", "new")
	if revisionOf(t, s) != rev+1 {
		t.Error("the revision did not move")
	}
	if err := s.RemoveNucleiSource(t.Context(), 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("again: %v", err)
	}
}

func TestTheSameIdInTwoSources(t *testing.T) {
	s := newStore(t)
	// The later source is imported first: the reason follows the order the sources were added.
	importInto(t, s, 2, "w1", t0, feed([]nuclei.Template{tmpl("cves/same.yaml", "b2", "2")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "cves/same.yaml", "held", "new")
	importInto(t, s, 1, "o1", t0, feed([]nuclei.Template{tmpl("http/same.yaml", "b1", "1")}, nil, nuclei.Report{}))
	wantState(t, s, 2, "cves/same.yaml", "held", "id-in:official")
	wantState(t, s, 1, "http/same.yaml", "held", "new")
}
