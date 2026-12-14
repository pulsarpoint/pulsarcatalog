package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

type setEntry struct {
	path    string
	content []byte
}

// setOf is what NucleiSetFiles delivers for a source, in the order it delivers it.
func setOf(t *testing.T, s *Store, id int32) ([]setEntry, int) {
	t.Helper()
	var got []setEntry
	n, err := s.NucleiSetFiles(t.Context(), id, func(path string, content []byte) error {
		got = append(got, setEntry{path, content})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got, n
}

func pathsOf(es []setEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.path
	}
	return out
}

func licenceFile(path, content string) nuclei.File {
	return nuclei.File{Path: path, Kind: "licence", SHA256: hexSum(content), Content: []byte(content)}
}

// setNote sets the licence note of source id (and only that).
func setNote(t *testing.T, s *Store, id int32, note string) {
	t.Helper()
	src, err := s.NucleiSource(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	src.LicenceNote = note
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
}

func TestWhatAnArchiveHolds(t *testing.T) {
	s := newStore(t)
	signed := "id: a\ninfo: {}\n# digest: 4a0a00473045022100abcdef:deadbeef\n"
	tpls := []nuclei.Template{
		with(tmpl("cves/a.yaml", "b1", signed), func(x *nuclei.Template) { x.SignatureLine = true }),
		tmpl("cves/b.yaml", "b2", "id: b\r\ninfo: {}\r\n\r\n", "helpers/one.txt", "helpers/dir/", "helpers/missing.txt"),
		tmpl("cves/held.yaml", "b3", "id: held\n", "helpers/held-only.txt"),
		tmpl("cves/no.yaml", "b4", "id: no\n", "helpers/no-only.txt"),
		with(tmpl("wf/w.yaml", "b5", "id: w\n", "helpers/wf-only.txt"), func(x *nuclei.Template) { x.Workflow, x.Runs = true, []string{"workflows"} }),
	}
	files := []nuclei.File{helperFile("helpers/one.txt", "one\x00\xff"), helperFile("helpers/dir/x.txt", "x"), helperFile("helpers/dir/y.txt", "y"),
		helperFile("helpers/dirty.txt", "not in the folder dir/"), helperFile("helpers/held-only.txt", "h"), helperFile("helpers/no-only.txt", "n"),
		helperFile("helpers/wf-only.txt", "w"), helperFile("helpers/unnamed.txt", "u"), licenceFile("LICENSE", "MIT text")}
	files = append(files, helperFile("helpers/missing.txt", "m"))
	importInto(t, s, 2, "c1", t0, feed(tpls, files, nuclei.Report{}))
	decide(t, s, 2, "cves/a.yaml", "allow")
	decide(t, s, 2, "cves/b.yaml", "allow")
	decide(t, s, 2, "cves/no.yaml", "disallow")
	setNote(t, s, 2, "MIT licence, see LICENSE")
	wantState(t, s, 2, "cves/a.yaml", "published", "")
	wantState(t, s, 2, "cves/b.yaml", "published", "")

	got, n := setOf(t, s, 2)
	want := []setEntry{
		{"LICENSE", []byte("MIT text")}, {nuclei.NoticeName, []byte("MIT licence, see LICENSE\n")},
		{"cves/a.yaml", []byte(signed)}, {"cves/b.yaml", []byte("id: b\r\ninfo: {}\r\n\r\n")},
		{"helpers/dir/x.txt", []byte("x")}, {"helpers/dir/y.txt", []byte("y")}, {"helpers/missing.txt", []byte("m")},
		{"helpers/one.txt", []byte("one\x00\xff")},
	}
	if n != 2 || !slices.Equal(pathsOf(got), pathsOf(want)) {
		t.Fatalf("templates %d, paths\n%q\nwant\n%q", n, pathsOf(got), pathsOf(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].content, want[i].content) {
			t.Errorf("%s: %q, want %q", want[i].path, got[i].content, want[i].content)
		}
	}
	// a source never imported holds nothing, with no error
	if got, n := setOf(t, s, 1); len(got) != 0 || n != 0 {
		t.Errorf("source 1: %v %d", pathsOf(got), n)
	}
}

func TestTheNoticeIsLeftOutWhenEmpty(t *testing.T) {
	s := newStore(t)
	importInto(t, s, 2, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "b1", "id: a\n")}, []nuclei.File{licenceFile("LICENSE", "l")}, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	got, n := setOf(t, s, 2)
	if n != 1 || !slices.Equal(pathsOf(got), []string{"LICENSE", "a.yaml"}) {
		t.Errorf("%d %q", n, pathsOf(got))
	}
	for note, want := range map[string]string{"x": "x\n", "x\n": "x\n", "x\r\n": "x\r\n", "  ": "  \n", "two\nlines": "two\nlines\n"} {
		setNote(t, s, 2, note)
		got, _ := setOf(t, s, 2)
		if i := slices.Index(pathsOf(got), nuclei.NoticeName); i < 0 || string(got[i].content) != want {
			t.Errorf("note %q: %q", note, pathsOf(got))
		} else if string(got[i].content) != want {
			t.Errorf("note %q: %q, want %q", note, got[i].content, want)
		}
	}
	setNote(t, s, 2, "")
	if got, _ := setOf(t, s, 2); slices.Contains(pathsOf(got), nuclei.NoticeName) {
		t.Error("a notice with an empty note")
	}
}

func TestAPathHeldTwiceIsHeldOnce(t *testing.T) {
	s := newStore(t)
	tpls := []nuclei.Template{tmpl("a.yaml", "b1", "template a\n", "b.yaml", "helpers/h.txt"), tmpl("b.yaml", "b2", "template b\n")}
	files := []nuclei.File{licenceFile("a.yaml", "licence called a"), helperFile("b.yaml", "helper called b"), helperFile("helpers/h.txt", "h"),
		licenceFile(nuclei.NoticeName, "a licence file with the notice's name")}
	importInto(t, s, 2, "c1", t0, feed(tpls, files, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	decide(t, s, 2, "b.yaml", "allow")
	setNote(t, s, 2, "the note")
	got, n := setOf(t, s, 2)
	if n != 2 || !slices.Equal(pathsOf(got), []string{nuclei.NoticeName, "a.yaml", "b.yaml", "helpers/h.txt"}) {
		t.Fatalf("%d %q", n, pathsOf(got))
	}
	for i, want := range []string{"the note\n", "template a\n", "template b\n", "h"} {
		if string(got[i].content) != want {
			t.Errorf("%s: %q, want %q", got[i].path, got[i].content, want)
		}
	}
	// a template wins over a helper file of its path, and the notice over a licence file of its name; with
	// no note the licence file keeps its name
	setNote(t, s, 2, "")
	got, _ = setOf(t, s, 2)
	if i := slices.Index(pathsOf(got), nuclei.NoticeName); i < 0 || !strings.HasPrefix(string(got[i].content), "a licence file") {
		t.Errorf("%q", pathsOf(got))
	}
}

func TestAnArchiveRowIsKeptAndReplaced(t *testing.T) {
	s := newStore(t)
	if rows, err := s.NucleiArchives(t.Context()); err != nil || len(rows) != 0 {
		t.Fatalf("%v %v", rows, err)
	}
	if _, ok, err := s.NucleiArchiveData(t.Context(), 2); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	src, _ := s.NucleiSource(t.Context(), 2)
	src.Publishing = true
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	rev, imports, _ := s.NucleiCounters(t.Context())
	h := sha256.Sum256([]byte("one"))
	a := NucleiArchive{SourceID: 2, SHA256: hex.EncodeToString(h[:]), ListSHA256: "list1", Bytes: 3, Templates: 4, MadeAt: t0}
	if ok, err := s.SaveNucleiArchive(t.Context(), a, []byte("one"), rev, imports); err != nil || !ok {
		t.Fatal(ok, err)
	}
	a.SHA256, a.ListSHA256, a.Bytes, a.Templates = "sha2", "list2", 4, 5
	if ok, err := s.SaveNucleiArchive(t.Context(), a, []byte("two!"), rev, imports); err != nil || !ok {
		t.Fatal(ok, err)
	}
	rows, err := s.NucleiArchives(t.Context())
	if err != nil || len(rows) != 1 || !rows[0].MadeAt.Equal(a.MadeAt) || rows[0].SHA256 != a.SHA256 || rows[0].ListSHA256 != a.ListSHA256 || rows[0].Bytes != a.Bytes || rows[0].Templates != a.Templates {
		t.Fatalf("%+v %v", rows, err)
	}
	data, ok, err := s.NucleiArchiveData(t.Context(), 2)
	if err != nil || !ok || string(data) != "two!" {
		t.Fatalf("%q %v %v", data, ok, err)
	}
	if gone, err := s.RemoveNucleiArchive(t.Context(), 2); err != nil || !gone {
		t.Fatalf("%v %v", gone, err)
	}
	if gone, err := s.RemoveNucleiArchive(t.Context(), 2); err != nil || gone {
		t.Fatalf("again: %v %v", gone, err)
	}
	// a source removed meanwhile: nothing is written, no error
	if ok, err := s.SaveNucleiArchive(t.Context(), NucleiArchive{SourceID: 99, MadeAt: t0}, []byte("x"), rev, imports); err != nil || ok {
		t.Fatal(ok, err)
	}
	if n := countRows(t, s, `SELECT count(*) FROM sec_nuclei_archives`); n != 0 {
		t.Errorf("%d rows", n)
	}
}

// F1 of the final review: pending is set by an import (and by a decision), and cleared only by a
// make that read the same counters: a clear under counters something moved since does nothing.
func TestPendingIsClearedOnlyUnderTheCountersTheMakeRead(t *testing.T) {
	s := newStore(t)
	state := func() (int64, int64, bool) {
		t.Helper()
		rev, imports, pending, err := s.NucleiMakeState(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return rev, imports, pending
	}
	clear := func(rev, imports int64) bool {
		t.Helper()
		ok, err := s.ClearNucleiPending(t.Context(), rev, imports)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if _, _, pending := state(); pending {
		t.Error("pending on a fresh database")
	}
	importInto(t, s, 2, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "b1", "id: a\n")}, nil, nuclei.Report{}))
	rev, imports, pending := state()
	if !pending {
		t.Fatal("an import sets pending")
	}
	decide(t, s, 2, "a.yaml", "allow") // asked for a make after the make read the counters
	if clear(rev, imports) {
		t.Error("cleared under counters a decision moved")
	}
	rev, imports, pending = state()
	if !pending {
		t.Fatal("the decision's make is lost")
	}
	importInto(t, s, 2, "c2", t0.Add(time.Minute), feed([]nuclei.Template{tmpl("a.yaml", "b2", "id: a\n")}, nil, nuclei.Report{}))
	if clear(rev, imports) {
		t.Error("cleared under counters an import moved")
	}
	rev, imports, _ = state()
	if !clear(rev, imports) {
		t.Error("not cleared under the counters of now")
	}
	if _, _, pending := state(); pending {
		t.Error("still pending")
	}
}

func TestSavingAnArchiveIsRefusedWhenSomethingMoved(t *testing.T) {
	s := newStore(t)
	importInto(t, s, 2, "c1", t0, feed([]nuclei.Template{tmpl("a.yaml", "b1", "id: a\n")}, nil, nuclei.Report{}))
	decide(t, s, 2, "a.yaml", "allow")
	src, _ := s.NucleiSource(t.Context(), 2)
	src.Publishing = true
	if err := s.SaveNucleiSource(t.Context(), src, true, revisionOf(t, s)); err != nil {
		t.Fatal(err)
	}
	a := NucleiArchive{SourceID: 2, SHA256: "s", ListSHA256: "l", Bytes: 1, Templates: 1, MadeAt: t0}
	save := func(rev, imports int64, a NucleiArchive) bool {
		t.Helper()
		ok, err := s.SaveNucleiArchive(t.Context(), a, []byte("x"), rev, imports)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	rev, imports, err := s.NucleiCounters(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if save(rev-1, imports, a) || save(rev, imports-1, a) || save(rev+1, imports, a) {
		t.Error("saved under other counters")
	}
	if save(rev, imports, NucleiArchive{SourceID: 99, MadeAt: t0}) {
		t.Error("saved for a source that is not there")
	}
	if n := countRows(t, s, `SELECT count(*) FROM sec_nuclei_archives`); n != 0 {
		t.Fatalf("%d rows", n)
	}
	if !save(rev, imports, a) {
		t.Fatal("refused under the current counters")
	}
	decide(t, s, 2, "a.yaml", "disallow") // raises the revision
	if save(rev, imports, a) {
		t.Error("saved under an older revision")
	}
	rev, imports, _ = s.NucleiCounters(t.Context())
	importInto(t, s, 2, "c2", t0, feed([]nuclei.Template{tmpl("a.yaml", "b1", "id: a\n")}, nil, nuclei.Report{}))
	if save(rev, imports, a) {
		t.Error("saved under an older imports count")
	}
	rev, _, _ = s.NucleiCounters(t.Context())
	src, _ = s.NucleiSource(t.Context(), 2)
	src.Publishing = false
	if err := s.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
		t.Fatal(err)
	}
	rev, imports, _ = s.NucleiCounters(t.Context())
	if save(rev, imports, a) {
		t.Error("saved for a source with publishing off")
	}
}
