package schedule_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/schedule"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const (
	nucRepo = "owner/templates"
	sha1c   = "1111111111111111111111111111111111111111"
	sha2c   = "2222222222222222222222222222222222222222"
	sha3c   = "3333333333333333333333333333333333333333"
)

// nucArchive is a GitHub archive of one commit: its one top folder and the files given.
func nucArchive(t *testing.T, sha string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	top := "templates-" + sha + "/"
	if err := tw.WriteHeader(&tar.Header{Name: top, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: top + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func nucGood(id string) string { return "id: " + id + "\ninfo:\n  name: n\n  severity: low\n" }

// a template whose name holds U+0000 is not kept (and so a stored template of its path is lost)
func nucBad(id string) string {
	return "id: " + id + "\ninfo:\n  name: \"x\\u0000y\"\n  severity: low\n"
}

// nucGitHub is a GitHub that knows one branch head and the archives of some commits.
type nucGitHub struct {
	srv *httptest.Server

	mu       sync.Mutex
	head     string
	archives map[string][]byte
	hits     map[string]int
}

func newNucGitHub(t *testing.T) *nucGitHub {
	t.Helper()
	g := &nucGitHub{archives: map[string][]byte{}, hits: map[string]int{}}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.hits[r.URL.Path]++
		switch {
		case r.URL.Path == "/repos/"+nucRepo+"/commits":
			fmt.Fprintf(w, `[{"sha":%q,"commit":{"message":"m","committer":{"date":"2026-12-14T09:00:00Z"}}}]`, g.head)
		case strings.HasPrefix(r.URL.Path, "/"+nucRepo+"/tar.gz/"):
			if b, ok := g.archives[strings.TrimPrefix(r.URL.Path, "/"+nucRepo+"/tar.gz/")]; ok {
				w.Write(b)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

// remote is the fake GitHub as a source's remote (a source with a token sends one).
func (g *nucGitHub) remote(src store.NucleiSource) (github.Remote, error) {
	token := ""
	if src.SealedToken != nil {
		token = "secret-token"
	}
	rem, err := github.NewRemote(src.Repository, src.Branch, token)
	if err != nil {
		return github.Remote{}, err
	}
	return rem.WithEndpoints(g.srv.URL, g.srv.URL)
}

func (g *nucGitHub) set(head string, archives map[string][]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.head = head
	for k, v := range archives {
		g.archives[k] = v
	}
}

func (g *nucGitHub) hit(path string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hits[path]
}

func (g *nucGitHub) archiveHits(sha string) int { return g.hit("/" + nucRepo + "/tar.gz/" + sha) }
func (g *nucGitHub) headHits() int              { return g.hit("/repos/" + nucRepo + "/commits") }
func (g *nucGitHub) total() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, v := range g.hits {
		n += v
	}
	return n
}

type nucRig struct {
	*rig
	g   *nucGitHub
	cfg schedule.Config
	s   *schedule.Schedules
	id  int32
}

// newNucRig has one source (not the seeded ones) with the settings given by edit.
func newNucRig(t *testing.T, edit func(*store.NucleiSource)) *nucRig {
	t.Helper()
	r := newRig(t)
	g := newNucGitHub(t)
	cfg := r.config(r.st)
	cfg.NucleiRemote = g.remote
	src := store.NucleiSource{Slug: "mine", Name: "Mine", Repository: nucRepo, Branch: "main", RunsMode: "hold_listed",
		Runs: []string{"code"}, HelperFolders: []string{"helpers/"}}
	if edit != nil {
		edit(&src)
	}
	id, err := r.st.AddNucleiSource(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	return &nucRig{rig: r, g: g, cfg: cfg, s: schedule.New(cfg), id: id}
}

func (n *nucRig) source() store.NucleiSource {
	n.t.Helper()
	src, err := n.st.NucleiSource(n.t.Context(), n.id)
	if err != nil {
		n.t.Fatal(err)
	}
	return src
}

func (n *nucRig) run() schedule.Run {
	n.t.Helper()
	runs, err := n.s.NucleiRuns(n.t.Context())
	if err != nil {
		n.t.Fatal(err)
	}
	return runs[n.id]
}

// now is "Import now", run to its end.
func (n *nucRig) now(ask schedule.NucleiAsk) schedule.Run {
	n.t.Helper()
	work, err := n.s.StartNuclei(n.t.Context(), n.id, ask, "goran")
	if err != nil {
		n.t.Fatal(err)
	}
	work()
	return n.run()
}

// setImported makes the source's database as after a restore: a commit and no data.
func (n *nucRig) setImported(commit string) {
	n.t.Helper()
	if _, err := n.d.ExecContext(n.t.Context(), `UPDATE nuclei_sources SET imported_commit = $1 WHERE id = $2`, commit, n.id); err != nil {
		n.t.Fatal(err)
	}
}

func TestNucleiDue(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	ok := func(d time.Duration) store.ScheduleRun {
		return store.ScheduleRun{LastStarted: ago(d + time.Minute), LastFinished: ago(d), LastResult: "x"}
	}
	failed := func(d time.Duration) store.ScheduleRun {
		return store.ScheduleRun{LastStarted: ago(d + time.Minute), LastFinished: ago(d), LastError: "boom"}
	}
	cutOff := func(d time.Duration) store.ScheduleRun {
		return store.ScheduleRun{LastStarted: ago(d), LastFinished: ago(d + 48*time.Hour)}
	}
	waiting := store.NucleiSource{ImportedCommit: sha1c}
	auto := store.NucleiSource{AutoImport: true, ImportedCommit: sha1c, HasData: true}
	autoWaiting := store.NucleiSource{AutoImport: true, ImportedCommit: sha1c}
	plain := store.NucleiSource{ImportedCommit: sha1c, HasData: true}
	for _, c := range []struct {
		name string
		src  store.NucleiSource
		prev store.ScheduleRun
		want bool
	}{
		{"a waiting source is due at once, auto import or not", waiting, ok(time.Minute), true},
		{"a waiting source that never ran", waiting, store.ScheduleRun{}, true},
		{"a waiting source with auto import", autoWaiting, ok(time.Minute), true},
		{"an automatic source never run", auto, store.ScheduleRun{}, true},
		{"an automatic source 23 h after its last finished run", auto, ok(23 * time.Hour), false},
		{"an automatic source 24 h after its last finished run", auto, ok(24 * time.Hour), true},
		{"an automatic source is counted from the finish, not the start", store.NucleiSource{AutoImport: true, HasData: true},
			store.ScheduleRun{LastStarted: ago(25 * time.Hour), LastFinished: ago(23 * time.Hour)}, false},
		{"a failed run is tried again after 1 h", auto, failed(61 * time.Minute), true},
		{"a failed run is not tried again at once", auto, failed(10 * time.Minute), false},
		{"a failed run of a waiting source waits for 1 h too", waiting, failed(10 * time.Minute), false},
		{"a failed run of a waiting source is tried again after 1 h", waiting, failed(61 * time.Minute), true},
		{"a cut-off run is tried again after 1 h", auto, cutOff(61 * time.Minute), true},
		{"a cut-off run is not tried again at once", autoWaiting, cutOff(10 * time.Minute), false},
		{"a failed run of an automatic source is tried again even before 24 h", auto, failed(2 * time.Hour), true},
		{"nothing else is due", plain, ok(72 * time.Hour), false},
		{"nothing else is due, never run", plain, store.ScheduleRun{}, false},
	} {
		if got := schedule.NucleiDue(c.src, c.prev, now); got != c.want {
			t.Errorf("%s: due %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnAutomaticImport(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b")})})
	n.s.Nuclei(t.Context())
	run := n.run()
	if !run.Ran || run.Error != "" || run.Result != "2 templates: 2 new, 0 changed, 0 changed in info only, 0 gone" {
		t.Fatalf("run %+v\nlog %s", run, n.log.String())
	}
	src := n.source()
	if src.ImportedCommit != sha1c || !src.HasData || src.Read.Commit != sha1c {
		t.Fatalf("source %+v", src)
	}
	heads, archives := n.g.headHits(), n.g.archiveHits(sha1c)
	n.clk.add(2 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.headHits() != heads || n.g.archiveHits(sha1c) != archives || n.run().Result != run.Result {
		t.Error("a second tick the same day asked GitHub or ran again")
	}
	n.clk.add(23 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.headHits() != heads+1 || n.g.archiveHits(sha1c) != archives {
		t.Errorf("the next day: head asked %d times, archive %d", n.g.headHits(), n.g.archiveHits(sha1c))
	}
	if got := n.run().Result; got != "no change (1111111)" {
		t.Errorf("the next day: %q", got)
	}
}

func TestTheResultTextCountsAndSeparates(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a")})})
	n.s.Nuclei(t.Context())
	// a changed check, a new template, one file not kept
	n.g.set(sha2c, map[string][]byte{sha2c: nucArchive(t, sha2c, map[string]string{
		"http/a.yaml": nucGood("a") + "http:\n  - method: GET\n", "http/b.yaml": nucGood("b"), "http/c.yaml": nucBad("c")})})
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	run := n.run()
	if run.Error != "" || run.Result != "2 templates: 1 new, 1 changed, 0 changed in info only, 0 gone; 1 file not kept: http/c.yaml (U+0000 in info or a kept text)" {
		t.Fatalf("run %+v\nlog %s", run, n.log.String())
	}
}

// The text names the first files not kept, each with its reason, and counts the rest: the
// applied import's report is the only place an administrator learns which files those were.
func TestTheResultTextNamesTheFilesNotKept(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	files := map[string]string{"http/a.yaml": nucGood("a")}
	for _, c := range []string{"b", "c", "d", "e", "f", "g", "h"} {
		files["http/"+c+".yaml"] = nucBad(c)
	}
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, files)})
	n.s.Nuclei(t.Context())
	want := "1 template: 1 new, 0 changed, 0 changed in info only, 0 gone; 7 files not kept: " +
		"http/b.yaml (U+0000 in info or a kept text), http/c.yaml (U+0000 in info or a kept text), " +
		"http/d.yaml (U+0000 in info or a kept text), http/e.yaml (U+0000 in info or a kept text), " +
		"http/f.yaml (U+0000 in info or a kept text) and 2 more"
	if run := n.run(); run.Error != "" || run.Result != want {
		t.Fatalf("run %+v\nlog %s", run, n.log.String())
	}
}

// A path is as long as the archive makes it and a reason up to nuclei.MaxReasonRunes: the
// result text, stored and read by the Sources page on every poll, cuts each to ShownRunes, so
// the names of five files take at most 5 x (2 x 200 + 5) runes (" (", ")", ", ") and the count of the rest.
func TestTheResultTextIsBounded(t *testing.T) {
	var files []nuclei.Rejected
	for _, c := range "abcdefg" {
		files = append(files, nuclei.Rejected{Path: string(c) + strings.Repeat("é", 1<<20), Why: strings.Repeat("w", 1<<20)})
	}
	text := schedule.NotKeptNames(files)
	if n := utf8.RuneCountInString(text); n > schedule.NotKeptNamed*(2*schedule.ShownRunes+5)+len(" and 2 more") || !strings.HasSuffix(text, " and 2 more") {
		t.Fatalf("%d runes: %.300s", n, text)
	}
	if !strings.HasPrefix(text, "aéé") || strings.Count(text, "…") != 10 {
		t.Errorf("the cuts are not marked: %.300s", text)
	}
}

func TestNoChangeNeedsTheDataAndTheSettings(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a")})})
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 1 {
		t.Fatalf("first import: %d downloads\n%s", n.g.archiveHits(sha1c), n.log.String())
	}

	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 1 || !strings.HasPrefix(n.run().Result, "no change") {
		t.Fatalf("same commit: %d downloads, %q", n.g.archiveHits(sha1c), n.run().Result)
	}

	// the data is gone (a restore): the same commit is read again
	if _, err := n.d.ExecContext(t.Context(), `DELETE FROM sec_nuclei_reads`); err != nil {
		t.Fatal(err)
	}
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 2 || !strings.Contains(n.run().Result, "1 template:") {
		t.Fatalf("no data: %d downloads, %q\n%s", n.g.archiveHits(sha1c), n.run().Result, n.log.String())
	}

	// the folder changed
	rev, err := n.st.NucleiRevision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	src := n.source()
	src.Folder = "http/"
	if err := n.st.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
		t.Fatal(err)
	}
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 3 || n.source().Read.Folder != "http/" {
		t.Fatalf("a new folder: %d downloads, read folder %q", n.g.archiveHits(sha1c), n.source().Read.Folder)
	}

	// the helper folders changed
	rev, err = n.st.NucleiRevision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	src = n.source()
	src.HelperFolders = []string{"helpers/", "extra/"}
	if err := n.st.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
		t.Fatal(err)
	}
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 4 {
		t.Fatalf("new helper folders: %d downloads", n.g.archiveHits(sha1c))
	}
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 4 || !strings.HasPrefix(n.run().Result, "no change") {
		t.Fatalf("settled again: %d downloads, %q", n.g.archiveHits(sha1c), n.run().Result)
	}
}

func TestAWaitingSourceReadsItsSavedCommit(t *testing.T) {
	n := newNucRig(t, nil) // no automatic import
	n.g.set(sha2c, map[string][]byte{
		sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a")}),
		sha2c: nucArchive(t, sha2c, map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b")})})
	n.setImported(sha1c)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 1 || n.g.archiveHits(sha2c) != 0 || n.g.headHits() != 0 {
		t.Fatalf("archive 1: %d, archive 2: %d, head: %d\n%s", n.g.archiveHits(sha1c), n.g.archiveHits(sha2c), n.g.headHits(), n.log.String())
	}
	src := n.source()
	if src.ImportedCommit != sha1c || !src.HasData || n.run().Result != "1 template: 1 new, 0 changed, 0 changed in info only, 0 gone" {
		t.Fatalf("source %+v, run %+v", src, n.run())
	}
	n.clk.add(48 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.total() != 1 {
		t.Error("a source with data and no automatic import was imported by the tick")
	}
}

func TestASavedCommitThatIsGone(t *testing.T) {
	n := newNucRig(t, nil)
	n.g.set(sha2c, map[string][]byte{sha2c: nucArchive(t, sha2c, map[string]string{"http/a.yaml": nucGood("a")})})
	n.setImported(sha1c) // GitHub no longer has it
	n.s.Nuclei(t.Context())
	run := n.run()
	if run.Error == "" || !strings.Contains(run.Error, "Mine") || strings.Contains(run.Error, "secret") {
		t.Fatalf("run %+v", run)
	}
	if src := n.source(); src.ImportedCommit != sha1c || src.HasData {
		t.Fatalf("the source does not wait any more: %+v", src)
	}
	n.clk.add(10 * time.Minute)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 1 {
		t.Error("a failed run was tried again before an hour")
	}
	n.clk.add(time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.archiveHits(sha1c) != 2 {
		t.Error("a failed run was not tried again after an hour")
	}

	run = n.now(schedule.NucleiAsk{Newest: true})
	if run.Error != "" || n.g.archiveHits(sha2c) != 1 {
		t.Fatalf("Import now of the newest: %+v\n%s", run, n.log.String())
	}
	if src := n.source(); src.ImportedCommit != sha2c || !src.HasData {
		t.Fatalf("source %+v", src)
	}
}

// M10 of the final review: a .nuclei-ignore that is there and cannot be read fails the read, with
// an error that names the file: the source keeps its last read and its lists (empty lists would
// publish what the file holds back).
func TestAnIgnoreFileThatCannotBeReadKeepsTheLastRead(t *testing.T) {
	n := newNucRig(t, nil)
	ignore := "tags: [dos]\nfiles:\n  - http/b.yaml\n"
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b"),
		".nuclei-ignore": ignore})})
	if run := n.now(schedule.NucleiAsk{Newest: true}); run.Error != "" {
		t.Fatalf("the first read: %+v", run)
	}
	n.g.set(sha2c, map[string][]byte{sha2c: nucArchive(t, sha2c, map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b"),
		".nuclei-ignore": "tags: [dos\n"})})
	run := n.now(schedule.NucleiAsk{Newest: true})
	if !strings.Contains(run.Error, ".nuclei-ignore") {
		t.Errorf("run %+v", run)
	}
	src := n.source()
	if src.ImportedCommit != sha1c || src.Read.Commit != sha1c || strings.Join(src.Read.IgnoreTags, ",") != "dos" ||
		strings.Join(src.Read.IgnoreFiles, ",") != "http/b.yaml" {
		t.Fatalf("the source's read: %s %+v", src.ImportedCommit, src.Read)
	}
}

func TestAStoppedImportAndItsConfirmation(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a"), "http/b.yaml": nucGood("b")})})
	n.s.Nuclei(t.Context())
	n.g.set(sha2c, map[string][]byte{sha2c: nucArchive(t, sha2c, map[string]string{"http/a.yaml": nucBad("a"), "http/b.yaml": nucGood("b")})})
	n.clk.add(25 * time.Hour)
	n.s.Nuclei(t.Context())
	run := n.run()
	if run.Error != "stopped: 1 template could no longer be read; open the source to look" {
		t.Fatalf("run %+v\n%s", run, n.log.String())
	}
	src := n.source()
	if src.StoppedCommit != sha2c || src.ImportedCommit != sha1c || src.Read.Commit != sha1c {
		t.Fatalf("source %+v", src)
	}

	work, err := n.s.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{ConfirmCommit: sha3c}, "goran")
	if err == nil || work != nil {
		t.Fatal("a commit that is not the stopped one was confirmed")
	}
	if n.source().ImportedCommit != sha1c {
		t.Error("a refused confirmation changed the source")
	}
	if held, err := n.st.NucleiSourceLockHeld(t.Context(), n.id); err != nil || held {
		t.Errorf("a refused confirmation kept the lock: %v %v", held, err)
	}

	run = n.now(schedule.NucleiAsk{ConfirmCommit: sha2c})
	if run.Error != "" || run.Result != "1 template: 0 new, 0 changed, 0 changed in info only, 1 gone; 1 file not kept: http/a.yaml (U+0000 in info or a kept text)" {
		t.Fatalf("confirmed: %+v\n%s", run, n.log.String())
	}
	if src := n.source(); src.ImportedCommit != sha2c || src.StoppedCommit != "" || src.Read.Commit != sha2c {
		t.Fatalf("source %+v", src)
	}
}

func TestTwoImportsOfOneSource(t *testing.T) {
	n := newNucRig(t, nil)
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a")})})
	first, err := n.s.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{}, "goran")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.s.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{}, "ann"); !errors.Is(err, schedule.ErrNucleiBusy) {
		t.Fatalf("the second: %v", err)
	}
	if r := n.run(); !r.Ran || !r.Running {
		t.Errorf("a started run does not show as running: %+v", r)
	}
	n.s.Nuclei(t.Context()) // the tick leaves a source being imported alone
	first()
	if r := n.run(); r.Error != "" || r.Running || !strings.HasPrefix(r.Result, "1 template:") {
		t.Fatalf("run %+v", r)
	}
	if !strings.Contains(n.log.String(), "goran") {
		t.Error("who started it is not logged")
	}
	if work, err := n.s.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{}, "ann"); err != nil {
		t.Fatalf("after the end: %v", err)
	} else {
		work()
	}
}

func TestTheScheduleSwitchedOff(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true })
	n.g.set(sha1c, map[string][]byte{sha1c: nucArchive(t, sha1c, map[string]string{"http/a.yaml": nucGood("a")})})
	cfg := n.cfg
	cfg.SecurityScheduleOff = true
	n.s = schedule.New(cfg)
	n.s.Nuclei(t.Context())
	n.clk.add(48 * time.Hour)
	n.s.Nuclei(t.Context())
	if n.g.total() != 0 || n.run().Ran {
		t.Fatalf("the tick imported while off: %d requests, %+v", n.g.total(), n.run())
	}
	if run := n.now(schedule.NucleiAsk{}); run.Error != "" || !strings.HasPrefix(run.Result, "1 template:") {
		t.Fatalf("Import now: %+v", run)
	}

	none := n.cfg
	none.NucleiRemote = nil
	off := schedule.New(none)
	if _, err := off.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{}, "goran"); !errors.Is(err, schedule.ErrNucleiOff) {
		t.Errorf("not set up: %v", err)
	}
}

func TestATokenGoesOnlyToGitHub(t *testing.T) {
	n := newNucRig(t, func(s *store.NucleiSource) { s.AutoImport = true; s.SealedToken = []byte("sealed") })
	n.s.Nuclei(t.Context())
	run := n.run()
	if run.Error == "" || !strings.Contains(run.Error, "Mine") || strings.Contains(run.Error, "secret-token") || n.g.total() != 0 {
		t.Fatalf("the tick: %+v, %d requests", run, n.g.total())
	}
	work, err := n.s.StartNuclei(t.Context(), n.id, schedule.NucleiAsk{Newest: true}, "goran")
	if err != nil {
		t.Fatal(err)
	}
	work()
	if run := n.run(); run.Error == "" || strings.Contains(run.Error, "secret-token") || n.g.total() != 0 {
		t.Fatalf("Import now: %+v, %d requests", run, n.g.total())
	}
	if strings.Contains(n.log.String(), "secret-token") {
		t.Error("the token is in the log")
	}
}
