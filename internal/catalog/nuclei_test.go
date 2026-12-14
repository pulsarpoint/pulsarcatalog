package catalog_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestANucleiSourcesTokenOpensWithItsKeyAndPurpose(t *testing.T) {
	key := machineKey(t, strings.Repeat("0a", 32))
	other := machineKey(t, strings.Repeat("0b", 32))
	sealed, err := key.Seal("nuclei_sources.github_token", "tok")
	if err != nil {
		t.Fatal(err)
	}
	src := store.NucleiSource{Repository: "o/r", Branch: "main", SealedToken: sealed}
	now := func() time.Time { return time.Time{} }
	r, err := catalog.New(nil, now, catalog.WithKey(key)).ResolveNucleiRemote(src)
	if err != nil || !r.HasToken() {
		t.Fatalf("own key: %v, token %v", err, r.HasToken())
	}
	for name, svc := range map[string]*catalog.Service{"another key": catalog.New(nil, now, catalog.WithKey(other)), "no key": catalog.New(nil, now)} {
		if _, err := svc.ResolveNucleiRemote(src); !errors.Is(err, catalog.ErrTokenUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	wrong, _ := key.Seal("wappalyzer_settings.github_token", "tok") // sealed for Wappalyzer
	src.SealedToken = wrong
	if _, err := catalog.New(nil, now, catalog.WithKey(key)).ResolveNucleiRemote(src); !errors.Is(err, catalog.ErrTokenUnreadable) {
		t.Errorf("another purpose: %v", err)
	}
	src.SealedToken = nil
	if r, err := catalog.New(nil, now).ResolveNucleiRemote(src); err != nil || r.HasToken() {
		t.Errorf("no token: %v", err)
	}
}

const wordpress = 2 // the seeded source whose runs mode is hold_unlisted

func sumOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func nucleiTemplate(path, content string, helpers ...string) nuclei.Template {
	return nuclei.Template{Path: path, ID: strings.TrimSuffix(path[strings.LastIndex(path, "/")+1:], ".yaml"), Name: path, Severity: "high",
		Runs: []string{"http"}, UnknownKeys: []string{}, SHA256: sumOf(content), Body: sumOf("body " + content), Helpers: helpers,
		Info: []byte(`{}`), Content: []byte(content)}
}

func nucleiHelper(path, content string) nuclei.File {
	return nuclei.File{Path: path, Kind: "helper", SHA256: sumOf(content), Content: []byte(content)}
}

// importNuclei reads templates and files into the WordPress source, as an import does.
func (e *env) importNuclei(commit string, tpls []nuclei.Template, files []nuclei.File) {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), wordpress)
	if err != nil {
		e.t.Fatal(err)
	}
	read := func(sink nuclei.Sink) (nuclei.Report, error) {
		if err := sink.Templates(tpls); err != nil {
			return nuclei.Report{}, err
		}
		for _, f := range files {
			if err := sink.File(f); err != nil {
				return nuclei.Report{}, err
			}
		}
		return nuclei.Report{}, nil
	}
	if _, err := e.st.WriteNucleiRead(e.t.Context(), store.NucleiWrite{Source: src, Commit: commit, At: now}, read); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) decideNuclei(path, action string) {
	e.t.Helper()
	d, err := e.st.NucleiTemplate(e.t.Context(), "wordpress", path)
	if err != nil {
		e.t.Fatal(err)
	}
	rev, err := e.st.NucleiRevision(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	seen := store.NucleiSeen{Revision: rev, Fingerprint: d.Fingerprint, Reasons: d.Kinds}
	if err := e.st.DecideNucleiTemplate(e.t.Context(), wordpress, path, action, seen, "ann", now); err != nil {
		e.t.Fatalf("%s %s: %v", action, path, err)
	}
}

// publishing switches the WordPress source's publishing and sets its licence note.
func (e *env) publishing(on bool, note string) {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), wordpress)
	if err != nil {
		e.t.Fatal(err)
	}
	src.Publishing, src.LicenceNote = on, note
	rev, err := e.st.NucleiRevision(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.SaveNucleiSource(e.t.Context(), src, true, rev); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) make(svc *catalog.Service) bool {
	e.t.Helper()
	made, err := svc.MakeNuclei(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return made
}

// archiveOf is the stored archive of the WordPress source, unpacked: the file paths in order and their contents.
func (e *env) archiveOf() (row store.NucleiArchive, paths []string, files map[string]string, ok bool) {
	e.t.Helper()
	rows, err := e.st.NucleiArchives(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	if len(rows) == 0 {
		return store.NucleiArchive{}, nil, nil, false
	}
	if len(rows) != 1 || rows[0].SourceID != wordpress {
		e.t.Fatalf("rows %+v", rows)
	}
	data, ok, err := e.st.NucleiArchiveData(e.t.Context(), wordpress)
	if err != nil || !ok {
		e.t.Fatalf("data: %v %v", ok, err)
	}
	if sumOf(string(data)) != rows[0].SHA256 || int64(len(data)) != rows[0].Bytes {
		e.t.Errorf("the row does not describe the data: %+v, %d bytes", rows[0], len(data))
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		e.t.Fatal(err)
	}
	files = map[string]string{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return rows[0], paths, files, true
		}
		if err != nil {
			e.t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		paths, files[h.Name] = append(paths, h.Name), string(b)
	}
}

// seedArchive imports two templates, a helper only the first names, one nobody names and a
// licence file; allows both templates; switches publishing on.
func (e *env) seedArchive() {
	e.t.Helper()
	e.importNuclei("c1", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n", "helpers/a.txt"), nucleiTemplate("cves/b.yaml", "id: b\n")},
		[]nuclei.File{nucleiHelper("helpers/a.txt", "A"), nucleiHelper("helpers/unnamed.txt", "U"),
			{Path: "LICENSE", Kind: "licence", SHA256: sumOf("MIT"), Content: []byte("MIT")}})
	e.decideNuclei("cves/a.yaml", "allow")
	e.decideNuclei("cves/b.yaml", "allow")
	e.publishing(true, "MIT, see LICENSE")
}

func TestAnArchiveIsMadeOnce(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	if !e.make(svc) {
		t.Fatal("nothing made")
	}
	row, paths, files, ok := e.archiveOf()
	if !ok || row.Templates != 2 || row.ListSHA256 == "" || !row.MadeAt.Equal(now) {
		t.Fatalf("%+v %v", row, ok)
	}
	if strings.Join(paths, " ") != "LICENSE PULSARCATALOG-NOTICE.txt cves/a.yaml cves/b.yaml helpers/a.txt" ||
		files["helpers/a.txt"] != "A" || files["PULSARCATALOG-NOTICE.txt"] != "MIT, see LICENSE\n" || files["cves/a.yaml"] != "id: a\n" {
		t.Errorf("%q %q", paths, files)
	}
	if e.make(svc) {
		t.Error("a second make made again")
	}
	if again, _, _, _ := e.archiveOf(); again != row {
		t.Errorf("%+v, was %+v", again, row)
	}
}

func TestTheArchiveFollowsAState(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.make(svc)
	before, _, _, _ := e.archiveOf()

	e.decideNuclei("cves/a.yaml", "disallow")
	if !e.make(svc) {
		t.Fatal("a disallow made nothing")
	}
	after, paths, _, _ := e.archiveOf()
	if after.SHA256 == before.SHA256 || after.Templates != 1 || strings.Join(paths, " ") != "LICENSE PULSARCATALOG-NOTICE.txt cves/b.yaml" {
		t.Errorf("%+v %q", after, paths)
	}

	// an import that adds a file no published template names leaves the archive as it is
	e.importNuclei("c2", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n", "helpers/a.txt"), nucleiTemplate("cves/b.yaml", "id: b\n")},
		[]nuclei.File{nucleiHelper("helpers/a.txt", "A"), nucleiHelper("helpers/unnamed.txt", "U"), nucleiHelper("helpers/more.txt", "M"),
			{Path: "LICENSE", Kind: "licence", SHA256: sumOf("MIT"), Content: []byte("MIT")}})
	if e.make(svc) {
		t.Error("an unrelated helper made an archive")
	}
	if same, _, _, _ := e.archiveOf(); same != after {
		t.Errorf("%+v, was %+v", same, after)
	}
}

func TestPublishingOffRemovesTheArchive(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.make(svc)
	e.publishing(false, "MIT, see LICENSE")
	if !e.make(svc) {
		t.Error("switching publishing off removed nothing")
	}
	if _, _, _, ok := e.archiveOf(); ok {
		t.Error("the archive is still there")
	}
	if e.make(svc) {
		t.Error("made again with nothing to remove")
	}
	e.publishing(true, "MIT, see LICENSE")
	if !e.make(svc) {
		t.Error("switching it on made nothing")
	}
	e.decideNuclei("cves/a.yaml", "disallow")
	e.decideNuclei("cves/b.yaml", "disallow")
	if !e.make(svc) {
		t.Error("disallowing every template removed nothing")
	}
	if _, _, _, ok := e.archiveOf(); ok {
		t.Error("an archive with no template")
	}
}

func TestNothingIsMadeWithoutData(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	for _, id := range []int32{1, 2} {
		src, err := e.st.NucleiSource(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		src.Publishing, src.DefaultPublish = true, true
		rev, _ := e.st.NucleiRevision(t.Context())
		if err := e.st.SaveNucleiSource(t.Context(), src, true, rev); err != nil {
			t.Fatal(err)
		}
	}
	if e.make(svc) {
		t.Error("made without data")
	}
	if rows, err := e.st.NucleiArchives(t.Context()); err != nil || len(rows) != 0 {
		t.Errorf("%+v %v", rows, err)
	}
}

func TestMakingWaitsForNoOneAndIsOneAtATime(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	lock, taken, err := e.st.TryLockNucleiMake(t.Context())
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	made, err := svc.MakeNuclei(t.Context())
	if made || err != nil {
		t.Errorf("while another make runs: %v %v", made, err)
	}
	// a pending change is not taken by a run that cannot make
	if made, err := svc.MakeNucleiIfPending(t.Context()); made || err != nil {
		t.Errorf("if pending, while another make runs: %v %v", made, err)
	}
	lock.Release()
	if made, err := svc.MakeNucleiIfPending(t.Context()); !made || err != nil {
		t.Errorf("the change was lost: %v %v", made, err)
	}
	if made, err := svc.MakeNucleiIfPending(t.Context()); made || err != nil {
		t.Errorf("nothing pending: %v %v", made, err)
	}
}

func TestAFailedMakeIsTriedAgain(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	// a path with a backslash is never delivered by the reader; Pack refuses it, and that source fails
	e.importNuclei("c1", []nuclei.Template{nucleiTemplate(`cves\a.yaml`, "id: a\n")}, nil)
	e.decideNuclei(`cves\a.yaml`, "allow")
	e.publishing(true, "")
	if _, err := svc.MakeNucleiIfPending(t.Context()); err == nil {
		t.Fatal("no error")
	}
	if pending, err := e.st.TakeNucleiPending(t.Context()); err != nil || !pending {
		t.Errorf("pending %v %v", pending, err)
	}
	if _, _, _, ok := e.archiveOf(); ok {
		t.Error("an archive was made")
	}
}

func (e *env) pendingNuclei() bool {
	e.t.Helper()
	p, err := e.st.TakeNucleiPending(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestADisallowBetweenTheReadAndTheSaveIsNotStored(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	calls := 0
	defer catalog.SetNucleiAfterSet(func() {
		calls++
		if calls == 1 {
			e.decideNuclei("cves/a.yaml", "disallow")
		}
	})()
	if !e.make(svc) {
		t.Fatal("nothing made")
	}
	_, paths, _, ok := e.archiveOf()
	if !ok || calls != 2 || strings.Join(paths, " ") != "LICENSE PULSARCATALOG-NOTICE.txt cves/b.yaml" {
		t.Errorf("calls %d, %q", calls, paths)
	}
}

func TestSwitchingPublishingOffBetweenTheReadAndTheSaveStoresNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	defer catalog.SetNucleiAfterSet(func() { e.publishing(false, "") })()
	e.make(svc)
	if _, _, _, ok := e.archiveOf(); ok {
		t.Error("an archive for a source whose publishing is off")
	}
}

func TestAnImportBetweenTheReadAndTheSaveGivesTheNewArchive(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	calls := 0
	defer catalog.SetNucleiAfterSet(func() {
		calls++
		if calls == 1 {
			e.importNuclei("c2", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n", "helpers/a.txt"), nucleiTemplate("cves/b.yaml", "id: b\n")},
				[]nuclei.File{nucleiHelper("helpers/a.txt", "A"), {Path: "LICENSE", Kind: "licence", SHA256: sumOf("MIT2"), Content: []byte("MIT2")}})
		}
	})()
	e.make(svc)
	if _, _, files, ok := e.archiveOf(); !ok || files["LICENSE"] != "MIT2" || files["cves/a.yaml"] == "" {
		t.Errorf("%q %v", files, ok)
	}
}

func TestAMakeThatKeepsBeingOvertakenGivesUpAfterThree(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.make(svc)
	before, _, _, _ := e.archiveOf()
	e.publishing(true, "a note the stored archive lacks")
	e.pendingNuclei()
	calls := 0
	defer catalog.SetNucleiAfterSet(func() {
		calls++
		e.publishing(true, fmt.Sprintf("note %d", calls)) // a change on every try
	})()
	made, err := svc.MakeNuclei(t.Context())
	if err != nil || made || calls != 3 {
		t.Errorf("made %v, err %v, tries %d", made, err, calls)
	}
	if after, _, _, _ := e.archiveOf(); after != before {
		t.Errorf("%+v, was %+v", after, before)
	}
	if !e.pendingNuclei() {
		t.Error("pending is not set")
	}
}
