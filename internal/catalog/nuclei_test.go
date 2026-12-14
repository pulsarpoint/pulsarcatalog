package catalog_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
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
	e.importInto(wordpress, commit, tpls, files)
}

// importInto reads templates and files into source id, as an import does.
func (e *env) importInto(id int32, commit string, tpls []nuclei.Template, files []nuclei.File) {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), id)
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
	e.decideIn(wordpress, "wordpress", path, action)
}

// decideIn decides about the template at path of source id (slug).
func (e *env) decideIn(id int32, slug, path, action string) {
	e.t.Helper()
	d, err := e.st.NucleiTemplate(e.t.Context(), slug, path)
	if err != nil {
		e.t.Fatal(err)
	}
	rev, err := e.st.NucleiRevision(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	seen := store.NucleiSeen{Revision: rev, Fingerprint: d.Fingerprint, Reasons: d.Kinds}
	if err := e.st.DecideNucleiTemplate(e.t.Context(), id, path, action, seen, "ann", now); err != nil {
		e.t.Fatalf("%s %s: %v", action, path, err)
	}
}

// publishing switches the WordPress source's publishing and sets its licence note.
func (e *env) publishing(on bool, note string) {
	e.t.Helper()
	e.saveSource(wordpress, func(src *store.NucleiSource) { src.Publishing, src.LicenceNote = on, note })
}

// saveSource changes source id's settings with change, as a person's save does.
func (e *env) saveSource(id int32, change func(*store.NucleiSource)) {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	change(&src)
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
	e.importNuclei("c1", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n")}, nil)
	e.decideNuclei("cves/a.yaml", "allow")
	e.publishing(true, "")
	defer catalog.SetNucleiBeforePack(func(int32) error { return errors.New("the archive cannot be packed") })()
	if _, err := svc.MakeNucleiIfPending(t.Context()); err == nil {
		t.Fatal("no error")
	}
	if !e.pendingNuclei() {
		t.Error("the change does not wait")
	}
	if _, _, _, ok := e.archiveOf(); ok {
		t.Error("an archive was made")
	}
}

// pendingNuclei says whether a change waits to be made (it only reads).
func (e *env) pendingNuclei() bool {
	e.t.Helper()
	var p bool
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT pending FROM nuclei_state`).Scan(&p); err != nil {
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

// addNuclei adds an enabled target named name, on the bucket of the same name, that takes the
// templates.
func (e *env) addNuclei(svc *catalog.Service, name string) int32 {
	e.t.Helper()
	id, err := svc.AddTarget(e.t.Context(), catalog.TargetInput{Name: name, Endpoint: "https://s3.example", Region: "auto", Bucket: name,
		AccessKey: "access-" + name, SecretKey: "secret-" + name, Enabled: true, Nuclei: true}, "owner")
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// nucleiPointerIn reads the template pointer in the bucket named name, and its text.
func (e *env) nucleiPointerIn(name string) (publish.NucleiPointer, string) {
	e.t.Helper()
	raw, err := e.bucket(name).ReadAll(e.t.Context(), publish.NucleiLatestKey)
	if err != nil {
		e.t.Fatalf("%s: %v", publish.NucleiLatestKey, err)
	}
	var p publish.NucleiPointer
	if err := json.Unmarshal(raw, &p); err != nil {
		e.t.Fatal(err)
	}
	return p, string(raw)
}

// archivesIn lists the archive keys in the bucket named name.
func (e *env) archivesIn(name string) []string {
	e.t.Helper()
	var out []string
	for _, k := range keys(e.t, e.bucket(name)) {
		if strings.HasPrefix(k, publish.NucleiArchivesPrefix) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// nucleiTarget is what the database records of a target's templates.
type nucleiTarget struct {
	revision, ahead int64
	pointer, err    string
	cleanupFailed   int
	pushedAt        sql.NullTime
}

func (e *env) nucleiTarget(name string) nucleiTarget {
	e.t.Helper()
	var n nucleiTarget
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT nuclei_revision, nuclei_ahead, nuclei_pointer, nuclei_error, nuclei_cleanup_failed,
		nuclei_pushed_at FROM publish_targets WHERE name = $1`, name).Scan(&n.revision, &n.ahead, &n.pointer, &n.err, &n.cleanupFailed, &n.pushedAt); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) revision() int64 {
	e.t.Helper()
	r, err := e.st.NucleiRevision(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// pushNuclei pushes the templates to target id and wants outcome.
func (e *env) pushNuclei(svc *catalog.Service, id int32, want catalog.Outcome) catalog.PushResult {
	e.t.Helper()
	r := svc.PushNuclei(e.t.Context(), id)
	if r.Outcome != want {
		e.t.Fatalf("push of %d: %+v, want %s", id, r, want)
	}
	return r
}

func TestAPushOfTemplates(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	r := e.pushNuclei(svc, id, catalog.Pushed)
	row, _, _, ok := e.archiveOf() // the push made what was pending
	if !ok {
		t.Fatal("no archive was made")
	}
	data, _, err := e.st.NucleiArchiveData(t.Context(), wordpress)
	if err != nil {
		t.Fatal(err)
	}
	key := publish.NucleiArchiveKey(row.SHA256)
	if w := e.hook("r2").written(); strings.Join(w, " ") != key+" "+publish.NucleiLatestKey {
		t.Fatalf("written %v", w)
	}
	if got, err := e.bucket("r2").ReadAll(t.Context(), key); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the archive is not the database's bytes: %v", err)
	}
	p, raw := e.nucleiPointerIn("r2")
	want := publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: "2026-12-07T10:00:00.123Z", DecisionsRevision: e.revision(),
		Sources: []publish.NucleiPointerSource{{Slug: "wordpress", Name: "WordPress (Wordfence)", Repository: "topscoder/nuclei-wordfence-cve",
			Commit: "c1", LicenceNote: "MIT, see LICENSE", Archive: key, SHA256: row.SHA256, Bytes: row.Bytes, Templates: 2}}}
	if !reflect.DeepEqual(p, want) || r.Version != want.DecisionsRevision {
		t.Fatalf("%+v\nwant %+v (%+v)", p, want, r)
	}
	if n := e.nucleiTarget("r2"); n.revision != want.DecisionsRevision || n.pointer != raw || n.err != "" || n.cleanupFailed != 0 ||
		!n.pushedAt.Valid || !n.pushedAt.Time.Equal(now) {
		t.Fatalf("%+v", n)
	}
	// nothing changed: nothing written
	e.pushNuclei(svc, id, catalog.UpToDate)
	if w := e.hook("r2").written(); len(w) != 2 {
		t.Fatalf("written %v", w)
	}
	// the catalogue's own keys are not touched
	if ks := keys(t, e.bucket("r2")); strings.Join(ks, " ") != key+" "+publish.NucleiLatestKey {
		t.Fatalf("%v", ks)
	}
}

func TestATargetWithoutTheSwitchGetsNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	plain := e.add(svc, "plain", "")
	e.pushNuclei(svc, plain, catalog.Off)
	if r := svc.Push(t.Context(), plain); r.Outcome != catalog.Pushed {
		t.Fatalf("the catalogue's push: %+v", r)
	}
	// a target that takes templates but is switched off gets nothing either
	off := e.addNuclei(svc, "off")
	if err := svc.EditTarget(t.Context(), off, catalog.TargetInput{Name: "off", Endpoint: "https://s3.example", Bucket: "off", Nuclei: true}, "owner"); err != nil {
		t.Fatal(err)
	}
	e.pushNuclei(svc, off, catalog.Off)
	for _, name := range []string{"plain", "off"} {
		for _, k := range keys(t, e.bucket(name)) {
			if strings.HasPrefix(k, "v1/nuclei/") {
				t.Errorf("%s holds %s", name, k)
			}
		}
	}
}

func TestATargetSwitchedOnLaterGetsTheSameBytes(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	first := e.addNuclei(svc, "first")
	later := e.add(svc, "later", "")
	e.pushNuclei(svc, first, catalog.Pushed)
	e.pushNuclei(svc, later, catalog.Off)
	if err := svc.EditTarget(t.Context(), later, catalog.TargetInput{Name: "later", Endpoint: "https://s3.example", Bucket: "later",
		Enabled: true, Nuclei: true}, "owner"); err != nil {
		t.Fatal(err)
	}
	e.pushNuclei(svc, later, catalog.Pushed)
	a, b := e.archivesIn("first"), e.archivesIn("later")
	if len(a) != 1 || !slices.Equal(a, b) {
		t.Fatalf("%v %v", a, b)
	}
	x, _ := e.bucket("first").ReadAll(t.Context(), a[0])
	y, _ := e.bucket("later").ReadAll(t.Context(), b[0])
	p, _ := e.nucleiPointerIn("first")
	q, _ := e.nucleiPointerIn("later")
	if !bytes.Equal(x, y) || !reflect.DeepEqual(p, q) {
		t.Fatalf("other bytes or pointers: %+v %+v", p, q)
	}
}

func TestThePointerComesAfterItsArchives(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.seedOfficial()
	id := e.addNuclei(svc, "r2")
	// an archive that cannot be written: no pointer
	e.hook("r2").set(func(key string) error {
		if strings.HasPrefix(key, publish.NucleiArchivesPrefix) {
			return errors.New("the bucket refused")
		}
		return nil
	}, nil)
	e.pushNuclei(svc, id, catalog.Failed)
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.NucleiLatestKey); ok {
		t.Fatal("a pointer without its archives")
	}
	if n := e.nucleiTarget("r2"); n.err == "" || n.revision != 0 || n.pointer != "" {
		t.Fatalf("%+v", n)
	}
	e.hook("r2").set(nil, nil)
	e.pushNuclei(svc, id, catalog.Pushed)
	w := e.hook("r2").written()
	if len(w) != 3 || w[2] != publish.NucleiLatestKey || !strings.HasPrefix(w[0], publish.NucleiArchivesPrefix) ||
		!strings.HasPrefix(w[1], publish.NucleiArchivesPrefix) {
		t.Fatalf("written %v", w)
	}
	if n := e.nucleiTarget("r2"); n.err != "" {
		t.Fatalf("the error stayed: %+v", n)
	}
}

func TestAFailingTargetHoldsBackNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	good := e.addNuclei(svc, "r2")
	bad := e.addNuclei(svc, "rustfs")
	e.hook("rustfs").set(func(key string) error {
		if strings.HasPrefix(key, "v1/nuclei/") {
			return errors.New("the bucket refused")
		}
		return nil
	}, nil)
	if r := e.pushNuclei(svc, bad, catalog.Failed); r.Err == nil {
		t.Fatalf("%+v", r)
	}
	e.pushNuclei(svc, good, catalog.Pushed)
	// the catalogue's push of the failing target is not held back, and neither records on the other
	if r := svc.Push(t.Context(), bad); r.Outcome != catalog.Pushed {
		t.Fatalf("the catalogue's push: %+v", r)
	}
	if v, last := e.pushed("rustfs"); v != 1 || last != "" {
		t.Fatalf("the catalogue's state: %d %q", v, last)
	}
	n := e.nucleiTarget("rustfs")
	if n.err == "" || n.revision != 0 {
		t.Fatalf("%+v", n)
	}
	for _, s := range []string{"s3.example", "rustfs", "access-", "secret-"} {
		if strings.Contains(n.err, s) {
			t.Errorf("the error names %q: %s", s, n.err)
		}
	}
	if n := e.nucleiTarget("r2"); n.err != "" || n.revision == 0 {
		t.Fatalf("%+v", n)
	}
}

func TestOnePushOfATargetAtATime(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.hook("r2").set(nil, func(_ context.Context, key string) error {
		if key == publish.NucleiLatestKey {
			once.Do(func() { close(reached); <-release })
		}
		return nil
	})
	first := make(chan catalog.PushResult, 1)
	go func() { first <- svc.PushNuclei(t.Context(), id) }()
	<-reached
	if r := svc.PushNuclei(t.Context(), id); r.Outcome != catalog.Busy || r.Name != "r2" {
		t.Errorf("a second push: %+v", r)
	}
	close(release)
	if r := <-first; r.Outcome != catalog.Pushed {
		t.Fatalf("the first push: %+v", r)
	}
}

// killNucleiPushLock ends the session holding a target's template push lock.
func (e *env) killNucleiPushLock() {
	if n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND classid::bigint = 7050243 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`); n != 1 {
		e.t.Errorf("%d push lock sessions ended", n)
	}
}

func TestALostLockWritesNoPointerAndDeletesNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	// lost while an archive is written: no pointer
	e.hook("r2").set(func(key string) error {
		if strings.HasPrefix(key, publish.NucleiArchivesPrefix) {
			e.killNucleiPushLock()
		}
		return nil
	}, nil)
	e.pushNuclei(svc, id, catalog.Failed)
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.NucleiLatestKey); ok {
		t.Fatal("a pointer was written after the lock was lost")
	}
	e.hook("r2").set(nil, nil)
	e.pushNuclei(svc, id, catalog.Pushed)
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	before := e.archivesIn("r2")
	// lost while the pointer is written: nothing is deleted
	e.publishing(true, "MIT, a third note")
	e.hook("r2").set(func(key string) error {
		if key == publish.NucleiLatestKey {
			e.killNucleiPushLock()
		}
		return nil
	}, nil)
	deleted := 0
	e.hook("r2").mu.Lock()
	e.hook("r2").delete = func(string) error { deleted++; return nil }
	e.hook("r2").mu.Unlock()
	e.pushNuclei(svc, id, catalog.Failed)
	after := e.archivesIn("r2")
	if deleted != 0 || len(before) != 2 || len(after) != 3 {
		t.Fatalf("deleted %d; before %v, after %v", deleted, before, after)
	}
}

func TestCleanup(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	first := e.archivesIn("r2")
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	second := e.archivesIn("r2")
	if len(first) != 1 || len(second) != 2 || !slices.Contains(second, first[0]) {
		t.Fatalf("the replaced pointer's archive is gone: %v %v", first, second)
	}
	e.publishing(true, "MIT, a third note")
	e.pushNuclei(svc, id, catalog.Pushed)
	third := e.archivesIn("r2")
	p, _ := e.nucleiPointerIn("r2")
	if len(third) != 2 || slices.Contains(third, first[0]) || !slices.Contains(third, p.Sources[0].Archive) {
		t.Fatalf("%v %v %v", first, second, third)
	}
	if n := e.nucleiTarget("r2"); n.cleanupFailed != 0 || n.err != "" {
		t.Fatalf("%+v", n)
	}
}

func TestAPushThatChangesNothingDeletesNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	stray := publish.NucleiArchiveKey(sumOf("an old archive"))
	if err := e.bucket("r2").WriteAll(t.Context(), stray, []byte("x"), nil); err != nil {
		t.Fatal(err)
	}
	e.pushNuclei(svc, id, catalog.UpToDate)
	if ok, _ := e.bucket("r2").Exists(t.Context(), stray); !ok {
		t.Fatal("a push that changed nothing deleted")
	}
	// the next push that changes the pointer deletes it
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	if ok, _ := e.bucket("r2").Exists(t.Context(), stray); ok {
		t.Fatal("the stray archive stayed")
	}
}

func TestAFailedDeleteIsCounted(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	first := e.archivesIn("r2")
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	e.publishing(true, "MIT, a third note")
	h := e.hook("r2")
	h.mu.Lock()
	h.delete = func(string) error { return errDenied }
	h.mu.Unlock()
	e.pushNuclei(svc, id, catalog.Pushed)
	if n := e.nucleiTarget("r2"); n.cleanupFailed != 1 || n.err != "" || n.revision != e.revision() {
		t.Fatalf("%+v", n)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), first[0]); !ok {
		t.Fatal("deleted")
	}
	// a listing that fails is one failed cleanup
	h.mu.Lock()
	h.delete, h.list = nil, func() error { return errDenied }
	h.mu.Unlock()
	e.decideNuclei("cves/b.yaml", "disallow")
	e.decideNuclei("cves/a.yaml", "allow")
	e.pushNuclei(svc, id, catalog.Pushed)
	if n := e.nucleiTarget("r2"); n.cleanupFailed != 1 || n.err != "" {
		t.Fatalf("%+v", n)
	}
	h.mu.Lock()
	h.list = nil
	h.mu.Unlock()
	e.decideNuclei("cves/b.yaml", "allow")
	e.pushNuclei(svc, id, catalog.Pushed)
	if n := e.nucleiTarget("r2"); n.cleanupFailed != 0 {
		t.Fatalf("%+v", n)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), first[0]); ok {
		t.Fatal("the old archive stayed after a cleanup that could delete")
	}
}

func TestANameChangeGivesANewPointerAndTheSameArchive(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	before, _ := e.nucleiPointerIn("r2")
	e.saveSource(wordpress, func(src *store.NucleiSource) { src.Name = "Wordfence" })
	if e.make(svc) {
		t.Error("a name change made an archive")
	}
	e.pushNuclei(svc, id, catalog.Pushed)
	after, _ := e.nucleiPointerIn("r2")
	if w := e.hook("r2").written(); len(w) != 3 || w[2] != publish.NucleiLatestKey {
		t.Fatalf("written %v", w)
	}
	if after.Sources[0].Name != "Wordfence" || after.Sources[0].Archive != before.Sources[0].Archive || after.DecisionsRevision <= before.DecisionsRevision {
		t.Fatalf("%+v, was %+v", after, before)
	}
	if ks := e.archivesIn("r2"); len(ks) != 1 {
		t.Fatalf("%v", ks)
	}
}

func TestATargetAhead(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	backup := e.revision() // the backup is taken here
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	held, raw := e.nucleiPointerIn("r2")
	// the backup is restored: A is allowed again and the revision is the backup's
	e.decideNuclei("cves/a.yaml", "allow")
	e.exec(`UPDATE nuclei_state SET revision = $1`, backup)
	before := keys(t, e.bucket("r2"))
	if r := e.pushNuclei(svc, id, catalog.Ahead); r.Version != held.DecisionsRevision {
		t.Fatalf("%+v", r)
	}
	if _, again := e.nucleiPointerIn("r2"); again != raw || !slices.Equal(keys(t, e.bucket("r2")), before) {
		t.Fatal("the target was written to")
	}
	if n := e.nucleiTarget("r2"); n.ahead != held.DecisionsRevision {
		t.Fatalf("%+v", n)
	}
	// marked: the next push reads nothing
	reads := 0
	e.hook("r2").set(nil, func(context.Context, string) error { reads++; return nil })
	e.pushNuclei(svc, id, catalog.Ahead)
	if reads != 0 {
		t.Fatalf("%d reads", reads)
	}
	e.hook("r2").set(nil, nil)
	if err := svc.PublishNucleiAnyway(t.Context(), id, "ann"); err != nil {
		t.Fatal(err)
	}
	if r := e.revision(); r != held.DecisionsRevision+1 {
		t.Fatalf("revision %d", r)
	}
	e.pushNuclei(svc, id, catalog.Pushed)
	p, _ := e.nucleiPointerIn("r2")
	if p.DecisionsRevision != held.DecisionsRevision+1 || p.Sources[0].Templates != 2 {
		t.Fatalf("%+v", p)
	}
	if n := e.nucleiTarget("r2"); n.ahead != 0 || n.err != "" {
		t.Fatalf("%+v", n)
	}
	if err := svc.PublishNucleiAnyway(t.Context(), id, "ann"); !errors.Is(err, catalog.ErrNucleiNotAhead) {
		t.Fatalf("a target that is not ahead: %v", err)
	}
	if !strings.Contains(e.logged(), "ann") {
		t.Fatalf("the log does not name who pressed it: %s", e.logged())
	}
}

// floorOf is the restore's floor of target name; ok is false when there is none.
func (e *env) floorOf(name string) (floor int64, ok bool) {
	e.t.Helper()
	var f sql.NullInt64
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT nuclei_floor FROM publish_targets WHERE name = $1`, name).Scan(&f); err != nil {
		e.t.Fatal(err)
	}
	return f.Int64, f.Valid
}

// F4 of the final review: a restore's floor on a target whose pointer is above it, with the
// database's revision above the pointer, marks the target ahead and writes nothing; a pointer
// at the floor, or none, is pushed as before, and the push clears the floor.
func TestATargetAboveItsRestoreFloorIsAhead(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	other := e.addNuclei(svc, "r3")
	e.pushNuclei(svc, id, catalog.Pushed)
	e.pushNuclei(svc, other, catalog.Pushed)
	floor := e.revision() // the restore left the database here
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed) // r2 holds a decision the restored database does not
	held, raw := e.nucleiPointerIn("r2")
	e.exec(`UPDATE publish_targets SET nuclei_floor = $1`, floor)
	e.decideNuclei("cves/a.yaml", "allow")
	e.decideNuclei("cves/b.yaml", "disallow") // the revision passes the pointer's
	if e.revision() <= held.DecisionsRevision {
		t.Fatalf("revision %d, the pointer's %d", e.revision(), held.DecisionsRevision)
	}
	if r := e.pushNuclei(svc, id, catalog.Ahead); r.Version != held.DecisionsRevision {
		t.Fatalf("%+v", r)
	}
	if _, again := e.nucleiPointerIn("r2"); again != raw {
		t.Fatal("the target was written to")
	}
	if n := e.nucleiTarget("r2"); n.ahead != held.DecisionsRevision {
		t.Fatalf("%+v", n)
	}
	// r3's pointer is at the floor: pushed, and its floor cleared
	e.pushNuclei(svc, other, catalog.Pushed)
	if f, ok := e.floorOf("r3"); ok {
		t.Errorf("r3's floor %d is still set", f)
	}
	// a target with no pointer and a floor: pushed, and the floor cleared
	fresh := e.addNuclei(svc, "r4")
	e.exec(`UPDATE publish_targets SET nuclei_floor = $1 WHERE name = 'r4'`, floor)
	e.pushNuclei(svc, fresh, catalog.Pushed)
	if f, ok := e.floorOf("r4"); ok {
		t.Errorf("r4's floor %d is still set", f)
	}
	if err := svc.PublishNucleiAnyway(t.Context(), id, "ann"); err != nil {
		t.Fatal(err)
	}
	if f, ok := e.floorOf("r2"); ok {
		t.Errorf("r2's floor %d is still set after Publish anyway", f)
	}
	e.pushNuclei(svc, id, catalog.Pushed)
	if p, _ := e.nucleiPointerIn("r2"); p.DecisionsRevision != e.revision() || p.Sources[0].Templates != 1 {
		t.Fatalf("%+v", p)
	}
}

// seedOfficial imports a template into the official source, allows it and switches its
// publishing on.
func (e *env) seedOfficial() {
	e.t.Helper()
	e.importInto(1, "o1", []nuclei.Template{nucleiTemplate("http/x.yaml", "id: x\n")}, nil)
	e.decideIn(1, "official", "http/x.yaml", "allow")
	e.saveSource(1, func(src *store.NucleiSource) { src.Publishing, src.LicenceNote = true, "MIT" })
}

func TestAWaitingSourceKeepsItsEntry(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedOfficial()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	p, _ := e.nucleiPointerIn("r2")
	if len(p.Sources) != 2 || p.Sources[0].Slug != "official" || p.Sources[1].Slug != "wordpress" {
		t.Fatalf("%+v", p)
	}
	official := p.Sources[0]
	// the official source waits to be read again (a restore brought back its row, not its data)
	for _, table := range []string{"sec_nuclei_archives", "sec_nuclei_contents", "sec_nuclei_templates", "sec_nuclei_files", "sec_nuclei_reads"} {
		e.exec(`DELETE FROM ` + table + ` WHERE source_id = 1`)
	}
	e.decideNuclei("cves/a.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	p, _ = e.nucleiPointerIn("r2")
	if len(p.Sources) != 2 || p.Sources[0] != official || p.Sources[1].Templates != 1 || p.DecisionsRevision != e.revision() {
		t.Fatalf("%+v", p)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), official.Archive); !ok {
		t.Fatal("the waiting source's archive is gone")
	}
	// a target with no pointer gets no entry for it
	fresh := e.addNuclei(svc, "fresh")
	e.pushNuclei(svc, fresh, catalog.Pushed)
	if q, _ := e.nucleiPointerIn("fresh"); len(q.Sources) != 1 || q.Sources[0].Slug != "wordpress" {
		t.Fatalf("%+v", q)
	}
	// switching its publishing off withdraws it
	e.saveSource(1, func(src *store.NucleiSource) { src.Publishing = false })
	e.pushNuclei(svc, id, catalog.Pushed)
	if p, _ = e.nucleiPointerIn("r2"); len(p.Sources) != 1 || p.Sources[0].Slug != "wordpress" {
		t.Fatalf("%+v", p)
	}
}

func TestPublishingOffWithdraws(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	archive := e.archivesIn("r2")
	e.publishing(false, "MIT, see LICENSE")
	e.pushNuclei(svc, id, catalog.Pushed)
	if p, _ := e.nucleiPointerIn("r2"); len(p.Sources) != 0 || !slices.Equal(e.archivesIn("r2"), archive) {
		t.Fatalf("%+v %v", p, e.archivesIn("r2"))
	}
	e.publishing(false, "another note")
	e.pushNuclei(svc, id, catalog.Pushed)
	if ks := e.archivesIn("r2"); len(ks) != 0 {
		t.Fatalf("%v", ks)
	}
}

func TestAFailedMakePushesNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	e.seedArchive()
	a, b := e.addNuclei(svc, "r2"), e.addNuclei(svc, "rustfs")
	svc.StartNucleiPushAll()
	svc.Wait()
	held, raw := e.nucleiPointerIn("r2")
	// the make of the source fails (the reader keeps no path Pack refuses: a seam)
	var failing atomic.Bool
	failing.Store(true)
	defer catalog.SetNucleiBeforePack(func(int32) error {
		if failing.Load() {
			return errors.New("the archive cannot be packed")
		}
		return nil
	})()
	e.importNuclei("c2", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n", "helpers/a.txt"), nucleiTemplate("cves/b.yaml", "id: b\n"),
		nucleiTemplate("cves/c.yaml", "id: c\n")}, []nuclei.File{nucleiHelper("helpers/a.txt", "A")})
	e.decideNuclei("cves/c.yaml", "allow")
	e.decideNuclei("cves/a.yaml", "disallow")
	svc.StartNucleiPushAll()
	svc.Wait()
	for _, name := range []string{"r2", "rustfs"} {
		if n := e.nucleiTarget(name); !strings.Contains(n.err, "could not be made") || n.revision != held.DecisionsRevision {
			t.Errorf("%s: %+v", name, n)
		}
	}
	if _, again := e.nucleiPointerIn("r2"); again != raw {
		t.Fatal("a pointer was written")
	}
	if r := svc.PushNuclei(t.Context(), a); r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	// the next make that works, and its push, clear it
	failing.Store(false)
	e.decideNuclei("cves/c.yaml", "disallow")
	svc.StartNucleiPushAll()
	svc.Wait()
	for _, name := range []string{"r2", "rustfs"} {
		if n := e.nucleiTarget(name); n.err != "" || n.revision != e.revision() {
			t.Errorf("%s: %+v", name, n)
		}
	}
	if r := svc.PushNuclei(t.Context(), b); r.Outcome != catalog.UpToDate {
		t.Fatalf("%+v", r)
	}
}

func TestADecisionDuringThePushesMakeIsInItsPointer(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	calls := 0
	defer catalog.SetNucleiAfterSet(func() {
		calls++
		if calls == 1 {
			e.decideNuclei("cves/a.yaml", "disallow")
		}
	})()
	e.pushNuclei(svc, id, catalog.Pushed)
	p, _ := e.nucleiPointerIn("r2")
	if p.DecisionsRevision != e.revision() || p.Sources[0].Templates != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestAMovedTargetStartsItsTemplatesAgain(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	e.exec(`UPDATE publish_targets SET nuclei_ahead = 9, nuclei_error = 'x', nuclei_cleanup_failed = 2`)
	if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "elsewhere",
		Enabled: true, Nuclei: true}, "owner"); err != nil {
		t.Fatal(err)
	}
	if n := e.nucleiTarget("r2"); n != (nucleiTarget{}) {
		t.Fatalf("%+v", n)
	}
	e.pushNuclei(svc, id, catalog.Pushed)
	if ks := e.archivesIn("elsewhere"); len(ks) != 1 {
		t.Fatalf("%v", ks)
	}
}

// A pointer this version cannot read is not written over: the push fails, the target is not
// marked ahead, and the bucket stays byte for byte what it was.
func TestAPointerThisVersionCannotReadIsNotWrittenOver(t *testing.T) {
	for name, content := range map[string][]byte{
		"another format": []byte(`{"format":"pulsarcatalog-nuclei/v2","made_at":"2026-12-07T10:00:00.000Z","decisions_revision":1,"sources":[]}`),
		"not JSON":       []byte("not a pointer"),
		"over the cap":   bytes.Repeat([]byte(" "), publish.MaxNucleiPointer+1),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			svc := e.svc()
			e.seedArchive()
			id := e.addNuclei(svc, "r2")
			b := e.bucket("r2")
			stray := publish.NucleiArchiveKey(sumOf("an old archive"))
			for k, v := range map[string][]byte{publish.NucleiLatestKey: content, stray: []byte("x")} {
				if err := b.WriteAll(t.Context(), k, v, nil); err != nil {
					t.Fatal(err)
				}
			}
			before := map[string]string{}
			for _, k := range keys(t, b) {
				v, _ := b.ReadAll(t.Context(), k)
				before[k] = string(v)
			}
			deleted := 0
			h := e.hook("r2")
			h.mu.Lock()
			h.delete = func(string) error { deleted++; return nil }
			h.mu.Unlock()
			if r := e.pushNuclei(svc, id, catalog.Failed); r.Err == nil {
				t.Fatalf("%+v", r)
			}
			if n := e.nucleiTarget("r2"); n.ahead != 0 || n.err == "" || n.pointer != "" {
				t.Fatalf("%+v", n)
			}
			after := map[string]string{}
			for _, k := range keys(t, b) {
				v, _ := b.ReadAll(t.Context(), k)
				after[k] = string(v)
			}
			if !reflect.DeepEqual(before, after) || len(h.written()) != 0 || deleted != 0 {
				t.Fatalf("the bucket changed: written %v, %d deleted, keys %d -> %d", h.written(), deleted, len(before), len(after))
			}
		})
	}
}

// A single target's push whose make fails records the failure on every target that is on and
// takes the templates.
func TestAFailedMakeOfOnePushIsRecordedOnEveryTarget(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	a, _ := e.addNuclei(svc, "r2"), e.addNuclei(svc, "rustfs")
	e.add(svc, "plain", "")
	e.importNuclei("c2", []nuclei.Template{nucleiTemplate("cves/a.yaml", "id: a\n", "helpers/a.txt"), nucleiTemplate("cves/c.yaml", "id: c\n")},
		[]nuclei.File{nucleiHelper("helpers/a.txt", "A")})
	e.decideNuclei("cves/c.yaml", "allow")
	defer catalog.SetNucleiBeforePack(func(int32) error { return errors.New("the archive cannot be packed") })()
	if r := svc.PushNuclei(t.Context(), a); r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	for _, name := range []string{"r2", "rustfs"} {
		if n := e.nucleiTarget(name); !strings.Contains(n.err, "could not be made") {
			t.Errorf("%s: %+v", name, n)
		}
	}
	if n := e.nucleiTarget("plain"); n.err != "" {
		t.Errorf("a target that takes no templates: %+v", n)
	}
}

// M14 of the final review: one source's failed make (WordPress) while the other's is made
// (official) writes no pointer to any target: each keeps the one it held, every object of its
// bucket as it was, and records the failure.
func TestOneSourcesFailedMakeWritesNoPointerAnywhere(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	e.seedOfficial()
	e.seedArchive()
	r2, rustfs := e.addNuclei(svc, "r2"), e.addNuclei(svc, "rustfs")
	svc.Wait()
	e.pushNuclei(svc, r2, catalog.UpToDate)
	e.pushNuclei(svc, rustfs, catalog.UpToDate)
	before := map[string][]string{}
	for _, name := range []string{"r2", "rustfs"} {
		before[name] = keys(t, e.bucket(name))
	}
	_, rawR2 := e.nucleiPointerIn("r2")
	_, rawRustfs := e.nucleiPointerIn("rustfs")
	e.decideIn(1, "official", "http/x.yaml", "disallow") // official's archive goes
	e.decideNuclei("cves/b.yaml", "disallow")            // WordPress's is made again, and fails
	defer catalog.SetNucleiBeforePack(func(id int32) error {
		if id == 2 {
			return errors.New("the archive cannot be packed")
		}
		return nil
	})()
	svc.StartNucleiPushAll()
	svc.Wait()
	for name, raw := range map[string]string{"r2": rawR2, "rustfs": rawRustfs} {
		if _, now := e.nucleiPointerIn(name); now != raw {
			t.Errorf("%s: the pointer was written", name)
		}
		if got := keys(t, e.bucket(name)); !slices.Equal(got, before[name]) {
			t.Errorf("%s: %v, were %v", name, got, before[name])
		}
		if n := e.nucleiTarget(name); !strings.Contains(n.err, "could not be made") || !strings.Contains(n.err, "wordpress") {
			t.Errorf("%s: %+v", name, n)
		}
	}
}

// holdNuclei holds lockNuclei on a session of its own, as an import being written does, until
// the function it returns is called.
func (e *env) holdNuclei() (release func()) {
	e.t.Helper()
	c, err := e.d.Conn(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := c.ExecContext(e.t.Context(), `SELECT pg_advisory_lock(7050241)`); err != nil {
		e.t.Fatal(err)
	}
	return func() {
		if _, err := c.ExecContext(e.t.Context(), `SELECT pg_advisory_unlock(7050241)`); err != nil {
			e.t.Error(err)
		}
		c.Close()
	}
}

// A source whose make fails for a real reason, followed by one that meets an import being
// written: the round's error is the real failure, not "an import is being written", so the
// make reports it and every target that takes the templates records it.
func TestARealFailureIsNotHiddenByAnImportBeingWritten(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	e.seedArchive() // WordPress (source 2), publishing
	e.importInto(1, "o1", []nuclei.Template{nucleiTemplate("cves/o.yaml", "id: o\n"), nucleiTemplate("cves/p.yaml", "id: p\n")}, nil)
	e.decideIn(1, "official", "cves/o.yaml", "allow")
	e.decideIn(1, "official", "cves/p.yaml", "allow")
	e.saveSource(1, func(src *store.NucleiSource) { src.Publishing, src.LicenceNote = true, "MIT" })
	e.addNuclei(svc, "r2")
	svc.Wait() // the push a new target starts
	// official's archive cannot be stored (a real failure); WordPress then meets an import
	// being written (the make takes the sources one by one, official first)
	if _, err := e.d.ExecContext(t.Context(), `ALTER TABLE sec_nuclei_archives ADD CONSTRAINT no_official CHECK (source_id <> 1) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	e.st.SetNucleiWait(50 * time.Millisecond)
	var held sync.WaitGroup
	t.Cleanup(held.Wait)
	calls := 0
	defer catalog.SetNucleiAfterSet(func() {
		calls++
		if calls%2 == 0 { // WordPress's set was read: an import is written for 500 ms
			release := e.holdNuclei()
			held.Go(func() { time.Sleep(500 * time.Millisecond); release() })
		}
	})()
	e.decideIn(1, "official", "cves/p.yaml", "disallow") // a change of both sets waits to be made
	e.decideNuclei("cves/b.yaml", "disallow")
	_, err := svc.MakeNucleiIfPending(t.Context())
	if err == nil || errors.Is(err, store.ErrNucleiWriting) || !strings.Contains(err.Error(), "nuclei source official") {
		t.Errorf("the make: %v", err)
	}
	held.Wait()
	svc.StartNucleiPushAll()
	svc.Wait()
	held.Wait() // the push's make met an import too: nothing waits for it to end now (F1), so the test does
	if n := e.nucleiTarget("r2"); !strings.Contains(n.err, "nuclei source official") {
		t.Errorf("the target recorded %q; the log: %q", n.err, e.logged())
	}
	if calls < 4 {
		t.Errorf("%d sets read: the second round did not reach WordPress", calls)
	}
}

// F1 of the final review: a make that fails leaves the need of a make in place, and nothing puts
// it back: a write of the flag would fail here (the database refuses pending set again), and the
// flag is still set after a make that failed for a real reason, and after one that met an import
// being written. The make that works then clears it.
func TestAFailedMakeLeavesTheChangeWithoutAPutBack(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.decideNuclei("cves/b.yaml", "disallow") // a change waits to be made
	if _, err := e.d.ExecContext(t.Context(), `ALTER TABLE nuclei_state ADD CONSTRAINT never_pending CHECK (NOT pending) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	reset := catalog.SetNucleiBeforePack(func(int32) error { return errors.New("the archive cannot be packed") })
	_, err := svc.MakeNucleiIfPending(t.Context())
	reset()
	if err == nil || strings.Contains(err.Error(), "never_pending") || !e.pendingNuclei() {
		t.Errorf("a make that failed: %v, pending %v", err, e.pendingNuclei())
	}
	e.st.SetNucleiWait(50 * time.Millisecond)
	release := e.holdNuclei()
	_, err = svc.MakeNucleiIfPending(t.Context())
	release()
	if !errors.Is(err, store.ErrNucleiWriting) || !e.pendingNuclei() {
		t.Errorf("a make that met an import being written: %v, pending %v", err, e.pendingNuclei())
	}
	if made, err := svc.MakeNucleiIfPending(t.Context()); !made || err != nil || e.pendingNuclei() {
		t.Errorf("the make that works: %v %v, pending %v", made, err, e.pendingNuclei())
	}
	if _, paths, _, _ := e.archiveOf(); slices.Contains(paths, "cves/b.yaml") {
		t.Errorf("%v", paths)
	}
}

// F1 of the final review: a make cut off after it started (a kill, a crash: the seam panics after
// the set was read) leaves the need of a make in place. A new service's tick makes it, and the
// push delivers the disallow: the pointer's revision is not announced over the old archive.
func TestAMakeCutOffIsMadeAgain(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	before, _, _, _ := e.archiveOf()
	e.decideNuclei("cves/a.yaml", "disallow")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the make was not cut off")
			}
		}()
		defer catalog.SetNucleiAfterSet(func() { panic("killed") })()
		svc.MakeNucleiIfPending(t.Context())
	}()
	if !e.pendingNuclei() {
		t.Error("the need of a make was lost with the make")
	}
	again := e.svc() // the service starts again
	if _, err := again.MakeNucleiIfPending(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.pushNuclei(again, id, catalog.Pushed)
	row, paths, _, _ := e.archiveOf()
	p, _ := e.nucleiPointerIn("r2")
	if slices.Contains(paths, "cves/a.yaml") || row.SHA256 == before.SHA256 || p.DecisionsRevision != e.revision() ||
		p.Sources[0].SHA256 != row.SHA256 || p.Sources[0].Templates != 1 {
		t.Fatalf("archive %+v %v, pointer %+v", row, paths, p)
	}
}

// F1 of the final review: a decision made while a make runs, after its source's archive was
// stored, is made at the next round (the make does not clear what it did not make).
func TestADecisionDuringAMakeIsMadeAtTheNextRound(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedOfficial()
	e.seedArchive()
	calls := 0
	reset := catalog.SetNucleiAfterSet(func() {
		calls++
		if calls == 2 { // WordPress's set was read: official's archive is stored
			e.decideIn(1, "official", "http/x.yaml", "disallow")
		}
	})
	if made, err := svc.MakeNucleiIfPending(t.Context()); !made || err != nil {
		t.Fatalf("%v %v", made, err)
	}
	reset()
	if !e.pendingNuclei() {
		t.Fatal("the decision made during the make is not waiting")
	}
	if made, err := svc.MakeNucleiIfPending(t.Context()); !made || err != nil || e.pendingNuclei() {
		t.Fatalf("the next round: %v %v, pending %v", made, err, e.pendingNuclei())
	}
	rows, _ := e.st.NucleiArchives(t.Context())
	for _, r := range rows {
		if r.SourceID == 1 {
			t.Errorf("official's archive is still there: %+v", r)
		}
	}
}

// An import being written (it holds lockNuclei past the store's wait) is not a failure of the
// make or of a push: nothing is recorded on a target, what waits to be made still waits, a round
// of pushes says so once, and the next round makes and pushes it.
func TestAnImportBeingWrittenIsNotAFailure(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	e.seedArchive()
	a, b := e.addNuclei(svc, "r2"), e.addNuclei(svc, "rustfs")
	svc.Wait() // the pushes a new target starts
	pointers := map[string]string{}
	for _, name := range []string{"r2", "rustfs"} {
		_, pointers[name] = e.nucleiPointerIn(name)
	}
	e.decideNuclei("cves/b.yaml", "disallow") // a change waits to be made
	e.st.SetNucleiWait(50 * time.Millisecond)
	release := e.holdNuclei()
	if _, err := svc.MakeNucleiIfPending(t.Context()); !errors.Is(err, store.ErrNucleiWriting) {
		t.Errorf("the make: %v", err)
	}
	if r := svc.PushNuclei(t.Context(), a); r.Outcome != catalog.Failed || !errors.Is(r.Err, store.ErrNucleiWriting) {
		t.Errorf("a push: %+v", r)
	}
	before := e.logged()
	svc.StartNucleiPushAll()
	svc.Wait()
	if round := strings.TrimPrefix(e.logged(), before); strings.Count(round, "\n") != 1 || !strings.Contains(round, "an import is being written") {
		t.Errorf("the round of pushes logged: %q", round)
	}
	for _, name := range []string{"r2", "rustfs"} {
		if n := e.nucleiTarget(name); n.err != "" {
			t.Errorf("%s: %+v", name, n)
		}
		if _, raw := e.nucleiPointerIn(name); raw != pointers[name] {
			t.Errorf("%s: a pointer was written", name)
		}
	}
	release()
	e.pushNuclei(svc, b, catalog.Pushed)
	if _, paths, _, _ := e.archiveOf(); slices.Contains(paths, "cves/b.yaml") {
		t.Errorf("the archive made after the import was written: %v", paths)
	}
}

// tarGz packs files (name -> content, the archive's top folder included in the name) as GitHub
// serves a repository, with PAX headers (a name may hold any byte but NUL), in the order given.
func tarGz(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range files {
		h := &tar.Header{Name: f[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f[1])), Format: tar.FormatPAX,
			PAXRecords: map[string]string{"path": f[0]}}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readInto imports data into source id through nuclei.Read, as an import of the archive does.
func (e *env) readInto(id int32, commit string, data []byte) store.NucleiCounts {
	e.t.Helper()
	src, err := e.st.NucleiSource(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	read := func(sink nuclei.Sink) (nuclei.Report, error) {
		return nuclei.Read(bytes.NewReader(data), nuclei.Options{Folder: src.Folder, HelperFolders: src.HelperFolders}, sink)
	}
	c, err := e.st.WriteNucleiRead(e.t.Context(), store.NucleiWrite{Source: src, Commit: commit, At: now}, read)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// F2 of the final review: one file in one source cannot stop every template push. WordPress
// imports a root file named like a licence with a backslash (LICENSE.a\b); the read refuses it,
// so WordPress's archive is made, and a disallow of an official template is delivered.
func TestABadPathInOneSourceHoldsBackNoPush(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.importInto(1, "o1", []nuclei.Template{nucleiTemplate("http/x.yaml", "id: x\n"), nucleiTemplate("http/y.yaml", "id: y\n")}, nil)
	e.decideIn(1, "official", "http/x.yaml", "allow")
	e.decideIn(1, "official", "http/y.yaml", "allow")
	e.saveSource(1, func(src *store.NucleiSource) { src.Publishing, src.LicenceNote = true, "MIT" })
	tpl := func(id string) string {
		return "id: " + id + "\ninfo:\n  name: n\n  severity: low\nhttp:\n  - method: GET\n"
	}
	wp := [][2]string{{"repo/nuclei-templates/cves/a.yaml", tpl("a")}, {"repo/nuclei-templates/cves/b.yaml", tpl("b")}, {"repo/LICENSE", "MIT"}}
	e.readInto(wordpress, "c1", tarGz(t, wp...))
	e.decideNuclei("cves/a.yaml", "allow")
	e.decideNuclei("cves/b.yaml", "allow")
	e.publishing(true, "MIT")
	id := e.addNuclei(svc, "r2")
	e.pushNuclei(svc, id, catalog.Pushed)
	if p, _ := e.nucleiPointerIn("r2"); len(p.Sources) != 2 {
		t.Fatalf("%+v", p)
	}
	if c := e.readInto(wordpress, "c2", tarGz(t, append(wp, [2]string{`repo/LICENSE.a\b`, "MIT"})...)); c.Rejected != 1 || c.Templates != 2 {
		t.Errorf("counts %+v", c)
	}
	e.decideIn(1, "official", "http/x.yaml", "disallow")
	e.pushNuclei(svc, id, catalog.Pushed)
	p, _ := e.nucleiPointerIn("r2")
	if p.DecisionsRevision != e.revision() || len(p.Sources) != 2 || p.Sources[0].Slug != "official" || p.Sources[0].Templates != 1 ||
		p.Sources[1].Templates != 2 {
		t.Fatalf("the disallow was not delivered: %+v", p)
	}
}
