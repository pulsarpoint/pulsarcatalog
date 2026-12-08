package catalog_test

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

// outcomes is each result's target and outcome, by name.
func outcomes(res []catalog.PushResult) string {
	var parts []string
	for _, r := range res {
		parts = append(parts, r.Name+"="+string(r.Outcome))
	}
	return strings.Join(parts, " ")
}

func (e *env) pushed(name string) (int64, string) {
	e.t.Helper()
	var v int64
	var last string
	if err := e.d.QueryRowContext(e.t.Context(), `SELECT pushed_version, last_error FROM publish_targets WHERE name = $1`, name).Scan(&v, &last); err != nil {
		e.t.Fatal(err)
	}
	return v, last
}

// Two targets receive the same file and pointer; one that fails leaves the other pushed,
// keeps its error, and is pushed by the next tick (the tick pushes the targets behind).
func TestTwoTargetsGetTheSameVersionAndAFailingOneIsPushedByTheNextTick(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	e.add(svc, "rustfs", "")
	e.hook("rustfs").set(func(string) error { return errors.New("the bucket refused") }, nil)
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	res, err := svc.PushAll(t.Context(), true)
	if err != nil || outcomes(res) != "r2=pushed rustfs=failed" || res[1].Err == nil {
		t.Fatalf("%+v %v", res, err)
	}
	if v, last := e.pushed("r2"); v != 1 || last != "" {
		t.Fatalf("r2: %d %q", v, last)
	}
	if v, last := e.pushed("rustfs"); v != 0 || last == "" {
		t.Fatalf("rustfs: %d %q", v, last)
	}
	// the next tick pushes only the one behind
	e.hook("rustfs").set(nil, nil)
	res, err = svc.PushAll(t.Context(), true)
	if err != nil || outcomes(res) != "rustfs=pushed" {
		t.Fatalf("the next tick: %+v %v", res, err)
	}
	if v, last := e.pushed("rustfs"); v != 1 || last != "" {
		t.Fatalf("rustfs after the tick: %d %q", v, last)
	}
	kept := e.kept()
	for _, name := range []string{"r2", "rustfs"} {
		if !bytes.Equal(file(t, e.bucket(name), "", 1), kept.File) || pointer(t, e.bucket(name), "") != pointer(t, e.bucket("r2"), "") {
			t.Fatalf("%s holds another file or pointer", name)
		}
	}
}

// A push writes the version's file, then latest.json; when latest.json cannot be written the
// target keeps its old version and the error, and the version stays made.
func TestAFailedPointerWriteLeavesTheTargetsOldVersion(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	e.hook("r2").set(func(key string) error {
		if key == publish.LatestKey {
			return errors.New("the bucket refused")
		}
		return nil
	}, nil)
	if _, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test"); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if res, err := svc.PushAll(t.Context(), true); err != nil || outcomes(res) != "r2=failed" {
		t.Fatalf("%+v %v", res, err)
	}
	if p := pointer(t, e.bucket("r2"), ""); p.Version != 1 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	if v, last := e.pushed("r2"); v != 1 || !strings.Contains(last, "latest.json") {
		t.Fatalf("r2: %d %q", v, last)
	}
	if want := "v1/versions/1.json.gz v1/latest.json v1/versions/2.json.gz"; strings.Join(e.hook("r2").written(), " ") != want {
		t.Fatalf("written %v", e.hook("r2").written())
	}
	// the retry finds version 2's file there (the same bytes) and writes latest.json
	e.hook("r2").set(nil, nil)
	if res, err := svc.PushAll(t.Context(), true); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	if p := pointer(t, e.bucket("r2"), ""); p.Version != 2 {
		t.Fatalf("latest.json names %d", p.Version)
	}
}

// A target whose bucket never answers holds back neither another target's push nor a make.
func TestAHangingTargetHoldsBackNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	e.add(svc, "hangs", "")
	e.add(svc, "answers", "")
	reached := make(chan struct{}, 10)
	e.hook("hangs").set(nil, func(ctx context.Context, _ string) error {
		reached <- struct{}{}
		<-ctx.Done() // never answers
		return ctx.Err()
	})
	// the test's bound: a make that waited for the bucket would end with this context
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, _, v, err := svc.Import(ctx, batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	<-reached // the push of the hanging target runs
	waitFor(t, "the other target to be pushed", func() bool { v, _ := e.pushed("answers"); return v == 1 })
	// another make and its push while the first push still hangs
	if _, _, v, err := svc.Import(ctx, batch("b", "Nginx", "Caddy"), nil, "test"); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if v, err := svc.MakeNow(ctx); err != nil || v != 0 {
		t.Fatalf("a request's make: %d %v", v, err)
	}
	waitFor(t, "the other target to get version 2", func() bool { v, _ := e.pushed("answers"); return v == 2 })
	// the hanging one shows as running, and a second push of it does not start
	rows, _, _, err := svc.Targets(ctx, 1)
	if err != nil || len(rows) != 2 || rows[1].Name != "hangs" || !rows[1].Running || rows[0].Running {
		t.Fatalf("%+v %v", rows, err)
	}
	if r := svc.Push(ctx, rows[1].ID); r.Outcome != catalog.Busy {
		t.Fatalf("a second push of the hanging target: %+v", r)
	}
	if v, _ := e.pushed("hangs"); v != 0 {
		t.Fatalf("the hanging target holds %d", v)
	}
}

// A target added later, or switched on, gets the newest version; one switched off gets
// nothing.
func TestATargetAddedLaterOrSwitchedOnGetsTheNewest(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	off := e.add(svc, "off", "")
	in := catalog.TargetInput{Name: "off", Endpoint: "https://s3.example", Bucket: "off", Enabled: false}
	if err := svc.EditTarget(t.Context(), off, in, "owner"); err != nil {
		t.Fatal(err)
	}
	for i, b := range [][]string{{"Nginx"}, {"Nginx", "Caddy"}} {
		if _, _, _, err := svc.Import(t.Context(), batch(string(rune('a'+i)), b...), nil, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if res, err := svc.PushAll(t.Context(), false); err != nil || len(res) != 0 {
		t.Fatalf("with only a target that is off: %+v %v", res, err)
	}
	if r := svc.Push(t.Context(), off); r.Outcome != catalog.Off {
		t.Fatalf("a push of a target that is off: %+v", r)
	}
	if ks := keys(t, e.bucket("off")); len(ks) != 0 {
		t.Fatalf("a target that is off holds %v", ks)
	}
	e.add(svc, "later", "")
	if res, err := svc.PushAll(t.Context(), true); err != nil || outcomes(res) != "later=pushed" || res[0].Version != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if ks := keys(t, e.bucket("later")); strings.Join(ks, " ") != "v1/latest.json v1/versions/2.json.gz" {
		t.Fatalf("the target added later holds %v", ks)
	}
	in.Enabled = true
	if err := svc.EditTarget(t.Context(), off, in, "owner"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), true); err != nil || outcomes(res) != "off=pushed" || res[0].Version != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}

// A target that names a version the database does not have (it is ahead: a restore of an
// older dump) is not written to: the floor rises to that version, the next make takes a
// number above it, and that version reaches every target. No pointer moves back.
func TestATargetAheadOfTheDatabaseIsNeverWrittenBack(t *testing.T) {
	for name, ahead := range map[string]func(e *env) int64{
		// latest.json names a version above ours
		"a version above ours": func(e *env) int64 {
			e.writeAhead("ahead", publish.Pointer{Version: 7, SHA256: "aa", Bytes: 2, CreatedAt: "2026-12-07T10:00:00.000Z"}, 7, []byte("xx"))
			return 7
		},
		// latest.json names our number with another file
		"our number with another file": func(e *env) int64 {
			e.writeAhead("ahead", publish.Pointer{Version: 1, SHA256: sum([]byte("other")), Bytes: 5, CreatedAt: "2026-12-07T10:00:00.000Z"}, 1, []byte("other"))
			return 1
		},
		// no latest.json, but a file of our number with other bytes
		"a file of our number with other bytes": func(e *env) int64 {
			if err := e.bucket("ahead").WriteAll(e.t.Context(), publish.VersionKey(1), []byte("other"), nil); err != nil {
				e.t.Fatal(err)
			}
			return 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			svc := e.svc()
			e.add(svc, "ahead", "")
			e.add(svc, "fine", "")
			if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
				t.Fatalf("made %d: %v", v, err)
			}
			floor := ahead(e)
			before := keys(t, e.bucket("ahead"))
			beforePtr, _ := e.bucket("ahead").ReadAll(t.Context(), publish.LatestKey)
			e.hook("ahead").wrote = nil
			r := svc.Push(t.Context(), 1)
			if r.Outcome != catalog.Ahead || r.Version != floor {
				t.Fatalf("%+v", r)
			}
			if w := e.hook("ahead").written(); len(w) != 0 {
				t.Fatalf("written to a target that is ahead: %v", w)
			}
			if f, err := e.st.VersionFloor(t.Context()); err != nil || f != floor {
				t.Fatalf("floor %d (%v)", f, err)
			}
			if p, _ := e.state(); !p {
				t.Fatal("not pending")
			}
			if _, last := e.pushed("ahead"); !strings.Contains(last, "ahead of this database") {
				t.Fatalf("last error %q", last)
			}
			// the next make takes a number above the floor, and it reaches every target
			v, err := svc.MakeIfPending(t.Context())
			if err != nil || v <= floor {
				t.Fatalf("made %d above %d: %v", v, floor, err)
			}
			res, err := svc.PushAll(t.Context(), true)
			if err != nil || outcomes(res) != "ahead=pushed fine=pushed" {
				t.Fatalf("%+v %v", res, err)
			}
			for _, b := range []string{"ahead", "fine"} {
				if p := pointer(t, e.bucket(b), ""); p.Version != v {
					t.Fatalf("%s names %d, want %d", b, p.Version, v)
				}
			}
			// what the ahead target held stays as it was, apart from the new version
			after := keys(t, e.bucket("ahead"))
			for _, k := range before {
				if !slices.Contains(after, k) {
					t.Fatalf("%s is gone", k)
				}
			}
			if len(beforePtr) > 0 && pointer(t, e.bucket("ahead"), "").Version < floor {
				t.Fatal("the pointer moved back")
			}
		})
	}
}

// writeAhead puts a pointer and a version file into the bucket name, as an older database's
// pushes left them.
func (e *env) writeAhead(name string, p publish.Pointer, v int64, file []byte) {
	e.t.Helper()
	if err := e.bucket(name).WriteAll(e.t.Context(), publish.VersionKey(v), file, nil); err != nil {
		e.t.Fatal(err)
	}
	if err := publish.WritePointer(e.t.Context(), e.bucket(name), p); err != nil {
		e.t.Fatal(err)
	}
}

// After a restore of an older dump the database's newest version is behind what the targets
// hold: the first push finds them ahead, the version made above them reaches them all, no
// number is used twice and no pointer moves back.
func TestARestoredDatabaseNeverReusesAVersionOrMovesAPointerBack(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "")
	e.add(svc, "rustfs", "")
	for i, b := range [][]string{{"Nginx"}, {"Nginx", "Caddy"}, {"Nginx", "Caddy", "Lighttpd"}} {
		e.storeImport(batch(string(rune('a'+i)), b...))
		if v, res, err := svc.MakeAndPush(t.Context()); err != nil || v != int64(i+1) || outcomes(res) != "r2=pushed rustfs=pushed" {
			t.Fatalf("version %d: %+v %v", v, res, err)
		}
	}
	files := map[int64][]byte{}
	for v := int64(1); v <= 3; v++ {
		files[v] = file(t, e.bucket("r2"), "", v)
	}
	// the restore: the database as it was after version 1 (its rows, its kept file, its
	// sequence and the targets' state); the buckets keep versions 2 and 3
	e.exec(`DELETE FROM published_file; DELETE FROM published_versions WHERE version > 1;
		SELECT setval('published_version_seq', 1);
		UPDATE publish_targets SET pushed_version = 1`)
	e.exec(`INSERT INTO published_file (version, file, sha256, bytes) VALUES (1, $1, $2, $3)`, files[1], sum(files[1]), len(files[1]))
	v, res, err := svc.MakeAndPush(t.Context())
	if err != nil || v != 4 || outcomes(res) != "r2=pushed rustfs=pushed" {
		t.Fatalf("after the restore: %d %+v %v", v, res, err)
	}
	for _, b := range []string{"r2", "rustfs"} {
		if p := pointer(t, e.bucket(b), ""); p.Version != 4 {
			t.Fatalf("%s names %d", b, p.Version)
		}
		for n, f := range files {
			if !bytes.Equal(file(t, e.bucket(b), "", n), f) {
				t.Fatalf("%s: version %d's file was written again", b, n)
			}
		}
	}
	if _, _, v, err := svc.Import(t.Context(), batch("d", "Nginx"), nil, "test"); err != nil || v != 5 {
		t.Fatalf("the next change made %d, want 5: %v", v, err)
	}
}

// "Push now" on a target that holds the newest version checks it and writes nothing; on one
// whose latest.json or whose version file is missing, it writes them.
func TestPushNowChecksATargetAndWritesWhatIsMissing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	var at time.Time
	if err := e.d.QueryRowContext(t.Context(), `SELECT pushed_at FROM publish_targets WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	e.hook("r2").wrote = nil
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.UpToDate || r.Version != 1 {
		t.Fatalf("up to date: %+v", r)
	}
	if w := e.hook("r2").written(); len(w) != 0 {
		t.Fatalf("an up-to-date target was written: %v", w)
	}
	var again time.Time
	if err := e.d.QueryRowContext(t.Context(), `SELECT pushed_at FROM publish_targets WHERE id = $1`, id).Scan(&again); err != nil || !again.Equal(at) {
		t.Fatalf("pushed_at moved: %v %v", again, err)
	}
	for _, missing := range []string{publish.LatestKey, publish.VersionKey(1)} {
		if err := e.bucket("r2").Delete(t.Context(), missing); err != nil {
			t.Fatal(err)
		}
		e.hook("r2").wrote = nil
		if r := svc.Push(t.Context(), id); r.Outcome != catalog.Pushed {
			t.Fatalf("%s missing: %+v", missing, r)
		}
		if w := e.hook("r2").written(); !slices.Contains(w, missing) {
			t.Fatalf("%s missing: written %v", missing, w)
		}
		if ks := keys(t, e.bucket("r2")); strings.Join(ks, " ") != "v1/latest.json v1/versions/1.json.gz" {
			t.Fatalf("holds %v", ks)
		}
	}
}

// A target with a prefix holds the layout under it.
func TestATargetWithAPrefixHoldsTheLayoutUnderIt(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	if _, err := svc.AddTarget(t.Context(), catalog.TargetInput{Name: "shared", Endpoint: "https://s3.example", Bucket: "shared",
		Prefix: "/catalog/prod/", AccessKey: "a", SecretKey: "s", Enabled: true}, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), false); err != nil || outcomes(res) != "shared=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	if ks := keys(t, e.bucket("shared")); strings.Join(ks, " ") != "catalog/prod/v1/latest.json catalog/prod/v1/versions/1.json.gz" {
		t.Fatalf("holds %v", ks)
	}
	if p := pointer(t, e.bucket("shared"), "catalog/prod/"); p.Version != 1 {
		t.Fatalf("%+v", p)
	}
}

// The keys are stored sealed, never in a result, an error, a stored error or a log; an edit
// with empty keys keeps them; keys that do not open (another machine's key) mark the target
// and it is not pushed; without the machine's key nothing is saved.
func TestTheKeysAreSealedAndNeverShown(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	in := catalog.TargetInput{Name: "r2", Endpoint: "https://s3-endpoint-value.example", Region: "auto", Bucket: "bucket-name-value",
		AccessKey: "access-key-value", SecretKey: "secret-key-value", Enabled: true}
	secrets := []string{"s3-endpoint-value", "bucket-name-value", "access-key-value", "secret-key-value"}
	// every write and read fails with a text that quotes the address and a key
	leak := &url.Error{Op: "Put", URL: "https://access-key-value:secret-key-value@s3-endpoint-value.example/bucket-name-value/v1", Err: errors.New("connection refused")}
	e.hook("bucket-name-value").set(func(string) error { return leak }, func(context.Context, string) error { return leak })
	id, err := svc.AddTarget(t.Context(), in, "owner") // its first push starts in the background
	if err != nil {
		t.Fatal(err)
	}
	var access, secretKey []byte
	if err := e.d.QueryRowContext(t.Context(), `SELECT access_key, secret_key FROM publish_targets WHERE id = $1`, id).Scan(&access, &secretKey); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(access, []byte("access-key-value")) || bytes.Contains(secretKey, []byte("secret-key-value")) || len(access) == 0 || len(secretKey) == 0 {
		t.Fatal("a key is stored in plain")
	}
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil {
		t.Fatal(err)
	}
	// the version's push ran in the background, failed, and was logged
	waitFor(t, "the background push to fail", func() bool { _, last := e.pushed("r2"); return last != "" && strings.Contains(e.logged(), "r2") })
	stop()
	svc.Wait()
	r := svc.Push(t.Context(), id)
	if r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	_, last := e.pushed("r2")
	for _, s := range secrets {
		for what, text := range map[string]string{"result": r.Line(), "stored error": last, "log": e.logged()} {
			if strings.Contains(text, s) {
				t.Errorf("%q is in the %s: %q", s, what, text)
			}
		}
	}
	if last == "" || !strings.Contains(e.logged(), "r2") {
		t.Fatalf("no error kept (%q) or logged (%q)", last, e.logged())
	}
	// an edit with empty keys keeps them: the bucket still opens with both
	e.hook("bucket-name-value").set(nil, nil)
	in.AccessKey, in.SecretKey = "", ""
	if err := svc.EditTarget(t.Context(), id, in, "owner"); err != nil {
		t.Fatal(err)
	}
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Pushed {
		t.Fatalf("after an edit without keys: %+v", r)
	}
	rows, creds, _, err := svc.Targets(t.Context(), 1)
	if err != nil || len(rows) != 1 || creds[0] != catalog.CredentialsSet || rows[0].AccessKey != nil || rows[0].SecretKey != nil {
		t.Fatalf("%+v %v %v", rows, creds, err)
	}
	// on another machine the keys do not open: marked, and not pushed
	other := e.svc(catalog.WithKey(machineKey(t, strings.Repeat("ab", 32))))
	if _, creds, _, _ := other.Targets(t.Context(), 1); creds[0] != catalog.CredentialsUnreadable {
		t.Fatalf("credentials %v", creds)
	}
	e.hook("bucket-name-value").wrote = nil
	if r := other.Push(t.Context(), id); r.Outcome != catalog.Unreadable || !strings.Contains(r.Line(), "enter them both again") {
		t.Fatalf("%+v", r)
	}
	if w := e.hook("bucket-name-value").written(); len(w) != 0 {
		t.Fatalf("written with keys that do not open: %v", w)
	}
	// without the machine's key no target is saved
	none := catalog.New(e.st, clock, catalog.WithOpener(e.opener))
	if _, err := none.AddTarget(t.Context(), catalog.TargetInput{Name: "x", Endpoint: "https://x.example", Bucket: "x", AccessKey: "a", SecretKey: "s"}, "owner"); !errors.Is(err, catalog.ErrNoSecretKey) {
		t.Fatalf("saved without a key: %v", err)
	}
	if err := none.EditTarget(t.Context(), id, in, "owner"); !errors.Is(err, catalog.ErrNoSecretKey) || !strings.Contains(err.Error(), "PC_SECRET_KEY") {
		t.Fatalf("edited without a key: %v", err)
	}
	if _, creds, _, _ := none.Targets(t.Context(), 1); creds[0] != catalog.CredentialsUnreadable {
		t.Fatalf("credentials without a key %v", creds)
	}
}

// A real S3 client whose endpoint does not answer: its error quotes the address, which never
// reaches the result, the stored error or the log.
func TestAnS3BucketThatDoesNotAnswerIsNamedByTheTargetOnly(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, clock, catalog.WithKey(machineKey(t, testKey)), catalog.WithLog(e.logf)) // publish.OpenBucket
	id, err := svc.AddTarget(t.Context(), catalog.TargetInput{Name: "dead", Endpoint: "http://127.0.0.1:9", Bucket: "bucket-name-value",
		AccessKey: "access-key-value", SecretKey: "secret-key-value", Enabled: true}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := svc.Push(t.Context(), id)
	_, last := e.pushed("dead")
	if r.Outcome != catalog.Failed || last == "" {
		t.Fatalf("%+v %q", r, last)
	}
	for _, s := range []string{"127.0.0.1:9", "bucket-name-value", "access-key-value", "secret-key-value"} {
		if strings.Contains(r.Line(), s) || strings.Contains(last, s) {
			t.Errorf("%q in %q or %q", s, r.Line(), last)
		}
	}
}

func TestATargetIsRefusedWhenItCannotBeSaved(t *testing.T) {
	e := newEnv(t)
	svc := e.svc(catalog.WithBackupBucket("https://backup.example", "pc-dumps-bucket"))
	ok := catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "catalog", AccessKey: "a", SecretKey: "s", Enabled: true}
	if _, err := svc.AddTarget(t.Context(), ok, "owner"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*catalog.TargetInput)
		want   error
	}{
		"the same name":  {func(in *catalog.TargetInput) { in.Bucket = "other" }, catalog.ErrTargetNameUsed},
		"the same place": {func(in *catalog.TargetInput) { in.Name, in.Endpoint = "r2b", "HTTPS://S3.example/" }, catalog.ErrTargetPlaceUsed},
		"the backup bucket": {func(in *catalog.TargetInput) {
			in.Name, in.Endpoint, in.Bucket = "b", "https://BACKUP.example/", "pc-dumps-bucket"
		}, catalog.ErrBackupBucket},
		"no name":                 {func(in *catalog.TargetInput) { in.Name = " " }, nil},
		"an endpoint with a path": {func(in *catalog.TargetInput) { in.Name, in.Endpoint = "p", "https://s3.example/bucket" }, nil},
		"an endpoint with a user": {func(in *catalog.TargetInput) { in.Name, in.Endpoint = "u", "https://k:s@s3.example" }, nil},
		"no scheme":               {func(in *catalog.TargetInput) { in.Name, in.Endpoint = "n", "s3.example" }, nil},
		"a bucket with a slash":   {func(in *catalog.TargetInput) { in.Name, in.Bucket = "s", "a/b" }, nil},
		"a bad prefix":            {func(in *catalog.TargetInput) { in.Name, in.Bucket, in.Prefix = "x", "x", "a/../b" }, nil},
		"no secret key":           {func(in *catalog.TargetInput) { in.Name, in.Bucket, in.SecretKey = "k", "k", "" }, nil},
	} {
		in := ok
		c.change(&in)
		_, err := svc.AddTarget(t.Context(), in, "owner")
		var badErr *catalog.BadTargetError
		switch {
		case c.want != nil && !errors.Is(err, c.want):
			t.Errorf("%s: %v, want %v", name, err, c.want)
		case c.want == nil && !errors.As(err, &badErr):
			t.Errorf("%s: %v, want a bad target", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "pc-dumps-bucket") || strings.Contains(strings.ToLower(err.Error()), "backup.example")) {
			t.Errorf("%s: the refusal names the backup bucket: %v", name, err)
		}
	}
	if n := e.count(`SELECT count(*) FROM publish_targets`); n != 1 {
		t.Fatalf("%d targets", n)
	}
	// removing it from the list touches nothing in its bucket
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	if res, err := svc.PushAll(t.Context(), false); err != nil || outcomes(res) != "r2=pushed" {
		t.Fatalf("%+v %v", res, err)
	}
	if err := svc.RemoveTarget(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if ks := keys(t, e.bucket("catalog")); len(ks) != 2 {
		t.Fatalf("the bucket holds %v after the remove", ks)
	}
}

// serve switches the backup off when its bucket is a target's (the backup's settings came
// later than the target): TargetOnBucket names that target.
func TestTargetOnBucketNamesTheTargetOfABucket(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.add(svc, "r2", "catalog")
	for _, c := range []struct {
		endpoint, bucket string
		want             string
	}{
		{"https://s3.example", "r2", "r2"},
		{"HTTPS://S3.example/", "r2", "r2"},
		{"https://s3.example", "other", ""},
		{"https://other.example", "r2", ""},
		{"", "", ""},
	} {
		name, ok, err := svc.TargetOnBucket(t.Context(), c.endpoint, c.bucket)
		if err != nil || ok != (c.want != "") || name != c.want {
			t.Errorf("%q %q: %q %v %v", c.endpoint, c.bucket, name, ok, err)
		}
	}
}

// A store that ignores If-None-Match never gets a version file written over: the push looks
// first, and a file of our number with other bytes is the ahead case.
func TestAStoreThatIgnoresTheConditionalWriteIsNotWrittenOver(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "rustfs", "")
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.hook("rustfs").ignoreIfNotExist = true
	if err := e.bucket("rustfs").WriteAll(t.Context(), publish.VersionKey(1), []byte("other"), nil); err != nil {
		t.Fatal(err)
	}
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Ahead || r.Version != 1 {
		t.Fatalf("%+v", r)
	}
	if got := file(t, e.bucket("rustfs"), "", 1); string(got) != "other" {
		t.Fatalf("the version file was written over: %q", got)
	}
}

// The store refuses the version file as existing, and then it cannot be read: a failure, and
// latest.json is not written over a missing file.
func TestAVersionFileThatExistsButCannotBeReadFailsThePush(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.hook("r2").set(func(key string) error {
		if key == publish.VersionKey(1) {
			return errExists
		}
		return nil
	}, nil)
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.LatestKey); ok {
		t.Fatal("latest.json names a file that is not there")
	}
}

// The push lock is lost while the version file is written: latest.json is not written.
func TestALostPushLockWritesNoPointer(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.hook("r2").set(func(key string) error {
		if key == publish.VersionKey(1) {
			if n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
				AND classid::bigint = 7050221 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`); n != 1 {
				t.Errorf("%d push lock sessions ended", n)
			}
		}
		return nil
	}, nil)
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.LatestKey); ok {
		t.Fatal("latest.json was written after the lock was lost")
	}
	if v, _ := e.pushed("r2"); v != 0 {
		t.Fatalf("recorded as holding %d", v)
	}
}

// The target is moved to another bucket while its push runs: the push does not record the old
// bucket's version as the new place's; the new place gets it.
func TestATargetMovedDuringItsPushIsNotRecordedAsPushed(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	var once bool
	e.hook("r2").set(func(key string) error {
		if key == publish.VersionKey(1) && !once {
			once = true
			if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2-new",
				Enabled: true}, "owner"); err != nil {
				t.Error(err)
			}
		}
		return nil
	}, nil)
	svc.Push(t.Context(), id)
	if v, _ := e.pushed("r2"); v == 1 {
		if ok, _ := e.bucket("r2-new").Exists(t.Context(), publish.LatestKey); !ok {
			t.Fatal("recorded as holding version 1 at its new place, which holds nothing")
		}
	}
}

// Keys that do not open: an edit must give both again; the target is logged once, not on
// every push.
func TestUnreadableKeysAreEnteredBothAgainAndLoggedOnce(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	other := e.svc(catalog.WithKey(machineKey(t, strings.Repeat("ab", 32))))
	bg, stop := context.WithCancel(t.Context())
	other.Background(bg)
	t.Cleanup(func() { stop(); other.Wait() })
	for range 3 {
		other.StartPush(id)
		other.Wait()
	}
	if n := strings.Count(e.logged(), "enter them both again"); n != 1 {
		t.Fatalf("logged %d times: %q", n, e.logged())
	}
	in := catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2", Enabled: true}
	var bad *catalog.BadTargetError
	for _, keys := range [][2]string{{"", ""}, {"a", ""}, {"", "s"}} {
		in.AccessKey, in.SecretKey = keys[0], keys[1]
		if err := other.EditTarget(t.Context(), id, in, "owner"); !errors.As(err, &bad) || !strings.Contains(err.Error(), "both") {
			t.Fatalf("keys %v: %v", keys, err)
		}
	}
	in.AccessKey, in.SecretKey = "a", "s"
	if err := other.EditTarget(t.Context(), id, in, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, creds, _, _ := other.Targets(t.Context(), 1); creds[0] != catalog.CredentialsSet {
		t.Fatalf("%v", creds)
	}
}
