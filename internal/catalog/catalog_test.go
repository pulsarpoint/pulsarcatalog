package catalog_test

import (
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
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/driver"
	"gocloud.dev/blob/memblob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var now = time.Date(2026, 12, 7, 10, 0, 0, 123_000_000, time.UTC)

func clock() time.Time { return now }

// testKey is the machine's key of the tests.
const testKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func machineKey(t *testing.T, h string) *secret.Key {
	t.Helper()
	k, err := secret.ParseKey(h)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type env struct {
	t  *testing.T
	d  *sql.DB
	st *store.Store

	mu      sync.Mutex
	buckets map[string]*blob.Bucket // by bucket name: what each target's store holds
	hooks   map[string]*hooks       // by bucket name
	opened  int                     // how many times a target's bucket was opened
	logs    bytes.Buffer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return &env{t: t, d: d, st: store.New(d), buckets: map[string]*blob.Bucket{}, hooks: map[string]*hooks{}}
}

// bucket is the store of the bucket named name (made on first use); it stays open for the
// test while every push opens and closes a view of it.
func (e *env) bucket(name string) *blob.Bucket {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.buckets[name]
	if !ok {
		b = memblob.OpenBucket(nil)
		e.t.Cleanup(func() { b.Close() })
		e.buckets[name] = b
	}
	return b
}

// hook returns the hooks of the bucket named name (made on first use).
func (e *env) hook(name string) *hooks {
	e.mu.Lock()
	defer e.mu.Unlock()
	h, ok := e.hooks[name]
	if !ok {
		h = &hooks{}
		e.hooks[name] = h
	}
	return h
}

// opener opens the bucket a target names, with its hooks.
func (e *env) opener(s3 publish.S3) (*blob.Bucket, error) {
	if s3.AccessKey == "" || s3.SecretKey == "" {
		e.t.Errorf("a bucket opened without its keys")
	}
	inner := e.bucket(s3.Bucket)
	h := e.hook(s3.Bucket)
	e.mu.Lock()
	e.opened++
	e.mu.Unlock()
	return blob.NewBucket(&hookBucket{inner: inner, h: h}), nil
}

func (e *env) logf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fmt.Fprintf(&e.logs, format+"\n", args...)
}

func (e *env) logged() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.logs.String()
}

// svc is the service with the tests' machine key, buckets and log.
func (e *env) svc(opts ...catalog.Option) *catalog.Service {
	return catalog.New(e.st, clock, append([]catalog.Option{catalog.WithKey(machineKey(e.t, testKey)), catalog.WithOpener(e.opener),
		catalog.WithLog(e.logf)}, opts...)...)
}

// add adds a target named name on the bucket of the same name, with prefix, whose catalogue is
// switched on (the templates and the security data stay off).
func (e *env) add(svc *catalog.Service, name, prefix string) int32 {
	e.t.Helper()
	return e.addInput(svc, catalog.TargetInput{Name: name, Endpoint: "https://s3.example", Region: "auto", Bucket: name,
		Prefix: prefix, AccessKey: "access-" + name, SecretKey: "secret-" + name}, store.KindCatalogue)
}

// addInput adds the location in and switches the kinds on, in that order (each switch starts its
// push, as a page's would).
func (e *env) addInput(svc *catalog.Service, in catalog.TargetInput, kinds ...store.TargetKind) int32 {
	e.t.Helper()
	id, err := svc.AddTarget(e.t.Context(), in, "owner")
	if err != nil {
		e.t.Fatal(err)
	}
	for _, k := range kinds {
		if err := svc.SwitchTarget(e.t.Context(), id, k, true, "owner"); err != nil {
			e.t.Fatal(err)
		}
	}
	return id
}

// batch is a Wappalyzer batch of version v with one category and the named technologies.
func batch(v string, techs ...string) source.Batch {
	recs := []source.Record{{Kind: "category", Key: "1", Document: json.RawMessage(`{"groups":[1],"name":"Web servers","priority":2}`)}}
	for _, n := range techs {
		recs = append(recs, source.Record{Kind: "technology", Key: n, Document: json.RawMessage(`{"cats":[1],"headers":{"Server":"` + strings.ToLower(n) + `"}}`)})
	}
	return source.Batch{Source: source.Wappalyzer, Version: v, Records: recs}
}

// storeImport imports and merges b without making a version.
func (e *env) storeImport(b source.Batch) {
	e.t.Helper()
	res, err := e.st.Import(e.t.Context(), b, nil, "test", now)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(e.t.Context(), res.ID, now); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.d.QueryRowContext(e.t.Context(), query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.d.ExecContext(e.t.Context(), query, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) state() (bool, string) {
	e.t.Helper()
	p, l, err := e.st.PublishState(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return p, l
}

// kept is the file of the newest version as the database keeps it.
func (e *env) kept() store.PublishedFile {
	e.t.Helper()
	f, ok, err := e.st.PublishedFile(e.t.Context())
	if err != nil || !ok {
		e.t.Fatalf("no file kept: %v", err)
	}
	return f
}

// refuseVersions makes every insert of a published_versions row fail; the returned function
// lets them through again.
func (e *env) refuseVersions() func() {
	e.t.Helper()
	e.exec(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse BEFORE INSERT ON published_versions FOR EACH ROW EXECUTE FUNCTION refuse();`)
	return func() { e.exec(`DROP TRIGGER refuse ON published_versions; DROP FUNCTION refuse()`) }
}

func pointer(t *testing.T, b *blob.Bucket, prefix string) publish.Pointer {
	t.Helper()
	raw, err := b.ReadAll(t.Context(), prefix+publish.LatestKey)
	if err != nil {
		t.Fatalf("latest.json: %v", err)
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// file reads version v's file in b.
func file(t *testing.T, b *blob.Bucket, prefix string, v int64) []byte {
	t.Helper()
	gz, err := b.ReadAll(t.Context(), prefix+publish.VersionKey(v))
	if err != nil {
		t.Fatalf("version %d: %v", v, err)
	}
	return gz
}

// decode decodes a version's file.
func decode(t *testing.T, gz []byte) publish.Snapshot {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var s publish.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func keys(t *testing.T, b *blob.Bucket) []string {
	t.Helper()
	var ks []string
	it := b.List(nil)
	for {
		o, err := it.Next(t.Context())
		if err == io.EOF {
			return ks
		}
		if err != nil {
			t.Fatal(err)
		}
		ks = append(ks, o.Key)
	}
}

// hooks change what a bucket does: write is called with each key just before it is written,
// read before each read (with the read's context); an error from either fails the call.
type hooks struct {
	mu    sync.Mutex
	write func(key string) error
	read  func(ctx context.Context, key string) error
	wrote []string

	// ignoreIfNotExist makes the store write over an object whatever the writer asked (a store
	// that ignores If-None-Match)
	ignoreIfNotExist bool

	// list is called before each listing; an error from it fails the listing
	list func() error

	// delete is called with each key just before it is deleted; an error from it fails the delete
	delete func(key string) error
}

func (h *hooks) set(write func(string) error, read func(context.Context, string) error) {
	h.mu.Lock()
	h.write, h.read = write, read
	h.mu.Unlock()
}

func (h *hooks) written() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.wrote...)
}

// hookBucket is a view of an inner bucket that runs the hooks; closing it leaves the inner
// bucket open.
type hookBucket struct {
	inner *blob.Bucket
	h     *hooks
}

// errExists is what a hook returns for "the object exists" (an if-none-match refusal);
// errDenied for "the key may not do this".
var (
	errExists = errors.New("the object exists")
	errDenied = errors.New("access denied")
)

func (h *hookBucket) ErrorCode(err error) gcerrors.ErrorCode {
	switch {
	case errors.Is(err, errExists):
		return gcerrors.FailedPrecondition
	case errors.Is(err, errDenied):
		return gcerrors.PermissionDenied
	}
	return gcerrors.Code(err)
}
func (h *hookBucket) As(any) bool             { return false }
func (h *hookBucket) ErrorAs(error, any) bool { return false }
func (h *hookBucket) Attributes(ctx context.Context, key string) (*driver.Attributes, error) {
	a, err := h.inner.Attributes(ctx, key)
	if err != nil {
		return nil, err
	}
	return &driver.Attributes{ContentType: a.ContentType, Size: a.Size, ModTime: a.ModTime, ETag: a.ETag, MD5: a.MD5}, nil
}
func (h *hookBucket) ListPaged(ctx context.Context, opts *driver.ListOptions) (*driver.ListPage, error) {
	h.h.mu.Lock()
	list := h.h.list
	h.h.mu.Unlock()
	if list != nil {
		if err := list(); err != nil {
			return nil, err
		}
	}
	token := opts.PageToken
	if len(token) == 0 {
		token = blob.FirstPageToken
	}
	objs, next, err := h.inner.ListPage(ctx, token, max(opts.PageSize, 1000), &blob.ListOptions{Prefix: opts.Prefix, Delimiter: opts.Delimiter})
	if err != nil {
		return nil, err
	}
	page := &driver.ListPage{NextPageToken: next}
	for _, o := range objs {
		page.Objects = append(page.Objects, &driver.ListObject{Key: o.Key, ModTime: o.ModTime, Size: o.Size, MD5: o.MD5, IsDir: o.IsDir})
	}
	return page, nil
}
func (h *hookBucket) NewRangeReader(ctx context.Context, key string, off, n int64, _ *driver.ReaderOptions) (driver.Reader, error) {
	h.h.mu.Lock()
	read := h.h.read
	h.h.mu.Unlock()
	if read != nil {
		if err := read(ctx, key); err != nil {
			return nil, err
		}
	}
	r, err := h.inner.NewRangeReader(ctx, key, off, n, nil)
	if err != nil {
		return nil, err
	}
	return hookReader{r}, nil
}
func (h *hookBucket) NewTypedWriter(ctx context.Context, key, contentType string, opts *driver.WriterOptions) (driver.Writer, error) {
	h.h.mu.Lock()
	ignore := h.h.ignoreIfNotExist
	h.h.mu.Unlock()
	return &hookWriter{h: h, ctx: ctx, key: key, ct: contentType, ifNotExist: opts != nil && opts.IfNotExist && !ignore}, nil
}
func (h *hookBucket) Copy(context.Context, string, string, *driver.CopyOptions) error {
	return errors.New("hookBucket: no copy")
}
func (h *hookBucket) Delete(ctx context.Context, key string, _ *driver.DeleteOptions) error {
	h.h.mu.Lock()
	del := h.h.delete
	h.h.mu.Unlock()
	if del != nil {
		if err := del(key); err != nil {
			return err
		}
	}
	return h.inner.Delete(ctx, key)
}
func (h *hookBucket) SignedURL(context.Context, string, *driver.SignedURLOptions) (string, error) {
	return "", errors.New("hookBucket: no signed URL")
}
func (h *hookBucket) Close() error { return nil }

type hookReader struct{ r *blob.Reader }

func (r hookReader) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r hookReader) Close() error               { return r.r.Close() }
func (r hookReader) As(any) bool                { return false }
func (r hookReader) Attributes() *driver.ReaderAttributes {
	return &driver.ReaderAttributes{ContentType: r.r.ContentType(), ModTime: r.r.ModTime(), Size: r.r.Size()}
}

type hookWriter struct {
	h          *hookBucket
	ctx        context.Context
	key, ct    string
	ifNotExist bool
	buf        bytes.Buffer
}

func (w *hookWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *hookWriter) Close() error {
	w.h.h.mu.Lock()
	write := w.h.h.write
	w.h.h.mu.Unlock()
	if write != nil {
		if err := write(w.key); err != nil {
			return err
		}
	}
	err := w.h.inner.WriteAll(w.ctx, w.key, w.buf.Bytes(), &blob.WriterOptions{ContentType: w.ct, IfNotExist: w.ifNotExist})
	if err == nil {
		w.h.h.mu.Lock()
		w.h.h.wrote = append(w.h.h.wrote, w.key)
		w.h.h.mu.Unlock()
	}
	return err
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

func TestAMergeThatChangesNothingMakesNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("first import made %d: %v", v, err)
	}
	res, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test")
	if err != nil || v != 0 || res.Unchanged == 0 {
		t.Fatalf("the same import again made %d (%+v): %v", v, res, err)
	}
	// a merge of its own sets pending in its transaction; the make finds the same content
	if _, err := e.st.Merge(t.Context(), 0, now); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.state(); !p {
		t.Fatal("a merge did not set pending")
	}
	if v, err := svc.MakeIfPending(t.Context()); err != nil || v != 0 {
		t.Fatalf("made %d: %v", v, err)
	}
	if p, l := e.state(); p || l != "" {
		t.Fatalf("pending %v, last error %q", p, l)
	}
	if n := e.count(`SELECT count(*) FROM published_versions`); n != 1 {
		t.Fatalf("%d published versions", n)
	}
}

// A version is made without any target and without a bucket: the database keeps its file,
// and that file is byte for byte what a target receives later.
func TestAVersionIsMadeWithoutATargetAndTheTargetGetsTheKeptBytes(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	if _, _, v, err := svc.Import(t.Context(), batch("commit-a", "Nginx", "Caddy"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	if e.opened != 0 {
		t.Fatalf("a bucket was opened %d times", e.opened)
	}
	f := e.kept()
	s := decode(t, f.File)
	if f.Version != 1 || f.SHA256 != sum(f.File) || f.Bytes != int64(len(f.File)) || !f.CreatedAt.Equal(now) ||
		s.Version != 1 || s.CreatedAt != "2026-12-07T10:00:00.123Z" || s.ContentSHA256 != s.ContentHash() ||
		s.Sources["wappalyzer"] != "commit-a" || len(s.Products) != 2 {
		t.Fatalf("kept %d %s %d at %v; snapshot %d %q %v %d products", f.Version, f.SHA256, f.Bytes, f.CreatedAt, s.Version, s.CreatedAt, s.Sources, len(s.Products))
	}
	var row struct {
		content, file string
		bytes         int64
		report        string
	}
	if err := e.d.QueryRowContext(t.Context(), `SELECT content_sha256, file_sha256, bytes, report::text FROM published_versions WHERE version = 1`).
		Scan(&row.content, &row.file, &row.bytes, &row.report); err != nil {
		t.Fatal(err)
	}
	if row.content != s.ContentSHA256 || row.file != f.SHA256 || row.bytes != f.Bytes || !strings.Contains(row.report, `"left_out": []`) {
		t.Fatalf("row %+v", row)
	}
	// the target added now receives the kept bytes, not a new build
	e.add(svc, "r2", "")
	res, err := svc.PushAll(t.Context(), false)
	if err != nil || len(res) != 1 || res[0].Outcome != catalog.Pushed || res[0].Version != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if got := file(t, e.bucket("r2"), "", 1); !bytes.Equal(got, f.File) {
		t.Fatal("the target's file is not the kept bytes")
	}
	if p := pointer(t, e.bucket("r2"), ""); p != (publish.Pointer{Version: 1, SHA256: f.SHA256, Bytes: f.Bytes, CreatedAt: "2026-12-07T10:00:00.123Z"}) {
		t.Fatalf("latest.json %+v", p)
	}
	if w := e.hook("r2").written(); strings.Join(w, " ") != "v1/versions/1.json.gz v1/latest.json" {
		t.Fatalf("written %v", w)
	}
}

func TestTwoMakesAtOnceNeverInterleave(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	reset := catalog.SetAfterBuild(func() {
		once.Do(func() { close(started); <-release })
	})
	defer reset()
	svc := e.svc()
	type result struct {
		v   int64
		err error
	}
	first, second := make(chan result, 1), make(chan result, 1)
	go func() { v, err := svc.Make(t.Context()); first <- result{v, err} }()
	select {
	case <-started:
	case r := <-first:
		close(release)
		t.Fatalf("the first make ended without building: %d %v", r.v, r.err)
	}
	e.storeImport(batch("b", "Nginx", "Caddy")) // a change while the first one builds
	go func() { v, err := svc.Make(t.Context()); second <- result{v, err} }()
	// the second waits for the first's lock
	waitFor(t, "the second make to wait or to end", func() bool {
		return len(second) == 1 || e.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) == 1
	})
	close(release)
	r1, r2 := <-first, <-second
	// the change made during the first build is made by the first call (it drains), so the
	// second finds nothing new
	if r1.err != nil || r2.err != nil || r1.v != 2 || r2.v != 0 {
		t.Fatalf("first %+v, second %+v", r1, r2)
	}
	if f := e.kept(); f.Version != 2 || len(decode(t, f.File).Products) != 2 {
		t.Fatalf("kept version %d", f.Version)
	}
}

// A change committed while a cycle runs is made by the same Make call (the holder of the
// lock drains what is pending), not left for the next tick.
func TestAMakeDrainsAChangeMadeDuringIt(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	var once sync.Once
	reset := catalog.SetAfterBuild(func() { once.Do(func() { e.storeImport(batch("b", "Nginx", "Caddy")) }) })
	defer reset()
	v, err := e.svc().Make(t.Context())
	if err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if f := e.kept(); f.Version != 2 || len(decode(t, f.File).Products) != 2 {
		t.Fatalf("kept version %d", f.Version)
	}
	if pending, _ := e.state(); pending {
		t.Fatal("still pending")
	}
}

// A change committed after the holder's last check of pending and before its unlock is made
// by the holder after the unlock (the request that committed it was told the running make
// includes it).
func TestAChangeBetweenTheLastCheckAndTheUnlockIsMade(t *testing.T) {
	for _, now := range []bool{false, true} {
		t.Run(fmt.Sprintf("now=%v", now), func(t *testing.T) {
			e := newEnv(t)
			e.storeImport(batch("a", "Nginx"))
			var once sync.Once
			reset := catalog.SetBeforeRelease(func() {
				once.Do(func() { e.storeImport(batch("b", "Nginx", "Caddy")) })
			})
			defer reset()
			svc := e.svc()
			mk := svc.Make
			if now {
				mk = svc.MakeNow
			}
			v, err := mk(t.Context())
			if err != nil || v != 2 {
				t.Fatalf("made %d: %v", v, err)
			}
			if pending, _ := e.state(); pending {
				t.Fatal("still pending")
			}
		})
	}
}

// A cycle that fails after an earlier one made a version returns what was made: the callers
// must not say "publishing will be retried" for a version that is made.
func TestALaterFailedCycleKeepsTheVersionAlreadyMade(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	calls := 0
	reset := catalog.SetAfterBuild(func() {
		calls++
		switch calls {
		case 1:
			e.storeImport(batch("b", "Nginx", "Caddy"))
		case 2:
			e.refuseVersions()
		}
	})
	defer reset()
	v, err := e.svc().Make(t.Context())
	if err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	if pending, last := e.state(); !pending || last == "" {
		t.Fatalf("the failed cycle must stay pending with its error: %v %q", pending, last)
	}
}

// A panic inside a round (net/http recovers it in a request) must not leave the session lock
// held: it has no timeouts and every later make would wait for it.
func TestAPanickingRoundReleasesThePublishLock(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	reset := catalog.SetBeforeRelease(func() { panic("boom") })
	svc := e.svc()
	func() {
		defer func() { _ = recover() }()
		svc.Make(t.Context())
	}()
	reset()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := svc.MakeNow(ctx); errors.Is(err, catalog.ErrPublishBusy) {
		t.Fatal("the lock is still held after a panic")
	}
}

func TestMakeNowDoesNotWaitForTheLock(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	svc := e.svc()
	lock, err := e.st.LockPublish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if v, err := svc.MakeNow(ctx); !errors.Is(err, catalog.ErrPublishBusy) || v != 0 {
		t.Fatalf("with the lock held: %d %v", v, err)
	}
	if pending, _ := e.state(); !pending {
		t.Fatal("pending was cleared")
	}
	lock.Release()
	if v, err := svc.MakeNow(t.Context()); err != nil || v != 1 {
		t.Fatalf("with the lock free: %d %v", v, err)
	}
}

// A number taken by a make whose record failed is never given again, and the kept file stays
// the newest recorded version's.
func TestAVersionNumberIsNeverReused(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	allow := e.refuseVersions()
	if _, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) || v != 0 {
		t.Fatalf("made %d: %v", v, err)
	}
	if f := e.kept(); f.Version != 1 {
		t.Fatalf("the failed make changed the kept file to %d", f.Version)
	}
	allow()
	v, err := svc.Make(t.Context())
	if err != nil || v != 3 {
		t.Fatalf("made %d, want 3: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_versions WHERE version IN (1, 3)`); n != 2 || e.count(`SELECT count(*) FROM published_versions`) != 2 {
		t.Fatalf("%d rows", n)
	}
	if f := e.kept(); f.Version != 3 {
		t.Fatalf("kept %d", f.Version)
	}
	// the import and the merge stay whatever the make did
	if n := e.count(`SELECT count(*) FROM products WHERE key = 'caddy' AND retired_at IS NULL`); n != 1 {
		t.Fatal("the failed make undid the merge")
	}
}

func TestAPendingMakeIsRetried(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	allow := e.refuseVersions()
	if _, _, _, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) {
		t.Fatalf("import: %v", err)
	}
	if p, l := e.state(); !p || l == "" {
		t.Fatalf("after the failure: pending %v, last error %q", p, l)
	}
	if v, err := svc.MakeIfPending(t.Context()); err == nil || v != 0 {
		t.Fatalf("a tick while it fails made %d: %v", v, err)
	}
	allow()
	if v, err := svc.MakeIfPending(t.Context()); err != nil || v == 0 {
		t.Fatalf("the next tick made %d: %v", v, err)
	}
	if p, l := e.state(); p || l != "" {
		t.Fatalf("after the retry: pending %v, last error %q", p, l)
	}
	if v, err := svc.MakeIfPending(t.Context()); err != nil || v != 0 {
		t.Fatalf("a tick with nothing pending made %d: %v", v, err)
	}
}

// The lock's session ends while the snapshot is built: the version is not recorded (the
// record runs on the lock's own session), and the retry takes the next number.
func TestALostPublishLockRecordsNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	var kill bool
	reset := catalog.SetAfterBuild(func() {
		if kill {
			kill = false
			if n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`); n != 1 {
				t.Errorf("%d lock sessions ended", n)
			}
		}
	})
	defer reset()
	kill = true
	if _, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) || v != 0 {
		t.Fatalf("made %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_versions WHERE version > 1`); n != 0 {
		t.Fatal("a version was recorded after its lock was lost")
	}
	if f := e.kept(); f.Version != 1 {
		t.Fatalf("kept %d", f.Version)
	}
	if p, l := e.state(); !p || l == "" {
		t.Fatalf("pending %v, last error %q", p, l)
	}
	if v, err := svc.MakeIfPending(t.Context()); err != nil || v != 3 {
		t.Fatalf("the retry made %d: %v", v, err)
	}
}
