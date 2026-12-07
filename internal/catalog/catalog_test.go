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
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/blob/driver"
	"gocloud.dev/blob/memblob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var now = time.Date(2026, 12, 7, 10, 0, 0, 123_000_000, time.UTC)

func clock() time.Time { return now }

type env struct {
	t   *testing.T
	d   *sql.DB
	st  *store.Store
	mem *blob.Bucket
}

func newEnv(t *testing.T) *env {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	mem := memblob.OpenBucket(nil)
	t.Cleanup(func() { mem.Close() })
	return &env{t: t, d: d, st: store.New(d), mem: mem}
}

// batch is a Wappalyzer batch of version v with one category and the named technologies.
func batch(v string, techs ...string) source.Batch {
	recs := []source.Record{{Kind: "category", Key: "1", Document: json.RawMessage(`{"groups":[1],"name":"Web servers","priority":2}`)}}
	for _, n := range techs {
		recs = append(recs, source.Record{Kind: "technology", Key: n, Document: json.RawMessage(`{"cats":[1],"headers":{"Server":"` + strings.ToLower(n) + `"}}`)})
	}
	return source.Batch{Source: source.Wappalyzer, Version: v, Records: recs}
}

// storeImport imports and merges b without publishing.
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

func (e *env) state() (bool, string) {
	e.t.Helper()
	p, l, err := e.st.PublishState(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return p, l
}

func pointer(t *testing.T, b *blob.Bucket) publish.Pointer {
	t.Helper()
	raw, err := b.ReadAll(t.Context(), publish.LatestKey)
	if err != nil {
		t.Fatalf("latest.json: %v", err)
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// snapshot reads version v's file and decodes it; it also returns the file's sha256 and size.
func snapshot(t *testing.T, b *blob.Bucket, v int64) (publish.Snapshot, string, int64) {
	t.Helper()
	gz, err := b.ReadAll(t.Context(), publish.VersionKey(v))
	if err != nil {
		t.Fatalf("version %d: %v", v, err)
	}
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
	h := sha256.Sum256(gz)
	return s, hex.EncodeToString(h[:]), int64(len(gz))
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

// hookBucket wraps a bucket and calls beforeWrite with each key just before it is written;
// an error from it fails the write. Nothing else of the bucket is changed.
type hookBucket struct {
	inner       *blob.Bucket
	beforeWrite func(key string) error
}

func wrap(inner *blob.Bucket, beforeWrite func(key string) error) *blob.Bucket {
	return blob.NewBucket(&hookBucket{inner: inner, beforeWrite: beforeWrite})
}

func (h *hookBucket) ErrorCode(err error) gcerrors.ErrorCode { return gcerrors.Code(err) }
func (h *hookBucket) As(any) bool                            { return false }
func (h *hookBucket) ErrorAs(error, any) bool                { return false }
func (h *hookBucket) Attributes(ctx context.Context, key string) (*driver.Attributes, error) {
	a, err := h.inner.Attributes(ctx, key)
	if err != nil {
		return nil, err
	}
	return &driver.Attributes{ContentType: a.ContentType, Size: a.Size, ModTime: a.ModTime, ETag: a.ETag, MD5: a.MD5}, nil
}
func (h *hookBucket) ListPaged(context.Context, *driver.ListOptions) (*driver.ListPage, error) {
	return nil, errors.New("hookBucket: not listed")
}
func (h *hookBucket) NewRangeReader(ctx context.Context, key string, off, n int64, _ *driver.ReaderOptions) (driver.Reader, error) {
	r, err := h.inner.NewRangeReader(ctx, key, off, n, nil)
	if err != nil {
		return nil, err
	}
	return hookReader{r}, nil
}
func (h *hookBucket) NewTypedWriter(ctx context.Context, key, contentType string, opts *driver.WriterOptions) (driver.Writer, error) {
	return &hookWriter{h: h, ctx: ctx, key: key, ct: contentType, ifNotExist: opts != nil && opts.IfNotExist}, nil
}
func (h *hookBucket) Copy(context.Context, string, string, *driver.CopyOptions) error {
	return errors.New("hookBucket: no copy")
}
func (h *hookBucket) Delete(context.Context, string, *driver.DeleteOptions) error {
	return errors.New("hookBucket: no delete")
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
	if w.h.beforeWrite != nil {
		if err := w.h.beforeWrite(w.key); err != nil {
			return err
		}
	}
	return w.h.inner.WriteAll(w.ctx, w.key, w.buf.Bytes(), &blob.WriterOptions{ContentType: w.ct, IfNotExist: w.ifNotExist})
}

func TestAMergeThatChangesNothingWritesNothing(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, e.mem, clock)
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("first import published %d: %v", v, err)
	}
	res, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test")
	if err != nil || v != 0 || res.Unchanged == 0 {
		t.Fatalf("the same import again published %d (%+v): %v", v, res, err)
	}
	// a merge of its own sets pending in its transaction; the publish finds the same content
	if _, err := e.st.Merge(t.Context(), 0, now); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.state(); !p {
		t.Fatal("a merge did not set pending")
	}
	if v, err := svc.PublishIfPending(t.Context()); err != nil || v != 0 {
		t.Fatalf("published %d: %v", v, err)
	}
	if p, l := e.state(); p || l != "" {
		t.Fatalf("pending %v, last error %q", p, l)
	}
	if ks := keys(t, e.mem); strings.Join(ks, " ") != "v1/latest.json v1/versions/1.json.gz" {
		t.Fatalf("bucket holds %v", ks)
	}
	if n := e.count(`SELECT count(*) FROM published_versions`); n != 1 {
		t.Fatalf("%d published versions", n)
	}
}

func TestAChangeWritesTheSnapshotThenThePointer(t *testing.T) {
	e := newEnv(t)
	var mu sync.Mutex
	var written []string
	b := wrap(e.mem, func(key string) error { mu.Lock(); written = append(written, key); mu.Unlock(); return nil })
	svc := catalog.New(e.st, b, clock)
	if _, _, v, err := svc.Import(t.Context(), batch("commit-a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	if _, _, v, err := svc.Import(t.Context(), batch("commit-b", "Nginx", "Caddy"), nil, "test"); err != nil || v != 2 {
		t.Fatalf("published %d: %v", v, err)
	}
	if want := []string{"v1/versions/1.json.gz", "v1/latest.json", "v1/versions/2.json.gz", "v1/latest.json"}; strings.Join(written, " ") != strings.Join(want, " ") {
		t.Fatalf("written %v, want %v", written, want)
	}
	p := pointer(t, e.mem)
	s, sum, size := snapshot(t, e.mem, 2)
	if p.Version != 2 || p.SHA256 != sum || p.Bytes != size || p.CreatedAt != "2026-12-07T10:00:00.123Z" {
		t.Fatalf("latest.json %+v, the file %s %d", p, sum, size)
	}
	if s.Version != 2 || s.CreatedAt != p.CreatedAt || s.ContentSHA256 != s.ContentHash() || s.Sources["wappalyzer"] != "commit-b" {
		t.Fatalf("snapshot version %d at %q hash %q sources %v", s.Version, s.CreatedAt, s.ContentSHA256, s.Sources)
	}
	if len(s.Products) != 2 {
		t.Fatalf("%d products", len(s.Products))
	}
	if old, _, _ := snapshot(t, e.mem, 1); old.Version != 1 || len(old.Products) != 1 {
		t.Fatalf("version 1 changed: %d, %d products", old.Version, len(old.Products))
	}
	var row struct {
		content, file string
		bytes         int64
		at            time.Time
		report        string
	}
	if err := e.d.QueryRowContext(t.Context(), `SELECT content_sha256, file_sha256, bytes, created_at, report::text FROM published_versions WHERE version = 2`).
		Scan(&row.content, &row.file, &row.bytes, &row.at, &row.report); err != nil {
		t.Fatal(err)
	}
	if row.content != s.ContentSHA256 || row.file != sum || row.bytes != size || !row.at.Equal(now) || !strings.Contains(row.report, `"left_out": []`) {
		t.Fatalf("row %+v", row)
	}
}

func TestAFailedPointerWriteLeavesTheOldVersion(t *testing.T) {
	e := newEnv(t)
	var fail bool
	b := wrap(e.mem, func(key string) error {
		if fail && key == publish.LatestKey {
			return errors.New("the bucket refused")
		}
		return nil
	})
	svc := catalog.New(e.st, b, clock)
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	fail = true
	_, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test")
	if !errors.Is(err, catalog.ErrNotPublished) || v != 0 {
		t.Fatalf("published %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_versions WHERE version > 1`); n != 0 {
		t.Fatalf("%d rows for the failed version", n)
	}
	if p := pointer(t, e.mem); p.Version != 1 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	if s, sum, _ := snapshot(t, e.mem, 1); s.Version != 1 || sum != pointer(t, e.mem).SHA256 {
		t.Fatal("the old version's file is not the one latest.json names")
	}
	// the import and the merge stay
	if n := e.count(`SELECT count(*) FROM products WHERE key = 'caddy' AND retired_at IS NULL`); n != 1 {
		t.Fatal("the failed publish undid the merge")
	}
	if p, l := e.state(); !p || l == "" {
		t.Fatalf("pending %v, last error %q", p, l)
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

func TestTwoPublishesAtOnceNeverMoveThePointerBack(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b := wrap(e.mem, func(key string) error {
		if strings.HasPrefix(key, "v1/versions/") {
			first := false
			once.Do(func() { first = true })
			if first {
				close(started)
				<-release
			}
		}
		return nil
	})
	svc := catalog.New(e.st, b, clock)
	type result struct {
		v   int64
		err error
	}
	first, second := make(chan result, 1), make(chan result, 1)
	go func() { v, err := svc.Publish(t.Context()); first <- result{v, err} }()
	select {
	case <-started:
	case r := <-first:
		close(release)
		t.Fatalf("the first publish ended without uploading: %d %v", r.v, r.err)
	}
	e.storeImport(batch("b", "Nginx", "Caddy")) // a change while the first one uploads
	go func() { v, err := svc.Publish(t.Context()); second <- result{v, err} }()
	// the second waits for the first's lock (without the lock it would finish first)
	waitFor(t, "the second publish to wait or to end", func() bool {
		return len(second) == 1 || e.count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
			AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) == 1
	})
	close(release)
	r1, r2 := <-first, <-second
	// the change made during the first upload is published by the first call (it drains), so
	// the second finds nothing new
	if r1.err != nil || r2.err != nil || r1.v != 2 || r2.v != 0 {
		t.Fatalf("first %+v, second %+v", r1, r2)
	}
	p := pointer(t, e.mem)
	s, sum, _ := snapshot(t, e.mem, p.Version)
	if p.Version != 2 || sum != p.SHA256 || len(s.Products) != 2 {
		t.Fatalf("latest.json %+v, its file has %d products", p, len(s.Products))
	}
}

// A change committed while a cycle runs is published by the same Publish call (the holder of
// the lock drains what is pending), not left for the next tick.
func TestAPublishDrainsAChangeMadeDuringIt(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	var once sync.Once
	b := wrap(e.mem, func(key string) error {
		if strings.HasPrefix(key, "v1/versions/") { // the first upload: the snapshot is already built
			once.Do(func() { e.storeImport(batch("b", "Nginx", "Caddy")) })
		}
		return nil
	})
	v, err := catalog.New(e.st, b, clock).Publish(t.Context())
	if err != nil || v != 2 {
		t.Fatalf("published %d: %v", v, err)
	}
	p := pointer(t, e.mem)
	s, _, _ := snapshot(t, e.mem, p.Version)
	if p.Version != 2 || len(s.Products) != 2 {
		t.Fatalf("latest.json %+v, %d products", p, len(s.Products))
	}
	if pending, _ := e.state(); pending {
		t.Fatal("still pending")
	}
}

// A change committed after the holder's last check of pending and before its unlock is
// published by the holder after the unlock (the request that committed it was told the
// running publish includes it).
func TestAChangeBetweenTheLastCheckAndTheUnlockIsPublished(t *testing.T) {
	for _, now := range []bool{false, true} {
		t.Run(fmt.Sprintf("now=%v", now), func(t *testing.T) {
			e := newEnv(t)
			e.storeImport(batch("a", "Nginx"))
			var once sync.Once
			reset := catalog.SetBeforeRelease(func() {
				once.Do(func() { e.storeImport(batch("b", "Nginx", "Caddy")) })
			})
			defer reset()
			svc := catalog.New(e.st, e.mem, clock)
			publish := svc.Publish
			if now {
				publish = svc.PublishNow
			}
			v, err := publish(t.Context())
			if err != nil || v != 2 {
				t.Fatalf("published %d: %v", v, err)
			}
			if p := pointer(t, e.mem); p.Version != 2 {
				t.Fatalf("latest.json %+v", p)
			}
			if pending, _ := e.state(); pending {
				t.Fatal("still pending")
			}
		})
	}
}

// A cycle that fails after an earlier one published returns what was published: the callers
// must not say "publishing will be retried" for a change that is out.
func TestALaterFailedCycleKeepsTheVersionAlreadyPublished(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	var once sync.Once
	b := wrap(e.mem, func(key string) error {
		if strings.HasPrefix(key, "v1/versions/") {
			failing := true
			once.Do(func() { failing = false; e.storeImport(batch("b", "Nginx", "Caddy")) })
			if failing {
				return errors.New("the bucket refuses")
			}
		}
		return nil
	})
	v, err := catalog.New(e.st, b, clock).Publish(t.Context())
	if err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	if pending, last := e.state(); !pending || last == "" {
		t.Fatalf("the failed cycle must stay pending with its error: %v %q", pending, last)
	}
}

// A panic inside a round (net/http recovers it in a request) must not leave the session lock
// held: it has no timeouts and every later publish would wait for it.
func TestAPanickingRoundReleasesThePublishLock(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	reset := catalog.SetBeforeRelease(func() { panic("boom") })
	svc := catalog.New(e.st, e.mem, clock)
	func() {
		defer func() { _ = recover() }()
		svc.Publish(t.Context())
	}()
	reset()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := svc.PublishNow(ctx); errors.Is(err, catalog.ErrPublishBusy) {
		t.Fatal("the lock is still held after a panic")
	}
}

func TestPublishNowDoesNotWaitForTheLock(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	svc := catalog.New(e.st, e.mem, clock)
	lock, err := e.st.LockPublish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if v, err := svc.PublishNow(ctx); !errors.Is(err, catalog.ErrPublishBusy) || v != 0 {
		t.Fatalf("with the lock held: %d %v", v, err)
	}
	if pending, _ := e.state(); !pending {
		t.Fatal("pending was cleared")
	}
	lock.Release()
	if v, err := svc.PublishNow(t.Context()); err != nil || v != 1 {
		t.Fatalf("with the lock free: %d %v", v, err)
	}
}

func TestAVersionNumberIsNeverReused(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, e.mem, clock)
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	// the insert of the published_versions row fails after both files are written
	if _, err := e.d.ExecContext(t.Context(), `
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse BEFORE INSERT ON published_versions FOR EACH ROW EXECUTE FUNCTION refuse();`); err != nil {
		t.Fatal(err)
	}
	if _, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) || v != 0 {
		t.Fatalf("published %d: %v", v, err)
	}
	two, err := e.mem.ReadAll(t.Context(), publish.VersionKey(2))
	if err != nil {
		t.Fatalf("the failed publish uploaded no snapshot: %v", err)
	}
	if _, err := e.d.ExecContext(t.Context(), `DROP TRIGGER refuse ON published_versions`); err != nil {
		t.Fatal(err)
	}
	v, err := svc.Publish(t.Context())
	if err != nil || v != 3 {
		t.Fatalf("published %d, want 3: %v", v, err)
	}
	if again, _ := e.mem.ReadAll(t.Context(), publish.VersionKey(2)); !bytes.Equal(again, two) {
		t.Fatal("version 2's file was written again")
	}
	if p := pointer(t, e.mem); p.Version != 3 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	if n := e.count(`SELECT count(*) FROM published_versions WHERE version IN (1, 3)`); n != 2 {
		t.Fatalf("%d rows", n)
	}
}

func TestAPendingPublishIsRetried(t *testing.T) {
	e := newEnv(t)
	down := catalog.New(e.st, wrap(e.mem, func(string) error { return errors.New("the bucket is down") }), clock)
	if _, _, _, err := down.Import(t.Context(), batch("a", "Nginx"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) {
		t.Fatalf("import: %v", err)
	}
	if p, l := e.state(); !p || l == "" {
		t.Fatalf("after the outage: pending %v, last error %q", p, l)
	}
	if v, err := down.PublishIfPending(t.Context()); err == nil || v != 0 {
		t.Fatalf("a tick during the outage published %d: %v", v, err)
	}
	up := catalog.New(e.st, e.mem, clock)
	if v, err := up.PublishIfPending(t.Context()); err != nil || v == 0 {
		t.Fatalf("the next tick published %d: %v", v, err)
	}
	if p, l := e.state(); p || l != "" {
		t.Fatalf("after the retry: pending %v, last error %q", p, l)
	}
	if p := pointer(t, e.mem); p.Version == 0 {
		t.Fatal("no latest.json")
	}
	if v, err := up.PublishIfPending(t.Context()); err != nil || v != 0 {
		t.Fatalf("a tick with nothing pending published %d: %v", v, err)
	}
}

func TestTheBucketsNameIsInNoError(t *testing.T) {
	secrets := []string{"s3-endpoint-value", "bucket-name-value", "127.0.0.1:9", "access-key-value", "secret-key-value"}
	check := func(t *testing.T, e *env, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("the publish did not fail")
		}
		_, l := e.state()
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) || strings.Contains(l, s) {
				t.Errorf("%q is in the error %q or the last error %q", s, err, l)
			}
		}
	}
	t.Run("a failing bucket", func(t *testing.T) {
		e := newEnv(t)
		e.storeImport(batch("a", "Nginx"))
		b := wrap(e.mem, func(key string) error {
			return &url.Error{Op: "Put", URL: "https://s3-endpoint-value.example/bucket-name-value/" + key, Err: errors.New("connection refused")}
		})
		_, err := catalog.New(e.st, b, clock).Publish(t.Context())
		check(t, e, err)
	})
	t.Run("an S3 bucket that does not answer", func(t *testing.T) {
		e := newEnv(t)
		e.storeImport(batch("a", "Nginx"))
		b, err := publish.OpenBucket(config.PublishS3{Endpoint: "http://127.0.0.1:9", Bucket: "bucket-name-value",
			AccessKey: "access-key-value", SecretKey: "secret-key-value"})
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		_, err = catalog.New(e.st, b, clock).Publish(t.Context())
		check(t, e, err)
	})
	t.Run("a bucket not fully configured", func(t *testing.T) {
		_, err := publish.OpenBucket(config.PublishS3{Endpoint: "https://s3-endpoint-value.example", Bucket: "bucket-name-value"})
		if err == nil {
			t.Fatal("opened")
		}
		for _, s := range secrets {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%q in %q", s, err)
			}
		}
	})
}

func TestPublishingOffWritesNothingAndKeepsPending(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, nil, clock)
	res, rep, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test")
	if err != nil || v != 0 || res.Added == 0 || rep.Counts["products"] != 1 {
		t.Fatalf("import %+v %v published %d: %v", res, rep.Counts, v, err)
	}
	if p, _ := e.state(); !p {
		t.Fatal("pending was taken although nothing was published")
	}
	if n := e.count(`SELECT count(*) FROM published_versions`); n != 0 {
		t.Fatal(fmt.Sprint(n, " versions"))
	}
}

func TestALostPublishLockLeavesThePointer(t *testing.T) {
	e := newEnv(t)
	var kill bool
	b := wrap(e.mem, func(key string) error {
		if kill && strings.HasPrefix(key, "v1/versions/") {
			// the lock's session ends while the snapshot uploads
			n := e.count(`SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())) x`)
			if n != 1 {
				return fmt.Errorf("%d lock sessions ended", n)
			}
		}
		return nil
	})
	svc := catalog.New(e.st, b, clock)
	if _, _, v, err := svc.Import(t.Context(), batch("a", "Nginx"), nil, "test"); err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	kill = true
	if _, _, v, err := svc.Import(t.Context(), batch("b", "Nginx", "Caddy"), nil, "test"); !errors.Is(err, catalog.ErrNotPublished) || v != 0 {
		t.Fatalf("published %d: %v", v, err)
	}
	if ok, _ := e.mem.Exists(t.Context(), publish.VersionKey(2)); !ok {
		t.Fatal("the snapshot was not uploaded before the check")
	}
	if p := pointer(t, e.mem); p.Version != 1 {
		t.Fatalf("latest.json names %d after the lock was lost", p.Version)
	}
	if n := e.count(`SELECT count(*) FROM published_versions WHERE version = 2`); n != 0 {
		t.Fatal("version 2 recorded")
	}
	if p, l := e.state(); !p || l == "" {
		t.Fatalf("pending %v, last error %q", p, l)
	}
	kill = false
	if v, err := svc.PublishIfPending(t.Context()); err != nil || v != 3 {
		t.Fatalf("the retry published %d: %v", v, err)
	}
}

// restore stands for a restore of an older backup: the published_versions rows and the
// sequence go back to before the bucket's newest versions, the bucket keeps them.
func (e *env) restore() {
	e.t.Helper()
	if _, err := e.d.ExecContext(e.t.Context(), `DELETE FROM published_versions;
		SELECT setval('published_version_seq', 1, false)`); err != nil {
		e.t.Fatal(err)
	}
}

func TestARestoredDatabaseNeverReusesAVersionOrMovesThePointerBack(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, e.mem, clock)
	for i, b := range []source.Batch{batch("a", "Nginx"), batch("b", "Nginx", "Caddy"), batch("c", "Nginx", "Caddy", "Lighttpd")} {
		if _, _, v, err := svc.Import(t.Context(), b, nil, "test"); err != nil || v != int64(i+1) {
			t.Fatalf("import %d published %d: %v", i, v, err)
		}
	}
	files := map[int64][]byte{}
	for v := int64(1); v <= 3; v++ {
		f, err := e.mem.ReadAll(t.Context(), publish.VersionKey(v))
		if err != nil {
			t.Fatal(err)
		}
		files[v] = f
	}
	e.restore()
	// the content is the bucket's newest (the restored rows know none): still a new version
	v, err := svc.Publish(t.Context())
	if err != nil || v != 4 {
		t.Fatalf("published %d after the restore, want 4: %v", v, err)
	}
	if p := pointer(t, e.mem); p.Version != 4 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	for n, f := range files {
		if again, _ := e.mem.ReadAll(t.Context(), publish.VersionKey(n)); !bytes.Equal(again, f) {
			t.Fatalf("version %d's file was written again", n)
		}
	}
	if _, _, v, err := svc.Import(t.Context(), batch("d", "Nginx"), nil, "test"); err != nil || v != 5 {
		t.Fatalf("the next change published %d, want 5: %v", v, err)
	}
}

func TestAVersionFileThatExistsIsNeverOverwritten(t *testing.T) {
	e := newEnv(t)
	e.storeImport(batch("a", "Nginx"))
	// version 1's file is there, latest.json is not (its write failed before a restore)
	stray := []byte("written by an earlier publish")
	if err := e.mem.WriteAll(t.Context(), publish.VersionKey(1), stray, nil); err != nil {
		t.Fatal(err)
	}
	svc := catalog.New(e.st, e.mem, clock)
	if v, err := svc.Publish(t.Context()); err == nil || v != 0 {
		t.Fatalf("published %d over an existing file: %v", v, err)
	}
	if f, _ := e.mem.ReadAll(t.Context(), publish.VersionKey(1)); !bytes.Equal(f, stray) {
		t.Fatal("version 1's file was overwritten")
	}
	if ok, _ := e.mem.Exists(t.Context(), publish.LatestKey); ok {
		t.Fatal("latest.json was written")
	}
	if p, l := e.state(); !p || !strings.Contains(l, "already") {
		t.Fatalf("pending %v, last error %q", p, l)
	}
	if v, err := svc.PublishIfPending(t.Context()); err != nil || v != 2 {
		t.Fatalf("the retry published %d, want 2: %v", v, err)
	}
}

// The row of version 2 was not written (its insert failed after latest.json named it), and
// the content then went back to version 1's exactly (a replacement set and cleared again):
// latest.json is ahead of the newest row, so the content is published as a new version instead
// of being taken as unchanged.
func TestARevertAfterAnUnrecordedVersionIsPublished(t *testing.T) {
	e := newEnv(t)
	svc := catalog.New(e.st, e.mem, clock)
	e.storeImport(batch("a", "Nginx", "Caddy"))
	e.storeImport(batch("b", "Nginx")) // Caddy is retired
	if v, err := svc.Publish(t.Context()); err != nil || v != 1 {
		t.Fatalf("published %d: %v", v, err)
	}
	if _, err := e.d.ExecContext(t.Context(), `
		CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse BEFORE INSERT ON published_versions FOR EACH ROW EXECUTE FUNCTION refuse();`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ChangeReplacedBy(t.Context(), "caddy", "nginx", "owner", now); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Publish(t.Context()); err == nil {
		t.Fatal("the insert was not refused")
	}
	if p := pointer(t, e.mem); p.Version != 2 {
		t.Fatalf("latest.json names %d", p.Version)
	}
	if _, err := e.d.ExecContext(t.Context(), `DROP TRIGGER refuse ON published_versions`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ChangeReplacedBy(t.Context(), "caddy", "", "owner", now); err != nil { // back to version 1's content
		t.Fatal(err)
	}
	v, err := svc.PublishIfPending(t.Context())
	if err != nil || v != 3 {
		t.Fatalf("the revert published %d, want 3: %v", v, err)
	}
	p := pointer(t, e.mem)
	s, _, _ := snapshot(t, e.mem, p.Version)
	one, _, _ := snapshot(t, e.mem, 1)
	if p.Version != 3 || s.ContentSHA256 != one.ContentSHA256 {
		t.Fatalf("latest.json names %d, content %s, version 1's %s", p.Version, s.ContentSHA256, one.ContentSHA256)
	}
}
