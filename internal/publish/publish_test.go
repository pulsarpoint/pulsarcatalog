package publish_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gocloud.dev/blob"
	"gocloud.dev/blob/fileblob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

func smallSnapshot() publish.Snapshot {
	s := publish.Snapshot{Format: publish.Format, Version: 7, CreatedAt: "2026-12-07T10:00:00.123Z",
		Sources: map[string]string{"wappalyzer": "abc"},
		Vendors: []publish.Vendor{}, Categories: []publish.Category{}, Services: []publish.Service{}, Rules: []publish.Rule{},
		Products:  []publish.Product{{Key: "nginx", Name: "Nginx <web>", Categories: []int{}, Names: []string{"Nginx"}, Aliases: []string{}}},
		PageRules: publish.PageRules{Technologies: map[string]publish.Technology{}, Categories: map[string]publish.PageCategory{}}}
	s.ContentSHA256 = s.ContentHash()
	return s
}

// write is what a push does on an empty bucket: the version's file, then latest.json.
func write(t *testing.T, b *blob.Bucket, s publish.Snapshot) (string, int64) {
	t.Helper()
	file, p, err := publish.File(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := publish.PutVersion(t.Context(), b, p.Version, file); err != nil {
		t.Fatal(err)
	}
	if err := publish.WritePointer(t.Context(), b, p); err != nil {
		t.Fatal(err)
	}
	return p.SHA256, p.Bytes
}

func TestFileThenPointerOnABucket(t *testing.T) {
	ctx := t.Context()
	b := memblob.OpenBucket(nil)
	defer b.Close()
	s := smallSnapshot()
	sum, n := write(t, b, s)

	gz, err := b.ReadAll(ctx, "v1/versions/7.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(gz)
	if sum != hex.EncodeToString(h[:]) || n != int64(len(gz)) {
		t.Fatalf("File gave %s %d, the file is %x %d", sum, n, h, len(gz))
	}
	want, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the file holds\n%s\nwant\n%s", got, want)
	}
	// compressed at the measured level: the same bytes as gzip at GzipLevel gives
	var again bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&again, publish.GzipLevel)
	zw.Write(want)
	zw.Close()
	if !bytes.Equal(again.Bytes(), gz) {
		t.Error("the file is not gzip at GzipLevel")
	}
	if a, err := b.Attributes(ctx, "v1/versions/7.json.gz"); err != nil || a.ContentType != "application/gzip" || a.ContentEncoding != "" {
		t.Errorf("file attributes %+v %v", a, err)
	}

	raw, err := b.ReadAll(ctx, publish.LatestKey)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(fields)); !slices.Equal(keys, []string{"bytes", "created_at", "sha256", "version"}) {
		t.Fatalf("latest.json has %v", keys)
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p != (publish.Pointer{Version: 7, SHA256: sum, Bytes: n, CreatedAt: "2026-12-07T10:00:00.123Z"}) {
		t.Fatalf("latest.json %+v", p)
	}
	if a, err := b.Attributes(ctx, publish.LatestKey); err != nil || a.ContentType != "application/json" {
		t.Errorf("latest.json attributes %+v %v", a, err)
	}
}

func TestFileRefusesASnapshotWithoutVersionTimeOrHash(t *testing.T) {
	for name, change := range map[string]func(*publish.Snapshot){
		"no version": func(s *publish.Snapshot) { s.Version = 0 },
		"no time":    func(s *publish.Snapshot) { s.CreatedAt = "" },
		"no hash":    func(s *publish.Snapshot) { s.ContentSHA256 = "" },
		"wrong hash": func(s *publish.Snapshot) { s.ContentSHA256 = "00" },
	} {
		s := smallSnapshot()
		change(&s)
		if _, _, err := publish.File(s); err == nil {
			t.Errorf("%s: made", name)
		}
	}
}

func TestPutVersionNeverOverwritesAVersionFile(t *testing.T) {
	ctx := t.Context()
	b := memblob.OpenBucket(nil)
	defer b.Close()
	if err := b.WriteAll(ctx, publish.VersionKey(7), []byte("there"), nil); err != nil {
		t.Fatal(err)
	}
	file, _, err := publish.File(smallSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if err := publish.PutVersion(ctx, b, 7, file); !errors.Is(err, publish.ErrVersionExists) {
		t.Fatalf("version 7 was written over: %v", err)
	}
	if got, _ := b.ReadAll(ctx, publish.VersionKey(7)); string(got) != "there" {
		t.Fatalf("version 7 holds %q", got)
	}
	got, ok, err := publish.ReadVersion(ctx, b, 7)
	if err != nil || !ok || string(got) != "there" {
		t.Fatalf("ReadVersion %q %v %v", got, ok, err)
	}
	if _, ok, err := publish.ReadVersion(ctx, b, 8); ok || err != nil {
		t.Fatalf("a missing version: %v %v", ok, err)
	}
}

// A target with a prefix holds the layout under it: <prefix>/v1/latest.json and
// <prefix>/v1/versions/<n>.json.gz.
func TestAPrefixedBucketHoldsTheLayoutUnderThePrefix(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	open := func() *blob.Bucket {
		b, err := fileblob.OpenBucket(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pb := publish.Prefixed(open(), "catalog/prod") // takes over the bucket it is given
	defer pb.Close()
	b := open() // the whole bucket, to look at
	defer b.Close()
	write(t, pb, smallSnapshot())
	for _, k := range []string{"catalog/prod/v1/latest.json", "catalog/prod/v1/versions/7.json.gz"} {
		if ok, err := b.Exists(ctx, k); !ok || err != nil {
			t.Errorf("%s is missing (%v)", k, err)
		}
	}
	if ok, _ := b.Exists(ctx, publish.LatestKey); ok {
		t.Error("latest.json is outside the prefix")
	}
	if p, ok, err := publish.ReadPointer(ctx, pb); !ok || err != nil || p.Version != 7 {
		t.Fatalf("%+v %v %v", p, ok, err)
	}
	if bare := open(); publish.Prefixed(bare, "") != bare {
		t.Error("no prefix is the bucket itself")
	} else {
		bare.Close()
	}
}

func TestCleanPrefix(t *testing.T) {
	for in, want := range map[string]string{"": "", " ": "", "/": "", "catalog": "catalog", "/catalog/": "catalog",
		"a/b": "a/b", " a/b/ ": "a/b"} {
		if got, err := publish.CleanPrefix(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"a//b", "a/../b", "..", "./a", "a\\b", "a\nb", "a b/../c"} {
		if _, err := publish.CleanPrefix(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
func TestReadPointer(t *testing.T) {
	ctx := t.Context()
	b := memblob.OpenBucket(nil)
	defer b.Close()
	if _, ok, err := publish.ReadPointer(ctx, b); ok || err != nil {
		t.Fatalf("an empty bucket: %v %v", ok, err)
	}
	write(t, b, smallSnapshot())
	if p, ok, err := publish.ReadPointer(ctx, b); !ok || err != nil || p.Version != 7 {
		t.Fatalf("%+v %v %v", p, ok, err)
	}
	if err := b.WriteAll(ctx, publish.LatestKey, []byte("{"), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := publish.ReadPointer(ctx, b); err == nil {
		t.Fatal("a latest.json that is not JSON was read")
	}
}

func TestThePointerRoundTrip(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	if _, raw, ok, err := publish.ReadNucleiPointer(t.Context(), b); ok || err != nil || raw != "" {
		t.Fatalf("no pointer: %q %v %v", raw, ok, err)
	}
	p := publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: "2026-12-14T09:00:00.000Z", DecisionsRevision: 7,
		Sources: []publish.NucleiPointerSource{{Slug: "official", Name: "Official", Repository: "o/r", Commit: "abc", LicenceNote: "MIT <x>",
			Archive: publish.NucleiArchiveKey(strings.Repeat("a", 64)), SHA256: strings.Repeat("a", 64), Bytes: 12, Templates: 3}}}
	raw, err := publish.WriteNucleiPointer(t.Context(), b, p)
	if err != nil {
		t.Fatal(err)
	}
	got, rawBack, ok, err := publish.ReadNucleiPointer(t.Context(), b)
	if err != nil || !ok || rawBack != raw || !reflect.DeepEqual(got, p) {
		t.Fatalf("%+v %v %v\nraw %s\nwas %s", got, ok, err, rawBack, raw)
	}
	stored, _ := b.ReadAll(t.Context(), publish.NucleiLatestKey)
	if string(stored) != raw || publish.NucleiLatestKey != "v1/nuclei/latest.json" {
		t.Errorf("stored %s", stored)
	}
	for _, key := range []string{`"slug"`, `"licence_note"`, `"decisions_revision"`, `"made_at"`, `"templates"`} {
		if !strings.Contains(raw, key) {
			t.Errorf("no %s in %s", key, raw)
		}
	}
	// no sources is an empty list, never null
	raw, err = publish.WriteNucleiPointer(t.Context(), b, publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: "x"})
	if err != nil || !strings.Contains(raw, `"sources":[]`) {
		t.Errorf("%s %v", raw, err)
	}
}

func TestReadingAPointerIsBoundedAndChecksItsFormat(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	put := func(s string) {
		if err := b.WriteAll(t.Context(), publish.NucleiLatestKey, []byte(s), nil); err != nil {
			t.Fatal(err)
		}
	}
	for name, s := range map[string]string{
		"another format": `{"format":"pulsarcatalog-nuclei/v2","sources":[]}`, "no format": `{"sources":[]}`,
		"not json": `<html>`, "too big": `{"format":"pulsarcatalog-nuclei/v1","made_at":"` + strings.Repeat("x", publish.MaxNucleiPointer) + `","sources":[]}`,
	} {
		put(s)
		if _, _, ok, err := publish.ReadNucleiPointer(t.Context(), b); err == nil || ok {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
}

func TestAnArchiveIsPutOnceAndListed(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	data := []byte("archive bytes")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if err := publish.PutNucleiArchive(t.Context(), b, sha, data); err != nil {
		t.Fatal(err)
	}
	// already there: left as it is, no error, nothing rewritten
	if err := publish.PutNucleiArchive(t.Context(), b, sha, data); err != nil {
		t.Fatalf("again: %v", err)
	}
	got, err := b.ReadAll(t.Context(), publish.NucleiArchiveKey(sha))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%q %v", got, err)
	}
	// a sha that is not the data's, or not a sha, is refused
	if err := publish.PutNucleiArchive(t.Context(), b, strings.Repeat("0", 64), data); err == nil {
		t.Error("a key that is not the content's hash")
	}
	if err := publish.PutNucleiArchive(t.Context(), b, "../x", data); err == nil {
		t.Error("a key that is no hash")
	}
	// strays under the prefix are not listed
	for _, k := range []string{"v1/nuclei/archives/notes.txt", "v1/nuclei/archives/" + strings.Repeat("A", 64) + ".tar.gz", "v1/nuclei/archives/sub/" + strings.Repeat("b", 64) + ".tar.gz", "v1/nuclei/latest.json"} {
		if err := b.WriteAll(t.Context(), k, []byte("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := publish.ListNucleiArchives(t.Context(), b)
	if err != nil || !slices.Equal(keys, []string{publish.NucleiArchiveKey(sha)}) {
		t.Errorf("%q %v", keys, err)
	}
	if err := publish.DeleteNucleiArchive(t.Context(), b, publish.NucleiArchiveKey(sha)); err != nil {
		t.Fatal(err)
	}
	if err := publish.DeleteNucleiArchive(t.Context(), b, publish.NucleiArchiveKey(sha)); err != nil {
		t.Errorf("deleting what is gone: %v", err)
	}
	if keys, _ := publish.ListNucleiArchives(t.Context(), b); len(keys) != 0 {
		t.Errorf("%q", keys)
	}
}

func TestDeleteStaysUnderThePrefix(t *testing.T) {
	b := memblob.OpenBucket(nil)
	defer b.Close()
	sha := strings.Repeat("c", 64)
	keys := []string{"v1/latest.json", publish.NucleiLatestKey, "v1/versions/1.json.gz", "v1/nuclei/archives/", "v1/nuclei/archives/x.tar.gz",
		"v1/nuclei/archives/" + sha, "v1/nuclei/archives/" + sha + ".tar.gz/", "v1/nuclei/archives/../latest.json",
		"v1/nuclei/archives/" + strings.Repeat("C", 64) + ".tar.gz", "v1/nuclei/archives/" + sha[:63] + ".tar.gz", "/v1/nuclei/archives/" + sha + ".tar.gz",
		"v1/nuclei/archives/sub/" + sha + ".tar.gz", "v1/nuclei/archives/" + sha + ".tar.gz\n"}
	written := map[string]bool{}
	for _, k := range keys {
		written[k] = b.WriteAll(t.Context(), k, []byte("x"), nil) == nil
	}
	for _, k := range keys {
		if err := publish.DeleteNucleiArchive(t.Context(), b, k); err == nil {
			t.Errorf("%q was accepted", k)
		}
	}
	for _, k := range keys {
		if ex, _ := b.Exists(t.Context(), k); written[k] && !ex {
			t.Errorf("%q is gone", k)
		}
	}
}

func TestListIconSizesGivesTheSizesOfTheIcons(t *testing.T) {
	b := memblob.OpenBucket(nil)
	ctx := t.Context()
	if got, err := publish.ListIconSizes(ctx, b); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	a, c := publish.IconKey(strings.Repeat("a", 64), "image/png"), publish.IconKey(strings.Repeat("b", 64), "image/svg+xml")
	if err := publish.PutIcon(ctx, b, a, "image/png", []byte("12345")); err != nil {
		t.Fatal(err)
	}
	if err := publish.PutIcon(ctx, b, c, "image/svg+xml", []byte("1234567")); err != nil {
		t.Fatal(err)
	}
	if err := b.WriteAll(ctx, "v1/latest.json", []byte("{}"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := publish.ListIconSizes(ctx, b)
	if err != nil || !maps.Equal(got, map[string]int64{a: 5, c: 7}) {
		t.Fatalf("%v %v", got, err)
	}
	keys, _ := publish.ListIcons(ctx, b)
	if len(keys) != len(got) {
		t.Errorf("the lister with sizes and without differ: %v %v", keys, got)
	}
	b.Close()
	if _, err := publish.ListIconSizes(ctx, b); err == nil || !strings.Contains(err.Error(), "listing "+publish.IconsPrefix) {
		t.Errorf("a failing list: %v", err)
	}
}

func TestListNucleiArchiveSizesGivesTheSizesOfTheArchives(t *testing.T) {
	b := memblob.OpenBucket(nil)
	ctx := t.Context()
	data := []byte("123456789")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if err := publish.PutNucleiArchive(ctx, b, sha, data); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v1/nuclei/archives/notes.txt", "v1/nuclei/latest.json"} {
		if err := b.WriteAll(ctx, k, []byte("x"), nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := publish.ListNucleiArchiveSizes(ctx, b)
	if err != nil || !maps.Equal(got, map[string]int64{publish.NucleiArchiveKey(sha): 9}) {
		t.Fatalf("%v %v", got, err)
	}
	b.Close()
	if _, err := publish.ListNucleiArchiveSizes(ctx, b); err == nil || !strings.Contains(err.Error(), "listing "+publish.NucleiArchivesPrefix) {
		t.Errorf("a failing list: %v", err)
	}
}

func TestVersionSizeIsThereOrNot(t *testing.T) {
	b := memblob.OpenBucket(nil)
	ctx := t.Context()
	if n, there, err := publish.VersionSize(ctx, b, 7); err != nil || there || n != 0 {
		t.Fatalf("not there: %d %v %v", n, there, err)
	}
	write(t, b, smallSnapshot())
	if err := publish.PutVersion(ctx, b, 8, []byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if n, there, err := publish.VersionSize(ctx, b, 8); err != nil || !there || n != 4 {
		t.Fatalf("there: %d %v %v", n, there, err)
	}
	if n, there, err := publish.VersionSize(ctx, b, 7); err != nil || !there || n == 0 {
		t.Fatalf("written version: %d %v %v", n, there, err)
	}
	b.Close()
	if _, _, err := publish.VersionSize(ctx, b, 7); err == nil {
		t.Error("a failing read said nothing")
	}
}
