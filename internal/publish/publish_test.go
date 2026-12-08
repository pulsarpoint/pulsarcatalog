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
	"slices"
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
