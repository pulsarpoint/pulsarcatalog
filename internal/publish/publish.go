package publish

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gocloud.dev/blob"
	"gocloud.dev/blob/s3blob"
	"gocloud.dev/gcerrors"
)

// LatestKey is the pointer to the newest snapshot (under the target's prefix, when it has one).
const LatestKey = "v1/latest.json"

// VersionKey is where the snapshot of version v is written. It is never written twice:
// version numbers are never reused, and PutVersion writes only a key that does not exist.
func VersionKey(v int64) string { return fmt.Sprintf("v1/versions/%d.json.gz", v) }

// IconKey is where the icon file of content sha (lowercase hex SHA-256) and type contentType
// is written: v1/icons/<sha>.svg or .png. Its name is its content, so it never changes and is
// uploaded to a target once.
func IconKey(sha, contentType string) string {
	ext := "svg"
	if contentType == "image/png" {
		ext = "png"
	}
	return "v1/icons/" + sha + "." + ext
}

// IconsPrefix is where the icon files are, for a listing of what a target holds.
const IconsPrefix = "v1/icons/"

// TimeFormat is how CreatedAt is written: RFC 3339 in UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Pointer is latest.json: the newest snapshot's version, the SHA-256 (lowercase hex) and
// size of its file, and its CreatedAt.
type Pointer struct {
	Version   int64  `json:"version"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	CreatedAt string `json:"created_at"`
}

// File makes the file of the numbered snapshot s, gzipped at GzipLevel, and the pointer that
// names it. The file is made once, when the version is made, and kept in the database: every
// target receives these bytes, also a target that is added later.
func File(s Snapshot) ([]byte, Pointer, error) {
	if s.Version < 1 || s.CreatedAt == "" || s.ContentSHA256 != s.ContentHash() {
		return nil, Pointer{}, errors.New("publish: the snapshot has no version, no time or not its content hash")
	}
	file, err := compress(s)
	if err != nil {
		return nil, Pointer{}, err
	}
	sum := sha256.Sum256(file)
	return file, Pointer{Version: s.Version, SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(file)), CreatedAt: s.CreatedAt}, nil
}

// PutVersion writes file to VersionKey(v). The write is conditional (the store's
// if-none-match; memblob, fileblob and s3blob support it): a file that exists is never written
// over, and the error then wraps ErrVersionExists. An error never carries the bucket's name,
// its endpoint or a key: only the object written and the failure's kind.
func PutVersion(ctx context.Context, b *blob.Bucket, v int64, file []byte) error {
	return put(ctx, b, VersionKey(v), "application/gzip", file, true)
}

// ReadVersion reads the file of version v; ok is false when the bucket has none. An error
// never carries the bucket's name or its endpoint.
func ReadVersion(ctx context.Context, b *blob.Bucket, v int64) (file []byte, ok bool, err error) {
	return read(ctx, b, VersionKey(v))
}

// WritePointer writes latest.json = p. Call it only after the file p names is written.
func WritePointer(ctx context.Context, b *blob.Bucket, p Pointer) error {
	ptr, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	return put(ctx, b, LatestKey, "application/json", ptr, false)
}

// PutIcon writes the icon file data to key (IconKey). The write is not conditional: the key
// is the content's hash, so an object already there holds the same bytes. An error never
// carries the bucket's name, its endpoint or a key: only the object and the failure's kind.
func PutIcon(ctx context.Context, b *blob.Bucket, key, contentType string, data []byte) error {
	return put(ctx, b, key, contentType, data, false)
}

// ListIcons lists the icon objects the bucket holds (their keys, under IconsPrefix). An error
// never carries the bucket's name or its endpoint.
func ListIcons(ctx context.Context, b *blob.Bucket) (map[string]bool, error) {
	out := map[string]bool{}
	it := b.List(&blob.ListOptions{Prefix: IconsPrefix})
	for {
		o, err := it.Next(ctx)
		switch {
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil && ctx.Err() != nil:
			return nil, fmt.Errorf("publish: listing %s: %w", IconsPrefix, ctx.Err())
		case err != nil && gcerrors.Code(err) == gcerrors.PermissionDenied:
			return nil, fmt.Errorf("publish: listing %s was refused (%s): the target's key may lack the list permission", IconsPrefix, gcerrors.Code(err))
		case err != nil:
			return nil, fmt.Errorf("publish: listing %s failed (%s)", IconsPrefix, gcerrors.Code(err))
		}
		if !o.IsDir {
			out[o.Key] = true
		}
	}
}

// ErrVersionExists is wrapped by PutVersion's error when the version's file is in the
// bucket already: it was written by an earlier publish, and it is not written over.
var ErrVersionExists = errors.New("the version's file exists already; it is not written over")

// ReadPointer reads latest.json; ok is false when the bucket has none. A latest.json that is
// not a pointer to a version is an error. An error never carries the bucket's name or its
// endpoint.
func ReadPointer(ctx context.Context, b *blob.Bucket) (p Pointer, ok bool, err error) {
	raw, ok, err := read(ctx, b, LatestKey)
	if !ok || err != nil {
		return Pointer{}, false, err
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Version < 1 {
		return Pointer{}, false, fmt.Errorf("publish: %s names no version", LatestKey)
	}
	return p, true, nil
}

// read reads one object; ok is false when it does not exist. The store's error text is
// dropped, as in put.
func read(ctx context.Context, b *blob.Bucket, key string) ([]byte, bool, error) {
	raw, err := b.ReadAll(ctx, key)
	switch {
	case err == nil:
		return raw, true, nil
	case gcerrors.Code(err) == gcerrors.NotFound:
		return nil, false, nil
	case ctx.Err() != nil:
		return nil, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	}
	return nil, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
}

func compress(s Snapshot) ([]byte, error) {
	js, err := s.Encode()
	if err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, GzipLevel)
	if err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	if _, err := zw.Write(js); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	return buf.Bytes(), nil
}

// put writes one object; ifNotExist writes it only when the key does not exist (an existing
// one is ErrVersionExists). The store's error text is dropped: an S3 client's quotes the
// request's address (endpoint and bucket).
func put(ctx context.Context, b *blob.Bucket, key, contentType string, data []byte, ifNotExist bool) error {
	err := b.WriteAll(ctx, key, data, &blob.WriterOptions{ContentType: contentType, IfNotExist: ifNotExist})
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("publish: writing %s: %w", key, ctx.Err())
	case ifNotExist && gcerrors.Code(err) == gcerrors.FailedPrecondition:
		return fmt.Errorf("publish: writing %s: %w", key, ErrVersionExists)
	}
	return fmt.Errorf("publish: writing %s failed (%s)", key, gcerrors.Code(err))
}

// S3 is where a bucket is and the keys it is opened with.
type S3 struct {
	Endpoint, Region, Bucket, AccessKey, SecretKey string
}

// OpenBucket opens a bucket at path-style addresses (<endpoint>/<bucket>/<key>, which
// S3-compatible stores want), as registry.OpenBucket opens the registry's, with the checksum
// setting pulsarprotectmail's blobstore.OpenS3 uses for uploads to the same kind of store.
// The HTTP client has no timeout of its own: no largest upload is measured, so a write ends
// with its context. An error names neither the endpoint, the bucket nor a key.
func OpenBucket(cfg S3) (*blob.Bucket, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("bucket: not fully set (an endpoint, a bucket and both keys are needed)")
	}
	region := cfg.Region
	if region == "" {
		region = "auto"
	}
	client := s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: aws.String(cfg.Endpoint),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, ""),
		HTTPClient:   &http.Client{},
	})
	b, err := s3blob.OpenBucket(context.Background(), client, cfg.Bucket,
		&s3blob.Options{RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
	if err != nil {
		return nil, errors.New("bucket: open failed")
	}
	return b, nil
}

// Prefixed is b with every key under prefix (a CleanPrefix result) and a slash; "" is b
// itself. It takes b over: b is not used after it, and closing the result closes b.
func Prefixed(b *blob.Bucket, prefix string) *blob.Bucket {
	if prefix == "" {
		return b
	}
	return blob.PrefixedBucket(b, prefix+"/")
}

// CleanPrefix reads a target's prefix as typed: spaces and slashes around it are dropped, and
// it is refused when a part between slashes is empty, "." or "..", or when it holds a
// backslash or a control character (the store would read another key than the one shown).
func CleanPrefix(p string) (string, error) {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" {
		return "", nil
	}
	if strings.ContainsFunc(p, func(r rune) bool { return r == '\\' || unicode.IsControl(r) }) {
		return "", errBadPrefix
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return "", errBadPrefix
		}
	}
	return p, nil
}

var errBadPrefix = errors.New("the prefix is folder names joined by slashes, without empty parts, \".\", \"..\", backslashes or control characters")

// NucleiLatestKey is the pointer to the Nuclei templates' archives (under the target's prefix,
// when it has one), beside the catalogue's and untouched by its version numbers.
const NucleiLatestKey = "v1/nuclei/latest.json"

// NucleiArchivesPrefix is where the archives are, for a listing of what a target holds.
const NucleiArchivesPrefix = "v1/nuclei/archives/"

// NucleiFormat is the Format of a NucleiPointer.
const NucleiFormat = "pulsarcatalog-nuclei/v1"

// MaxNucleiPointer is the most ReadNucleiPointer reads of an object (ReadPointer has no bound
// of its own; the Nuclei pointer is small, a few hundred bytes a source: 479 bytes with official
// alone and 903 with official (and its licence note) and WordPress, measured 2026-12-14). Not a 4x cap: over a thousand
// times the measured pointer, so that a source added later never meets it.
const MaxNucleiPointer = 1 << 20

// NucleiArchiveKey is where the archive of content sha (lowercase hex SHA-256 of the archive's
// bytes) is written. Its name is its content, so it never changes and is uploaded once.
func NucleiArchiveKey(sha string) string { return NucleiArchivesPrefix + sha + ".tar.gz" }

// nucleiArchiveKey is the only form of a key PutNucleiArchive, ListNucleiArchives and
// DeleteNucleiArchive deal with.
var nucleiArchiveKey = regexp.MustCompile(`^v1/nuclei/archives/[0-9a-f]{64}\.tar\.gz$`)

// NucleiPointer is v1/nuclei/latest.json: when it was made, the decisions' revision it was made
// at and the sources, in the order they were added.
type NucleiPointer struct {
	Format            string                `json:"format"`
	MadeAt            string                `json:"made_at"`
	DecisionsRevision int64                 `json:"decisions_revision"`
	Sources           []NucleiPointerSource `json:"sources"`
}

// NucleiPointerSource is one source's archive. Archive is its key (NucleiArchiveKey), SHA256
// the archive's, Templates how many published templates it holds.
type NucleiPointerSource struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Repository  string `json:"repository"`
	Commit      string `json:"commit"`
	LicenceNote string `json:"licence_note"`
	Archive     string `json:"archive"`
	SHA256      string `json:"sha256"`
	Bytes       int64  `json:"bytes"`
	Templates   int    `json:"templates"`
}

// WriteNucleiPointer writes the pointer p and returns the text written. Call it only after the
// archives p names are written.
func WriteNucleiPointer(ctx context.Context, b *blob.Bucket, p NucleiPointer) (raw string, err error) {
	if p.Sources == nil {
		p.Sources = []NucleiPointerSource{}
	}
	ptr, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("publish: %w", err)
	}
	if err := put(ctx, b, NucleiLatestKey, "application/json", ptr, false); err != nil {
		return "", err
	}
	return string(ptr), nil
}

// ReadNucleiPointer reads the pointer and the text it was read from; ok is false when the
// bucket has none. An object over MaxNucleiPointer, one that is not JSON and one whose format
// is not NucleiFormat are errors. An error never carries the bucket's name or its endpoint.
func ReadNucleiPointer(ctx context.Context, b *blob.Bucket) (p NucleiPointer, raw string, ok bool, err error) {
	data, ok, err := readBounded(ctx, b, NucleiLatestKey, MaxNucleiPointer)
	if !ok || err != nil {
		return NucleiPointer{}, "", false, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return NucleiPointer{}, "", false, fmt.Errorf("publish: %s is not a pointer", NucleiLatestKey)
	}
	if p.Format != NucleiFormat {
		return NucleiPointer{}, "", false, fmt.Errorf("publish: %s has the format %q, not %q", NucleiLatestKey, p.Format, NucleiFormat)
	}
	return p, string(data), true, nil
}

// readBounded reads one object of at most max bytes; ok is false when it does not exist.
func readBounded(ctx context.Context, b *blob.Bucket, key string, max int64) ([]byte, bool, error) {
	r, err := b.NewReader(ctx, key, nil)
	switch {
	case err == nil:
	case gcerrors.Code(err) == gcerrors.NotFound:
		return nil, false, nil
	case ctx.Err() != nil:
		return nil, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	default:
		return nil, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
	}
	defer r.Close()
	if r.Size() > max {
		return nil, false, fmt.Errorf("publish: %s is over %d bytes", key, max)
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	case err != nil:
		return nil, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
	case int64(len(data)) > max:
		return nil, false, fmt.Errorf("publish: %s is over %d bytes", key, max)
	}
	return data, true, nil
}

// PutNucleiArchive writes the archive data under its key (NucleiArchiveKey of sha, which must
// be data's SHA-256). An object already there is left as it is: its name is its content.
func PutNucleiArchive(ctx context.Context, b *blob.Bucket, sha string, data []byte) error {
	key := NucleiArchiveKey(sha)
	sum := sha256.Sum256(data)
	if !nucleiArchiveKey.MatchString(key) || sha != hex.EncodeToString(sum[:]) {
		return errors.New("publish: an archive is written under the SHA-256 of its bytes")
	}
	err := put(ctx, b, key, "application/gzip", data, true)
	if errors.Is(err, ErrVersionExists) {
		return nil
	}
	return err
}

// ListNucleiArchives lists the archives the bucket holds: their keys, only those of the form
// NucleiArchiveKey makes. An error never carries the bucket's name or its endpoint.
func ListNucleiArchives(ctx context.Context, b *blob.Bucket) ([]string, error) {
	var keys []string
	it := b.List(&blob.ListOptions{Prefix: NucleiArchivesPrefix})
	for {
		o, err := it.Next(ctx)
		switch {
		case errors.Is(err, io.EOF):
			return keys, nil
		case err != nil && ctx.Err() != nil:
			return nil, fmt.Errorf("publish: listing %s: %w", NucleiArchivesPrefix, ctx.Err())
		case err != nil && gcerrors.Code(err) == gcerrors.PermissionDenied:
			return nil, fmt.Errorf("publish: listing %s was refused (%s): the target's key may lack the list permission", NucleiArchivesPrefix, gcerrors.Code(err))
		case err != nil:
			return nil, fmt.Errorf("publish: listing %s failed (%s)", NucleiArchivesPrefix, gcerrors.Code(err))
		}
		if !o.IsDir && nucleiArchiveKey.MatchString(o.Key) {
			keys = append(keys, o.Key)
		}
	}
}

// DeleteNucleiArchive deletes one archive. A key that is not NucleiArchiveKey of a SHA-256 is
// refused, nothing deleted: this and DeleteSecurityPart are the only deletes PulsarCatalog does
// on a target. An archive that is not there is not an error.
func DeleteNucleiArchive(ctx context.Context, b *blob.Bucket, key string) error {
	if !nucleiArchiveKey.MatchString(key) {
		return errors.New("publish: only an archive under " + NucleiArchivesPrefix + " is deleted")
	}
	err := b.Delete(ctx, key)
	switch {
	case err == nil, gcerrors.Code(err) == gcerrors.NotFound:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("publish: deleting %s: %w", key, ctx.Err())
	}
	return fmt.Errorf("publish: deleting %s failed (%s)", key, gcerrors.Code(err))
}

// listError is the error of a listing of prefix, as the listers give it: no bucket name, no
// endpoint, and a refusal says the key may lack the list permission.
func listError(ctx context.Context, prefix string, err error) error {
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("publish: listing %s: %w", prefix, ctx.Err())
	case gcerrors.Code(err) == gcerrors.PermissionDenied:
		return fmt.Errorf("publish: listing %s was refused (%s): the target's key may lack the list permission", prefix, gcerrors.Code(err))
	}
	return fmt.Errorf("publish: listing %s failed (%s)", prefix, gcerrors.Code(err))
}

// ListIconSizes lists the icon objects the bucket holds (their keys, under IconsPrefix) with
// their sizes in bytes. It only lists. Errors as ListIcons gives them.
func ListIconSizes(ctx context.Context, b *blob.Bucket) (map[string]int64, error) {
	out := map[string]int64{}
	it := b.List(&blob.ListOptions{Prefix: IconsPrefix})
	for {
		o, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, listError(ctx, IconsPrefix, err)
		}
		if !o.IsDir {
			out[o.Key] = o.Size
		}
	}
}

// ListNucleiArchiveSizes lists the archives the bucket holds, only those of the form
// NucleiArchiveKey makes, with their sizes in bytes. It only lists. Errors as
// ListNucleiArchives gives them.
func ListNucleiArchiveSizes(ctx context.Context, b *blob.Bucket) (map[string]int64, error) {
	out := map[string]int64{}
	it := b.List(&blob.ListOptions{Prefix: NucleiArchivesPrefix})
	for {
		o, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, listError(ctx, NucleiArchivesPrefix, err)
		}
		if !o.IsDir && nucleiArchiveKey.MatchString(o.Key) {
			out[o.Key] = o.Size
		}
	}
}

// ListFirst reads the first result of a listing under prefix (nothing is written): a bucket that
// does not exist, or a key that may not list, is an error here, which an absent object is not.
// Errors as the listers give them.
func ListFirst(ctx context.Context, b *blob.Bucket, prefix string) error {
	_, err := b.List(&blob.ListOptions{Prefix: prefix}).Next(ctx)
	if err != nil && !errors.Is(err, io.EOF) {
		return listError(ctx, prefix, err)
	}
	return nil
}

// VersionSize is the size in bytes of version v's file, and whether it is there, read from the
// object's attributes (the file is not read). The error carries no bucket name or endpoint.
func VersionSize(ctx context.Context, b *blob.Bucket, v int64) (bytes int64, there bool, err error) {
	key := VersionKey(v)
	a, err := b.Attributes(ctx, key)
	switch {
	case err == nil:
		return a.Size, true, nil
	case gcerrors.Code(err) == gcerrors.NotFound:
		return 0, false, nil
	case ctx.Err() != nil:
		return 0, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	}
	return 0, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
}

// ReadText reads the object under key as text, at most max bytes of it, for a check that
// shows what a bucket holds whatever it is: ok is false when there is none; over is true when
// the object is larger than max (text is then its first max bytes). The error never carries the
// bucket's name or its endpoint.
func ReadText(ctx context.Context, b *blob.Bucket, key string, max int64) (text string, ok, over bool, err error) {
	r, err := b.NewReader(ctx, key, nil)
	switch {
	case err == nil:
	case gcerrors.Code(err) == gcerrors.NotFound:
		return "", false, false, nil
	case ctx.Err() != nil:
		return "", false, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	default:
		return "", false, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return "", false, false, fmt.Errorf("publish: reading %s: %w", key, ctx.Err())
	case err != nil:
		return "", false, false, fmt.Errorf("publish: reading %s failed (%s)", key, gcerrors.Code(err))
	case int64(len(data)) > max:
		return string(data[:max]), true, true, nil
	}
	return string(data), true, false, nil
}
