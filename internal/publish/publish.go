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
