package publish

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
)

// SecurityLatestKey is the pointer to the security set (under the target's prefix, when it has
// one), beside the catalogue's and the templates', untouched by either.
const SecurityLatestKey = "v1/security/latest.json"

// SecurityPartsPrefix is where the set's parts are, for a listing of what a target holds.
const SecurityPartsPrefix = "v1/security/parts/"

// SecurityPartKey is where the part of content sha (lowercase hex SHA-256 of the part's bytes)
// is written. Its name is its content.
func SecurityPartKey(sha string) string { return SecurityPartsPrefix + sha + ".jsonl.gz" }

// securityPartKey is the only form of a key PutSecurityPart, ListSecurityParts and
// DeleteSecurityPart deal with.
var securityPartKey = regexp.MustCompile(`^v1/security/parts/[0-9a-f]{64}\.jsonl\.gz$`)

// ReadSecurityPointer reads the security pointer and the text it was read from; ok is false when
// the bucket has none. An object over secset.MaxPointer, and a text secset.ParsePointer refuses
// (another format, an unknown field, a text not written as the format writes it), are errors: a
// pointer that cannot be read is not written over. The one exception is a pointer of
// secset.FormatV1 (secset.IsOlderFormat): no reader of that format remains, so it reads as none
// (ok false, no error) and is written over; the parts it names are deleted when the set next
// changes, by the usual clean-up, which lists the bucket. An error never carries the bucket's name
// or its endpoint, and holds at most maxReasonBytes of the parse error's text, on one line.
func ReadSecurityPointer(ctx context.Context, b *blob.Bucket) (p secset.Pointer, raw string, ok bool, err error) {
	data, ok, err := readBounded(ctx, b, SecurityLatestKey, secset.MaxPointer)
	if !ok || err != nil {
		return secset.Pointer{}, "", false, err
	}
	if secset.IsOlderFormat(data) {
		return secset.Pointer{}, "", false, nil
	}
	if p, err = secset.ParsePointer(data); err != nil {
		return secset.Pointer{}, "", false, fmt.Errorf("publish: %s is not a pointer of %s: %s", SecurityLatestKey, secset.Format, Clip(err.Error()))
	}
	return p, string(data), true, nil
}

// maxReasonBytes is the most of a parse error's text ReadSecurityPointer passes on: the error
// can quote the target's object (up to secset.MaxPointer), and it is stored and logged.
const maxReasonBytes = 200

// Clip is s cut to maxReasonBytes at a rune boundary, its control characters replaced by spaces:
// a text that is stored and logged, kept short and on one line.
func Clip(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) > maxReasonBytes {
		cut := maxReasonBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// WriteSecurityPointer writes the pointer's text raw, as the make stored it. A text
// secset.ParsePointer refuses is refused, nothing written. Call it only after every part raw
// names is there.
func WriteSecurityPointer(ctx context.Context, b *blob.Bucket, raw string) error {
	if _, err := secset.ParsePointer([]byte(raw)); err != nil {
		return fmt.Errorf("publish: the security pointer is not written: %w", err)
	}
	return put(ctx, b, SecurityLatestKey, "application/json", []byte(raw), false)
}

// PutSecurityPart writes the part data under its key (SecurityPartKey of sha, which must be
// data's SHA-256). The write is not conditional: the caller writes a part its listing did not
// show with the pointer's size, so an object of the key that is there was cut short or changed,
// and is written over.
func PutSecurityPart(ctx context.Context, b *blob.Bucket, sha string, data []byte) error {
	key := SecurityPartKey(sha)
	sum := sha256.Sum256(data)
	if !securityPartKey.MatchString(key) || sha != hex.EncodeToString(sum[:]) {
		return errors.New("publish: a security part is written under the SHA-256 of its bytes")
	}
	return put(ctx, b, key, "application/gzip", data, false)
}

// ListSecurityParts lists the parts the bucket holds: each key of the form SecurityPartKey makes,
// with its size. An error never carries the bucket's name or its endpoint.
func ListSecurityParts(ctx context.Context, b *blob.Bucket) (map[string]int64, error) {
	out := map[string]int64{}
	it := b.List(&blob.ListOptions{Prefix: SecurityPartsPrefix})
	for {
		o, err := it.Next(ctx)
		switch {
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil && ctx.Err() != nil:
			return nil, fmt.Errorf("publish: listing %s: %w", SecurityPartsPrefix, ctx.Err())
		case err != nil && gcerrors.Code(err) == gcerrors.PermissionDenied:
			return nil, fmt.Errorf("publish: listing %s was refused (%s): the target's key may lack the list permission", SecurityPartsPrefix, gcerrors.Code(err))
		case err != nil:
			return nil, fmt.Errorf("publish: listing %s failed (%s)", SecurityPartsPrefix, gcerrors.Code(err))
		}
		if !o.IsDir && securityPartKey.MatchString(o.Key) {
			out[o.Key] = o.Size
		}
	}
}

// DeleteSecurityPart deletes one part. A key that is not SecurityPartKey of a SHA-256 is
// refused, nothing deleted. A part that is not there is not an error.
func DeleteSecurityPart(ctx context.Context, b *blob.Bucket, key string) error {
	if !securityPartKey.MatchString(key) {
		return errors.New("publish: only a part under " + SecurityPartsPrefix + " is deleted")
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
