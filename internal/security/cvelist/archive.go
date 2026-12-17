package cvelist

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// ErrBadArchive wraps errors opening or unpacking the outer or inner zip (as opposed to errors of
// the caller's function), so the caller removes a corrupt archive instead of reusing it.
var ErrBadArchive = errors.New("cvelist: unreadable archive")

// Stats counts what ReadArchive met.
// SSVC counts the records with an SSVC value stored; SSVCRefused those with a value outside the
// allowed ones.
type Stats struct{ Records, Unchanged, Refused, CPERefused, SSVC, SSVCRefused int }

// ReadArchive unpacks the inner zip beside the archive (removed when it returns) and for every
// entry named CVE-*.json computes the sha256 of its bytes; a record whose id is in known with the
// same hash is counted as unchanged and not parsed; the others are parsed and passed to fn. A
// record Parse refuses, or one over maxRecordBytes, is counted as refused, not fatal. An error
// opening or unpacking the outer or inner zip wraps ErrBadArchive. ctx is asked while the inner
// zip is unpacked and before every entry: a cancelled walk returns ctx's error (never
// ErrBadArchive: the archive is whole and is kept).
func ReadArchive(ctx context.Context, path string, known map[string]string, fn func(security.CVE) error) (st Stats, err error) {
	outer, err := zip.OpenReader(path)
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	defer outer.Close()
	var innerEntry *zip.File
	for _, f := range outer.File {
		if strings.HasSuffix(f.Name, ".zip") {
			innerEntry = f
			break
		}
	}
	if innerEntry == nil {
		return st, fmt.Errorf("%w: no zip inside", ErrBadArchive)
	}
	innerPath := path + ".inner"
	defer os.Remove(innerPath)
	if err := unpack(ctx, innerEntry, innerPath); err != nil {
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		return st, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	inner, err := zip.OpenReader(innerPath)
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	defer inner.Close()
	return walkZip(ctx, &inner.Reader, known, fn)
}

// ReadDelta opens a single-layer delta archive (*_delta_CVEs_at_*.zip) and reads its CVE-*.json
// entries with the same hashing, parsing and error rules as ReadArchive. An empty archive (such as
// the 0000Z release's 22-byte zip) succeeds with zero records.
func ReadDelta(ctx context.Context, path string, known map[string]string, fn func(security.CVE) error) (st Stats, err error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	defer zr.Close()
	return walkZip(ctx, &zr.Reader, known, fn)
}

func walkZip(ctx context.Context, zr *zip.Reader, known map[string]string, fn func(security.CVE) error) (st Stats, err error) {
	for _, f := range zr.File {
		base := pathpkg.Base(f.Name)
		if f.FileInfo().IsDir() || !strings.HasPrefix(base, "CVE-") || !strings.HasSuffix(base, ".json") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return st, err
		}
		st.Records++
		raw, err := readEntry(f)
		if err != nil {
			if errors.Is(err, errUnreadableEntry) {
				return st, fmt.Errorf("%w: %s: %v", ErrBadArchive, f.Name, err)
			}
			st.Refused++
			continue
		}
		sum := sha256.Sum256(raw)
		stem := strings.TrimSuffix(base, ".json")
		if h, ok := known[stem]; ok && h == hex.EncodeToString(sum[:]) {
			st.Unchanged++
			continue
		}
		c, refused, ssvcRefused, err := parseChecked(raw)
		if err != nil {
			st.Refused++
			continue
		}
		if c.ID != stem { // the stored row is under the id inside the record
			st.Refused++
			continue
		}
		st.CPERefused += refused
		if ssvcRefused {
			st.SSVCRefused++
		}
		if c.SSVC.Exploitation != "" || c.SSVC.Automatable != "" || c.SSVC.TechnicalImpact != "" {
			st.SSVC++
		}
		if err := fn(c); err != nil {
			return st, err
		}
	}
	return st, nil
}

var errUnreadableEntry = errors.New("unreadable entry")

// maxRecordBytes caps one record file unpacked: four times the 2,402,038 bytes of the largest
// record measured on 2026-12-10 (CVE-2025-61726.json, in the full import of Task 14). The cap on
// the inner zip bounds its compressed bytes only; one deflated entry can unpack to far more. A
// variable so a test can lower it.
var maxRecordBytes int64 = 4 * 2_402_038

// readEntry reads one record file whole, never more than maxRecordBytes+1 bytes of it; a broken
// zip entry is errUnreadableEntry, a record over the cap an error of its own (the record is
// refused).
func readEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadableEntry, err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxRecordBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadableEntry, err)
	}
	if int64(len(raw)) > maxRecordBytes {
		return nil, fmt.Errorf("the record is over the cap of %d bytes", maxRecordBytes)
	}
	return raw, nil
}

// ctxReader ends a read with ctx's error once ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// unpack copies f to dest under maxArchiveBytes; the copy stops when ctx is done.
func unpack(ctx context.Context, f *zip.File, dest string) (err error) {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	_, err = io.Copy(out, ctxReader{ctx: ctx, r: security.NewCapReader(rc, maxArchiveBytes, fmt.Errorf("the unpacked file is over the cap of %d bytes", maxArchiveBytes))})
	return err
}
