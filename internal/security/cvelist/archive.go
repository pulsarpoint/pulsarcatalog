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
type Stats struct{ Records, Unchanged, Refused, CPERefused int }

// capReader fails, rather than ends, when more than max bytes are read.
type capReader struct {
	r    io.Reader
	left int64
	max  int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("the unpacked file is over the cap of %d bytes", c.max)
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// ReadArchive unpacks the inner zip beside the archive (removed when it returns) and for every
// entry named CVE-*.json computes the sha256 of its bytes; a record whose id is in known with the
// same hash is counted as unchanged and not parsed; the others are parsed and passed to fn. A
// record Parse refuses is counted, not fatal. An error opening or unpacking the outer or inner zip
// wraps ErrBadArchive. ctx is asked while the inner zip is unpacked and before every entry: a
// cancelled walk returns ctx's error (never ErrBadArchive: the archive is whole and is kept).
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
	for _, f := range inner.File {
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
		c, refused, err := Parse(raw)
		if err != nil {
			st.Refused++
			continue
		}
		if c.ID != stem { // the stored row is under the id inside the record
			st.Refused++
			continue
		}
		st.CPERefused += refused
		if err := fn(c); err != nil {
			return st, err
		}
	}
	return st, nil
}

var errUnreadableEntry = errors.New("unreadable entry")

// readEntry reads one record file whole; a broken zip entry is errUnreadableEntry. The size of an
// entry is bounded by the cap on the unpacked inner zip.
func readEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadableEntry, err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreadableEntry, err)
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
	_, err = io.Copy(out, ctxReader{ctx: ctx, r: &capReader{r: rc, left: maxArchiveBytes, max: maxArchiveBytes}})
	return err
}
