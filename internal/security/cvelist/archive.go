package cvelist

import (
	"archive/zip"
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

// maxRecordBytes caps one record file. A variable so a test can lower it.
var maxRecordBytes int64 = 64 << 20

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
// wraps ErrBadArchive.
func ReadArchive(path string, known map[string]string, fn func(security.CVE) error) (st Stats, err error) {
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
	if err := unpack(innerEntry, innerPath); err != nil {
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
		if h, ok := known[strings.TrimSuffix(base, ".json")]; ok && h == hex.EncodeToString(sum[:]) {
			st.Unchanged++
			continue
		}
		c, refused, err := Parse(raw)
		if err != nil {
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

// readEntry reads one record file; a file over the cap is refused (an ordinary error), a broken
// zip entry is errUnreadableEntry.
func readEntry(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > uint64(maxRecordBytes) {
		return nil, fmt.Errorf("over the cap of %d bytes", maxRecordBytes)
	}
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
		return nil, fmt.Errorf("over the cap of %d bytes", maxRecordBytes)
	}
	return raw, nil
}

func unpack(f *zip.File, dest string) (err error) {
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
	_, err = io.Copy(out, &capReader{r: rc, left: maxArchiveBytes, max: maxArchiveBytes})
	return err
}
