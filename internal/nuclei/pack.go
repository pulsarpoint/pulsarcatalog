package nuclei

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// NoticeName is the file of an archive that holds its source's licence note.
const NoticeName = "PULSARCATALOG-NOTICE.txt"

// packLevel is the gzip level of every archive: fixed, so the same entries give the same bytes.
const packLevel = 6

// Entry is one file of an archive: its path (relative to the source's folder) and its bytes.
type Entry struct {
	Path    string
	Content []byte
}

// Pack writes a tar.gz of entries: in path order (byte order), regular files only, mode 0644,
// zero times, no owner names, uid and gid 0, a gzip header with no name and no time. The same
// entries, in any order, give the same bytes. It refuses, with an error and no output, a path
// that is empty, absolute, not clean, holding a ".." segment, a backslash or U+0000, and two
// entries of one path: an archive is unpacked on another machine, and this is the last place
// to stop a path that would leave the folder it is unpacked into. The entries' contents are
// read, not copied; the caller's slice is not reordered.
func Pack(entries []Entry) ([]byte, error) {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	for i, e := range sorted {
		if err := checkPackPath(e.Path); err != nil {
			return nil, err
		}
		if i > 0 && sorted[i-1].Path == e.Path {
			return nil, fmt.Errorf("pack: the path %q is twice in the archive", e.Path)
		}
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, packLevel)
	if err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range sorted {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: e.Path, Mode: 0o644, Size: int64(len(e.Content))}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("pack: %w", err)
		}
		if _, err := tw.Write(e.Content); err != nil {
			return nil, fmt.Errorf("pack: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	return buf.Bytes(), nil
}

func checkPackPath(p string) error {
	switch {
	case p == "":
		return errors.New("pack: an entry has no path")
	case strings.HasPrefix(p, "/"):
		return fmt.Errorf("pack: the path %q is absolute", p)
	case strings.ContainsAny(p, "\\\x00"):
		return fmt.Errorf("pack: the path %q holds a backslash or a NUL", p)
	case p == "." || path.Clean(p) != p:
		return fmt.Errorf("pack: the path %q is not clean", p)
	}
	if slices.Contains(strings.Split(p, "/"), "..") {
		return fmt.Errorf("pack: the path %q holds a \"..\" segment", p)
	}
	return nil
}
