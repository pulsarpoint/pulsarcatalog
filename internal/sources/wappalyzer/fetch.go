package wappalyzer

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// maxUnpacked caps the total size of unpacked files (a variable for tests); only the files
// under src/ count. Measured 2026-12-06 on the fork's commit 7dba7bf3e8b4f25c6a5b4b2c9f5e7a0e73e6a1bf:
// the src/ part holds 7,039 files with 72,469,260 bytes in all (about 69 MiB, mostly
// icons); of that the technologies are 3,340,732 bytes and categories.json 10,346
// bytes. Measured again 2026-12-08 on main (commit 4efc7afcbd2c4ba919f149c0f02078828c1a7b93):
// the archive is 29,103,378 bytes (a tar of 78,080,000 bytes; its files 72,652,945 bytes), and src/ 7,048
// files with 72,519,594 bytes (about 69 MiB), of which images/icons/ is 7,019 files with
// 69,162,342 bytes — every one of them named by a technology, and now kept by the import
// (readIcons). The 300 MiB cap is about four times the measured whole of src/. It was
// copied from PulsarProtect with no measured basis of its own; this figure is the
// largest real case, so the cap may be lowered to a margin over it.
var maxUnpacked int64 = 300 << 20

var refRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Check verifies access to the selected branch and the start of its archive.
// A connection test does not unpack the repository or import anything.
func (r Remote) Check(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	commit, err := r.Newest(ctx)
	if err != nil {
		return "", err
	}
	resp, err := r.archive(ctx, commit.SHA)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return "", errors.New("wappalyzer: invalid archive")
	}
	defer gz.Close()
	if _, err := tar.NewReader(gz).Next(); err != nil {
		return "", errors.New("wappalyzer: invalid tar header")
	}
	return commit.SHA, nil
}

func (r Remote) archive(ctx context.Context, ref string) (*http.Response, error) {
	if !refRE.MatchString(ref) {
		return nil, fmt.Errorf("wappalyzer: ref %q is not a 40-character commit sha", ref)
	}
	address := r.codeload + "/" + r.Repository + "/tar.gz/" + ref
	if r.token != "" {
		address = r.api + "/repos/" + r.Repository + "/tarball/" + ref
	}
	return r.get(ctx, address)
}

// Fetch unpacks only src/ from the selected commit.
func (r Remote) Fetch(ctx context.Context, ref, dir string) (fs.FS, error) {
	resp, err := r.archive(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("wappalyzer: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("wappalyzer: %w", err)
		}
		// Strip the top directory; only the src/ part matters.
		_, rest, ok := strings.Cut(h.Name, "/")
		if !ok || !strings.HasPrefix(rest, "src/") && rest != "src" {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(rest, "src"), "/")
		if h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("wappalyzer: link entry %q in src", h.Name)
		}
		if rel == "" {
			continue
		}
		if strings.HasPrefix(rel, "/") || !fs.ValidPath(path.Clean(rel)) || hasDotDot(rel) {
			return nil, fmt.Errorf("wappalyzer: unsafe entry %q", h.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(path.Clean(rel)))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			// compared before it is added: a header may claim any size, and the sum must not overflow
			if h.Size < 0 || h.Size > maxUnpacked-total {
				return nil, fmt.Errorf("wappalyzer: unpacked size is over %d bytes", maxUnpacked)
			}
			total += h.Size
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			if err := writeFile(target, tr, h.Size); err != nil {
				return nil, err
			}
		default:
			// other kinds (pax headers, devices) carry nothing we read
		}
	}
	// The tar reader stops at its end marker; reading on to the end of the
	// gzip stream checks the trailer (CRC and length) of the download.
	if _, err := io.Copy(io.Discard, io.LimitReader(gz, maxUnpacked)); err != nil {
		return nil, fmt.Errorf("wappalyzer: %w", err)
	}
	return os.DirFS(dir), nil
}

func hasDotDot(p string) bool {
	for _, s := range strings.Split(p, "/") {
		if s == ".." {
			return true
		}
	}
	return false
}

func writeFile(target string, r io.Reader, size int64) error {
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	// Copy at most the declared size; the reader never yields more anyway.
	if _, err := io.Copy(f, io.LimitReader(r, size)); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
