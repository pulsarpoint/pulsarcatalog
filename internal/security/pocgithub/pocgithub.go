// Package pocgithub reads the PoC-in-GitHub archive (nomi-sec/PoC-in-GitHub): one JSON file per
// CVE, each a list of GitHub repositories that claim a proof of concept.
package pocgithub

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// URL is the archive's address.
const URL = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"

// The caps are four times what was measured on 2026-12-13: 6,776,462 bytes packed, 38,368,601
// unpacked in 12,932 CVE files, 30,621 repositories (maxFiles keeps the 12,950 first counted).
// Variables so a test can lower them. maxUnpacked is the sum of the sizes of the members that
// are read; maxRows counts every repository object met, skipped ones too.
//
// Memory with the caps as they are: a file is read whole (at most maxUnpacked, about 153 MB)
// and its list is copied once by Unmarshal, so the peak is a few hundred MB; the rows kept
// are bounded by maxRows (about 122,000), each a few hundred bytes plus its Details.
var (
	maxBytes    int64 = 4 * 6_776_462
	maxUnpacked int64 = 4 * 38_368_601
	maxFiles          = 4 * 12_950
	maxRows           = 4 * 30_621
)

var cveFile = regexp.MustCompile(`^[^/]+/[0-9]{4}/(CVE-[0-9]{4}-[0-9]{4,})\.json$`)

// repo is what Fetch reads of a repository; the whole object goes to Details.
type repo struct {
	FullName  string `json:"full_name"`
	HTMLURL   string `json:"html_url"`
	CreatedAt string `json:"created_at"`
}

// Fetch walks the archive as it is downloaded; nothing is written to disk. version is the sha256
// (hex) of the archive's bytes. One row per repository in a CVE file (level 1), the CVE being the
// one in the file's name; a repository listed twice in one file gives one row (the first).
// stats.Entries counts the repository objects met in the files that were lists. A file that is
// not a list, and a repository with no full_name, that is not an object, or that has U+0000 in
// what is stored, is counted in stats.Skipped.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, rows []security.Exploit, stats security.ExploitStats, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, stats, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, stats, fmt.Errorf("pocgithub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, stats, fmt.Errorf("pocgithub: %s", resp.Status)
	}

	hash := sha256.New()
	body := io.TeeReader(security.NewCapReader(resp.Body, maxBytes,
		fmt.Errorf("the archive is over the cap of %d bytes", maxBytes)), hash)
	gz, err := gzip.NewReader(body)
	if err != nil {
		return "", nil, stats, fmt.Errorf("pocgithub: not a gzip archive: %w", err)
	}
	tr := tar.NewReader(gz)

	var files int
	var unpacked int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", nil, stats, fmt.Errorf("pocgithub: %w", err)
		}
		m := cveFile.FindStringSubmatch(hdr.Name)
		if hdr.Typeflag != tar.TypeReg || m == nil {
			continue
		}
		cve, ok := security.NormalCVE(m[1])
		if !ok {
			continue
		}
		files++
		if files > maxFiles {
			return "", nil, stats, fmt.Errorf("pocgithub: the archive has more than %d CVE files", maxFiles)
		}
		// The size is the archive's claim and may be any int64: compare before adding.
		if hdr.Size < 0 || hdr.Size > maxUnpacked-unpacked {
			return "", nil, stats, fmt.Errorf("pocgithub: the CVE files are over the cap of %d unpacked bytes", maxUnpacked)
		}
		unpacked += hdr.Size
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return "", nil, stats, fmt.Errorf("pocgithub: %w", err)
		}
		var over bool
		rows, over = readFile(cve, data, rows, &stats)
		if over {
			return "", nil, stats, fmt.Errorf("pocgithub: the archive has more than %d repositories", maxRows)
		}
	}
	if files == 0 {
		return "", nil, stats, errors.New("pocgithub: no CVE files in the archive")
	}
	// The rest of the body (the gzip trailer, padding) belongs to the hash too.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return "", nil, stats, fmt.Errorf("pocgithub: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), rows, stats, nil
}

// readFile appends the rows of one CVE file's list of repositories.
func readFile(cve string, data []byte, rows []security.Exploit, stats *security.ExploitStats) (_ []security.Exploit, overCap bool) {
	var list []json.RawMessage
	if err := json.Unmarshal(data, &list); err != nil || list == nil {
		stats.Skipped++
		return rows, false
	}
	seen := map[string]bool{}
	for _, raw := range list {
		stats.Entries++
		if stats.Entries > maxRows {
			return rows, true
		}
		var r repo
		if err := json.Unmarshal(raw, &r); err != nil || r.FullName == "" {
			stats.Skipped++
			continue
		}
		if seen[r.FullName] {
			continue
		}
		details, ok := security.CleanDetails(raw)
		if !ok {
			stats.Skipped++
			continue
		}
		e := security.Exploit{CVE: cve, SourceID: r.FullName, Title: r.FullName, URL: githubLink(r.HTMLURL),
			Published: date(r.CreatedAt), Level: security.LevelUnverified, Details: details}
		if security.ExploitHasNUL(e) {
			stats.Skipped++
			continue
		}
		seen[r.FullName] = true
		rows = append(rows, e)
	}
	return rows, false
}

// githubLink returns s when it is an https address on github.com, else "".
func githubLink(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil {
		return ""
	}
	return s
}

// date returns the day of s, an RFC 3339 time, or "".
func date(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.Format("2006-01-02")
}
