// Package nvd reads the yearly CVE files of the NVD (JSON feed 2.0), as a stream.
package nvd

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// Base is the address of the yearly files.
const Base = "https://nvd.nist.gov/feeds/json/cve/2.0"

// FirstYear is the first yearly file; it also holds the CVEs published before 2002.
const FirstYear = 2002

// ErrNotFound is returned when a yearly file returns 404 (e.g. the current year on Jan 1).
var ErrNotFound = errors.New("nvd year not found")

// maxUnpacked caps the unpacked bytes of one year: four times the 651,808,388 bytes the 2026
// file unpacks to, the largest year, per its .meta of 2026-12-10 (the full import of Task 14;
// 2025's is 296,947,923). A variable so a test can lower it.
var maxUnpacked int64 = 4 * 651_808_388

// maxMeta caps a yearly .meta file: four times the 168 bytes of the largest one (2024 to 2026)
// measured on 2026-12-10 (the full import of Task 14). A variable so a test can lower it.
var maxMeta int64 = 4 * 168

func get(ctx context.Context, client *http.Client, base string, year int, name string) (*http.Response, error) {
	url := fmt.Sprintf("%s/nvdcve-2.0-%d.%s", base, year, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nvd %d: %w", year, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %d: %w", year, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %d: %s", year, resp.Status)
	}
	return resp, nil
}

// Meta reads nvdcve-2.0-<year>.meta and returns its sha256 line (upper-case hex as served).
func Meta(ctx context.Context, client *http.Client, base string, year int) (string, error) {
	resp, err := get(ctx, client, base, year, "meta")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMeta+1))
	if err != nil {
		return "", fmt.Errorf("nvd %d: %w", year, err)
	}
	if int64(len(body)) > maxMeta {
		return "", fmt.Errorf("nvd %d: the .meta is over the cap of %d bytes", year, maxMeta)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "sha256:"); ok && v != "" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("nvd %d: the .meta has no sha256 line", year)
}

type unpacked struct {
	io.Reader
	closers []io.Closer
}

func (u *unpacked) Close() error {
	var err error
	for _, c := range u.closers {
		err = errors.Join(err, c.Close())
	}
	return err
}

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
			return 0, fmt.Errorf("nvd: the unpacked file is over the cap of %d bytes", c.max)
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

// sumReader hashes the stream as it is read; at its end it fails when the hash is not want.
type sumReader struct {
	r    io.Reader
	h    hash.Hash
	want string
	year int
}

func (s *sumReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.h.Write(p[:n])
	if err == io.EOF && !strings.EqualFold(hex.EncodeToString(s.h.Sum(nil)), s.want) {
		return n, fmt.Errorf("nvd %d: the file's sha256 is not the one its .meta gives (%s): it changed between the two", s.year, s.want)
	}
	return n, err
}

// Open downloads nvdcve-2.0-<year>.json.gz and returns the unpacked JSON as a stream. The cap is
// on the unpacked bytes; reading past it is an error naming the cap. sum is the year's .meta
// sha256, which is the hash of the unpacked JSON (measured on the 2003 file, 2026-12-11): the
// stream is hashed as it is read, and its end is an error when the hash is not sum (Read reads
// the stream to its end).
func Open(ctx context.Context, client *http.Client, base string, year int, sum string) (io.ReadCloser, error) {
	resp, err := get(ctx, client, base, year, "json.gz")
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %d: not a gzip file: %w", year, err)
	}
	capped := &capReader{r: zr, left: maxUnpacked, max: maxUnpacked}
	return &unpacked{Reader: &sumReader{r: capped, h: sha256.New(), want: sum, year: year}, closers: []io.Closer{zr, resp.Body}}, nil
}

type cpeMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding"`
	StartExcluding string `json:"versionStartExcluding"`
	EndIncluding   string `json:"versionEndIncluding"`
	EndExcluding   string `json:"versionEndExcluding"`
}

type node struct {
	Negate   bool       `json:"negate"`
	CPEMatch []cpeMatch `json:"cpeMatch"`
}

type metric struct {
	Type     string `json:"type"`
	Severity string `json:"baseSeverity"`
	Data     struct {
		Version  string  `json:"version"`
		Vector   string  `json:"vectorString"`
		Score    float64 `json:"baseScore"`
		Severity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type vulnerability struct {
	CVE struct {
		ID           string `json:"id"`
		LastModified string `json:"lastModified"`
		Status       string `json:"vulnStatus"`
		Metrics      struct {
			V40 []metric `json:"cvssMetricV40"`
			V31 []metric `json:"cvssMetricV31"`
			V30 []metric `json:"cvssMetricV30"`
			V2  []metric `json:"cvssMetricV2"`
		} `json:"metrics"`
		Configurations []struct {
			Negate bool   `json:"negate"`
			Nodes  []node `json:"nodes"`
		} `json:"configurations"`
	} `json:"cve"`
}

// bestScore is the newest CVSS version present; of it the "Primary" entry, else the first.
func bestScore(m []metric, ok *bool) security.CVSS {
	*ok = len(m) > 0
	if !*ok {
		return security.CVSS{}
	}
	pick := m[0]
	for _, e := range m {
		if e.Type == "Primary" {
			pick = e
			break
		}
	}
	sev := pick.Data.Severity
	if sev == "" {
		sev = pick.Severity
	}
	return security.CVSS{Version: pick.Data.Version, Score: pick.Data.Score, Severity: strings.ToLower(sev), Vector: pick.Data.Vector}
}

func score(v *vulnerability) security.CVSS {
	for _, list := range [][]metric{v.CVE.Metrics.V40, v.CVE.Metrics.V31, v.CVE.Metrics.V30, v.CVE.Metrics.V2} {
		var ok bool
		if c := bestScore(list, &ok); ok {
			return c
		}
	}
	return security.CVSS{}
}

// Read streams the "vulnerabilities" array and calls fn for each item; it never holds the file in
// memory. refused counts CPE strings ReadCPEMatch refused. An item whose vulnStatus is "Rejected"
// is passed on with no matches. An item with U+0000 in a text it stores is not passed on: the
// database would refuse its whole batch, on every run. skipped counts those items, so one of them
// never stops its year, and the year is not read again for it (the item comes back when NVD
// changes the file). A row stored for that CVE by an earlier run stays as it was. A file that
// ends before the array does is an error. r is read to its end, and an error there is Read's.
func Read(r io.Reader, fn func(security.NVDItem) error) (refused, skipped int, err error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, 0, fmt.Errorf("nvd: not a feed file: %v", firstErr(err, tok))
	}
	found := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return refused, skipped, fmt.Errorf("nvd: %w", err)
		}
		key, _ := tok.(string)
		if key != "vulnerabilities" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return refused, skipped, fmt.Errorf("nvd: %w", err)
			}
			continue
		}
		found = true
		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return refused, skipped, fmt.Errorf("nvd: \"vulnerabilities\" is not an array: %v", firstErr(err, tok))
		}
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return refused, skipped, fmt.Errorf("nvd: %w", err)
			}
			item, n, err := parseItem(raw)
			if err != nil {
				return refused, skipped, err
			}
			refused += n
			if security.HasNUL(item) {
				skipped++
				continue
			}
			if err := fn(item); err != nil {
				return refused, skipped, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return refused, skipped, fmt.Errorf("nvd: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return refused, skipped, fmt.Errorf("nvd: %w", err)
	}
	if !found {
		return refused, skipped, errors.New("nvd: the file has no vulnerabilities array")
	}
	// the stream is read to its end (what follows the JSON, e.g. a line end), so a check at its
	// end runs (Open's sha256)
	if _, err := io.Copy(io.Discard, r); err != nil {
		return refused, skipped, err
	}
	return refused, skipped, nil
}

func firstErr(err error, tok any) any {
	if err != nil {
		return err
	}
	return tok
}

func parseItem(raw json.RawMessage) (security.NVDItem, int, error) {
	var v vulnerability
	if err := json.Unmarshal(raw, &v); err != nil {
		return security.NVDItem{}, 0, fmt.Errorf("nvd: an item is not readable: %w", err)
	}
	sum := sha256.Sum256(raw)
	item := security.NVDItem{ID: v.CVE.ID, Status: v.CVE.Status, CVSS: score(&v), Hash: hex.EncodeToString(sum[:])}
	if v.CVE.LastModified != "" {
		// NVD's timestamps carry no zone and are UTC.
		t, err := time.ParseInLocation("2006-01-02T15:04:05.999", v.CVE.LastModified, time.UTC)
		if err != nil {
			return security.NVDItem{}, 0, fmt.Errorf("nvd: %s: lastModified: %w", v.CVE.ID, err)
		}
		item.Modified = t
	}
	if item.Status == "Rejected" {
		return item, 0, nil
	}
	refused := 0
	for _, c := range v.CVE.Configurations {
		if c.Negate {
			continue
		}
		for _, n := range c.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				cm, err := security.ReadCPEMatch("nvd", m.Criteria, m.StartIncluding, m.StartExcluding, m.EndIncluding, m.EndExcluding)
				if err != nil {
					refused++
					continue
				}
				item.Matches = append(item.Matches, cm)
			}
		}
	}
	return item, refused, nil
}
