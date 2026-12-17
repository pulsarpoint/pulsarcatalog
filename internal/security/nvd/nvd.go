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
	"strconv"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// Base is the address of the yearly and rolling modified files.
const Base = "https://nvd.nist.gov/feeds/json/cve/2.0"

// FirstYear is the first yearly file; it also holds the CVEs published before 2002.
const FirstYear = 2002

// ModifiedFeed is the name of the rolling 8-day modified feed (nvdcve-2.0-modified.meta and
// nvdcve-2.0-modified.json.gz), updated roughly every two hours.
const ModifiedFeed = "modified"

// ErrNotFound is returned when a feed file returns 404 (e.g. the current year on Jan 1).
var ErrNotFound = errors.New("nvd year not found")

// FileMeta holds the metadata read from an nvdcve-2.0-<feed>.meta file.
type FileMeta struct {
	SHA256       string
	LastModified time.Time // zero when absent or unreadable
}

// maxUnpacked caps the unpacked bytes of one year: four times the 651,808,388 bytes the 2026
// file unpacks to, the largest year, per its .meta of 2026-12-10 (the full import of Task 14;
// 2025's is 296,947,923). A variable so a test can lower it.
var maxUnpacked int64 = 4 * 651_808_388

// maxMeta caps a yearly .meta file: four times the 168 bytes of the largest one (2024 to 2026)
// measured on 2026-12-10 (the full import of Task 14). A variable so a test can lower it.
var maxMeta int64 = 4 * 168

func get(ctx context.Context, client *http.Client, base, feed, ext string) (*http.Response, error) {
	url := fmt.Sprintf("%s/nvdcve-2.0-%s.%s", base, feed, ext)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nvd %s: %w", feed, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %s: %w", feed, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %s: %s", feed, resp.Status)
	}
	return resp, nil
}

// MetaInfo reads nvdcve-2.0-<feed>.meta and returns its sha256 (upper-case hex as served) and
// optional lastModifiedDate.
func MetaInfo(ctx context.Context, client *http.Client, base, feed string) (FileMeta, error) {
	resp, err := get(ctx, client, base, feed, "meta")
	if err != nil {
		return FileMeta{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMeta+1))
	if err != nil {
		return FileMeta{}, fmt.Errorf("nvd %s: %w", feed, err)
	}
	if int64(len(body)) > maxMeta {
		return FileMeta{}, fmt.Errorf("nvd %s: the .meta is over the cap of %d bytes", feed, maxMeta)
	}
	var m FileMeta
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "sha256:"); ok && v != "" {
			m.SHA256 = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "lastModifiedDate:"); ok && v != "" {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(v)); err == nil {
				m.LastModified = t.UTC()
			}
		}
	}
	if m.SHA256 == "" {
		return FileMeta{}, fmt.Errorf("nvd %s: the .meta has no sha256 line", feed)
	}
	return m, nil
}

// Meta reads nvdcve-2.0-<year>.meta and returns its sha256 line (upper-case hex as served).
func Meta(ctx context.Context, client *http.Client, base string, year int) (string, error) {
	m, err := MetaInfo(ctx, client, base, strconv.Itoa(year))
	return m.SHA256, err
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

// sumReader hashes the stream as it is read; at its end it fails when the hash is not want.
type sumReader struct {
	r    io.Reader
	h    hash.Hash
	want string
	feed string
}

func (s *sumReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.h.Write(p[:n])
	if err == io.EOF && !strings.EqualFold(hex.EncodeToString(s.h.Sum(nil)), s.want) {
		return n, fmt.Errorf("nvd %s: the file's sha256 is not the one its .meta gives (%s): it changed between the two", s.feed, s.want)
	}
	return n, err
}

// OpenFeed downloads nvdcve-2.0-<feed>.json.gz (a year or ModifiedFeed) and returns the unpacked
// JSON as a stream. The cap is on the unpacked bytes; reading past it is an error naming the cap.
// sum is the file's .meta sha256, which is the hash of the unpacked JSON: the stream is hashed as
// it is read, and its end is an error when the hash is not sum (Read reads the stream to its end).
func OpenFeed(ctx context.Context, client *http.Client, base, feed, sum string) (io.ReadCloser, error) {
	resp, err := get(ctx, client, base, feed, "json.gz")
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		resp.Body.Close()
		return nil, fmt.Errorf("nvd %s: not a gzip file: %w", feed, err)
	}
	capped := security.NewCapReader(zr, maxUnpacked, fmt.Errorf("nvd: the unpacked file is over the cap of %d bytes", maxUnpacked))
	return &unpacked{Reader: &sumReader{r: capped, h: sha256.New(), want: sum, feed: feed}, closers: []io.Closer{zr, resp.Body}}, nil
}

// Open downloads nvdcve-2.0-<year>.json.gz and returns the unpacked JSON as a stream.
func Open(ctx context.Context, client *http.Client, base string, year int, sum string) (io.ReadCloser, error) {
	return OpenFeed(ctx, client, base, strconv.Itoa(year), sum)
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
		Configurations []security.RawConfig `json:"configurations"`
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
// memory. Each configuration is read whole by security.ReadConfiguration. The vulnerable names it
// reads are the item's matches (those of a negated configuration or node too). A configuration
// that says more than its names do is kept in the item's Configurations, each of its matches
// pointing at it: a negation, an AND of several nodes, a name that is only a requirement, or an
// operator that is not AND or OR (an operator of any JSON type is read; see
// security.RawOperator). refused counts the CPE strings ReadCPEMatch refused, vulnerable or not.
// An item whose vulnStatus is "Rejected" is passed on with no matches and no configurations. An
// item with U+0000 in a text it stores is not passed on: the database would refuse its whole
// batch, on every run. skipped counts those items, so one of them never stops its year, and the
// year is not read again for it (the item comes back when NVD changes the file). A row stored for
// that CVE by an earlier run stays as it was. A file that ends before the array does is an error.
// r is read to its end, and an error there is Read's.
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
	for i, c := range v.CVE.Configurations {
		matches, expr, keep, names := security.ReadConfigurationRefused("nvd", i, c)
		for _, r := range names {
			r.Ord = len(item.Refused)
			item.Refused = append(item.Refused, r)
		}
		if keep {
			ord := i // this configuration's own copy, so each match points at its own
			item.Configurations = append(item.Configurations, security.Configuration{Source: "nvd", Ord: ord, Expr: expr})
			for j := range matches {
				matches[j].ConfigurationOrd = &ord
			}
		}
		item.Matches = append(item.Matches, matches...)
	}
	return item, len(item.Refused), nil
}
