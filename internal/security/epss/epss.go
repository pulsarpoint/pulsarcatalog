// Package epss reads the EPSS scores file of FIRST.
package epss

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// URL is the address of the current scores file.
const URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// maxBytes caps the download: four times the 2,973,250 bytes measured with 424,895 rows on
// 2026-12-10 (the same in the full import of Task 14). A variable so a test can lower it.
var maxBytes int64 = 4 * 2_973_250

// maxUnpacked caps the unpacked file: four times the 12,952,938 bytes the file of 2026-12-10
// unpacks to (score_date 2026-12-10T12:00:21Z, 424,897 lines), measured on 2026-12-10. A
// variable so a test can lower it.
var maxUnpacked int64 = 4 * 12_952_938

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

// Fetch reads the gzipped CSV; version is the score_date of its first line. A file without
// scores is an error; so is an answer over maxBytes or a file that unpacks to more than
// maxUnpacked.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, scores []security.EPSSScore, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("epss: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("epss: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", nil, fmt.Errorf("epss: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return "", nil, fmt.Errorf("epss: the answer is over the cap of %d bytes", maxBytes)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return "", nil, fmt.Errorf("epss: not a gzip file: %w", err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(&capReader{r: zr, left: maxUnpacked, max: maxUnpacked})
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		switch {
		case line == 1:
			version = scoreDate(text)
			if version == "" {
				return "", nil, errors.New("epss: line 1 has no score_date")
			}
		case line == 2:
			if text != "cve,epss,percentile" {
				return "", nil, errors.New("epss: line 2 is not the column names")
			}
		case text == "":
		default:
			f := strings.Split(text, ",")
			if len(f) != 3 || !decimal(f[1]) || !decimal(f[2]) {
				return "", nil, fmt.Errorf("epss: line %d is not a score", line)
			}
			scores = append(scores, security.EPSSScore{CVE: f[0], Score: f[1], Percentile: f[2]})
		}
	}
	if err := sc.Err(); err != nil {
		return "", nil, fmt.Errorf("epss: %w", err)
	}
	if len(scores) == 0 {
		return "", nil, errors.New("epss: the file has no scores")
	}
	return version, scores, nil
}

// scoreDate takes the score_date value of the "#model_version:...,score_date:..." line.
func scoreDate(line string) string {
	if !strings.HasPrefix(line, "#") {
		return ""
	}
	for _, part := range strings.Split(line[1:], ",") {
		if v, ok := strings.CutPrefix(part, "score_date:"); ok {
			return v
		}
	}
	return ""
}

// decimal reports whether s is a number from 0 to 1.
func decimal(s string) bool {
	v, err := strconv.ParseFloat(s, 64)
	return err == nil && v >= 0 && v <= 1
}
