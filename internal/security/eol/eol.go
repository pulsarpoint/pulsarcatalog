// Package eol reads the products of endoflife.date.
package eol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// URL is the address of every product with its releases.
const URL = "https://endoflife.date/api/v1/products/full"

// maxBytes caps the download: four times the 3,086,712 bytes measured with 490 products and
// 9,520 releases on 2026-12-10 (the same in the full import of Task 14). A variable so a test
// can lower it.
var maxBytes int64 = 4 * 3_086_712

type answer struct {
	Result []struct {
		Name        string `json:"name"`
		Label       string `json:"label"`
		Category    string `json:"category"`
		Identifiers []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"identifiers"`
		Links struct {
			HTML string `json:"html"`
		} `json:"links"`
		Releases []struct {
			Name         string  `json:"name"`
			Label        string  `json:"label"`
			ReleaseDate  *string `json:"releaseDate"`
			IsLTS        bool    `json:"isLts"`
			IsEOL        bool    `json:"isEol"`
			EOLFrom      *string `json:"eolFrom"`
			EOASFrom     *string `json:"eoasFrom"`
			IsMaintained bool    `json:"isMaintained"`
			Latest       *struct {
				Name string  `json:"name"`
				Date *string `json:"date"`
			} `json:"latest"`
		} `json:"releases"`
	} `json:"result"`
}

// Fetch reads every product; version is the sha256 (hex) of the answer; refused counts CPE
// identifiers not read. An answer without products is an error. A product is left out, and
// skipped counts it, when it has U+0000 in a text it stores (its own or a release's: the
// database would refuse the whole replace, on every run), or a release whose releaseDate,
// eolFrom, eoasFrom or latest date is not empty and not exactly YYYY-MM-DD (an empty one is no
// date, as the store reads it; the database would take `infinity` or `today`, and the set would
// carry a date that is not YYYY-MM-DD).
func Fetch(ctx context.Context, client *http.Client, url string) (version string, products []security.EOLProduct, refused, skipped int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, 0, 0, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, 0, 0, fmt.Errorf("eol: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, 0, 0, fmt.Errorf("eol: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", nil, 0, 0, fmt.Errorf("eol: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return "", nil, 0, 0, fmt.Errorf("eol: the answer is over the cap of %d bytes", maxBytes)
	}
	var a answer
	if err := json.Unmarshal(body, &a); err != nil {
		return "", nil, 0, 0, fmt.Errorf("eol: not the products list: %w", err)
	}
	if len(a.Result) == 0 {
		return "", nil, 0, 0, errors.New("eol: the answer has no products")
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	// dateOK: an absent or empty date is fine (the store reads "" as no date); any other must be
	// exactly YYYY-MM-DD.
	dateOK := func(p *string) bool {
		if p == nil || *p == "" {
			return true
		}
		_, err := time.Parse("2006-01-02", *p)
		return err == nil
	}
	for _, r := range a.Result {
		badDate := false
		p := security.EOLProduct{Name: r.Name, Label: r.Label, Category: r.Category, Link: r.Links.HTML}
		seen := map[security.EOLCPE]bool{}
		for _, id := range r.Identifiers {
			if id.Type != "cpe" {
				continue
			}
			part, vendor, product, err := cpe.ParsePrefix(id.ID)
			if err != nil {
				refused++
				continue
			}
			c := security.EOLCPE{Part: part, Vendor: vendor, Product: product}
			if !seen[c] {
				seen[c] = true
				p.CPEs = append(p.CPEs, c)
			}
		}
		for _, rel := range r.Releases {
			if !dateOK(rel.ReleaseDate) || !dateOK(rel.EOLFrom) || !dateOK(rel.EOASFrom) || (rel.Latest != nil && !dateOK(rel.Latest.Date)) {
				badDate = true
			}
			er := security.EOLRelease{Cycle: rel.Name, Label: rel.Label, ReleaseDate: str(rel.ReleaseDate),
				EOLFrom: str(rel.EOLFrom), EOASFrom: str(rel.EOASFrom), IsEOL: rel.IsEOL, IsMaintained: rel.IsMaintained, IsLTS: rel.IsLTS}
			if rel.Latest != nil {
				er.Latest, er.LatestDate = rel.Latest.Name, str(rel.Latest.Date)
			}
			p.Releases = append(p.Releases, er)
		}
		if badDate || security.HasNUL(p) {
			skipped++
			continue
		}
		products = append(products, p)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), products, refused, skipped, nil
}
