// Package kev reads CISA's Known Exploited Vulnerabilities catalogue.
package kev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// URL is the catalogue's address.
const URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// maxBytes caps the download: four times the 1,935,636 bytes measured with 1,825 entries on
// 2026-12-10 (the full import of Task 14). A variable so a test can lower it.
var maxBytes int64 = 4 * 1_935_636

type catalogue struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVE           string `json:"cveID"`
		VendorProject string `json:"vendorProject"`
		Product       string `json:"product"`
		Name          string `json:"vulnerabilityName"`
		DateAdded     string `json:"dateAdded"`
		Short         string `json:"shortDescription"`
		Action        string `json:"requiredAction"`
		DueDate       string `json:"dueDate"`
		Ransomware    string `json:"knownRansomwareCampaignUse"`
		Notes         string `json:"notes"`
	} `json:"vulnerabilities"`
}

// Fetch reads the catalogue; version is its catalogVersion. An empty catalogue is an error. An
// entry with U+0000 in a text it stores is left out (the database would refuse the whole
// replace, on every run); skipped counts those entries.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, entries []security.KEVEntry, skipped int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, 0, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, 0, fmt.Errorf("kev: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, 0, fmt.Errorf("kev: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", nil, 0, fmt.Errorf("kev: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return "", nil, 0, fmt.Errorf("kev: the answer is over the cap of %d bytes", maxBytes)
	}
	var c catalogue
	if err := json.Unmarshal(body, &c); err != nil {
		return "", nil, 0, fmt.Errorf("kev: not the catalogue: %w", err)
	}
	if len(c.Vulnerabilities) == 0 {
		return "", nil, 0, errors.New("kev: the catalogue has no entries")
	}
	entries = make([]security.KEVEntry, 0, len(c.Vulnerabilities))
	for _, v := range c.Vulnerabilities {
		e := security.KEVEntry{CVE: v.CVE, VendorProject: v.VendorProject, Product: v.Product, Name: v.Name,
			DateAdded: v.DateAdded, DueDate: v.DueDate, Ransomware: v.Ransomware == "Known",
			ShortDescription: v.Short, RequiredAction: v.Action, Notes: v.Notes}
		if security.HasNUL(e) {
			skipped++
			continue
		}
		entries = append(entries, e)
	}
	return c.CatalogVersion, entries, skipped, nil
}
