// Package metasploit reads Metasploit's list of modules (modules_metadata_base.json).
package metasploit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// URL is the list's address.
const URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"

// sourceURL is where a module's file is shown, by its path.
const sourceURL = "https://github.com/rapid7/metasploit-framework/blob/master"

// maxBytes caps the download: four times the 11,488,488 bytes measured with 7,292 modules on
// 2026-12-13. A variable so a test can lower it.
var maxBytes int64 = 4 * 11_488_488

var modulePath = regexp.MustCompile(`^/modules/[A-Za-z0-9_./-]+$`)

// module is what Fetch reads of a module; the whole object goes to Details.
type module struct {
	Name           string   `json:"name"`
	Fullname       string   `json:"fullname"`
	Type           string   `json:"type"`
	DisclosureDate *string  `json:"disclosure_date"`
	Path           string   `json:"path"`
	References     []string `json:"references"`
}

// Fetch reads the file; version is the sha256 (hex) of its bytes. One row per CVE a module names,
// in the order of the modules' keys; a module of type exploit is level 3, any other level 2. A
// module with no fullname, that is not an object, or that has U+0000 in what is stored is left
// out and counted in stats.Skipped; a module that names no CVE is counted in stats.WithoutCVE.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, rows []security.Exploit, stats security.ExploitStats, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", nil, stats, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, stats, fmt.Errorf("metasploit: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, stats, fmt.Errorf("metasploit: %s", resp.Status)
	}
	body, err := io.ReadAll(security.NewCapReader(resp.Body, maxBytes, fmt.Errorf("the answer is over the cap of %d bytes", maxBytes)))
	if err != nil {
		return "", nil, stats, fmt.Errorf("metasploit: %w", err)
	}

	var modules map[string]json.RawMessage
	if err := json.Unmarshal(body, &modules); err != nil {
		return "", nil, stats, fmt.Errorf("metasploit: not the modules file: %w", err)
	}
	if len(modules) == 0 {
		return "", nil, stats, errors.New("metasploit: the file has no modules")
	}
	keys := make([]string, 0, len(modules))
	for k := range modules {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		stats.Entries++
		var m module
		if err := json.Unmarshal(modules[key], &m); err != nil || m.Fullname == "" {
			stats.Skipped++
			continue
		}
		details, ok := security.CleanDetails(modules[key])
		if !ok {
			stats.Skipped++
			continue
		}
		level := security.LevelPoC
		if m.Type == "exploit" {
			level = security.LevelWeaponised
		}
		e := security.Exploit{SourceID: m.Fullname, Title: m.Name, URL: linkTo(m.Path),
			Level: level, Details: details}
		if m.DisclosureDate != nil {
			e.Published = date(*m.DisclosureDate)
		}
		if security.ExploitHasNUL(e) {
			stats.Skipped++
			continue
		}
		seen := map[string]bool{}
		var cves []string
		for _, ref := range m.References {
			if cve, ok := security.NormalCVE(ref); ok && !seen[cve] {
				seen[cve] = true
				cves = append(cves, cve)
			}
		}
		if len(cves) == 0 {
			stats.WithoutCVE++
			continue
		}
		for _, cve := range cves {
			e.CVE = cve
			rows = append(rows, e)
		}
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), rows, stats, nil
}

// linkTo returns the page of the module file at path, or "" when path is not a module path.
func linkTo(path string) string {
	if !modulePath.MatchString(path) || strings.Contains(path, "..") {
		return ""
	}
	return sourceURL + path
}

// date returns s when it is YYYY-MM-DD, else "".
func date(s string) string {
	if _, err := time.Parse("2006-01-02", s); err != nil {
		return ""
	}
	return s
}
