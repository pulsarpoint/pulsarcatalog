package local

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/names"
)

// Single aggregate local file/record for Nmap probe ignores so explicit empty lists
// ("[]") clear deployed ignores and live UI unignores are protected by local_marks.
const (
	NmapIgnoresFile = "nmap_ignores.json"
	KindNmapIgnore  = "nmap_ignore"
	NmapIgnoresKey  = "nmap_ignores"
)

// ValidNmapIgnoreReasons are the allowed reasons for ignoring a raw Nmap entry.
var ValidNmapIgnoreReasons = []string{
	"generic_banner",
	"non_software",
	"noise",
	"bundled_component",
}

// NmapIgnore marks one raw Nmap entry (kind = "cpe" or "product_name") as ignored.
type NmapIgnore struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Reason string `json:"reason"`
	Note   string `json:"note,omitempty"`
}

// DecodeNmapIgnores decodes the aggregate nmap_ignores.json array document.
func DecodeNmapIgnores(doc json.RawMessage) ([]NmapIgnore, error) {
	var items []NmapIgnore
	if err := json.Unmarshal(doc, &items); err != nil {
		return nil, fmt.Errorf("local: nmap_ignores document: %w", err)
	}
	if items == nil {
		return nil, fmt.Errorf("local: nmap_ignores document: expected a JSON array")
	}
	return items, nil
}

// CheckNmapIgnores validates every entry in an nmap_ignores list.
func CheckNmapIgnores(items []NmapIgnore) error {
	seen := make(map[[2]string]bool, len(items))
	for i, it := range items {
		switch it.Kind {
		case "cpe":
			k, err := cpe.ParseProductClaim(it.Key)
			if err != nil {
				return fmt.Errorf("nmap_ignores[%d]: key %q: %w", i, it.Key, err)
			}
			if k.FormattedString() != it.Key {
				return fmt.Errorf("nmap_ignores[%d]: cpe key %q is not canonical %q", i, it.Key, k.FormattedString())
			}
		case "product_name":
			norm := names.Normalize(it.Key)
			if norm == "" || norm != it.Key {
				return fmt.Errorf("nmap_ignores[%d]: product_name key %q must be normalized (%q)", i, it.Key, norm)
			}
		default:
			return fmt.Errorf("nmap_ignores[%d]: invalid kind %q", i, it.Kind)
		}
		if !slices.Contains(ValidNmapIgnoreReasons, it.Reason) {
			return fmt.Errorf("nmap_ignores[%d]: invalid reason %q", i, it.Reason)
		}
		id := [2]string{it.Kind, it.Key}
		if seen[id] {
			return fmt.Errorf("nmap_ignores[%d]: duplicate ignore %s:%s", i, it.Kind, it.Key)
		}
		seen[id] = true
	}
	return nil
}

// NormalizeNmapIgnores trims notes, validates all entries, and returns a sorted
// canonical copy (never nil).
func NormalizeNmapIgnores(items []NmapIgnore) ([]NmapIgnore, error) {
	out := make([]NmapIgnore, len(items))
	for i, it := range items {
		out[i] = NmapIgnore{
			Kind:   strings.TrimSpace(it.Kind),
			Key:    strings.TrimSpace(it.Key),
			Reason: strings.TrimSpace(it.Reason),
			Note:   strings.TrimSpace(it.Note),
		}
	}
	if err := CheckNmapIgnores(out); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b NmapIgnore) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, nil
}
