package local

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
)

// PulledFile is the file of the definitions folder that says which edit marks git has.
const PulledFile = "pulled.json"

// Pulled maps (kind, key) to the edit marks whose edits the definitions folder already holds.
// On disk it uses the structured shape {"products": {...}, "network_services": {...}};
// ReadPulled also reads legacy flat pulled.json files ({"exim": ["m1"]}) into Products.
type Pulled struct {
	Products        map[string][]string `json:"products,omitempty"`
	NetworkServices map[string][]string `json:"network_services,omitempty"`
	NmapIgnores     map[string][]string `json:"nmap_ignores,omitempty"`
}

// NewPulled returns an empty Pulled with initialized maps.
func NewPulled() Pulled {
	return Pulled{
		Products:        map[string][]string{},
		NetworkServices: map[string][]string{},
		NmapIgnores:     map[string][]string{},
	}
}

// Has reports whether mark is already pulled for (kind, key).
func (p Pulled) Has(kind, key, mark string) bool {
	return slices.Contains(p.Marks(kind, key), mark)
}

// Marks returns the pulled marks for (kind, key).
func (p Pulled) Marks(kind, key string) []string {
	switch kind {
	case KindProduct:
		return p.Products[key]
	case KindNetworkService:
		return p.NetworkServices[key]
	case KindNmapIgnore:
		return p.NmapIgnores[key]
	default:
		return nil
	}
}

// Add appends mark to (kind, key) if not already present.
func (p *Pulled) Add(kind, key, mark string) {
	if mark == "" {
		return
	}
	switch kind {
	case KindProduct:
		if p.Products == nil {
			p.Products = map[string][]string{}
		}
		if !slices.Contains(p.Products[key], mark) {
			p.Products[key] = append(p.Products[key], mark)
		}
	case KindNetworkService:
		if p.NetworkServices == nil {
			p.NetworkServices = map[string][]string{}
		}
		if !slices.Contains(p.NetworkServices[key], mark) {
			p.NetworkServices[key] = append(p.NetworkServices[key], mark)
		}
	case KindNmapIgnore:
		if p.NmapIgnores == nil {
			p.NmapIgnores = map[string][]string{}
		}
		if !slices.Contains(p.NmapIgnores[key], mark) {
			p.NmapIgnores[key] = append(p.NmapIgnores[key], mark)
		}
	}
}

// Empty reports whether no marks are recorded for any kind.
func (p Pulled) Empty() bool {
	return len(p.Products) == 0 && len(p.NetworkServices) == 0 && len(p.NmapIgnores) == 0
}

// ReadPulled reads pulled.json into a kind-scoped Pulled map. A missing file is empty.
// Legacy flat pulled.json files (key -> list of marks) are read into Products.
func ReadPulled(fsys fs.FS) (Pulled, error) {
	data, err := fs.ReadFile(fsys, PulledFile)
	if errors.Is(err, fs.ErrNotExist) {
		return NewPulled(), nil
	}
	if err != nil {
		return Pulled{}, fmt.Errorf("local: %s: %w", PulledFile, err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return Pulled{}, fmt.Errorf("local: %s: expected a JSON object", PulledFile)
	}
	if len(raw) == 0 {
		return NewPulled(), nil
	}

	// Distinguish structured {"products":{...},"network_services":{...}} from legacy flat {"exim":["m1"]}.
	structured := false
	for _, v := range raw {
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			structured = true
			break
		}
	}

	out := NewPulled()
	if structured {
		for k, v := range raw {
			var sub map[string][]string
			if err := json.Unmarshal(v, &sub); err != nil {
				return Pulled{}, fmt.Errorf("local: %s: %s: expected an object of key to list of marks: %w", PulledFile, k, err)
			}
			switch k {
			case "products":
				if sub != nil {
					out.Products = sub
				}
			case "network_services":
				if sub != nil {
					out.NetworkServices = sub
				}
			case "nmap_ignores":
				if sub != nil {
					out.NmapIgnores = sub
				}
			default:
				return Pulled{}, fmt.Errorf("local: %s: unknown mark kind %q", PulledFile, k)
			}
		}
		return out, nil
	}

	var flat map[string][]string
	if err := json.Unmarshal(data, &flat); err != nil {
		return Pulled{}, fmt.Errorf("local: %s: expected an object of key to list of marks: %w", PulledFile, err)
	}
	if flat != nil {
		out.Products = flat
	}
	return out, nil
}
