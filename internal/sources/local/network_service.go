package local

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// NetworkService is a network_services/<key>.json file's document: a curated port protocol
// or service that Nmap -sV detects.
type NetworkService struct {
	Name             string        `json:"name"`
	Category         string        `json:"category"`
	Exposure         string        `json:"exposure"`
	Summary          string        `json:"summary"`
	NmapNames        []string      `json:"nmap_names"`
	ImplicitTLSNames []string      `json:"implicit_tls_names,omitempty"`
	DefaultPorts     []DefaultPort `json:"default_ports,omitempty"`
	Products         []string      `json:"products,omitempty"`
	SecurityNotes    []string      `json:"security_notes,omitempty"`
	Notices          []Notice      `json:"notices,omitempty"`
}

// DefaultPort is reference port/transport/TLS metadata for display and search.
type DefaultPort struct {
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	TLS       string `json:"tls"`
}

// Notice is an optional dated security advisory or protocol warning attached to a service.
type Notice struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	URL         string `json:"url,omitempty"`
}

// Closed vocabularies for network services.
var (
	NetworkServiceCategories = []string{
		"web", "mail", "dns", "remote_access", "database", "cache_queue",
		"file_sharing", "directory", "messaging", "monitoring", "infrastructure", "other",
	}
	NetworkServiceExposures  = []string{"expected_public", "restricted", "avoid_public"}
	NetworkServiceTransports = []string{"tcp", "udp"}
	NetworkServiceTLSModes   = []string{"none", "starttls", "implicit"}
	NoticeSeverities         = []string{"info", "low", "medium", "high", "critical"}
)

var slugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// IsReservedNmapName reports whether name is a reserved Nmap pseudo-service name that may
// never be used as a network service key or nmap_names alias.
func IsReservedNmapName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "unknown", "tcpwrapped":
		return true
	default:
		return false
	}
}

// DecodeNetworkService reads a network service record's document back.
func DecodeNetworkService(doc json.RawMessage) (NetworkService, error) {
	var s NetworkService
	if err := json.Unmarshal(doc, &s); err != nil {
		return NetworkService{}, fmt.Errorf("local: network service document: %w", err)
	}
	return s, nil
}

// NormalizeNetworkService trims text fields and canonically sorts/deduplicates slices.
func NormalizeNetworkService(s NetworkService) NetworkService {
	s.Name = strings.TrimSpace(s.Name)
	s.Category = strings.ToLower(strings.TrimSpace(s.Category))
	s.Exposure = strings.ToLower(strings.TrimSpace(s.Exposure))
	s.Summary = strings.TrimSpace(s.Summary)
	s.NmapNames = normalizeTokens(s.NmapNames)
	s.ImplicitTLSNames = normalizeTokens(s.ImplicitTLSNames)
	s.Products = normalizeTokens(s.Products)

	if len(s.DefaultPorts) > 0 {
		ports := make([]DefaultPort, 0, len(s.DefaultPorts))
		for _, dp := range s.DefaultPorts {
			ports = append(ports, DefaultPort{
				Port:      dp.Port,
				Transport: strings.ToLower(strings.TrimSpace(dp.Transport)),
				TLS:       strings.ToLower(strings.TrimSpace(dp.TLS)),
			})
		}
		slices.SortFunc(ports, func(a, b DefaultPort) int {
			return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Transport, b.Transport), strings.Compare(a.TLS, b.TLS))
		})
		s.DefaultPorts = ports
	} else {
		s.DefaultPorts = nil
	}

	if len(s.SecurityNotes) > 0 {
		notes := make([]string, 0, len(s.SecurityNotes))
		for _, n := range s.SecurityNotes {
			if t := strings.TrimSpace(n); t != "" {
				notes = append(notes, t)
			}
		}
		s.SecurityNotes = notes
	} else {
		s.SecurityNotes = nil
	}

	if len(s.Notices) > 0 {
		notices := make([]Notice, 0, len(s.Notices))
		for _, n := range s.Notices {
			notices = append(notices, Notice{
				ID:          strings.TrimSpace(n.ID),
				Title:       strings.TrimSpace(n.Title),
				Body:        strings.TrimSpace(n.Body),
				Severity:    strings.ToLower(strings.TrimSpace(n.Severity)),
				PublishedAt: strings.TrimSpace(n.PublishedAt),
				URL:         strings.TrimSpace(n.URL),
			})
		}
		s.Notices = notices
	} else {
		s.Notices = nil
	}

	return s
}

func normalizeTokens(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if t := strings.ToLower(strings.TrimSpace(v)); t != "" {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CheckNetworkService validates one network service definition against all closed
// vocabularies, reserved pseudo-names, port ranges, and slug formats.
func CheckNetworkService(key string, s NetworkService) error {
	if IsReservedNmapName(key) {
		return fmt.Errorf("key %q is reserved", key)
	}
	if !slugPattern.MatchString(key) {
		return fmt.Errorf("key %q must be a lowercase slug", key)
	}
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("the network service has no name")
	}
	if !slices.Contains(NetworkServiceCategories, s.Category) {
		return fmt.Errorf("unknown category %q", s.Category)
	}
	if !slices.Contains(NetworkServiceExposures, s.Exposure) {
		return fmt.Errorf("unknown exposure %q", s.Exposure)
	}
	if strings.TrimSpace(s.Summary) == "" {
		return fmt.Errorf("the network service has no summary")
	}
	if len(s.NmapNames) == 0 {
		return fmt.Errorf("nmap_names must have at least one entry")
	}
	seenAlias := make(map[string]bool, len(s.NmapNames))
	for _, n := range s.NmapNames {
		if IsReservedNmapName(n) {
			return fmt.Errorf("nmap_names: %q is a reserved pseudo-service name", n)
		}
		if n != strings.ToLower(strings.TrimSpace(n)) || strings.ContainsAny(n, " \t\r\n") {
			return fmt.Errorf("nmap_names: %q must be a lowercase token without whitespace", n)
		}
		if seenAlias[n] {
			return fmt.Errorf("nmap_names: duplicate %q", n)
		}
		seenAlias[n] = true
	}
	seenTLS := make(map[string]bool, len(s.ImplicitTLSNames))
	for _, n := range s.ImplicitTLSNames {
		if IsReservedNmapName(n) {
			return fmt.Errorf("implicit_tls_names: %q is a reserved pseudo-service name", n)
		}
		if n != strings.ToLower(strings.TrimSpace(n)) || strings.ContainsAny(n, " \t\r\n") {
			return fmt.Errorf("implicit_tls_names: %q must be a lowercase token without whitespace", n)
		}
		if seenTLS[n] {
			return fmt.Errorf("implicit_tls_names: duplicate %q", n)
		}
		seenTLS[n] = true
	}
	type portKey struct {
		port      int
		transport string
	}
	seenPort := make(map[portKey]bool, len(s.DefaultPorts))
	for _, dp := range s.DefaultPorts {
		if dp.Port < 1 || dp.Port > 65535 {
			return fmt.Errorf("default_ports: invalid port %d", dp.Port)
		}
		if !slices.Contains(NetworkServiceTransports, dp.Transport) {
			return fmt.Errorf("default_ports: port %d has unknown transport %q", dp.Port, dp.Transport)
		}
		if !slices.Contains(NetworkServiceTLSModes, dp.TLS) {
			return fmt.Errorf("default_ports: port %d has unknown tls mode %q", dp.Port, dp.TLS)
		}
		pk := portKey{dp.Port, dp.Transport}
		if seenPort[pk] {
			return fmt.Errorf("default_ports: duplicate %d/%s", dp.Port, dp.Transport)
		}
		seenPort[pk] = true
	}
	seenProd := make(map[string]bool, len(s.Products))
	for _, p := range s.Products {
		if !slugPattern.MatchString(p) {
			return fmt.Errorf("products: %q must be a lowercase product key", p)
		}
		if seenProd[p] {
			return fmt.Errorf("products: duplicate %q", p)
		}
		seenProd[p] = true
	}
	for i, note := range s.SecurityNotes {
		if strings.TrimSpace(note) == "" {
			return fmt.Errorf("security_notes[%d]: empty note", i)
		}
	}
	seenNotice := make(map[string]bool, len(s.Notices))
	for i, n := range s.Notices {
		if strings.TrimSpace(n.ID) == "" {
			return fmt.Errorf("notices[%d]: missing id", i)
		}
		if seenNotice[n.ID] {
			return fmt.Errorf("notices: duplicate id %q", n.ID)
		}
		seenNotice[n.ID] = true
		if strings.TrimSpace(n.Title) == "" {
			return fmt.Errorf("notices[%q]: missing title", n.ID)
		}
		if strings.TrimSpace(n.Body) == "" {
			return fmt.Errorf("notices[%q]: missing body", n.ID)
		}
		if !slices.Contains(NoticeSeverities, n.Severity) {
			return fmt.Errorf("notices[%q]: unknown severity %q", n.ID, n.Severity)
		}
		if strings.TrimSpace(n.PublishedAt) == "" {
			return fmt.Errorf("notices[%q]: missing published_at", n.ID)
		}
	}
	return nil
}
