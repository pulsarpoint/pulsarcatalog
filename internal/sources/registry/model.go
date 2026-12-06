// Package registry reads the provider documents provider-recon publishes (the registry),
// from a snapshot file or from the bucket, into raw records.
package registry

import (
	"encoding/json"
	"time"
)

// ContractVersion is the version every document carries. The types below are copied from
// pulsarprotectmail's provrecon/model/document.go (types only, no logic).
const ContractVersion = "provider-recon/v1"

// Source says how an evidence item was obtained.
type Source string

// Removed is the lifecycle status of an item that is gone.
const Removed = "removed"

// Provenance records where an evidence item came from.
type Provenance struct {
	Source        Source `json:"source"`
	Collector     string `json:"collector,omitempty"`
	SourceURL     string `json:"source_url,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// Lifecycle is an evidence item's observed life. An item that reappears after
// being removed is a new instance with its own FirstSeen.
type Lifecycle struct {
	Status        string `json:"status"`
	FirstSeen     string `json:"first_seen"`
	LastSeen      string `json:"last_seen"`
	MissingSince  string `json:"missing_since,omitempty"`
	RemovedAt     string `json:"removed_at,omitempty"`
	RemovalAction string `json:"removal_action,omitempty"`
	// RestoredAt records that restore undid a wrong removal of this instance.
	RestoredAt string `json:"restored_at,omitempty"`
}

// IPRange is an address block operated for a service.
type IPRange struct {
	CIDR       string  `json:"cidr"`
	Region     string  `json:"region,omitempty"`
	FeedTag    string  `json:"feed_tag,omitempty"`
	Confidence float64 `json:"confidence"`
	Note       string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// ASN is an autonomous system operated for a service.
type ASN struct {
	ASN        uint32  `json:"asn"`
	Confidence float64 `json:"confidence"`
	Note       string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// DNSRule matches one field of a DNS record.
type DNSRule struct {
	RecordType    string  `json:"record_type"`
	MatchField    string  `json:"match_field"`
	MatcherType   string  `json:"matcher_type"`
	Pattern       string  `json:"pattern"`
	CaseSensitive bool    `json:"case_sensitive,omitempty"`
	Confidence    float64 `json:"confidence"`
	Priority      int     `json:"priority"`
	Note          string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// HTTPRule matches one part of an HTTP response.
type HTTPRule struct {
	HTTPPart      string  `json:"http_part"`
	HeaderName    string  `json:"header_name,omitempty"`
	MatcherType   string  `json:"matcher_type"`
	Pattern       string  `json:"pattern"`
	PathScope     string  `json:"path_scope,omitempty"`
	CaseSensitive bool    `json:"case_sensitive,omitempty"`
	Confidence    float64 `json:"confidence"`
	Priority      int     `json:"priority"`
	Note          string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// PTRRule matches a reverse-DNS hostname.
type PTRRule struct {
	MatcherType string  `json:"matcher_type"`
	Pattern     string  `json:"pattern"`
	Confidence  float64 `json:"confidence"`
	Note        string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// CertificateIdentity matches a TLS certificate field.
type CertificateIdentity struct {
	IdentityType  string  `json:"identity_type"`
	IdentityValue string  `json:"identity_value"`
	Confidence    float64 `json:"confidence"`
	Note          string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// EnvFromRule matches an e-mail envelope-from (bounce) domain, to attribute a
// DMARC report source to the service.
type EnvFromRule struct {
	MatcherType string  `json:"matcher_type"`
	Pattern     string  `json:"pattern"`
	Confidence  float64 `json:"confidence"`
	Note        string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// BannerRule matches the protocol greeting of a managed mail relay or
// security gateway. Pattern is an RE2 expression matched case-insensitively;
// the higher Priority wins, as for DNS and HTTP rules. Banners of self-hosted
// mail software are no provider evidence and are not kept here.
type BannerRule struct {
	Protocol   string  `json:"protocol"`
	Pattern    string  `json:"pattern"`
	Confidence float64 `json:"confidence"`
	Priority   int     `json:"priority"`
	Note       string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// ProbeRule names an extra DNS lookup a scanner makes under a customer's
// domain to find the service: a sending subdomain, or one record of a given
// type under a label.
type ProbeRule struct {
	Kind       string  `json:"kind"`
	Label      string  `json:"label"`
	RecordType string  `json:"record_type,omitempty"`
	Purpose    string  `json:"purpose"`
	Confidence float64 `json:"confidence"`
	Note       string  `json:"note,omitempty"`
	Provenance
	Lifecycle
}

// Candidate is unreviewed evidence; detection never uses it.
type Candidate struct {
	Kind       string          `json:"kind"`
	ServiceKey string          `json:"service_key,omitempty"`
	Payload    json.RawMessage `json:"payload"`
	Rationale  string          `json:"rationale,omitempty"`
	SourceURLs []string        `json:"source_urls,omitempty"`
	Provenance
}

// Evidence groups a service's identifying evidence by kind.
type Evidence struct {
	IPRanges              []IPRange             `json:"ip_ranges"`
	ASNs                  []ASN                 `json:"asns"`
	DNSRules              []DNSRule             `json:"dns_rules"`
	HTTPRules             []HTTPRule            `json:"http_rules"`
	PTRRules              []PTRRule             `json:"ptr_rules"`
	CertificateIdentities []CertificateIdentity `json:"certificate_identities"`
	// The mail lists are left out when empty, so a document without them keeps
	// the bytes and the content hash it had before they existed.
	EnvFromRules []EnvFromRule `json:"envfrom_rules,omitempty"`
	BannerRules  []BannerRule  `json:"banner_rules,omitempty"`
	ProbeRules   []ProbeRule   `json:"probe_rules,omitempty"`
}

// ServiceGuidance is what a person setting the service up needs.
type ServiceGuidance struct {
	// HelpURL is the service's own setup documentation.
	HelpURL string `json:"help_url,omitempty"`
	// HostHint says how DNS host names are entered there (HostHints).
	HostHint string `json:"host_hint,omitempty"`
	// FixText is short setup or fix advice.
	FixText string `json:"fix_text,omitempty"`
	// SPFInclude is the include to recommend in a suggested SPF record: a bare
	// host such as _spf.google.com, without "include:". A mailbox provider has
	// it on its mailbox service too, so it can be read from a matched MX host.
	SPFInclude string `json:"spf_include,omitempty"`
}

// Service is one thing a provider offers, typed by our closed service list.
type Service struct {
	Key          string   `json:"service_key"`
	DisplayName  string   `json:"display_name"`
	ServiceTypes []string `json:"service_types"`
	Traits       []string `json:"traits"`
	// Technology is the technology_catalog entry this service is ('' when none).
	Technology string `json:"technology,omitempty"`
	// LegacyKeys are the keys this service had in pulsarprotectmail's old
	// provider catalogue. One legacy key may be on several services of one
	// provider, never on two services that share a service type.
	LegacyKeys []string         `json:"legacy_keys,omitempty"`
	Guidance   *ServiceGuidance `json:"guidance,omitempty"`
	// RemovedAt is set when the service was dropped from the definition; the
	// service stays until its removed items are purged.
	RemovedAt string   `json:"removed_at,omitempty"`
	Evidence  Evidence `json:"evidence"`
}

// Churn counts one run's lifecycle transitions for one feed.
type Churn struct {
	Added      int `json:"added"`
	Reappeared int `json:"reappeared"`
	Missing    int `json:"missing"`
	Removed    int `json:"removed"`
	Purged     int `json:"purged"`
	// Restored counts ranges put back by restore; only restore runs set it.
	Restored int `json:"restored,omitempty"`
}

// CollectorStatus reports one feed's outcome for this provider in this run.
type CollectorStatus struct {
	Status        string     `json:"status"` // ok | stale | failed
	SourceURL     string     `json:"source_url,omitempty"`
	SourceVersion string     `json:"source_version,omitempty"`
	Format        string     `json:"format,omitempty"`
	Items         int        `json:"items"`
	FetchedAt     time.Time  `json:"fetched_at"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	Error         string     `json:"error,omitempty"`
	UnmappedTags  []string   `json:"unmapped_tags,omitempty"`
	SkippedLines  int        `json:"skipped_lines,omitempty"`
	Churn         Churn      `json:"churn"`
}

// Collection is run metadata. It is excluded from the content hash.
type Collection struct {
	CollectedAt time.Time                  `json:"collected_at"`
	Collectors  map[string]CollectorStatus `json:"collectors"`
	ContentHash string                     `json:"content_hash"`
}

// Document is the provider-recon/v1 object for one provider.
type Document struct {
	Version      string      `json:"version"`
	Slug         string      `json:"slug"`
	DisplayName  string      `json:"display_name"`
	Category     string      `json:"category"`
	Website      string      `json:"website,omitempty"`
	Country      string      `json:"country,omitempty"`
	Aliases      []string    `json:"aliases"`
	ProviderKeys []string    `json:"provider_keys"`
	Services     []Service   `json:"services"`
	Collection   Collection  `json:"collection"`
	Candidates   []Candidate `json:"candidates"`
}
