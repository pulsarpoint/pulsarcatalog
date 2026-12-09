// Package source holds the shared types of the five sources of raw records.
package source

import "encoding/json"

const (
	Wappalyzer     = "wappalyzer"
	Registry       = "registry"
	CompanyCollect = "companycollect"
	Local          = "local"
	Nmap           = "nmap"
)

var FieldOrder = []string{Local, CompanyCollect, Wappalyzer}          // a product's fields
var NameOrder = []string{Local, CompanyCollect, Wappalyzer, Registry} // the spelling a joined product carries

type Record struct {
	Kind, Key string
	Document  json.RawMessage
}

// Batch is one import of a source. Icons are the icon files it brings (Wappalyzer's and
// companycollect's imports; nil for the others, whose imports leave the icons alone).
type Batch struct {
	Source, Version string
	Records         []Record
	Icons           []Icon
	// Ranges are a registry batch's address ranges by provider (the record's key), every
	// service's in the document's order. They are no part of any record's document: the import
	// keeps them in tables of their own (provider_ranges), beside the records.
	Ranges map[string][]Range
}

// Range is one address range of a provider's service as the provider document gives it
// (evidence.ip_ranges[]), with the key of its service. The texts and dates are as written.
type Range struct {
	Service       string  `json:"service_key"`
	CIDR          string  `json:"cidr"`
	Region        string  `json:"region"`
	FeedTag       string  `json:"feed_tag"`
	Confidence    float64 `json:"confidence"`
	Note          string  `json:"note"`
	Source        string  `json:"source"`
	Collector     string  `json:"collector"`
	SourceURL     string  `json:"source_url"`
	SourceVersion string  `json:"source_version"`
	Status        string  `json:"status"`
	FirstSeen     string  `json:"first_seen"`
	LastSeen      string  `json:"last_seen"`
	MissingSince  string  `json:"missing_since"`
	RemovedAt     string  `json:"removed_at"`
	RemovalAction string  `json:"removal_action"`
	RestoredAt    string  `json:"restored_at"`
}
