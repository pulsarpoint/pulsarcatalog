// Package merge decides, from the raw records of the four sources and the keys given
// before, which records are one product, gives every product its permanent key and
// reports what the decision did. It is a pure function: no database, no I/O.
package merge

import (
	"encoding/json"

	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

// Known is what earlier merges left: every product row ever given a key, and the vendor keys.
type Known struct {
	Products   []KnownProduct
	VendorKeys []string
}

// KnownProduct is a product row of an earlier merge. Names are the declared names it
// carried at the last merge.
type KnownProduct struct {
	Key, IdentityKey, Name string
	Names                  []string
	Retired                bool
}

// Result is what one merge decides.
type Result struct {
	Vendors         []Vendor
	Products        []Product // the living ones; a known product that is not here retires
	Categories      []Category
	Detections      []Detection
	NetworkServices []NetworkService
	NmapEntries     []NmapEntry
	Report          Report
}

// NmapEntry is one raw Nmap service-probe entry (kind = "cpe" or "product_name") evaluated
// against the merged catalogue, strictly separating approved ownership, inferred/diagnostic
// resolution, and orthogonal ignore state.
type NmapEntry struct {
	Kind               string
	Key                string
	DisplayName        string
	CPEVendor          string
	CPEProduct         string
	MatchCount         int
	SoftmatchCount     int
	Services           []string
	EvidenceLines      []nmap.EvidenceLine
	SingleCPENames     []string
	CoOccurringCPEs    []string
	LinesWithNoAppCPE  int
	LinesWithDynamic   int
	LinesWithMultiCPE  int
	ApprovedProductKey string
	ApprovedVia        string
	Resolution         string
	InferredProductKey string
	ResolutionDetail   string
	Ignored            bool
	IgnoreReason       string
	IgnoreNote         string
}

// NetworkService is one curated network service materialized from the local source.
type NetworkService struct {
	Key              string
	Name             string
	Category         string
	Exposure         string
	Summary          string
	NmapNames        []string
	ImplicitTLSNames []string
	DefaultPorts     []local.DefaultPort
	Products         []string
	SecurityNotes    []string
	Notices          []local.Notice
}

type Vendor struct {
	Key, Name, Description, Website, Country, Icon string
	CPEVendors, ProviderKeys, Aliases, Sources     []string
	Fields                                         []FieldValue
}

type Product struct {
	Key, IdentityKey, Name                            string
	NameFrom                                          string // "product" or "service"
	Names                                             []DeclaredName
	VendorKey                                         string // "" = none
	Description, Website, Icon, CPEVendor, CPEProduct string
	CPEPart                                           string // part of the CPEVendor/CPEProduct pair; means something only when CPEVendor is set
	Pricing                                           []string
	SaaS, OSS                                         *bool
	Protocol                                          bool
	Delivery                                          string
	Categories                                        []int
	Aliases                                           []Alias
	CPEs                                              []ProductCPE
	NmapAliases                                       []NmapAlias
	Relations                                         []Relation
	Services                                          []Service
	Sources                                           []string
	Records                                           []SourceRef
	Fields                                            []FieldValue
}

// DeclaredName is a product name as one source wrote it.
type DeclaredName struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// SourceRef names one raw record.
type SourceRef struct{ Source, Kind, Key string }

type Alias struct{ Name, Source string }

// ProductCPE is one approved, non-contested CPE name (part, vendor and product) of a living product.
type ProductCPE struct {
	Part    string
	Vendor  string
	Product string
	Source  string
}

// NmapAlias is one non-contested port-scanner product alias for a living product.
type NmapAlias struct {
	Normalized string
	Alias      string
}

// Relation is one Wappalyzer relation of a product. Target is as Wappalyzer writes it (a
// technology name, or a category id for requiresCategory). TargetKey is the key of the
// product of this merge that declares that exact name ("" = none, and always "" for a
// category); TargetName is that product's name, the category's name, or the target as written.
type Relation struct {
	Kind, Target string // Kind: implies, requires, requiresCategory, excludes
	TargetKey    string
	TargetName   string
	Confidence   *int
	Version      string
}

type Service struct {
	Key, DisplayName          string
	Types, Traits, LegacyKeys []string
	Guidance                  json.RawMessage // help_url, host_hint, fix_text, spf_include
	RangeCount                int
	RangeFeeds                []string
}

// FieldValue is the value one source gives a field, as text; Wins marks the one kept.
type FieldValue struct {
	Field  string `json:"field"`
	Source string `json:"source"`
	Value  string `json:"value"`
	Wins   bool   `json:"wins"`
}

// Disagreement is a field (or a vendor rule) for which the sources give more than one value.
type Disagreement struct {
	Key    string       `json:"key"`
	Field  string       `json:"field"`
	Values []FieldValue `json:"values"`
}

type Category struct {
	ID       int
	Name     string
	Groups   []string
	Priority int
	Source   string
}

type Detection struct {
	ProductKey, ServiceKey                        string // ServiceKey "" = belongs to no service
	Source, Method, Subject, MatcherType, Pattern string
	Constraints, Attributes                       json.RawMessage // "{}" when empty
	Confidence                                    *float64
	VersionCapture, Raw                           string
	Evaluated                                     bool
	RecordKind, RecordKey                         string
}

// Report tells what a merge decided that a person should see. Every list is sorted and is
// an empty list, not null, in JSON.
type Report struct {
	Counts                 map[string]int     `json:"counts"` // products, vendors, services, detections, not_evaluated
	JoinedByNormalisedName []Join             `json:"joined_by_normalised_name"`
	CollisionNames         [][]string         `json:"collision_names"` // names one source has with the same normalised form
	NumberedKeys           []KeyNote          `json:"numbered_keys"`
	ServiceNamed           []ServiceNote      `json:"service_named"`
	IdentityChanged        []KeyNote          `json:"identity_changed"`
	Retired                []KeyNote          `json:"retired"`
	New                    []KeyNote          `json:"new"`
	Returned               []KeyNote          `json:"returned"`                // retired rows that came back
	DuplicateServiceKeys   []ServiceDuplicate `json:"duplicate_service_keys"`  // a service key listed twice
	ServicesWithoutVendor  []KeyNote          `json:"services_without_vendor"` // a product with services but no vendor (PulsarProtect drops vendor-less services)
	// ReplacedByRetiredTargets: retired products whose replaced_by names a product that is retired
	// too. The links are kept (they are history); a person can re-point them. Filled by the store.
	ReplacedByRetiredTargets []ReplacedLink `json:"replaced_by_retired_targets"`

	VendorsJoinedByName         []Join         `json:"vendors_joined_by_name"`
	VendorDisagreements         []Disagreement `json:"vendor_disagreements"` // Key = product key
	FieldDisagreements          []Disagreement `json:"field_disagreements"`  // Key = product key, or "category:<id>"
	TechnologyOnTwoProviders    []string       `json:"technology_on_two_providers"`
	VendorLinesWithoutProduct   []string       `json:"vendor_lines_without_product"`
	RegistryOnlyTechnologies    []string       `json:"registry_only_technologies"`
	ProtocolMarksWithoutProduct []string       `json:"protocol_marks_without_product"`
	UnknownVendorKeys           []KeyNote      `json:"unknown_vendor_keys"`   // Key = the vendor key a rule names, Name = the product
	VendorsJoinedTwice          []KeyNote      `json:"vendors_joined_twice"`  // Key = the vendor, Name = a custom vendor key whose values are not used
	UnknownCategories           []KeyNote      `json:"unknown_categories"`    // Key = the category id, Name = the product
	RulesWithoutProduct         []string       `json:"rules_without_product"` // `<source> <kind> "<record key>"` of a rule no product declares, or a signal without labels
	RulesNotUnderstood          []string       `json:"rules_not_understood"`  // "<technology>: <kind>" of a Wappalyzer rule kind that was in a shape the parser does not know

	RelationsWithoutTarget        []RelationNote       `json:"relations_without_target"`         // a product relation whose target no product of this merge declares
	NetworkServiceUnknownProducts []KeyNote            `json:"network_service_unknown_products"` // Key = network service key, Name = missing or retired linked product key
	DuplicateProductCPEs          []CPECollision       `json:"duplicate_product_cpes"`           // a CPE name (same part, vendor and product) claimed by more than one living product (omitted from lookup)
	DuplicateNmapAliases          []NmapAliasCollision `json:"duplicate_nmap_aliases"`           // a port-scanner alias claimed by more than one living product (omitted from lookup)
	NmapIgnoredButMapped          []KeyNote            `json:"nmap_ignored_but_mapped"`          // an Nmap entry marked ignored in nmap_ignores.json that now has an approved product
	RecordsNotRead                []RecordNote         `json:"records_not_read"`                 // a stored record the merge skipped; it is skipped
}

// CPECollision is a CPE name (same part, vendor and product) claimed by multiple living products.
type CPECollision struct {
	CPE      string   `json:"cpe"`
	Products []string `json:"products"`
}

// NmapAliasCollision is a normalized port-scanner alias claimed by multiple living products.
type NmapAliasCollision struct {
	Alias    string   `json:"alias"`
	Products []string `json:"products"`
}

// RelationNote is a relation of a product whose target is no product of the merge.
type RelationNote struct {
	ProductKey string `json:"product_key"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
}

// RecordNote is a stored record the merge skipped, with a short fixed reason (never the
// record's content).
type RecordNote struct {
	Source string `json:"source"`
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// Join is a product whose declared names differ in spelling and share a normalised form.
type Join struct {
	Name  string         `json:"name"`
	Names []DeclaredName `json:"names"`
}

// KeyNote names a product row by its key and name.
// ReplacedLink is a retired product (Key) and the product it names as its replacement (Target).
type ReplacedLink struct {
	Key    string `json:"key"`
	Target string `json:"target"`
}

type KeyNote struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// ServiceNote is a product named by its registry service. SameNameAs is the key of a
// product with a declared name equal to the service's display name, or "".
type ServiceNote struct {
	ServiceKey string `json:"service_key"`
	Name       string `json:"name"`
	SameNameAs string `json:"same_name_as"`
}

// ServiceDuplicate is a service key that several providers (or one provider twice) list:
// the provider slug whose service was kept and the slugs of the ones dropped.
type ServiceDuplicate struct {
	ServiceKey string   `json:"service_key"`
	Kept       string   `json:"kept"`
	Dropped    []string `json:"dropped"`
}
