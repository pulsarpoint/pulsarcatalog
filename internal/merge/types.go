// Package merge decides, from the raw records of the four sources and the keys given
// before, which records are one product, gives every product its permanent key and
// reports what the decision did. It is a pure function: no database, no I/O.
package merge

import "encoding/json"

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
	Vendors    []Vendor
	Products   []Product // the living ones; a known product that is not here retires
	Categories []Category
	Detections []Detection
	Report     Report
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
	Pricing                                           []string
	SaaS, OSS                                         *bool
	Protocol                                          bool
	Categories                                        []int
	Aliases                                           []Alias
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

type Relation struct {
	Kind, Target string // Kind: implies, requires, requiresCategory, excludes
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
	Returned               []KeyNote          `json:"returned"`               // retired rows that came back
	DuplicateServiceKeys   []ServiceDuplicate `json:"duplicate_service_keys"` // a service key listed twice

	VendorsJoinedByName         []Join         `json:"vendors_joined_by_name"`
	VendorDisagreements         []Disagreement `json:"vendor_disagreements"` // Key = product key
	FieldDisagreements          []Disagreement `json:"field_disagreements"`  // Key = product key, or "category:<id>"
	TechnologyOnTwoProviders    []string       `json:"technology_on_two_providers"`
	VendorLinesWithoutProduct   []string       `json:"vendor_lines_without_product"`
	RegistryOnlyTechnologies    []string       `json:"registry_only_technologies"`
	ProtocolMarksWithoutProduct []string       `json:"protocol_marks_without_product"`
	UnknownVendorKeys           []KeyNote      `json:"unknown_vendor_keys"`   // Key = the vendor key a rule names, Name = the product
	VendorsJoinedTwice          []KeyNote      `json:"vendors_joined_twice"`  // Key = the vendor, Name = a companycollect vendor key whose values are not used
	UnknownCategories           []KeyNote      `json:"unknown_categories"`    // Key = the category id, Name = the product
	RulesWithoutProduct         []string       `json:"rules_without_product"` // `<source> <kind> "<record key>"` of a rule no product declares, or a signal without labels
	RulesNotUnderstood          []string       `json:"rules_not_understood"`  // "<technology>: <kind>" of a Wappalyzer rule kind that was in a shape the parser does not know
}

// Join is a product whose declared names differ in spelling and share a normalised form.
type Join struct {
	Name  string         `json:"name"`
	Names []DeclaredName `json:"names"`
}

// KeyNote names a product row by its key and name.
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
