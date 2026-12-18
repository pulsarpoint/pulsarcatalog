package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// ErrBadFilter is returned for a filter or sort that names something that does not exist
// or is not a name at all.
var ErrBadFilter = errors.New("bad filter")

var methodRE = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// EntryFilter is the entries list's search, filters and sort. An empty text, a false flag
// and a Category of 0 are off; Retired false shows the living entries only.
type EntryFilter struct {
	Search, Source, Method, Vendor                                 string
	CPEPart, CPEVendor, CPEProduct                                 string
	Category                                                       int
	HasService, NoVendor, NoDetection, Disagree, Protocol, Retired bool
	Sort                                                           string // "name" (or ""), "vendor" or "detections"
	Icon                                                           string // "" (any), "yes" (has an icon file) or "no"
}

// iconFilterOK says whether an icon filter is one of "" (any), "yes" and "no".
func iconFilterOK(v string) bool { return v == "" || v == "yes" || v == "no" }

// VendorRef is a vendor as an entry names it.
type VendorRef struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// ReplacedByEvent is one set (Target) or clear (Target nil) of a product's replaced_by.
type ReplacedByEvent struct {
	Target *ProductRef `json:"target"`
	By     string      `json:"by"`
	At     time.Time   `json:"at"`
}

// EntryRow is one item of the entries list.
type EntryRow struct {
	Key               string         `json:"key"`
	Name              string         `json:"name"`
	NameFrom          string         `json:"name_from"`
	CPEPart           string         `json:"cpe_part" jsonschema:"the part (a, h or o) of the entry's primary CPE name"`
	Vendor            *VendorRef     `json:"vendor"`
	Categories        []string       `json:"categories"`
	SaaS              *bool          `json:"saas"`
	OSS               *bool          `json:"oss"`
	Protocol          bool           `json:"protocol"`
	Delivery          string         `json:"delivery"`
	Sources           []string       `json:"sources"`
	Methods           map[string]int `json:"methods"`
	DetectionCount    int            `json:"detection_count"`
	ServiceCount      int            `json:"service_count"`
	DisagreementCount int            `json:"disagreement_count"`
	FirstSeen         time.Time      `json:"first_seen"`
	Retired           bool           `json:"retired"`
	RetiredAt         *time.Time     `json:"retired_at"`
	ReplacedBy        *ProductRef    `json:"replaced_by" jsonschema:"for a retired entry: the living entry that replaced it, or null"`
	Icon              string         `json:"icon" jsonschema:"the file name of the entry's icon, or empty"`
	IconSHA256        string         `json:"icon_sha256" jsonschema:"the sha256 of the stored icon file, or empty when there is none"`
}

// Category is a category as the lists name it.
type Category struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Filters are the values the list's filter controls offer.
type Filters struct {
	Sources    []string   `json:"sources"`
	Methods    []string   `json:"methods"`
	Categories []Category `json:"categories"`
}

// FilterInternal is the one source filter of the internal definitions: what comes from either
// of the two sources built into the service, local or custom. The two keys are no filter of
// their own.
const FilterInternal = "internal"

// The source filters each list offers, in the order the pages show them. A list offers only
// the sources its rows can come from: a vendor comes from the registry or the internal
// definitions, a rule from Wappalyzer, the registry or the internal definitions; Nmap's data
// is in the entries only (an entry an approved Nmap mapping names).
var (
	EntrySources     = []string{source.Wappalyzer, source.Registry, FilterInternal, source.Nmap}
	VendorSources    = []string{source.Registry, FilterInternal}
	DetectionSources = []string{source.Wappalyzer, source.Registry, FilterInternal}
)

func (f EntryFilter) params() (dbq.ListEntriesParams, error) {
	if f.Source != "" && !slices.Contains(EntrySources, f.Source) || !iconFilterOK(f.Icon) {
		return dbq.ListEntriesParams{}, ErrBadFilter
	}
	switch f.CPEPart {
	case "", "a", "h", "o":
	default:
		return dbq.ListEntriesParams{}, ErrBadFilter
	}
	if f.Method != "" && !methodRE.MatchString(f.Method) {
		return dbq.ListEntriesParams{}, ErrBadFilter
	}
	switch f.Sort {
	case "", "name", "vendor", "detections":
	default:
		return dbq.ListEntriesParams{}, ErrBadFilter
	}
	if f.Category < 0 || f.Category > 1<<31-1 {
		return dbq.ListEntriesParams{}, ErrBadFilter
	}
	return dbq.ListEntriesParams{Retired: f.Retired, Search: f.Search, Source: f.Source,
		CpePart: f.CPEPart, CpeVendor: f.CPEVendor, CpeProduct: f.CPEProduct, Method: f.Method,
		Category: int32(f.Category), Vendor: f.Vendor, HasService: f.HasService, NoVendor: f.NoVendor,
		NoDetection: f.NoDetection, Disagree: f.Disagree, Protocol: f.Protocol, Sort: f.Sort, Icon: f.Icon}, nil
}

// Entries lists one page of the entries that match the filter. The bool says whether more
// pages follow. Searching, filtering, sorting and paging happen in SQL; the categories of
// the rows come with the same query.
func (s *Store) Entries(ctx context.Context, f EntryFilter, page int64) ([]EntryRow, bool, error) {
	p, err := f.params()
	if err != nil {
		return nil, false, err
	}
	page = Page(page)
	p.PageLimit, p.PageOffset = PageSize+1, int32((page-1)*PageSize)
	rows, err := s.q.ListEntries(ctx, p)
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]EntryRow, len(rows))
	for i, r := range rows {
		m := map[string]int{}
		if err := json.Unmarshal(r.Methods, &m); err != nil {
			return nil, false, errors.New("an entry's methods are not readable")
		}
		out[i] = EntryRow{Key: r.Key, Name: r.Name, NameFrom: r.NameFrom, CPEPart: partOfPair(r.CpePart, r.CpeVendor), Vendor: vendorRef(r.VendorKey, r.VendorName),
			Categories: strs(r.CategoryNames), SaaS: nullBool(r.Saas), OSS: nullBool(r.Oss), Protocol: r.Protocol, Delivery: r.Delivery,
			Sources: strs(r.Sources), Methods: m, DetectionCount: int(r.DetectionCount), ServiceCount: int(r.ServiceCount),
			DisagreementCount: int(r.DisagreementCount), FirstSeen: r.FirstSeen.UTC(), Retired: r.RetiredAt.Valid,
			RetiredAt: nullTime(r.RetiredAt), Icon: r.Icon, IconSHA256: r.IconSha256}
		if r.ReplacedBy.Valid {
			out[i].ReplacedBy = &ProductRef{Key: r.ReplacedBy.String, Name: r.ReplacedByName.String}
		}
	}
	return out, more, nil
}

// CountEntries is the number of entries that match the filter, whatever the page.
func (s *Store) CountEntries(ctx context.Context, f EntryFilter) (int64, error) {
	p, err := f.params()
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountEntries(ctx, dbq.CountEntriesParams{Retired: p.Retired, Search: p.Search, Source: p.Source,
		CpePart: p.CpePart, CpeVendor: p.CpeVendor, CpeProduct: p.CpeProduct,
		Method: p.Method, Category: p.Category, Vendor: p.Vendor, HasService: p.HasService, NoVendor: p.NoVendor,
		NoDetection: p.NoDetection, Disagree: p.Disagree, Protocol: p.Protocol, Icon: p.Icon})
	return n, db.CleanError(err)
}

// partOfPair is the part to show for an entry's primary CPE pair: empty when the entry has
// no pair (the column holds 'a' for those).
func partOfPair(part, vendor string) string {
	if vendor == "" {
		return ""
	}
	return part
}

// CPEPartOption describes one CPE part ('a', 'h', 'o') and how many entries match it.
type CPEPartOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// CPEOption describes one distinct CPE vendor or product value with its entry count.
type CPEOption struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// CPEOptions holds cascading dropdown values for building a CPE filter (part -> vendor -> product).
type CPEOptions struct {
	Parts    []CPEPartOption `json:"parts"`
	Vendors  []CPEOption     `json:"vendors"`
	Products []CPEOption     `json:"products"`
}

// CPEOptions returns the available CPE parts (a/h/o), backend-filtered vendors for part,
// and backend-filtered software products for the selected vendor from product_cpes.
func (s *Store) CPEOptions(ctx context.Context, part, vendor, vendorSearch, productSearch string, retired bool) (CPEOptions, error) {
	switch part {
	case "", "a", "h", "o":
	default:
		return CPEOptions{}, ErrBadFilter
	}
	counts, err := s.q.CountProductsByCPEPart(ctx, retired)
	if err != nil {
		return CPEOptions{}, db.CleanError(err)
	}
	byPart := map[string]int64{}
	for _, c := range counts {
		byPart[c.Part] = c.Count
	}
	out := CPEOptions{
		Parts: []CPEPartOption{
			{Value: "a", Label: "Application (a)", Count: byPart["a"]},
			{Value: "h", Label: "Hardware (h)", Count: byPart["h"]},
			{Value: "o", Label: "Operating system (o)", Count: byPart["o"]},
		},
		Vendors:  []CPEOption{},
		Products: []CPEOption{},
	}
	vRows, err := s.q.FilterCPEVendors(ctx, dbq.FilterCPEVendorsParams{Retired: retired, CpePart: part, Search: vendorSearch})
	if err != nil {
		return CPEOptions{}, db.CleanError(err)
	}
	out.Vendors = make([]CPEOption, len(vRows))
	for i, r := range vRows {
		out.Vendors[i] = CPEOption{Value: r.Value, Count: r.Count}
	}
	if vendor != "" {
		pRows, err := s.q.FilterCPEProducts(ctx, dbq.FilterCPEProductsParams{
			Retired:   retired,
			CpePart:   part,
			CpeVendor: vendor,
			Search:    productSearch,
		})
		if err != nil {
			return CPEOptions{}, db.CleanError(err)
		}
		out.Products = make([]CPEOption, len(pRows))
		for i, r := range pRows {
			out.Products[i] = CPEOption{Value: r.Value, Count: r.Count}
		}
	}
	return out, nil
}

// EntryFilters gives the sources, the methods some evaluated detection has and the
// categories some living product has.
func (s *Store) EntryFilters(ctx context.Context) (Filters, error) {
	methods, err := s.q.FilterMethods(ctx)
	if err != nil {
		return Filters{}, db.CleanError(err)
	}
	cats, err := s.q.FilterCategories(ctx)
	if err != nil {
		return Filters{}, db.CleanError(err)
	}
	f := Filters{Sources: slices.Clone(EntrySources), Methods: methods, Categories: make([]Category, len(cats))}
	for i, c := range cats {
		f.Categories[i] = Category{ID: int(c.ID), Name: c.Name}
	}
	return f, nil
}

// strs reads a JSON array of texts (the queries give array columns as JSON, as the merge's
// writes pass them); never nil, so an empty list is [] in the answer.
func strs(raw json.RawMessage) []string {
	out := []string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out) // the database made it with to_jsonb, an array of texts
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func vendorRef(key, name sql.NullString) *VendorRef {
	if !key.Valid {
		return nil
	}
	return &VendorRef{Key: key.String, Name: name.String}
}

func nullBool(b sql.NullBool) *bool {
	if !b.Valid {
		return nil
	}
	return &b.Bool
}

func nullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	u := t.Time.UTC()
	return &u
}

// NameSource, AliasSource, FieldValue, Service, Relation, Rule, RuleGroup, Detections and Record are the parts of an
// entry's detail.
type (
	NameSource struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	}
	AliasSource struct {
		Alias  string `json:"alias"`
		Source string `json:"source"`
	}
	FieldValue struct {
		Field  string `json:"field"`
		Source string `json:"source"`
		Value  string `json:"value"`
		Wins   bool   `json:"wins"`
	}
	Service struct {
		Key          string          `json:"key"`
		DisplayName  string          `json:"display_name"`
		ServiceTypes []string        `json:"service_types"`
		Traits       []string        `json:"traits"`
		LegacyKeys   []string        `json:"legacy_keys"`
		Guidance     json.RawMessage `json:"guidance"`
		RangeCount   int             `json:"range_count"`
		RangeFeeds   []string        `json:"range_feeds"`
	}
	Relation struct {
		Kind       string  `json:"kind"`
		Target     string  `json:"target"`
		TargetKey  *string `json:"target_key"` // the key of the target product; nil when none (always for a category)
		TargetName string  `json:"target_name"`
		Confidence *int    `json:"confidence"`
		Version    string  `json:"version"`
	}
	Rule struct {
		Fingerprint    string          `json:"fingerprint"`
		ServiceKey     string          `json:"service_key"`
		Source         string          `json:"source"`
		Method         string          `json:"method"`
		Subject        string          `json:"subject"`
		MatcherType    string          `json:"matcher_type"`
		Pattern        string          `json:"pattern"`
		Constraints    json.RawMessage `json:"constraints"`
		Attributes     json.RawMessage `json:"attributes"`
		Confidence     *float64        `json:"confidence"`
		VersionCapture string          `json:"version_capture"`
		Raw            string          `json:"raw"`
		RecordKind     string          `json:"record_kind"`
		RecordKey      string          `json:"record_key"`
	}
	RuleGroup struct {
		Method string `json:"method"`
		Rules  []Rule `json:"rules"`
	}
	Detections struct {
		Evaluated    []RuleGroup `json:"evaluated"`
		NotEvaluated []RuleGroup `json:"not_evaluated"`
	}
	Record struct {
		Source   string          `json:"source"`
		Kind     string          `json:"kind"`
		Key      string          `json:"key"`
		Document json.RawMessage `json:"document"`
	}
)

// EntryDetail is one entry with everything the catalogue knows about it.
type EntryDetail struct {
	Key               string            `json:"key"`
	Name              string            `json:"name"`
	NameFrom          string            `json:"name_from"`
	Description       string            `json:"description"`
	Website           string            `json:"website"`
	Icon              string            `json:"icon"`
	IconSHA256        string            `json:"icon_sha256"` // the stored icon file; "" when there is none
	SaaS              *bool             `json:"saas"`
	OSS               *bool             `json:"oss"`
	Protocol          bool              `json:"protocol"`
	Delivery          string            `json:"delivery"`
	Pricing           []string          `json:"pricing"`
	CPEPart           string            `json:"cpe_part"`
	CPEVendor         string            `json:"cpe_vendor"`
	CPEProduct        string            `json:"cpe_product"`
	CPEs              []string          `json:"cpes"`
	NmapAliases       []string          `json:"nmap_aliases"`
	NmapEntries       []NmapEntry       `json:"nmap_entries"`
	Sources           []string          `json:"sources"`
	Methods           map[string]int    `json:"methods"`
	DetectionCount    int               `json:"detection_count"`
	ServiceCount      int               `json:"service_count"`
	DisagreementCount int               `json:"disagreement_count"`
	FirstSeen         time.Time         `json:"first_seen"`
	Retired           bool              `json:"retired"`
	RetiredAt         *time.Time        `json:"retired_at"`
	Vendor            *VendorRef        `json:"vendor"`
	ReplacedBy        *ProductRef       `json:"replaced_by"`     // the living product that replaced this retired one
	ReplacedByLog     []ReplacedByEvent `json:"replaced_by_log"` // every set and clear of it, oldest first
	Names             []NameSource      `json:"names"`
	Aliases           []AliasSource     `json:"aliases"`
	Categories        []Category        `json:"categories"`
	CategoryNames     map[string]string `json:"category_names"` // id → name of every id in any source's categories field
	Fields            []FieldValue      `json:"fields"`
	Services          []Service         `json:"services"`
	Relations         []Relation        `json:"relations"`
	Detections        Detections        `json:"detections"`
	Records           []Record          `json:"records"`
}

// Entry returns one entry by its key, retired or not, or ErrNotFound. The parts are read
// with one query each.
func (s *Store) Entry(ctx context.Context, key string) (EntryDetail, error) {
	p, err := s.q.EntryProduct(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return EntryDetail{}, ErrNotFound
	}
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	m := map[string]int{}
	if err := json.Unmarshal(p.Methods, &m); err != nil {
		return EntryDetail{}, errors.New("an entry's methods are not readable")
	}
	d := EntryDetail{Key: p.Key, Name: p.Name, NameFrom: p.NameFrom, Description: p.Description, Website: p.Website,
		Icon: p.Icon, IconSHA256: p.IconSha256, SaaS: nullBool(p.Saas), OSS: nullBool(p.Oss), Protocol: p.Protocol, Delivery: p.Delivery, Pricing: strs(p.Pricing),
		CPEPart: partOfPair(p.CpePart, p.CpeVendor), CPEVendor: p.CpeVendor, CPEProduct: p.CpeProduct, Sources: strs(p.Sources), Methods: m,
		DetectionCount: int(p.DetectionCount), ServiceCount: int(p.ServiceCount), DisagreementCount: int(p.DisagreementCount),
		FirstSeen: p.FirstSeen.UTC(), Retired: p.RetiredAt.Valid, RetiredAt: nullTime(p.RetiredAt),
		Vendor: vendorRef(p.VendorKey, p.VendorName)}
	if p.ReplacedBy.Valid {
		d.ReplacedBy = &ProductRef{Key: p.ReplacedBy.String, Name: p.ReplacedByName.String}
	}
	log, err := s.q.EntryReplacedByLog(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.ReplacedByLog = make([]ReplacedByEvent, len(log))
	for i, l := range log {
		d.ReplacedByLog[i] = ReplacedByEvent{By: l.By, At: l.At.UTC()}
		if l.Target.Valid {
			d.ReplacedByLog[i].Target = &ProductRef{Key: l.Target.String, Name: l.TargetName.String}
		}
	}

	names, err := s.q.EntryNames(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Names = make([]NameSource, len(names))
	for i, n := range names {
		d.Names[i] = NameSource{Name: n.Name, Source: n.Source}
	}
	aliases, err := s.q.EntryAliases(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Aliases = make([]AliasSource, len(aliases))
	for i, a := range aliases {
		d.Aliases[i] = AliasSource{Alias: a.Alias, Source: a.Source}
	}
	cpes, err := s.q.EntryCPEs(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.CPEs = make([]string, 0, len(cpes))
	for _, c := range cpes {
		if pk, err := cpe.NewProductKey(c.CpePart, c.CpeVendor, c.CpeProduct); err == nil {
			d.CPEs = append(d.CPEs, pk.FormattedString())
		}
	}
	nmapAliases, err := s.q.EntryNmapAliases(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	if nmapAliases == nil {
		nmapAliases = []string{}
	}
	d.NmapAliases = nmapAliases
	nmapRows, err := s.q.EntryNmapEntries(ctx, sql.NullString{String: key, Valid: true})
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.NmapEntries = make([]NmapEntry, len(nmapRows))
	for i, r := range nmapRows {
		d.NmapEntries[i] = nmapEntryFromEntryRow(r)
	}
	cats, err := s.q.EntryCategories(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Categories = make([]Category, len(cats))
	for i, c := range cats {
		d.Categories[i] = Category{ID: int(c.ID), Name: c.Name}
	}
	catNames, err := s.q.EntryCategoryNames(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.CategoryNames = make(map[string]string, len(catNames))
	for _, c := range catNames {
		d.CategoryNames[strconv.Itoa(int(c.ID))] = c.Name
	}
	fields, err := s.q.EntryFields(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Fields = make([]FieldValue, len(fields))
	for i, f := range fields {
		d.Fields[i] = FieldValue(f)
	}
	services, err := s.q.EntryServices(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Services = make([]Service, len(services))
	for i, v := range services {
		d.Services[i] = Service{Key: v.Key, DisplayName: v.DisplayName, ServiceTypes: strs(v.ServiceTypes), Traits: strs(v.Traits),
			LegacyKeys: strs(v.LegacyKeys), Guidance: v.Guidance, RangeCount: int(v.RangeCount), RangeFeeds: strs(v.RangeFeeds)}
	}
	rels, err := s.q.EntryRelations(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Relations = make([]Relation, len(rels))
	for i, r := range rels {
		d.Relations[i] = Relation{Kind: r.Kind, Target: r.Target, TargetName: r.TargetName, Version: r.Version}
		if r.TargetKey.Valid {
			k := r.TargetKey.String
			d.Relations[i].TargetKey = &k
		}
		if r.Confidence.Valid {
			c := int(r.Confidence.Int32)
			d.Relations[i].Confidence = &c
		}
	}
	dets, err := s.q.EntryDetections(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Detections = Detections{Evaluated: []RuleGroup{}, NotEvaluated: []RuleGroup{}}
	for _, r := range dets { // sorted by method first, so a group is a run of rows
		rule := Rule{Fingerprint: r.Fingerprint, ServiceKey: r.ServiceKey, Source: r.Source, Method: r.Method,
			Subject: r.Subject, MatcherType: r.MatcherType, Pattern: r.Pattern, Constraints: r.Constraints,
			Attributes: r.Attributes, VersionCapture: r.VersionCapture, Raw: r.Raw, RecordKind: r.RecordKind,
			RecordKey: r.RecordKey}
		if r.Confidence.Valid {
			rule.Confidence = &r.Confidence.Float64
		}
		list := &d.Detections.NotEvaluated
		if r.Evaluated {
			list = &d.Detections.Evaluated
		}
		if n := len(*list); n > 0 && (*list)[n-1].Method == r.Method {
			(*list)[n-1].Rules = append((*list)[n-1].Rules, rule)
		} else {
			*list = append(*list, RuleGroup{Method: r.Method, Rules: []Rule{rule}})
		}
	}
	// There is no cap on a record's size. Measured 2026-12-06 on the real import of all four
	// sources (7,836 products): the largest source record is the registry provider "microsoft",
	// 4,865 bytes stored (pg_column_size of the document, compressed) and 20,765 bytes as
	// JSON text; the next ones are 2,943, 2,770, 1,949 and 1,869 bytes stored. A cap is not needed at these sizes.
	recs, err := s.q.EntryRecords(ctx, key)
	if err != nil {
		return EntryDetail{}, db.CleanError(err)
	}
	d.Records = make([]Record, len(recs))
	for i, r := range recs {
		d.Records[i] = Record{Source: r.Source, Kind: r.RecordKind, Key: r.RecordKey, Document: r.Document}
	}
	return d, nil
}
