package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// This file and internal/db/queries/providers.sql are the only readers of provider data for
// the admin's Providers pages. Today they read the registry's provider records as the
// import stored them (source_records); when PulsarCatalog has provider tables of its own,
// only these are re-pointed and the API and the pages stay as they are.

// providerValueRE is the form of a category or service type in a filter: a plain word.
var providerValueRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ProviderFilter is the providers list's search, filters and sort. An empty text is off;
// HasRanges is "" (off), "1" (some active address range) or "0" (none).
type ProviderFilter struct {
	Search, Category, HasRanges string
	Sort                        string // "name" (or ""), "services", "rules" or "ranges"
}

// ProviderRow is one item of the providers list. RuleCount counts the rules of every kind
// that are not removed (the merge leaves removed rules out), RemovedRuleCount the removed
// ones; ActiveRanges the services' address ranges that are not removed; Feeds the collectors
// that supplied them. VendorKey is the vendor the merge made of the provider.
type ProviderRow struct {
	Slug             string   `json:"slug"`
	DisplayName      string   `json:"display_name"`
	Category         string   `json:"category"`
	Country          string   `json:"country"`
	ServiceCount     int      `json:"service_count"`
	RuleCount        int      `json:"rule_count"`
	RemovedRuleCount int      `json:"removed_rule_count"`
	ActiveRanges     int      `json:"active_ranges"`
	Feeds            []string `json:"feeds"`
	VendorKey        *string  `json:"vendor_key"`
}

// ProviderTotals are the KPIs of the Providers pages: every provider, whatever the filter.
type ProviderTotals struct {
	Providers    int `json:"providers"`
	Services     int `json:"services"`
	ActiveRanges int `json:"active_ranges"`
}

// ProviderSource says where the provider data comes from: the newest import of the registry.
type ProviderSource struct {
	Version    string    `json:"version"`
	ImportedAt time.Time `json:"imported_at"`
}

// ProviderRef is a provider as a service names it.
type ProviderRef struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

func (f ProviderFilter) check() error {
	if f.Category != "" && !providerValueRE.MatchString(f.Category) {
		return ErrBadFilter
	}
	switch f.HasRanges {
	case "", "0", "1":
	default:
		return ErrBadFilter
	}
	switch f.Sort {
	case "", "name", "services", "rules", "ranges":
	default:
		return ErrBadFilter
	}
	return nil
}

// Providers lists one page of the providers that match the filter; the bool says whether
// more pages follow. Searching, filtering, sorting and paging happen in SQL.
func (s *Store) Providers(ctx context.Context, f ProviderFilter, page int64) ([]ProviderRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rows, err := s.q.ListProviders(ctx, dbq.ListProvidersParams{Search: f.Search, Category: f.Category, HasRanges: f.HasRanges,
		Sort: f.Sort, PageLimit: PageSize + 1, PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]ProviderRow, len(rows))
	for i, r := range rows {
		out[i] = ProviderRow{Slug: r.Slug, DisplayName: r.DisplayName, Category: r.Category, Country: r.Country,
			ServiceCount: int(r.ServiceCount), RuleCount: int(r.RuleCount), RemovedRuleCount: int(r.RemovedRuleCount),
			ActiveRanges: int(r.ActiveRanges), Feeds: strs(r.Feeds)}
		if r.VendorKey.Valid {
			out[i].VendorKey = &r.VendorKey.String
		}
	}
	return out, more, nil
}

// CountProviders is the number of providers that match the filter, whatever the page.
func (s *Store) CountProviders(ctx context.Context, f ProviderFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	n, err := s.q.CountProviders(ctx, dbq.CountProvidersParams{Search: f.Search, Category: f.Category, HasRanges: f.HasRanges})
	return n, db.CleanError(err)
}

// ProviderTotals counts every provider, its services and its active address ranges.
func (s *Store) ProviderTotals(ctx context.Context) (ProviderTotals, error) {
	t, err := s.q.ProviderTotals(ctx)
	if err != nil {
		return ProviderTotals{}, db.CleanError(err)
	}
	return ProviderTotals{Providers: int(t.Providers), Services: int(t.Services), ActiveRanges: int(t.ActiveRanges)}, nil
}

// ProviderCategories gives every category some provider has, sorted.
func (s *Store) ProviderCategories(ctx context.Context) ([]string, error) {
	c, err := s.q.ProviderCategories(ctx)
	return c, db.CleanError(err)
}

// ProviderNames gives every provider by name.
func (s *Store) ProviderNames(ctx context.Context) ([]ProviderRef, error) {
	rows, err := s.q.ProviderNames(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]ProviderRef, len(rows))
	for i, r := range rows {
		out[i] = ProviderRef{Slug: r.Slug, Name: r.DisplayName}
	}
	return out, nil
}

// ProviderSource gives the newest import of the provider data; false before the first.
func (s *Store) ProviderSource(ctx context.Context) (ProviderSource, bool, error) {
	r, err := s.q.ProvidersImport(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return ProviderSource{}, false, nil
	}
	if err != nil {
		return ProviderSource{}, false, db.CleanError(err)
	}
	return ProviderSource{Version: r.Version, ImportedAt: r.ImportedAt.UTC()}, true, nil
}

// ProviderServiceFilter is the search across every provider's services. An empty text is off.
type ProviderServiceFilter struct {
	Search, Type, Provider string
	Sort                   string // "name" (or ""), "provider", "rules" or "ranges"
}

// ProviderServiceRow is one item of the services list. Entry is the catalogue entry the
// service became; nil when it became none (a removed service, or a key another provider
// keeps).
type ProviderServiceRow struct {
	ServiceKey       string      `json:"service_key"`
	DisplayName      string      `json:"display_name"`
	Provider         ProviderRef `json:"provider"`
	ServiceTypes     []string    `json:"service_types"`
	RuleCount        int         `json:"rule_count"`
	RemovedRuleCount int         `json:"removed_rule_count"`
	ActiveRanges     int         `json:"active_ranges"`
	Removed          bool        `json:"removed"`
	Entry            *ProductRef `json:"entry"`
}

func (f ProviderServiceFilter) check() error {
	if f.Type != "" && !providerValueRE.MatchString(f.Type) {
		return ErrBadFilter
	}
	switch f.Sort {
	case "", "name", "provider", "rules", "ranges":
	default:
		return ErrBadFilter
	}
	return nil
}

// ProviderServices lists one page of the services of every provider that match the filter;
// the bool says whether more pages follow. Searching, filtering, sorting and paging happen
// in SQL.
func (s *Store) ProviderServices(ctx context.Context, f ProviderServiceFilter, page int64) ([]ProviderServiceRow, bool, error) {
	if err := f.check(); err != nil {
		return nil, false, err
	}
	rows, err := s.q.ListProviderServices(ctx, dbq.ListProviderServicesParams{Search: f.Search, ServiceType: f.Type,
		Provider: f.Provider, Sort: f.Sort, PageLimit: PageSize + 1, PageOffset: int32((Page(page) - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]ProviderServiceRow, len(rows))
	for i, r := range rows {
		out[i] = ProviderServiceRow{ServiceKey: r.ServiceKey, DisplayName: r.DisplayName,
			Provider: ProviderRef{Slug: r.ProviderSlug, Name: r.ProviderName}, ServiceTypes: strs(r.ServiceTypes),
			RuleCount: int(r.RuleCount), RemovedRuleCount: int(r.RemovedRuleCount), ActiveRanges: int(r.ActiveRanges), Removed: r.Removed}
		if r.EntryKey != "" {
			out[i].Entry = &ProductRef{Key: r.EntryKey, Name: r.EntryName}
		}
	}
	return out, more, nil
}

// CountProviderServices is the number of services that match the filter, whatever the page.
func (s *Store) CountProviderServices(ctx context.Context, f ProviderServiceFilter) (int64, error) {
	if err := f.check(); err != nil {
		return 0, err
	}
	n, err := s.q.CountProviderServices(ctx, dbq.CountProviderServicesParams{Search: f.Search, ServiceType: f.Type, Provider: f.Provider})
	return n, db.CleanError(err)
}

// ProviderServiceTypes gives every service type some service has, sorted.
func (s *Store) ProviderServiceTypes(ctx context.Context) ([]string, error) {
	t, err := s.q.ProviderServiceTypes(ctx)
	return t, db.CleanError(err)
}

// ProviderRules are a service's rules grouped by kind, each with the fields the provider
// document gives it, removed ones included (their status says so). Every list is there,
// empty when the service has none of the kind.
type ProviderRules struct {
	ASNs                  []registry.ASN                 `json:"asns"`
	DNSRules              []registry.DNSRule             `json:"dns_rules"`
	HTTPRules             []registry.HTTPRule            `json:"http_rules"`
	PTRRules              []registry.PTRRule             `json:"ptr_rules"`
	CertificateIdentities []registry.CertificateIdentity `json:"certificate_identities"`
	EnvFromRules          []registry.EnvFromRule         `json:"envfrom_rules"`
	BannerRules           []registry.BannerRule          `json:"banner_rules"`
	ProbeRules            []registry.ProbeRule           `json:"probe_rules"`
}

// ProviderService is one service of a provider's page.
type ProviderService struct {
	ServiceKey       string                    `json:"service_key"`
	DisplayName      string                    `json:"display_name"`
	ServiceTypes     []string                  `json:"service_types"`
	Traits           []string                  `json:"traits"`
	Technology       string                    `json:"technology"`
	LegacyKeys       []string                  `json:"legacy_keys"`
	Guidance         *registry.ServiceGuidance `json:"guidance"`
	RemovedAt        string                    `json:"removed_at"`
	ActiveRanges     int                       `json:"active_ranges"`
	Feeds            []string                  `json:"feeds"`
	Ranges           *RangeCounts              `json:"ranges"` // the stored ranges by status; nil: none
	RuleCount        int                       `json:"rule_count"`
	RemovedRuleCount int                       `json:"removed_rule_count"`
	Rules            ProviderRules             `json:"rules"`
	Entry            *ProductRef               `json:"entry"`
}

// ProviderDetail is one provider: its header, the vendor the merge made of it and every
// service in the document's order.
type ProviderDetail struct {
	Slug             string            `json:"slug"`
	DisplayName      string            `json:"display_name"`
	Category         string            `json:"category"`
	Website          string            `json:"website"`
	Country          string            `json:"country"`
	Aliases          []string          `json:"aliases"`
	ProviderKeys     []string          `json:"provider_keys"`
	VendorKey        *string           `json:"vendor_key"`
	ServiceCount     int               `json:"service_count"`
	RuleCount        int               `json:"rule_count"`
	RemovedRuleCount int               `json:"removed_rule_count"`
	ActiveRanges     int               `json:"active_ranges"`
	Ranges           RangeCounts       `json:"ranges"` // the stored ranges by status
	Services         []ProviderService `json:"services"`
}

// Provider returns one provider by its slug, or ErrNotFound.
func (s *Store) Provider(ctx context.Context, slug string) (ProviderDetail, error) {
	rec, err := s.q.ProviderRecord(ctx, slug)
	if errors.Is(err, sql.ErrNoRows) {
		return ProviderDetail{}, ErrNotFound
	}
	if err != nil {
		return ProviderDetail{}, db.CleanError(err)
	}
	// The document is read as registry.Provider is, but the range summaries leniently, as the
	// lists' SQL reads them (rangeSummary), so a summary the import would never write breaks nothing.
	var p struct {
		Document registry.Document `json:"document"`
		Ranges   json.RawMessage   `json:"ranges"`
	}
	if err := json.Unmarshal(rec.Document, &p); err != nil {
		return ProviderDetail{}, errors.New("a provider record is not readable")
	}
	var ranges map[string]json.RawMessage
	_ = json.Unmarshal(p.Ranges, &ranges) // not an object: no ranges
	ents, err := s.q.ProviderServiceEntries(ctx, slug)
	if err != nil {
		return ProviderDetail{}, db.CleanError(err)
	}
	stored, err := s.rangeCountsByService(ctx, slug)
	if err != nil {
		return ProviderDetail{}, err
	}
	entryOf := make(map[string]*ProductRef, len(ents))
	for _, e := range ents {
		entryOf[e.ServiceKey] = &ProductRef{Key: e.EntryKey, Name: e.EntryName}
	}
	d := p.Document
	out := ProviderDetail{Slug: slug, DisplayName: d.DisplayName, Category: d.Category, Website: d.Website, Country: d.Country,
		Aliases: orEmpty(d.Aliases), ProviderKeys: orEmpty(d.ProviderKeys), ServiceCount: len(d.Services),
		Services: make([]ProviderService, len(d.Services))}
	if rec.VendorKey.Valid {
		out.VendorKey = &rec.VendorKey.String
	}
	seenRanges := map[string]bool{} // a key listed twice: its ranges are counted under the first
	for _, c := range stored {
		out.Ranges.Active += c.Active
		out.Ranges.Missing += c.Missing
		out.Ranges.Removed += c.Removed
	}
	for i, sv := range d.Services {
		ev := sv.Evidence
		active, feeds := rangeSummary(ranges[sv.Key])
		ps := ProviderService{ServiceKey: sv.Key, DisplayName: sv.DisplayName, ServiceTypes: orEmpty(sv.ServiceTypes),
			Traits: orEmpty(sv.Traits), Technology: sv.Technology, LegacyKeys: orEmpty(sv.LegacyKeys), Guidance: sv.Guidance,
			RemovedAt: sv.RemovedAt, ActiveRanges: active, Feeds: feeds,
			Rules: ProviderRules{ASNs: orEmpty(ev.ASNs), DNSRules: orEmpty(ev.DNSRules), HTTPRules: orEmpty(ev.HTTPRules),
				PTRRules: orEmpty(ev.PTRRules), CertificateIdentities: orEmpty(ev.CertificateIdentities),
				EnvFromRules: orEmpty(ev.EnvFromRules), BannerRules: orEmpty(ev.BannerRules), ProbeRules: orEmpty(ev.ProbeRules)}}
		if sv.RemovedAt == "" {
			ps.Entry = entryOf[sv.Key]
		}
		if c, ok := stored[sv.Key]; ok && !seenRanges[sv.Key] {
			ps.Ranges = &c
			seenRanges[sv.Key] = true
		}
		ps.RuleCount = live(ev.ASNs, func(x registry.ASN) string { return x.Status }) +
			live(ev.DNSRules, func(x registry.DNSRule) string { return x.Status }) +
			live(ev.HTTPRules, func(x registry.HTTPRule) string { return x.Status }) +
			live(ev.PTRRules, func(x registry.PTRRule) string { return x.Status }) +
			live(ev.CertificateIdentities, func(x registry.CertificateIdentity) string { return x.Status }) +
			live(ev.EnvFromRules, func(x registry.EnvFromRule) string { return x.Status }) +
			live(ev.BannerRules, func(x registry.BannerRule) string { return x.Status }) +
			live(ev.ProbeRules, func(x registry.ProbeRule) string { return x.Status })
		ps.RemovedRuleCount = len(ev.ASNs) + len(ev.DNSRules) + len(ev.HTTPRules) + len(ev.PTRRules) +
			len(ev.CertificateIdentities) + len(ev.EnvFromRules) + len(ev.BannerRules) + len(ev.ProbeRules) - ps.RuleCount
		out.RuleCount += ps.RuleCount
		out.RemovedRuleCount += ps.RemovedRuleCount
		out.ActiveRanges += active
		out.Services[i] = ps
	}
	return out, nil
}

// wholeRE is an "active" the lists' SQL counts: a whole number that fits an int.
var wholeRE = regexp.MustCompile(`^[0-9]{1,9}$`)

// rangeSummary reads one service's range summary as the lists' SQL does: "active" counts when
// it is a whole number (else 0), and the feeds are its strings (a lone string is one feed).
func rangeSummary(raw json.RawMessage) (int, []string) {
	var r struct {
		Active json.RawMessage `json:"active"`
		Feeds  json.RawMessage `json:"feeds"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return 0, []string{}
	}
	active := 0
	if a := string(r.Active); wholeRE.MatchString(a) {
		active, _ = strconv.Atoi(a)
	}
	feeds := []string{}
	var list []json.RawMessage
	if json.Unmarshal(r.Feeds, &list) != nil {
		list = []json.RawMessage{r.Feeds}
	}
	for _, f := range list {
		var s string
		if json.Unmarshal(f, &s) == nil {
			feeds = append(feeds, s)
		}
	}
	return active, feeds
}

// orEmpty gives an empty list for nil, so the answer has [] and never null.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// live counts the rules whose status is not removed (the same rule as the SQL's).
func live[T any](rs []T, status func(T) string) int {
	n := 0
	for _, r := range rs {
		if status(r) != registry.Removed {
			n++
		}
	}
	return n
}
