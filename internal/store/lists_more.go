package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// VendorFilter is the vendors list's search, filters and sort. An empty text and a false flag
// are off; Retired false shows the living vendors only.
type VendorFilter struct {
	Search, Source string
	Retired        bool
	Sort           string // "name" (or "") or "products"
	Icon           string // "" (any), "yes" (has a logo file) or "no"
}

// VendorRow is one item of the vendors list. ProductCount counts the living products.
type VendorRow struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Website      string   `json:"website"`
	Country      string   `json:"country"`
	Sources      []string `json:"sources"`
	ProductCount int      `json:"product_count"`
	Retired      bool     `json:"retired"`
	Icon         string   `json:"icon"`        // the file name of the vendor's logo, or ""
	IconSHA256   string   `json:"icon_sha256"` // the stored logo file; "" when there is none
}

func (f VendorFilter) params() (dbq.ListVendorsParams, error) {
	if f.Source != "" && !slices.Contains(VendorSources, f.Source) || !iconFilterOK(f.Icon) {
		return dbq.ListVendorsParams{}, ErrBadFilter
	}
	switch f.Sort {
	case "", "name", "products":
	default:
		return dbq.ListVendorsParams{}, ErrBadFilter
	}
	return dbq.ListVendorsParams{Retired: f.Retired, Search: f.Search, Source: f.Source, Sort: f.Sort, Icon: f.Icon}, nil
}

// Vendors lists one page of the vendors that match the filter; the bool says whether more
// pages follow.
func (s *Store) Vendors(ctx context.Context, f VendorFilter, page int64) ([]VendorRow, bool, error) {
	p, err := f.params()
	if err != nil {
		return nil, false, err
	}
	p.PageLimit, p.PageOffset = PageSize+1, int32((Page(page)-1)*PageSize)
	rows, err := s.q.ListVendors(ctx, p)
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]VendorRow, len(rows))
	for i, r := range rows {
		out[i] = VendorRow{Key: r.Key, Name: r.Name, Website: r.Website, Country: r.Country, Sources: strs(r.Sources),
			ProductCount: int(r.ProductCount), Retired: r.RetiredAt.Valid, Icon: r.Icon, IconSHA256: r.IconSha256}
	}
	return out, more, nil
}

// CountVendors is the number of vendors that match the filter, whatever the page.
func (s *Store) CountVendors(ctx context.Context, f VendorFilter) (int64, error) {
	p, err := f.params()
	if err != nil {
		return 0, err
	}
	n, err := s.q.CountVendors(ctx, dbq.CountVendorsParams{Retired: p.Retired, Search: p.Search, Source: p.Source, Icon: p.Icon})
	return n, db.CleanError(err)
}

// VendorProduct is a product of a vendor's page.
type VendorProduct struct {
	Key            string `json:"key"`
	Name           string `json:"name"`
	DetectionCount int    `json:"detection_count"`
	ServiceCount   int    `json:"service_count"`
	Retired        bool   `json:"retired"`
}

// VendorDetail is one vendor with every source's value of its fields and its products.
type VendorDetail struct {
	Key          string          `json:"key"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Website      string          `json:"website"`
	Country      string          `json:"country"`
	Icon         string          `json:"icon"`
	IconSHA256   string          `json:"icon_sha256"` // the stored logo file; "" when there is none
	CPEVendors   []string        `json:"cpe_vendors"`
	ProviderKeys []string        `json:"provider_keys"`
	Aliases      []string        `json:"aliases"`
	Sources      []string        `json:"sources"`
	Retired      bool            `json:"retired"`
	RetiredAt    *time.Time      `json:"retired_at"`
	Fields       []FieldValue    `json:"fields"`
	Products     []VendorProduct `json:"products"`
}

// Vendor returns one vendor by its key, retired or not, or ErrNotFound. The parts are read
// with one query each.
func (s *Store) Vendor(ctx context.Context, key string) (VendorDetail, error) {
	v, err := s.q.VendorByKey(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return VendorDetail{}, ErrNotFound
	}
	if err != nil {
		return VendorDetail{}, db.CleanError(err)
	}
	d := VendorDetail{Key: v.Key, Name: v.Name, Description: v.Description, Website: v.Website, Country: v.Country, Icon: v.Icon, IconSHA256: v.IconSha256,
		CPEVendors: strs(v.CpeVendors), ProviderKeys: strs(v.ProviderKeys), Aliases: strs(v.Aliases), Sources: strs(v.Sources),
		Retired: v.RetiredAt.Valid, RetiredAt: nullTime(v.RetiredAt)}
	fields, err := s.q.VendorFields(ctx, key)
	if err != nil {
		return VendorDetail{}, db.CleanError(err)
	}
	d.Fields = make([]FieldValue, len(fields))
	for i, f := range fields {
		d.Fields[i] = FieldValue(f)
	}
	prods, err := s.q.VendorProducts(ctx, sql.NullString{String: key, Valid: true})
	if err != nil {
		return VendorDetail{}, db.CleanError(err)
	}
	d.Products = make([]VendorProduct, len(prods))
	for i, p := range prods {
		d.Products[i] = VendorProduct{Key: p.Key, Name: p.Name, DetectionCount: int(p.DetectionCount),
			ServiceCount: int(p.ServiceCount), Retired: p.RetiredAt.Valid}
	}
	return d, nil
}

// DetectionFilter is the search across all rules. An empty text is off; Evaluated nil shows
// both kinds of rule.
type DetectionFilter struct {
	Search, Method, Source string
	Evaluated              *bool
}

// ProductRef is a product as a rule names it.
type ProductRef struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// DetectionRow is one item of the detections list.
type DetectionRow struct {
	Fingerprint    string          `json:"fingerprint"`
	Product        ProductRef      `json:"product"`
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
	Evaluated      bool            `json:"evaluated"`
}

func (f DetectionFilter) params() (dbq.ListDetectionsParams, error) {
	if f.Source != "" && !slices.Contains(DetectionSources, f.Source) {
		return dbq.ListDetectionsParams{}, ErrBadFilter
	}
	if f.Method != "" && !methodRE.MatchString(f.Method) {
		return dbq.ListDetectionsParams{}, ErrBadFilter
	}
	ev := ""
	if f.Evaluated != nil {
		ev = "0"
		if *f.Evaluated {
			ev = "1"
		}
	}
	return dbq.ListDetectionsParams{Search: f.Search, Method: f.Method, Source: f.Source, Evaluated: ev}, nil
}

// Detections lists one page of the rules of living products that match the filter, in the
// order method, subject, pattern, product key, fingerprint. The bool says whether more pages follow.
func (s *Store) Detections(ctx context.Context, f DetectionFilter, page int64) ([]DetectionRow, bool, error) {
	p, err := f.params()
	if err != nil {
		return nil, false, err
	}
	p.PageLimit, p.PageOffset = PageSize+1, int32((Page(page)-1)*PageSize)
	rows, err := s.q.ListDetections(ctx, p)
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]DetectionRow, len(rows))
	for i, r := range rows {
		out[i] = DetectionRow{Fingerprint: r.Fingerprint, Product: ProductRef{Key: r.ProductKey, Name: r.ProductName},
			ServiceKey: r.ServiceKey, Source: r.Source, Method: r.Method, Subject: r.Subject, MatcherType: r.MatcherType,
			Pattern: r.Pattern, Constraints: r.Constraints, Attributes: r.Attributes, VersionCapture: r.VersionCapture,
			Evaluated: r.Evaluated}
		if r.Confidence.Valid {
			out[i].Confidence = &r.Confidence.Float64
		}
	}
	return out, more, nil
}

// DetectionCount is how many rules match a filter, and how many of them no scanner evaluates.
type DetectionCount struct {
	Total, NotEvaluated int64
}

// CountDetections counts the rules that match the filter, whatever the page.
func (s *Store) CountDetections(ctx context.Context, f DetectionFilter) (DetectionCount, error) {
	p, err := f.params()
	if err != nil {
		return DetectionCount{}, err
	}
	n, err := s.q.CountDetections(ctx, dbq.CountDetectionsParams{Search: p.Search, Method: p.Method, Source: p.Source,
		Evaluated: p.Evaluated})
	return DetectionCount{Total: n.Total, NotEvaluated: n.NotEvaluated}, db.CleanError(err)
}

// DetectionMethods gives every method some rule of a living product has, sorted.
func (s *Store) DetectionMethods(ctx context.Context) ([]string, error) {
	m, err := s.q.DetectionMethods(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	return m, nil
}

// NewestImports gives the newest import of each source, by source name; a source never
// imported has no entry.
func (s *Store) NewestImports(ctx context.Context) (map[string]ImportRow, error) {
	rows, err := s.q.NewestImports(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make(map[string]ImportRow, len(rows))
	for _, r := range rows {
		out[r.Source] = importRow(dbq.Import(r))
	}
	return out, nil
}

// CountImports is the number of imports in the history.
func (s *Store) CountImports(ctx context.Context) (int64, error) {
	n, err := s.q.CountImports(ctx)
	return n, db.CleanError(err)
}
