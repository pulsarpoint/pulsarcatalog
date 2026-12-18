// Package publish builds the snapshot PulsarProtect reads: the catalogue's joined tables
// in one JSON document of format pulsarcatalog/v1.
package publish

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// Format names the snapshot's format; a reader refuses another.
const Format = "pulsarcatalog/v1"

// GzipLevel is the level a snapshot file is compressed at. Measured 2026-12-07 on the first
// real snapshot (the dev database, 4,424,953 bytes of JSON; medians of 5 on the owner's Mac):
// level 6 gives 878,444 bytes in 73 ms, level 9 gives 874,732 bytes in 100 ms. A request
// publishes inline when the lock is free (an accept, a replaced-by change), so the 27 ms
// difference is inside a request; it is still negligible against the upload, and the smaller
// file wins.
const GzipLevel = gzip.BestCompression

// Snapshot is one published version of the catalogue. Every list is sorted and is an empty
// list, never null, in JSON. The JSON names are the contract with PulsarProtect.
type Snapshot struct {
	Format          string            `json:"format"`
	Version         int64             `json:"version"`        // set by the publisher
	CreatedAt       string            `json:"created_at"`     // set by the publisher, e.g. 2026-12-07T10:00:00.000Z
	ContentSHA256   string            `json:"content_sha256"` // ContentHash, set by the publisher
	Sources         map[string]string `json:"sources"`        // source → the version merged
	Vendors         []Vendor          `json:"vendors"`
	Categories      []Category        `json:"categories"`
	Products        []Product         `json:"products"`
	Services        []Service         `json:"services"`
	NetworkServices *[]NetworkService `json:"network_services,omitempty"`
	Rules           []Rule            `json:"rules"`
	PageRules       PageRules         `json:"page_rules"`
	Icons           []Icon            `json:"icons"` // the last field, so every other keeps its place
}

// NetworkService is one curated port protocol or service Nmap detects.
type NetworkService struct {
	Key              string        `json:"key"`
	Name             string        `json:"name"`
	Category         string        `json:"category"`
	Exposure         string        `json:"exposure"`
	Summary          string        `json:"summary"`
	NmapNames        []string      `json:"nmap_names"`
	ImplicitTLSNames []string      `json:"implicit_tls_names"`
	DefaultPorts     []DefaultPort `json:"default_ports"`
	Products         []string      `json:"products"`
	SecurityNotes    []string      `json:"security_notes"`
	Notices          []Notice      `json:"notices"`
}

// DefaultPort is reference port/transport/TLS metadata for display and search.
type DefaultPort struct {
	Port      int    `json:"port"`
	Transport string `json:"transport"`
	TLS       string `json:"tls"`
}

// Notice is an optional dated security notice attached to a network service.
type Notice struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	URL         string `json:"url,omitempty"`
}

// Icon is one icon file of the version: a product's (kind "product") or a vendor's (kind
// "vendor") icon, by the file name its icon field names. The file is the object
// IconKey(SHA256, ContentType) beside the version, which never changes; its size is Bytes. A
// reader joins a product or a vendor to its icon by kind and name. The list holds every icon a
// product or vendor of the snapshot names that a source brought, once per kind and name,
// sorted by kind and then name (byte order).
type Icon struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	Bytes       int64  `json:"bytes"`
	ContentType string `json:"content_type"` // image/svg+xml or image/png
}

// Vendor is a living vendor. ProviderKeys are host keys (exact, or a `*` glob) that
// attribute a host to the vendor.
type Vendor struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Website      string   `json:"website"`
	Icon         string   `json:"icon"`
	Aliases      []string `json:"aliases"`
	ProviderKeys []string `json:"provider_keys"`
}

// Category is one category, with the names of its groups.
type Category struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Groups   []string `json:"groups"`
	Priority int      `json:"priority"`
}

// Product is a living or retired product. Vendor is "" when it has none (or, for a retired
// product, when its vendor is retired too); ReplacedBy is "" when no replacement is known.
// Names are every name a source declares for it, Aliases every alias.
type Product struct {
	Key         string    `json:"key"`
	Name        string    `json:"name"`
	Vendor      string    `json:"vendor"`
	Description string    `json:"description"`
	Website     string    `json:"website"`
	Icon        string    `json:"icon"`
	SaaS        *bool     `json:"saas"`
	OSS         *bool     `json:"oss"`
	Protocol    bool      `json:"protocol"`
	Delivery    string    `json:"delivery,omitempty"`
	Categories  []int     `json:"categories"`
	Names       []string  `json:"names"`
	Aliases     []string  `json:"aliases"`
	CPEs        *[]string `json:"cpes,omitempty"`
	NmapAliases *[]string `json:"nmap_aliases,omitempty"`
	Retired     bool      `json:"retired"`
	ReplacedBy  string    `json:"replaced_by"`
}

// Service is a registry service of a product.
type Service struct {
	Key         string          `json:"key"`
	Product     string          `json:"product"`
	DisplayName string          `json:"display_name"`
	Types       []string        `json:"types"`
	Traits      []string        `json:"traits"`
	LegacyKeys  []string        `json:"legacy_keys"`
	Guidance    json.RawMessage `json:"guidance"`
}

// Rule is an evaluated detection rule of a method PulsarProtect runs in Go (GoMethods).
// Service is "" for a rule of no service; Confidence is a fraction of 1, null when the
// source gives none.
type Rule struct {
	Product        string          `json:"product"`
	Service        string          `json:"service"`
	Source         string          `json:"source"`
	Method         string          `json:"method"`
	Subject        string          `json:"subject"`
	MatcherType    string          `json:"matcher_type"`
	Pattern        string          `json:"pattern"`
	Constraints    json.RawMessage `json:"constraints"`
	Attributes     json.RawMessage `json:"attributes"`
	Confidence     *float64        `json:"confidence"`
	VersionCapture string          `json:"version_capture"`
}

// PageRules are the page methods' rules in the fork's own format: Technologies as the
// fork's technologies/*.json (keyed by the product's central name), Categories as its
// categories.json (keyed by the id as text).
type PageRules struct {
	Technologies map[string]Technology   `json:"technologies"`
	Categories   map[string]PageCategory `json:"categories"`
}

// Technology is one technology in the fork's format: "cats", "website", "icon", the
// relations and one key per page method.
type Technology map[string]any

// PageCategory is a category in the fork's categories.json shape. Groups are the names of
// the groups: the tables keep no group ids.
type PageCategory struct {
	Groups   []string `json:"groups"`
	Name     string   `json:"name"`
	Priority int      `json:"priority"`
}

// Report says what Build left out.
type Report struct {
	LeftOut          []LeftOutRule `json:"left_out"`
	RelationsLeftOut int           `json:"relations_left_out"`
}

// LeftOutRule is a rule Go cannot compile, with the compiler's message.
type LeftOutRule struct {
	Product string `json:"product"`
	Source  string `json:"source"`
	Method  string `json:"method"`
	Pattern string `json:"pattern"`
	Error   string `json:"error"`
}

// GoMethods are the detection methods PulsarProtect evaluates in Go; their evaluated rules
// are the snapshot's rules.
var GoMethods = []string{"asn", "certificate", "dns_label", "dns_record", "envelope_from", "generator_regex", "http",
	"mail_banner", "powered_by_regex", "probe", "ptr", "server_regex"}

// PageMethods are the detection methods the browser's engine evaluates on a page; their
// evaluated rules are the page rules.
var PageMethods = []string{"cookies", "css", "dom", "headers", "html", "js", "meta", "scriptSrc", "scripts", "text", "url", "xhr"}

// Options are the settings of a build.
type Options struct {
	// NonApplicationCPEs publishes a product's operating-system and hardware CPE names
	// (PC_PUBLISH_OS_CPES). Off, only the names of part "a" are published.
	NonApplicationCPEs bool
}

// Build reads the snapshot from the joined tables with q. For a consistent read, q works
// in one transaction. sources (source → the version merged) is copied in as it is. Version,
// CreatedAt and ContentSHA256 are left zero.
func Build(ctx context.Context, q *dbq.Queries, sources map[string]string, opts Options) (Snapshot, Report, error) {
	s := Snapshot{Format: Format, Sources: map[string]string{}}
	maps.Copy(s.Sources, sources)
	fail := func(what string, err error) (Snapshot, Report, error) {
		return Snapshot{}, Report{}, fmt.Errorf("publish: reading %s: %w", what, db.CleanError(err))
	}

	vendors, err := q.PublishVendors(ctx)
	if err != nil {
		return fail("vendors", err)
	}
	s.Vendors = make([]Vendor, 0, len(vendors))
	for _, v := range vendors {
		aliases, err := texts(v.Aliases)
		if err != nil {
			return fail("vendors", err)
		}
		keys, err := texts(v.ProviderKeys)
		if err != nil {
			return fail("vendors", err)
		}
		s.Vendors = append(s.Vendors, Vendor{Key: v.Key, Name: v.Name, Website: v.Website, Icon: v.Icon, Aliases: aliases, ProviderKeys: keys})
	}

	cats, err := q.PublishCategories(ctx)
	if err != nil {
		return fail("categories", err)
	}
	s.Categories = make([]Category, 0, len(cats))
	for _, c := range cats {
		groups, err := texts(c.GroupNames)
		if err != nil {
			return fail("categories", err)
		}
		s.Categories = append(s.Categories, Category{ID: int(c.ID), Name: c.Name, Groups: groups, Priority: int(c.Priority)})
	}

	if s.Products, err = products(ctx, q, opts); err != nil {
		return fail("products", err)
	}

	services, err := q.PublishServices(ctx)
	if err != nil {
		return fail("services", err)
	}
	s.Services = make([]Service, 0, len(services))
	for _, v := range services {
		sv := Service{Key: v.Key, Product: v.ProductKey, DisplayName: v.DisplayName, Guidance: object(v.Guidance)}
		for _, l := range []struct {
			dst *[]string
			raw json.RawMessage
		}{{&sv.Types, v.ServiceTypes}, {&sv.Traits, v.Traits}, {&sv.LegacyKeys, v.LegacyKeys}} {
			if *l.dst, err = texts(l.raw); err != nil {
				return fail("services", err)
			}
		}
		s.Services = append(s.Services, sv)
	}

	nsRows, err := q.PublishNetworkServices(ctx)
	if err != nil {
		return fail("network services", err)
	}
	nsList := make([]NetworkService, 0, len(nsRows))
	for _, r := range nsRows {
		ns := NetworkService{
			Key:      r.Key,
			Name:     r.Name,
			Category: r.Category,
			Exposure: r.Exposure,
			Summary:  r.Summary,
		}
		if ns.NmapNames, err = texts(r.NmapNames); err != nil {
			return fail("network services", err)
		}
		if ns.ImplicitTLSNames, err = texts(r.ImplicitTlsNames); err != nil {
			return fail("network services", err)
		}
		if ns.Products, err = texts(r.Products); err != nil {
			return fail("network services", err)
		}
		if err = json.Unmarshal(r.SecurityNotes, &ns.SecurityNotes); err != nil {
			return fail("network services", err)
		}
		if ns.SecurityNotes == nil {
			ns.SecurityNotes = []string{}
		}
		if err = json.Unmarshal(r.DefaultPorts, &ns.DefaultPorts); err != nil {
			return fail("network services", err)
		}
		if ns.DefaultPorts == nil {
			ns.DefaultPorts = []DefaultPort{}
		}
		slices.SortFunc(ns.DefaultPorts, func(a, b DefaultPort) int {
			return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Transport, b.Transport), strings.Compare(a.TLS, b.TLS))
		})
		if err = json.Unmarshal(r.Notices, &ns.Notices); err != nil {
			return fail("network services", err)
		}
		if ns.Notices == nil {
			ns.Notices = []Notice{}
		}
		nsList = append(nsList, ns)
	}
	slices.SortFunc(nsList, func(a, b NetworkService) int { return strings.Compare(a.Key, b.Key) })
	aliasOwner := make(map[string]string)
	for _, ns := range nsList {
		for _, alias := range ns.NmapNames {
			if prev, ok := aliasOwner[alias]; ok {
				return Snapshot{}, Report{}, fmt.Errorf("publish: network service %q: nmap_names %q is already claimed by network service %q", ns.Key, alias, prev)
			}
			aliasOwner[alias] = ns.Key
		}
	}
	s.NetworkServices = &nsList

	var rep Report
	rules, err := q.PublishRules(ctx, methodList(GoMethods))
	if err != nil {
		return fail("rules", err)
	}
	all := make([]Rule, 0, len(rules))
	for _, r := range rules {
		var conf *float64
		if r.Confidence.Valid {
			conf = &r.Confidence.Float64
		}
		all = append(all, Rule{Product: r.ProductKey, Service: r.ServiceKey, Source: r.Source, Method: r.Method, Subject: r.Subject,
			MatcherType: r.MatcherType, Pattern: r.Pattern, Constraints: object(r.Constraints), Attributes: object(r.Attributes),
			Confidence: conf, VersionCapture: r.VersionCapture})
	}
	s.Rules, rep.LeftOut = goCheck(all)

	if s.PageRules, rep.RelationsLeftOut, err = pageRules(ctx, q, s.Products, s.Categories); err != nil {
		return fail("page rules", err)
	}
	if s.Icons, err = icons(ctx, q, s.Products, s.Vendors); err != nil {
		return fail("icons", err)
	}
	return s, rep, nil
}

// icons is the snapshot's icon list: for every kind and name a product (kind product) or a
// vendor (kind vendor) of the snapshot names, the ref of the source that comes first in the
// order the fields have (source.FieldOrder: custom before Wappalyzer), when a source
// brought one. Sorted by kind, then name; never nil.
func icons(ctx context.Context, q *dbq.Queries, products []Product, vendors []Vendor) ([]Icon, error) {
	named := map[[2]string]bool{}
	for _, p := range products {
		if p.Icon != "" {
			named[[2]string{source.IconProduct, p.Icon}] = true
		}
	}
	for _, v := range vendors {
		if v.Icon != "" {
			named[[2]string{source.IconVendor, v.Icon}] = true
		}
	}
	rows, err := q.PublishIconRefs(ctx)
	if err != nil {
		return nil, err
	}
	rank := func(src string) int {
		if i := slices.Index(source.FieldOrder, src); i >= 0 {
			return i
		}
		return len(source.FieldOrder)
	}
	best := map[[2]string]dbq.PublishIconRefsRow{}
	for _, r := range rows {
		k := [2]string{r.Kind, r.Name}
		if !named[k] {
			continue
		}
		if b, ok := best[k]; !ok || rank(r.Source) < rank(b.Source) {
			best[k] = r
		}
	}
	out := make([]Icon, 0, len(best))
	for _, r := range best {
		out = append(out, Icon{Kind: r.Kind, Name: r.Name, SHA256: r.Sha256, Bytes: r.Bytes, ContentType: r.ContentType})
	}
	slices.SortFunc(out, func(a, b Icon) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// products reads every product, living and retired, with its names, aliases, categories,
// canonical product-level CPEs, and scoped Nmap aliases.
func products(ctx context.Context, q *dbq.Queries, opts Options) ([]Product, error) {
	rows, err := q.PublishProducts(ctx)
	if err != nil {
		return nil, err
	}
	names, err := q.PublishProductNames(ctx)
	if err != nil {
		return nil, err
	}
	aliases, err := q.PublishProductAliases(ctx)
	if err != nil {
		return nil, err
	}
	cats, err := q.PublishProductCategories(ctx)
	if err != nil {
		return nil, err
	}
	namesOf, aliasesOf, catsOf := map[string][]string{}, map[string][]string{}, map[string][]int{}
	for _, n := range names {
		namesOf[n.ProductKey] = append(namesOf[n.ProductKey], n.Name)
	}
	for _, a := range aliases {
		aliasesOf[a.ProductKey] = append(aliasesOf[a.ProductKey], a.Alias)
	}
	for _, c := range cats {
		catsOf[c.ProductKey] = append(catsOf[c.ProductKey], int(c.CategoryID))
	}

	cpesOf := map[string][]string{}
	nmapAliasesOf := map[string][]string{}
	cpeRows, err := q.PublishProductCPEs(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range cpeRows {
		if c.CpePart != "a" && !opts.NonApplicationCPEs {
			continue
		}
		pk, err := cpe.NewProductKey(c.CpePart, c.CpeVendor, c.CpeProduct)
		if err != nil {
			continue
		}
		cpesOf[c.ProductKey] = append(cpesOf[c.ProductKey], pk.FormattedString())
	}
	nmapRows, err := q.PublishProductNmapAliases(ctx)
	if err != nil {
		return nil, err
	}
	for _, na := range nmapRows {
		nmapAliasesOf[na.ProductKey] = append(nmapAliasesOf[na.ProductKey], na.Alias)
	}

	out := make([]Product, 0, len(rows))
	for _, p := range rows {
		c := sorted(cpesOf[p.Key])
		na := sorted(nmapAliasesOf[p.Key])
		prod := Product{Key: p.Key, Name: p.Name, Vendor: p.VendorKey, Description: p.Description, Website: p.Website,
			Icon: p.Icon, SaaS: boolOf(p.Saas), OSS: boolOf(p.Oss), Protocol: p.Protocol, Delivery: p.Delivery, Categories: sorted(catsOf[p.Key]),
			Names: sorted(namesOf[p.Key]), Aliases: sorted(aliasesOf[p.Key]),
			CPEs: &c, NmapAliases: &na,
			Retired: p.Retired, ReplacedBy: p.ReplacedBy}
		out = append(out, prod)
	}
	slices.SortFunc(out, func(a, b Product) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

// texts reads a JSON array of strings into a sorted list without repeats, never nil.
func texts(raw json.RawMessage) ([]string, error) {
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return sorted(out), nil
}

// sorted sorts a list and drops repeats; nil becomes an empty list.
func sorted[T cmp.Ordered](s []T) []T {
	if s == nil {
		return []T{}
	}
	slices.Sort(s)
	return slices.Compact(s)
}

// object gives the empty object for a missing JSON value.
func object(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`)
	}
	return raw
}

func boolOf(b sql.NullBool) *bool {
	if !b.Valid {
		return nil
	}
	return &b.Bool
}

// methodList is a list of method names as the queries take it (a JSON array).
func methodList(methods []string) json.RawMessage {
	b, err := json.Marshal(methods)
	if err != nil {
		panic(err) // a list of strings always encodes
	}
	return b
}

// Encode writes the snapshot as JSON, without HTML escaping (patterns are full of < and >).
func (s Snapshot) Encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// ContentHash is the lowercase hex SHA-256 of the snapshot's JSON with version, created_at
// and content_sha256 emptied: two snapshots of the same tables and sources have the same
// one. The JSON is canonical: every list is sorted by Build and maps are written with
// their keys sorted.
func (s Snapshot) ContentHash() string {
	s.Version, s.CreatedAt, s.ContentSHA256 = 0, "", ""
	b, err := s.Encode()
	if err != nil {
		panic("publish: the snapshot does not encode: " + err.Error()) // its values come from JSON and the tables
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
