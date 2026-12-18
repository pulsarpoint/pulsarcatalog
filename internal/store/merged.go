package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

// Known returns what earlier merges left: every product row, living and retired, with the
// names it carries in product_names (a retired row keeps the names of its last living
// merge), and every vendor key.
func (s *Store) Known(ctx context.Context) (merge.Known, error) {
	return known(ctx, s.q)
}

func known(ctx context.Context, q *dbq.Queries) (merge.Known, error) {
	rows, err := q.KnownProducts(ctx)
	if err != nil {
		return merge.Known{}, db.CleanError(err)
	}
	names, err := q.KnownProductNames(ctx)
	if err != nil {
		return merge.Known{}, db.CleanError(err)
	}
	vendors, err := q.VendorKeys(ctx)
	if err != nil {
		return merge.Known{}, db.CleanError(err)
	}
	namesOf := map[string][]string{}
	for _, n := range names {
		namesOf[n.ProductKey] = append(namesOf[n.ProductKey], n.Name)
	}
	k := merge.Known{Products: make([]merge.KnownProduct, 0, len(rows)), VendorKeys: vendors}
	for _, r := range rows {
		k.Products = append(k.Products, merge.KnownProduct{Key: r.Key, IdentityKey: r.IdentityKey, Name: r.Name,
			Names: namesOf[r.Key], Retired: r.Retired})
	}
	return k, nil
}

// Merge merges the stored records into the joined tables in one transaction, under the lock
// an import also takes, and returns the merge's report. The report and the counts go into
// the imports row importID (an import that was just stored), or, when importID is 0, into a
// new imports row of source "merge". When the merge fails nothing of it is written, and the
// imports row (the given one or a new "merge" row) gets status merge_failed and the error. A
// row of its own that StartMerge made gets its end here (an import's row keeps its own).
func (s *Store) Merge(ctx context.Context, importID int64, now time.Time) (merge.Report, error) {
	now = now.UTC().Truncate(time.Millisecond)
	rep, err := s.mergeTx(ctx, importID, now)
	if err == nil {
		return rep, nil
	}
	// Recorded even when ctx has ended (a cancelled merge is a failed merge); the one
	// statement has no time bound of its own, as no largest case is measured.
	if ferr := s.recordFailure(context.WithoutCancel(ctx), importID, now, err); ferr != nil {
		return merge.Report{}, fmt.Errorf("%w (recording the failure: %v)", err, ferr)
	}
	return merge.Report{}, err
}

func (s *Store) mergeTx(ctx context.Context, importID int64, now time.Time) (merge.Report, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return merge.Report{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return merge.Report{}, db.CleanError(err)
	}
	rep, err := s.mergeIn(ctx, s.q.WithTx(tx), importID, now)
	if err != nil {
		return merge.Report{}, err
	}
	if err := tx.Commit(); err != nil {
		return merge.Report{}, db.CleanError(err)
	}
	return rep, nil
}

// mergeIn is the merge inside the caller's transaction (q is bound to it), which holds the
// catalogue lock: an accept merges in its own transaction, so the accept and its merge are
// committed together or not at all. It does not commit and records no failure.
func (s *Store) mergeIn(ctx context.Context, q *dbq.Queries, importID int64, now time.Time) (merge.Report, error) {
	recs, err := records(ctx, q)
	if err != nil {
		return merge.Report{}, err
	}
	kn, err := known(ctx, q)
	if err != nil {
		return merge.Report{}, err
	}
	res, err := merge.Merge(recs, kn)
	if err != nil {
		return merge.Report{}, err
	}
	if err := s.writeResult(ctx, q, res, now); err != nil {
		return merge.Report{}, err
	}
	links, err := q.ReplacedByRetiredTargets(ctx)
	if err != nil {
		return merge.Report{}, db.CleanError(err)
	}
	res.Report.ReplacedByRetiredTargets = make([]merge.ReplacedLink, len(links))
	for i, l := range links {
		res.Report.ReplacedByRetiredTargets[i] = merge.ReplacedLink{Key: l.Key, Target: l.Target}
	}
	counts := res.Report.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	countsJSON, err := json.Marshal(counts)
	if err != nil {
		return merge.Report{}, fmt.Errorf("merge: %w", err)
	}
	report, err := json.Marshal(res.Report)
	if err != nil {
		return merge.Report{}, fmt.Errorf("merge: %w", err)
	}
	if importID == 0 {
		if _, err := q.InsertMergeImport(ctx, dbq.InsertMergeImportParams{StartedAt: now, FinishedAt: finished(now),
			Status: "merged", Counts: countsJSON, Report: report}); err != nil {
			return merge.Report{}, fmt.Errorf("merge: writing the imports row: %w", db.CleanError(err))
		}
	} else {
		n, err := q.FinishMerge(ctx, dbq.FinishMergeParams{ID: importID, Counts: countsJSON, Report: report, FinishedAt: finished(now)})
		if err != nil {
			return merge.Report{}, fmt.Errorf("merge: writing the imports row: %w", db.CleanError(err))
		}
		if n == 0 {
			return merge.Report{}, fmt.Errorf("merge: import %d does not exist", importID)
		}
	}
	if err := q.DeleteStaleCatalogueSourceHeads(ctx); err != nil {
		return merge.Report{}, fmt.Errorf("merge: recording source heads: %w", db.CleanError(err))
	}
	if err := q.SyncCatalogueSourceHeads(ctx, now); err != nil {
		return merge.Report{}, fmt.Errorf("merge: recording source heads: %w", db.CleanError(err))
	}
	// a publish follows every merge (it finds out whether the content changed)
	if err := q.SetPublishPending(ctx); err != nil {
		return merge.Report{}, fmt.Errorf("merge: %w", db.CleanError(err))
	}
	return res.Report, nil
}

func finished(now time.Time) sql.NullTime { return sql.NullTime{Time: now, Valid: true} }

// recordFailure marks the merge failed in a statement of its own, after the merge's
// transaction was rolled back.
func (s *Store) recordFailure(ctx context.Context, importID int64, now time.Time, failure error) error {
	if importID == 0 {
		_, err := s.q.InsertMergeImport(ctx, dbq.InsertMergeImportParams{StartedAt: now, FinishedAt: finished(now),
			Status: "merge_failed", Counts: json.RawMessage(`{}`), Report: json.RawMessage(`{}`), Error: failure.Error()})
		return db.CleanError(err)
	}
	return db.CleanError(s.q.FailMerge(ctx, dbq.FailMergeParams{ID: importID, Error: failure.Error(), FinishedAt: finished(now)}))
}

// The rows the merge writes, as jsonb_to_recordset reads them: the JSON names are the
// column names of the queries' record definitions.
type (
	vendorRow struct {
		Key          string   `json:"key"`
		Name         string   `json:"name"`
		Description  string   `json:"description"`
		Website      string   `json:"website"`
		Country      string   `json:"country"`
		Icon         string   `json:"icon"`
		CPEVendors   []string `json:"cpe_vendors"`
		ProviderKeys []string `json:"provider_keys"`
		Aliases      []string `json:"aliases"`
		Sources      []string `json:"sources"`
	}
	productRow struct {
		Key               string         `json:"key"`
		IdentityKey       string         `json:"identity_key"`
		VendorKey         string         `json:"vendor_key"`
		Name              string         `json:"name"`
		NameFrom          string         `json:"name_from"`
		Description       string         `json:"description"`
		Website           string         `json:"website"`
		Icon              string         `json:"icon"`
		SaaS              *bool          `json:"saas"`
		OSS               *bool          `json:"oss"`
		Protocol          bool           `json:"protocol"`
		Delivery          string         `json:"delivery"`
		Pricing           []string       `json:"pricing"`
		CPEVendor         string         `json:"cpe_vendor"`
		CPEProduct        string         `json:"cpe_product"`
		CPEPart           string         `json:"cpe_part"`
		Sources           []string       `json:"sources"`
		Methods           map[string]int `json:"methods"`
		DetectionCount    int            `json:"detection_count"`
		ServiceCount      int            `json:"service_count"`
		DisagreementCount int            `json:"disagreement_count"`
	}
	nameRow struct {
		ProductKey string `json:"product_key"`
		Name       string `json:"name"`
		Source     string `json:"source"`
	}
	aliasRow struct {
		ProductKey string `json:"product_key"`
		Alias      string `json:"alias"`
		Source     string `json:"source"`
	}
	productCPERow struct {
		CPEPart    string `json:"cpe_part"`
		CPEVendor  string `json:"cpe_vendor"`
		CPEProduct string `json:"cpe_product"`
		ProductKey string `json:"product_key"`
		Source     string `json:"source"`
	}
	productNmapAliasRow struct {
		Normalized string `json:"normalized"`
		Alias      string `json:"alias"`
		ProductKey string `json:"product_key"`
	}
	serviceRow struct {
		Key          string          `json:"key"`
		ProductKey   string          `json:"product_key"`
		DisplayName  string          `json:"display_name"`
		ServiceTypes []string        `json:"service_types"`
		Traits       []string        `json:"traits"`
		LegacyKeys   []string        `json:"legacy_keys"`
		Guidance     json.RawMessage `json:"guidance"`
		RangeCount   int             `json:"range_count"`
		RangeFeeds   []string        `json:"range_feeds"`
	}
	productCategoryRow struct {
		ProductKey string `json:"product_key"`
		CategoryID int    `json:"category_id"`
	}
	relationRow struct {
		ProductKey string `json:"product_key"`
		Kind       string `json:"kind"`
		Target     string `json:"target"`
		TargetKey  string `json:"target_key"` // "" = none, written as NULL
		TargetName string `json:"target_name"`
		Confidence *int   `json:"confidence"`
		Version    string `json:"version"`
	}
	sourceRecordRow struct {
		ProductKey string `json:"product_key"`
		Source     string `json:"source"`
		RecordKind string `json:"record_kind"`
		RecordKey  string `json:"record_key"`
	}
	fieldRow struct {
		OwnerKind string `json:"owner_kind"`
		OwnerKey  string `json:"owner_key"`
		Field     string `json:"field"`
		Source    string `json:"source"`
		Value     string `json:"value"`
		Wins      bool   `json:"wins"`
	}
	categoryRow struct {
		ID         int      `json:"id"`
		Name       string   `json:"name"`
		GroupNames []string `json:"group_names"`
		Priority   int      `json:"priority"`
		Source     string   `json:"source"`
	}
	detectionRow struct {
		Fingerprint    string          `json:"fingerprint"`
		ProductKey     string          `json:"product_key"`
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
		Evaluated      bool            `json:"evaluated"`
		RecordKind     string          `json:"record_kind"`
		RecordKey      string          `json:"record_key"`
	}
	networkServiceRow struct {
		Key              string              `json:"key"`
		Name             string              `json:"name"`
		Category         string              `json:"category"`
		Exposure         string              `json:"exposure"`
		Summary          string              `json:"summary"`
		ImplicitTLSNames []string            `json:"implicit_tls_names"`
		DefaultPorts     []local.DefaultPort `json:"default_ports"`
		Products         []string            `json:"products"`
		SecurityNotes    []string            `json:"security_notes"`
		Notices          []local.Notice      `json:"notices"`
	}
	networkServiceAliasRow struct {
		Alias      string `json:"alias"`
		ServiceKey string `json:"service_key"`
	}
	nmapEntryRow struct {
		Kind               string              `json:"kind"`
		Key                string              `json:"key"`
		DisplayName        string              `json:"display_name"`
		CPEVendor          string              `json:"cpe_vendor"`
		CPEProduct         string              `json:"cpe_product"`
		MatchCount         int                 `json:"match_count"`
		SoftmatchCount     int                 `json:"softmatch_count"`
		Services           []string            `json:"services"`
		EvidenceLines      []nmap.EvidenceLine `json:"evidence_lines"`
		SingleCPENames     []string            `json:"single_cpe_names"`
		CoOccurringCPEs    []string            `json:"co_occurring_cpes"`
		LinesWithNoAppCPE  int                 `json:"lines_with_no_app_cpe"`
		LinesWithDynamic   int                 `json:"lines_with_dynamic_cpe"`
		LinesWithMultiCPE  int                 `json:"lines_with_multi_cpe"`
		ApprovedProductKey string              `json:"approved_product_key"`
		ApprovedVia        string              `json:"approved_via"`
		Resolution         string              `json:"resolution"`
		InferredProductKey string              `json:"inferred_product_key"`
		ResolutionDetail   string              `json:"resolution_detail"`
		Ignored            bool                `json:"ignored"`
		IgnoreReason       string              `json:"ignore_reason"`
		IgnoreNote         string              `json:"ignore_note"`
	}
)

// writeResult writes one merge's result into the joined tables with q, which works in the
// merge's transaction. The order matters: retiring first frees identity keys, vendors come
// before the products that name them, and products before the rows that name them.
func (s *Store) writeResult(ctx context.Context, q *dbq.Queries, res merge.Result, now time.Time) error {
	vendorKeys := make([]string, 0, len(res.Vendors))
	isVendor := map[string]bool{}
	for _, v := range res.Vendors {
		vendorKeys = append(vendorKeys, v.Key)
		isVendor[v.Key] = true
	}
	productKeys := make([]string, 0, len(res.Products))
	for _, p := range res.Products {
		if p.VendorKey != "" && !isVendor[p.VendorKey] {
			return fmt.Errorf("merge: product %q names vendor %q, which the merge did not give", p.Key, p.VendorKey)
		}
		productKeys = append(productKeys, p.Key)
	}
	isProduct := make(map[string]bool, len(productKeys))
	for _, k := range productKeys {
		isProduct[k] = true
	}
	for _, d := range res.Detections {
		if !isProduct[d.ProductKey] {
			return fmt.Errorf("merge: detection %s names product %q, which the merge did not give", d.Fingerprint(), d.ProductKey)
		}
	}

	// what the detections say of each product
	methods := map[string]map[string]int{}
	evaluated := map[string]int{}
	for _, d := range res.Detections {
		if !d.Evaluated {
			continue
		}
		if methods[d.ProductKey] == nil {
			methods[d.ProductKey] = map[string]int{}
		}
		methods[d.ProductKey][d.Method]++
		evaluated[d.ProductKey]++
	}

	var (
		vendors         = make([]vendorRow, 0, len(res.Vendors))
		products        = make([]productRow, 0, len(res.Products))
		names           = []nameRow{}
		aliases         = []aliasRow{}
		productCPEs     = []productCPERow{}
		productNmapAls  = []productNmapAliasRow{}
		services        = []serviceRow{}
		productCats     = []productCategoryRow{}
		relations       = []relationRow{}
		sourceRecords   = []sourceRecordRow{}
		fields          = []fieldRow{}
		categories      = make([]categoryRow, 0, len(res.Categories))
		detections      = make([]detectionRow, 0, len(res.Detections))
		fingerprints    = make([]string, 0, len(res.Detections))
		networkServices = make([]networkServiceRow, 0, len(res.NetworkServices))
		nsAliases       = []networkServiceAliasRow{}
		nsKeys          = make([]string, 0, len(res.NetworkServices))
	)
	for _, v := range res.Vendors {
		vendors = append(vendors, vendorRow{Key: v.Key, Name: v.Name, Description: v.Description, Website: v.Website,
			Country: v.Country, Icon: v.Icon, CPEVendors: list(v.CPEVendors), ProviderKeys: list(v.ProviderKeys),
			Aliases: list(v.Aliases), Sources: list(v.Sources)})
		for _, f := range v.Fields {
			fields = append(fields, fieldRow{OwnerKind: "vendor", OwnerKey: v.Key, Field: f.Field, Source: f.Source, Value: f.Value, Wins: f.Wins})
		}
	}
	for _, p := range res.Products {
		m := methods[p.Key]
		if m == nil {
			m = map[string]int{}
		}
		products = append(products, productRow{Key: p.Key, IdentityKey: p.IdentityKey, VendorKey: p.VendorKey, Name: p.Name,
			NameFrom: p.NameFrom, Description: p.Description, Website: p.Website, Icon: p.Icon, SaaS: p.SaaS, OSS: p.OSS,
			Protocol: p.Protocol, Delivery: p.Delivery, Pricing: list(p.Pricing), CPEVendor: p.CPEVendor, CPEProduct: p.CPEProduct, CPEPart: cmp.Or(p.CPEPart, "a"),
			Sources: list(p.Sources), Methods: m, DetectionCount: evaluated[p.Key], ServiceCount: len(p.Services),
			DisagreementCount: disagreements(p.Fields)})
		for _, n := range p.Names {
			names = append(names, nameRow{ProductKey: p.Key, Name: n.Name, Source: n.Source})
		}
		for _, a := range p.Aliases {
			aliases = append(aliases, aliasRow{ProductKey: p.Key, Alias: a.Name, Source: a.Source})
		}
		for _, c := range p.CPEs {
			productCPEs = append(productCPEs, productCPERow{CPEPart: cmp.Or(c.Part, "a"), CPEVendor: c.Vendor, CPEProduct: c.Product, ProductKey: p.Key, Source: c.Source})
		}
		for _, na := range p.NmapAliases {
			productNmapAls = append(productNmapAls, productNmapAliasRow{Normalized: na.Normalized, Alias: na.Alias, ProductKey: p.Key})
		}
		for _, sv := range p.Services {
			services = append(services, serviceRow{Key: sv.Key, ProductKey: p.Key, DisplayName: sv.DisplayName,
				ServiceTypes: list(sv.Types), Traits: list(sv.Traits), LegacyKeys: list(sv.LegacyKeys),
				Guidance: object(sv.Guidance), RangeCount: sv.RangeCount, RangeFeeds: list(sv.RangeFeeds)})
		}
		for _, c := range p.Categories {
			productCats = append(productCats, productCategoryRow{ProductKey: p.Key, CategoryID: c})
		}
		for _, r := range p.Relations {
			relations = append(relations, relationRow{ProductKey: p.Key, Kind: r.Kind, Target: r.Target, TargetKey: r.TargetKey,
				TargetName: r.TargetName, Confidence: r.Confidence, Version: r.Version})
		}
		for _, r := range p.Records {
			sourceRecords = append(sourceRecords, sourceRecordRow{ProductKey: p.Key, Source: r.Source, RecordKind: r.Kind, RecordKey: r.Key})
		}
		for _, f := range p.Fields {
			fields = append(fields, fieldRow{OwnerKind: "product", OwnerKey: p.Key, Field: f.Field, Source: f.Source, Value: f.Value, Wins: f.Wins})
		}
	}
	for _, c := range res.Categories {
		categories = append(categories, categoryRow{ID: c.ID, Name: c.Name, GroupNames: list(c.Groups), Priority: c.Priority, Source: c.Source})
	}
	for _, d := range res.Detections {
		fp := d.Fingerprint()
		fingerprints = append(fingerprints, fp)
		detections = append(detections, detectionRow{Fingerprint: fp, ProductKey: d.ProductKey, ServiceKey: d.ServiceKey,
			Source: d.Source, Method: d.Method, Subject: d.Subject, MatcherType: d.MatcherType, Pattern: d.Pattern,
			Constraints: object(d.Constraints), Attributes: object(d.Attributes), Confidence: d.Confidence,
			VersionCapture: d.VersionCapture, Raw: d.Raw, Evaluated: d.Evaluated, RecordKind: d.RecordKind, RecordKey: d.RecordKey})
	}

	for _, ns := range res.NetworkServices {
		nsKeys = append(nsKeys, ns.Key)
		ports := ns.DefaultPorts
		if ports == nil {
			ports = []local.DefaultPort{}
		}
		notices := ns.Notices
		if notices == nil {
			notices = []local.Notice{}
		}
		networkServices = append(networkServices, networkServiceRow{
			Key:              ns.Key,
			Name:             ns.Name,
			Category:         ns.Category,
			Exposure:         ns.Exposure,
			Summary:          ns.Summary,
			ImplicitTLSNames: list(ns.ImplicitTLSNames),
			DefaultPorts:     ports,
			Products:         list(ns.Products),
			SecurityNotes:    list(ns.SecurityNotes),
			Notices:          notices,
		})
		for _, alias := range ns.NmapNames {
			nsAliases = append(nsAliases, networkServiceAliasRow{Alias: alias, ServiceKey: ns.Key})
		}
	}

	nmapEntries := make([]nmapEntryRow, 0, len(res.NmapEntries))
	for _, ne := range res.NmapEntries {
		ev := ne.EvidenceLines
		if ev == nil {
			ev = []nmap.EvidenceLine{}
		}
		nmapEntries = append(nmapEntries, nmapEntryRow{
			Kind:               ne.Kind,
			Key:                ne.Key,
			DisplayName:        ne.DisplayName,
			CPEVendor:          ne.CPEVendor,
			CPEProduct:         ne.CPEProduct,
			MatchCount:         ne.MatchCount,
			SoftmatchCount:     ne.SoftmatchCount,
			Services:           list(ne.Services),
			EvidenceLines:      ev,
			SingleCPENames:     list(ne.SingleCPENames),
			CoOccurringCPEs:    list(ne.CoOccurringCPEs),
			LinesWithNoAppCPE:  ne.LinesWithNoAppCPE,
			LinesWithDynamic:   ne.LinesWithDynamic,
			LinesWithMultiCPE:  ne.LinesWithMultiCPE,
			ApprovedProductKey: ne.ApprovedProductKey,
			ApprovedVia:        ne.ApprovedVia,
			Resolution:         ne.Resolution,
			InferredProductKey: ne.InferredProductKey,
			ResolutionDetail:   ne.ResolutionDetail,
			Ignored:            ne.Ignored,
			IgnoreReason:       ne.IgnoreReason,
			IgnoreNote:         ne.IgnoreNote,
		})
	}

	var docs struct {
		vendorKeys, productKeys, vendors, products, names, aliases, productCPEs, productNmapAls, services, productCats, relations,
		sourceRecords, fields, categories, detections, fingerprints, nsKeys, networkServices, nsAliases, nmapEntries json.RawMessage
	}
	for _, e := range []struct {
		dst *json.RawMessage
		v   any
	}{
		{&docs.vendorKeys, vendorKeys}, {&docs.productKeys, productKeys}, {&docs.vendors, vendors}, {&docs.products, products},
		{&docs.names, names}, {&docs.aliases, aliases}, {&docs.productCPEs, productCPEs}, {&docs.productNmapAls, productNmapAls},
		{&docs.services, services}, {&docs.productCats, productCats},
		{&docs.relations, relations}, {&docs.sourceRecords, sourceRecords}, {&docs.fields, fields},
		{&docs.categories, categories}, {&docs.detections, detections}, {&docs.fingerprints, fingerprints},
		{&docs.nsKeys, nsKeys}, {&docs.networkServices, networkServices}, {&docs.nsAliases, nsAliases},
		{&docs.nmapEntries, nmapEntries},
	} {
		b, err := json.Marshal(e.v)
		if err != nil {
			return fmt.Errorf("merge: %w", err)
		}
		*e.dst = b
	}

	steps := []struct {
		what string
		run  func() error
	}{
		// retire what the result does not have; this frees living identity keys
		{"retired products", func() error {
			return q.RetireProducts(ctx, dbq.RetireProductsParams{Now: now, Keys: docs.productKeys})
		}},
		{"retired vendors", func() error { return q.RetireVendors(ctx, dbq.RetireVendorsParams{Now: now, Keys: docs.vendorKeys}) }},
		{"vendors", func() error { return q.UpsertVendors(ctx, docs.vendors) }},
		// a product that is living after this merge has no replaced_by (only a retired one has);
		// one that was retired and came back loses its link, and the log says so
		{"replaced by", func() error {
			cleared, err := q.ClearReplacedByOfLiving(ctx, docs.productKeys)
			if err != nil {
				return err
			}
			for _, k := range cleared {
				if err := q.InsertReplacedByLog(ctx, dbq.InsertReplacedByLogParams{Key: k, By: "merge", At: now}); err != nil {
					return err
				}
			}
			return nil
		}},
		{"products", func() error {
			if err := q.ParkIdentityKeys(ctx, docs.products); err != nil {
				return err
			}
			if err := q.UpsertProducts(ctx, dbq.UpsertProductsParams{Now: now, Rows: docs.products}); err != nil {
				return err
			}
			return q.ClearRetiredCounts(ctx)
		}},
		// a retired row keeps its names, so a name that returns finds it again
		{"product names", func() error {
			if err := q.DeleteLivingProductNames(ctx); err != nil {
				return err
			}
			return q.InsertProductNames(ctx, docs.names)
		}},
		{"product services", func() error { return replace(ctx, q.DeleteProductServices, q.InsertProductServices, docs.services) }},
		{"product aliases", func() error { return replace(ctx, q.DeleteProductAliases, q.InsertProductAliases, docs.aliases) }},
		{"product cpes", func() error { return replace(ctx, q.DeleteProductCPEs, q.InsertProductCPEs, docs.productCPEs) }},
		{"product nmap aliases", func() error {
			return replace(ctx, q.DeleteProductNmapAliases, q.InsertProductNmapAliases, docs.productNmapAls)
		}},
		{"product categories", func() error {
			return replace(ctx, q.DeleteProductCategories, q.InsertProductCategories, docs.productCats)
		}},
		{"product relations", func() error {
			return replace(ctx, q.DeleteProductRelations, q.InsertProductRelations, docs.relations)
		}},
		{"product source records", func() error {
			return replace(ctx, q.DeleteProductSourceRecords, q.InsertProductSourceRecords, docs.sourceRecords)
		}},
		{"field values", func() error { return replace(ctx, q.DeleteFieldValues, q.InsertFieldValues, docs.fields) }},
		{"categories", func() error { return replace(ctx, q.DeleteCategories, q.InsertCategories, docs.categories) }},
		{"network services", func() error {
			if err := q.DeleteNetworkServicesNotIn(ctx, docs.nsKeys); err != nil {
				return err
			}
			return q.UpsertNetworkServices(ctx, dbq.UpsertNetworkServicesParams{Rows: docs.networkServices, At: now})
		}},
		{"network service aliases", func() error {
			return replace(ctx, q.DeleteAllNetworkServiceAliases, q.InsertNetworkServiceAliases, docs.nsAliases)
		}},
		{"nmap entries", func() error {
			return replace(ctx, q.DeleteNmapEntries, q.InsertNmapEntries, docs.nmapEntries)
		}},
	}
	for _, st := range steps {
		if err := st.run(); err != nil {
			return fmt.Errorf("merge: writing %s: %w", st.what, db.CleanError(err))
		}
	}
	if s.beforeDetections != nil {
		if err := s.beforeDetections(); err != nil {
			return fmt.Errorf("merge: writing detections: %w", err)
		}
	}
	if err := q.DeleteDetectionsNotIn(ctx, docs.fingerprints); err != nil {
		return fmt.Errorf("merge: writing detections: %w", db.CleanError(err))
	}
	if err := q.UpsertDetections(ctx, docs.detections); err != nil {
		return fmt.Errorf("merge: writing detections: %w", db.CleanError(err))
	}
	return nil
}

// replace deletes every row of a table and inserts rows.
func replace(ctx context.Context, del func(context.Context) error, ins func(context.Context, json.RawMessage) error, rows json.RawMessage) error {
	if err := del(ctx); err != nil {
		return err
	}
	return ins(ctx, rows)
}

// disagreements is the number of fields with more than one distinct value.
func disagreements(fields []merge.FieldValue) int {
	values := map[string]map[string]bool{}
	for _, f := range fields {
		if values[f.Field] == nil {
			values[f.Field] = map[string]bool{}
		}
		values[f.Field][f.Value] = true
	}
	n := 0
	for _, vs := range values {
		if len(vs) > 1 {
			n++
		}
	}
	return n
}

// list gives an empty list for nil, as a NOT NULL array column wants.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// object gives the empty object for a missing JSON value, as a NOT NULL jsonb column wants.
func object(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`)
	}
	return raw
}
