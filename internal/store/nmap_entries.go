package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	namerules "github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
)

// ErrClaimConflict is returned when mapping or creating a product would conflict with an
// existing approved or already-contested CPE or Nmap alias claim.
var ErrClaimConflict = errors.New("claim conflicts with another living product")

// ErrBadInput is returned when a mutation payload fails input validation.
var ErrBadInput = errors.New("invalid input")

// NmapEntry is one materialized raw Nmap probe entry with separate approved ownership,
// inferred/diagnostic resolution, and orthogonal ignore state.
type NmapEntry struct {
	Kind                string              `json:"kind"`
	Key                 string              `json:"key"`
	DisplayName         string              `json:"display_name"`
	CPEVendor           string              `json:"cpe_vendor"`
	CPEProduct          string              `json:"cpe_product"`
	MatchCount          int                 `json:"match_count"`
	SoftmatchCount      int                 `json:"softmatch_count"`
	Services            []string            `json:"services"`
	EvidenceLines       []nmap.EvidenceLine `json:"evidence_lines"`
	SingleCPENames      []string            `json:"single_cpe_names"`
	CoOccurringCPEs     []string            `json:"co_occurring_cpes"`
	LinesWithNoAppCPE   int                 `json:"lines_with_no_app_cpe"`
	LinesWithDynamicCPE int                 `json:"lines_with_dynamic_cpe"`
	LinesWithMultiCPE   int                 `json:"lines_with_multi_cpe"`
	ApprovedProductKey  string              `json:"approved_product_key"`
	ApprovedProductName string              `json:"approved_product_name"`
	ApprovedVia         string              `json:"approved_via"`
	Resolution          string              `json:"resolution"`
	InferredProductKey  string              `json:"inferred_product_key"`
	InferredProductName string              `json:"inferred_product_name"`
	ResolutionDetail    string              `json:"resolution_detail"`
	Ignored             bool                `json:"ignored"`
	IgnoreReason        string              `json:"ignore_reason"`
	IgnoreNote          string              `json:"ignore_note"`
}

// NmapFilter filters and sorts /nmap-mappings listings.
type NmapFilter struct {
	Kind        string // "", "cpe", "product_name"
	Resolution  string // "", "unmatched", "needs_review", "inferred", "approved", "contested", "ambiguous_evidence", "disagreement", "inferred_cpe", "inferred_name", "unapproved"
	IgnoredMode string // "" or "active" (default: not ignored), "only", "all"
	Service     string
	Search      string
	Sort        string // "" or "matches", "name"
}

func (f NmapFilter) check() error {
	switch f.Kind {
	case "", nmap.KindCPE, nmap.KindProductName:
	default:
		return ErrBadFilter
	}
	switch f.Resolution {
	case "", "approved", "inferred_cpe", "inferred_name", "contested", "ambiguous_evidence",
		"disagreement", "unmatched", "needs_review", "inferred", "unapproved":
	default:
		return ErrBadFilter
	}
	switch f.IgnoredMode {
	case "", "active", "only", "all":
	default:
		return ErrBadFilter
	}
	switch f.Sort {
	case "", "matches", "name":
	default:
		return ErrBadFilter
	}
	return nil
}

// NmapSummary holds summary counts across all materialized nmap_entries.
type NmapSummary struct {
	Total              int64 `json:"total"`
	CPEs               int64 `json:"cpes"`
	ProductNames       int64 `json:"product_names"`
	Approved           int64 `json:"approved"`
	Inferred           int64 `json:"inferred"`
	NeedsReview        int64 `json:"needs_review"`
	Conflicts          int64 `json:"conflicts"`
	Unmatched          int64 `json:"unmatched"`
	Ignored            int64 `json:"ignored"`
	IgnoredAndApproved int64 `json:"ignored_and_approved"`
}

// NmapEntryList is one paginated page of Nmap entries with summary and service facets.
type NmapEntryList struct {
	Items    []NmapEntry `json:"items"`
	Page     int64       `json:"page"`
	PageSize int         `json:"page_size"`
	HasMore  bool        `json:"has_more"`
	Total    int64       `json:"total"`
	Summary  NmapSummary `json:"summary"`
	Services []string    `json:"services"`
}

// MapNmapEntryRequest maps a raw Nmap entry to an existing living product by updating its
// local definition (cpe_vendor/cpe_product/cpe_aliases and/or nmap_aliases).
type MapNmapEntryRequest struct {
	Kind       string   `json:"kind"`
	Key        string   `json:"key"`
	ProductKey string   `json:"product_key"`
	AddCPE     string   `json:"add_cpe,omitempty"`
	AddAliases []string `json:"add_aliases,omitempty"`
}

// CreateProductFromNmapRequest creates a new curated local product from a raw Nmap entry.
type CreateProductFromNmapRequest struct {
	Kind       string        `json:"kind"`
	Key        string        `json:"key"`
	Definition local.Product `json:"definition"`
}

// ListNmapEntries returns one filtered, paginated page of materialized nmap_entries.
func (s *Store) ListNmapEntries(ctx context.Context, f NmapFilter, page int64) (NmapEntryList, error) {
	if err := f.check(); err != nil {
		return NmapEntryList{}, err
	}
	p := Page(page)
	rows, err := s.q.ListNmapEntries(ctx, dbq.ListNmapEntriesParams{
		Kind:        f.Kind,
		Resolution:  f.Resolution,
		IgnoredMode: f.IgnoredMode,
		Service:     f.Service,
		Search:      f.Search,
		Sort:        f.Sort,
		PageLimit:   PageSize + 1,
		PageOffset:  int32((p - 1) * PageSize),
	})
	if err != nil {
		return NmapEntryList{}, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	total, err := s.q.CountNmapEntries(ctx, dbq.CountNmapEntriesParams{
		Kind:        f.Kind,
		Resolution:  f.Resolution,
		IgnoredMode: f.IgnoredMode,
		Service:     f.Service,
		Search:      f.Search,
	})
	if err != nil {
		return NmapEntryList{}, db.CleanError(err)
	}
	sum, err := s.NmapSummary(ctx)
	if err != nil {
		return NmapEntryList{}, err
	}
	svcs, err := s.q.NmapEntryServices(ctx)
	if err != nil {
		return NmapEntryList{}, db.CleanError(err)
	}
	if svcs == nil {
		svcs = []string{}
	}
	items := make([]NmapEntry, len(rows))
	for i, r := range rows {
		items[i] = nmapEntryFromListRow(r)
	}
	return NmapEntryList{
		Items:    items,
		Page:     p,
		PageSize: PageSize,
		HasMore:  more,
		Total:    total,
		Summary:  sum,
		Services: svcs,
	}, nil
}

// NmapEntryByKey returns one materialized Nmap entry, or ErrNotFound.
func (s *Store) NmapEntryByKey(ctx context.Context, kind, key string) (NmapEntry, error) {
	r, err := s.q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key})
	if errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, ErrNotFound
	}
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	return nmapEntryFromKeyRow(r), nil
}

// NmapSummary returns aggregate counts for /nmap-mappings and navigation badges.
func (s *Store) NmapSummary(ctx context.Context) (NmapSummary, error) {
	r, err := s.q.NmapEntrySummary(ctx)
	if err != nil {
		return NmapSummary{}, db.CleanError(err)
	}
	return NmapSummary{
		Total:              r.Total,
		CPEs:               r.Cpes,
		ProductNames:       r.ProductNames,
		Approved:           r.Approved,
		Inferred:           r.Inferred,
		NeedsReview:        r.NeedsReview,
		Conflicts:          r.Conflicts,
		Unmatched:          r.Unmatched,
		Ignored:            r.Ignored,
		IgnoredAndApproved: r.IgnoredAndApproved,
	}, nil
}

// MapNmapEntryToProduct maps a raw Nmap entry to an existing living product by updating
// its local product definition, clearing any ignore for (kind, key), running Merge inside
// the same transaction under lockCatalogue, and rolling back if any claimed CPE or Nmap
// alias collides with another living product (including already-contested claims).
//
// If the entry is already approved on a different product, MapNmapEntryToProduct atomically
// removes the entry's own claim from the previous owner's local definition before attaching
// it to req.ProductKey so changing an existing mapping succeeds in one transaction.
func (s *Store) MapNmapEntryToProduct(ctx context.Context, req MapNmapEntryRequest, by string, now time.Time) (NmapEntry, error) {
	if req.Kind != nmap.KindCPE && req.Kind != nmap.KindProductName {
		return NmapEntry{}, fmt.Errorf("%w: invalid kind %q", ErrBadInput, req.Kind)
	}
	if strings.TrimSpace(req.Key) == "" || strings.TrimSpace(req.ProductKey) == "" {
		return NmapEntry{}, fmt.Errorf("%w: key and product_key are required", ErrBadInput)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)

	entryRow, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: req.Kind, Key: req.Key})
	if errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, ErrNotFound
	}
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}

	target, err := q.EntryProduct(ctx, req.ProductKey)
	if errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, fmt.Errorf("%w: product %q not found", ErrBadInput, req.ProductKey)
	}
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if target.RetiredAt.Valid {
		return NmapEntry{}, fmt.Errorf("%w: product %q is retired", ErrBadInput, req.ProductKey)
	}

	// If remapping from a different approved owner, remove the claim from the previous
	// owner's local definition in the same transaction before attaching it to req.ProductKey.
	if entryRow.ApprovedProductKey != "" && entryRow.ApprovedProductKey != req.ProductKey {
		_, removed, err := s.removeClaimFromLocalProductInTx(ctx, q, entryRow.ApprovedProductKey, req.Kind, req.Key, by, now)
		if err != nil {
			return NmapEntry{}, err
		}
		if !removed {
			return NmapEntry{}, fmt.Errorf("%w: %s is owned by %q via an upstream source and cannot be reassigned from local definitions",
				ErrClaimConflict, entryRow.DisplayName, entryRow.ApprovedProductKey)
		}
	}

	// Load existing local product record if present; otherwise seed from the living product's name.
	cur, err := localRecordOf(ctx, q, req.ProductKey)
	if err != nil {
		return NmapEntry{}, err
	}
	var prod local.Product
	var rawObj map[string]json.RawMessage
	if cur.Document != "" {
		if err := json.Unmarshal([]byte(cur.Document), &rawObj); err != nil {
			return NmapEntry{}, fmt.Errorf("map nmap entry: decode existing local document: %w", err)
		}
		prod, err = local.DecodeProduct(json.RawMessage(cur.Document))
		if err != nil {
			return NmapEntry{}, fmt.Errorf("map nmap entry: %w", err)
		}
	} else {
		rawObj = map[string]json.RawMessage{}
		prod = local.Product{Name: target.Name}
	}

	// Determine CPE and Nmap aliases to attach.
	var wantCPEs []cpe.ProductKey // an nmap entry names an application
	if req.Kind == nmap.KindCPE {
		k, err := cpe.ParseProductClaim(req.Key)
		if err != nil {
			return NmapEntry{}, fmt.Errorf("%w: %v", ErrBadInput, err)
		}
		wantCPEs = append(wantCPEs, k.ProductKey())
	}
	if strings.TrimSpace(req.AddCPE) != "" {
		k, err := cpe.ParseProductClaim(req.AddCPE)
		if err != nil {
			return NmapEntry{}, fmt.Errorf("%w: add_cpe: %v", ErrBadInput, err)
		}
		if pk := k.ProductKey(); !slices.Contains(wantCPEs, pk) {
			wantCPEs = append(wantCPEs, pk)
		}
	}
	var wantAliases []string
	if req.Kind == nmap.KindProductName {
		wantAliases = append(wantAliases, entryRow.DisplayName)
	}
	for _, a := range req.AddAliases {
		if t := strings.TrimSpace(a); t != "" {
			wantAliases = append(wantAliases, t)
		}
	}

	existingCPEs, err := local.ProductCPEKeys(prod)
	if err != nil {
		return NmapEntry{}, fmt.Errorf("map nmap entry: existing product invalid: %w", err)
	}
	var upstreamPrimary cpe.ApplicationKey
	hasUpstreamPrimary := false
	if v, p := strings.TrimSpace(target.CpeVendor), strings.TrimSpace(target.CpeProduct); v != "" && p != "" {
		hasUpstreamPrimary = true
		// Only an application primary can equal the application name being mapped.
		if uk, err := cpe.NewApplicationKey(v, p); err == nil && target.CpePart == "a" {
			upstreamPrimary = uk
		}
	}
	for _, k := range wantCPEs {
		if slices.Contains(existingCPEs, k) {
			continue
		}
		noLocalPrimary := (prod.CPEVendor == nil || strings.TrimSpace(*prod.CPEVendor) == "") &&
			(prod.CPEProduct == nil || strings.TrimSpace(*prod.CPEProduct) == "")
		// Do not shadow an existing upstream (e.g. Wappalyzer) primary CPE with a different
		// CPE in local cpe_vendor/cpe_product; attach additional CPEs via cpe_aliases instead.
		if noLocalPrimary && (!hasUpstreamPrimary || (!upstreamPrimary.IsZero() && k == upstreamPrimary.ProductKey())) {
			v, p := k.Vendor(), k.Product()
			prod.CPEVendor = &v
			prod.CPEProduct = &p
		} else {
			prod.CPEAliases = append(prod.CPEAliases, k.FormattedString())
		}
		existingCPEs = append(existingCPEs, k)
	}
	slices.Sort(prod.CPEAliases)

	existingAliasNorm := map[string]bool{}
	for _, a := range prod.NmapAliases {
		existingAliasNorm[namerules.Normalize(strings.TrimSpace(a))] = true
	}
	for _, a := range wantAliases {
		norm := namerules.Normalize(a)
		if norm == "" || existingAliasNorm[norm] {
			continue
		}
		existingAliasNorm[norm] = true
		prod.NmapAliases = append(prod.NmapAliases, a)
	}
	slices.Sort(prod.NmapAliases)

	if err := local.CheckProduct(prod); err != nil {
		return NmapEntry{}, fmt.Errorf("%w: %v", ErrBadInput, err)
	}

	// Merge updated CPE/Nmap fields back into rawObj to preserve any unknown local fields.
	doc, err := mergeProductFieldsIntoObject(rawObj, prod)
	if err != nil {
		return NmapEntry{}, fmt.Errorf("map nmap entry: %w", err)
	}

	// Clear any ignore on (kind, key) in the same transaction.
	if err := s.removeNmapIgnoreInTx(ctx, q, req.Kind, req.Key, by, now); err != nil {
		return NmapEntry{}, err
	}

	recKey := cur.RecordKey
	if recKey == "" {
		recKey, err = freeLocalKey(ctx, q, req.ProductKey)
		if err != nil {
			return NmapEntry{}, err
		}
	}
	_, importID, err := s.WriteLocalDefinition(ctx, q, recKey, doc, by, now)
	if err != nil {
		return NmapEntry{}, err
	}
	rep, err := s.mergeIn(ctx, q, importID, now)
	if err != nil {
		return NmapEntry{}, err
	}
	// Verify effective claims after mergeIn before committing: catches both approved
	// owners AND already-contested 2-way+ collisions omitted from product_cpes/aliases.
	if err := verifyClaimedProductIdentifiers(rep, prod); err != nil {
		return NmapEntry{}, fmt.Errorf("%w: %v", ErrClaimConflict, err)
	}
	updated, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: req.Kind, Key: req.Key})
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if updated.ApprovedProductKey != req.ProductKey {
		return NmapEntry{}, fmt.Errorf("%w: %s could not be assigned to %q", ErrClaimConflict, entryRow.DisplayName, req.ProductKey)
	}
	if err := tx.Commit(); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	return nmapEntryFromKeyRow(updated), nil
}

// UnmapNmapEntry removes the approved mapping for (kind, key) from its current owning
// product's local definition, stamps a fresh edit mark, re-merges inside the same
// transaction, and rolls back if the entry remains owned by that product (for example via
// an upstream Wappalyzer CPE).
func (s *Store) UnmapNmapEntry(ctx context.Context, kind, key, by string, now time.Time) (NmapEntry, error) {
	if kind != nmap.KindCPE && kind != nmap.KindProductName {
		return NmapEntry{}, fmt.Errorf("%w: invalid kind %q", ErrBadInput, kind)
	}
	if strings.TrimSpace(key) == "" {
		return NmapEntry{}, fmt.Errorf("%w: key is required", ErrBadInput)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)

	entryRow, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key})
	if errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, ErrNotFound
	}
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if entryRow.ApprovedProductKey == "" {
		return NmapEntry{}, fmt.Errorf("%w: entry is not currently mapped to a product", ErrBadInput)
	}

	importID, removed, err := s.removeClaimFromLocalProductInTx(ctx, q, entryRow.ApprovedProductKey, kind, key, by, now)
	if err != nil {
		return NmapEntry{}, err
	}
	if !removed {
		return NmapEntry{}, fmt.Errorf("%w: %s is owned by %q via an upstream source and cannot be unmapped from local definitions",
			ErrBadInput, entryRow.DisplayName, entryRow.ApprovedProductKey)
	}
	if _, err := s.mergeIn(ctx, q, importID, now); err != nil {
		return NmapEntry{}, err
	}
	updated, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key})
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if updated.ApprovedProductKey == entryRow.ApprovedProductKey {
		return NmapEntry{}, fmt.Errorf("%w: %s is still claimed by %q from an upstream source",
			ErrBadInput, entryRow.DisplayName, entryRow.ApprovedProductKey)
	}
	if err := tx.Commit(); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	return nmapEntryFromKeyRow(updated), nil
}

// removeClaimFromLocalProductInTx removes the CPE or Nmap alias claim corresponding to
// (kind, key) from productKey's local definition and writes the updated document with a
// fresh edit mark. Returns changed=false when productKey has no local record claiming it.
func (s *Store) removeClaimFromLocalProductInTx(ctx context.Context, q *dbq.Queries, productKey, kind, key, by string, now time.Time) (int64, bool, error) {
	cur, err := localRecordOf(ctx, q, productKey)
	if err != nil {
		return 0, false, err
	}
	if cur.Document == "" {
		return 0, false, nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(cur.Document), &rawObj); err != nil {
		return 0, false, fmt.Errorf("unmap nmap entry: decode existing local document: %w", err)
	}
	prod, err := local.DecodeProduct(json.RawMessage(cur.Document))
	if err != nil {
		return 0, false, fmt.Errorf("unmap nmap entry: %w", err)
	}
	// An upstream pair is one the merged product has that the local file does not give;
	// the map action reads it from the same row.
	hasUpstreamPair := false
	if row, err := q.EntryProduct(ctx, productKey); err == nil {
		if mv, mp := strings.TrimSpace(row.CpeVendor), strings.TrimSpace(row.CpeProduct); mv != "" && mp != "" {
			lv, lp, lpart := "", "", "a"
			if prod.CPEVendor != nil {
				lv = strings.TrimSpace(*prod.CPEVendor)
			}
			if prod.CPEProduct != nil {
				lp = strings.TrimSpace(*prod.CPEProduct)
			}
			if prod.CPEPart != nil {
				lpart = *prod.CPEPart
			}
			hasUpstreamPair = !(lv == mv && lp == mp && lpart == cmp.Or(row.CpePart, "a"))
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, db.CleanError(err)
	}
	removed, err := removeClaimFromProduct(&prod, kind, key, hasUpstreamPair)
	if err != nil {
		return 0, false, fmt.Errorf("%w: %v", ErrBadInput, err)
	}
	if !removed {
		return 0, false, nil
	}
	if err := local.CheckProduct(prod); err != nil {
		return 0, false, fmt.Errorf("%w: %v", ErrBadInput, err)
	}
	doc, err := mergeProductFieldsIntoObject(rawObj, prod)
	if err != nil {
		return 0, false, fmt.Errorf("unmap nmap entry: %w", err)
	}
	_, importID, err := s.WriteLocalDefinition(ctx, q, cur.RecordKey, doc, by, now)
	if err != nil {
		return 0, false, err
	}
	return importID, true, nil
}

// removeClaimFromProduct removes a claim from p. An alias is promoted to the local pair
// only when the product has no pair from an upstream source (hasUpstreamPair).
func removeClaimFromProduct(prod *local.Product, kind, key string, hasUpstreamPair bool) (bool, error) {
	switch kind {
	case nmap.KindCPE:
		target, err := cpe.ParseProductClaim(key)
		if err != nil {
			return false, err
		}
		removed := false
		if prod.CPEVendor != nil && prod.CPEProduct != nil {
			v, p := strings.TrimSpace(*prod.CPEVendor), strings.TrimSpace(*prod.CPEProduct)
			if v != "" && p != "" {
				// Only an application pair can be the name an nmap entry carries.
				if k, err := cpe.NewApplicationKey(v, p); err == nil && k == target && (prod.CPEPart == nil || *prod.CPEPart == "a") {
					prod.CPEVendor = nil
					prod.CPEProduct = nil
					prod.CPEPart = nil
					removed = true
				}
			}
		}
		if len(prod.CPEAliases) > 0 {
			kept := make([]string, 0, len(prod.CPEAliases))
			for _, raw := range prod.CPEAliases {
				if k, err := cpe.ParseProductClaim(raw); err == nil && k == target {
					removed = true
					continue
				}
				kept = append(kept, raw)
			}
			prod.CPEAliases = kept
		}
		// Sort before promoting so primary cpe_vendor/cpe_product selection is deterministic
		// regardless of JSON array ordering.
		slices.Sort(prod.CPEAliases)
		noLocalPrimary := (prod.CPEVendor == nil || strings.TrimSpace(*prod.CPEVendor) == "") &&
			(prod.CPEProduct == nil || strings.TrimSpace(*prod.CPEProduct) == "")
		if removed && noLocalPrimary && !hasUpstreamPair && len(prod.CPEAliases) > 0 {
			if k, err := cpe.ParseProductClaim(prod.CPEAliases[0]); err == nil {
				v, p := k.Vendor(), k.Product()
				prod.CPEVendor = &v
				prod.CPEProduct = &p
				prod.CPEAliases = prod.CPEAliases[1:]
			}
		}
		return removed, nil

	case nmap.KindProductName:
		targetNorm := namerules.Normalize(key)
		if targetNorm == "" {
			return false, fmt.Errorf("invalid product name key %q", key)
		}
		if len(prod.NmapAliases) == 0 {
			return false, nil
		}
		kept := make([]string, 0, len(prod.NmapAliases))
		removed := false
		for _, a := range prod.NmapAliases {
			if namerules.Normalize(strings.TrimSpace(a)) == targetNorm {
				removed = true
				continue
			}
			kept = append(kept, a)
		}
		prod.NmapAliases = kept
		slices.Sort(prod.NmapAliases)
		return removed, nil

	default:
		return false, fmt.Errorf("invalid kind %q", kind)
	}
}

// CreateProductFromNmapEntry creates a new curated local product definition from a raw
// Nmap entry, clears any ignore for (kind, key), runs Merge in the same transaction, and
// rolls back on any name, CPE, or Nmap-alias conflict.
func (s *Store) CreateProductFromNmapEntry(ctx context.Context, req CreateProductFromNmapRequest, by string, now time.Time) (string, NmapEntry, error) {
	if req.Kind != nmap.KindCPE && req.Kind != nmap.KindProductName {
		return "", NmapEntry{}, fmt.Errorf("%w: invalid kind %q", ErrBadInput, req.Kind)
	}
	if strings.TrimSpace(req.Key) == "" {
		return "", NmapEntry{}, fmt.Errorf("%w: key is required", ErrBadInput)
	}
	req.Definition.Name = strings.TrimSpace(req.Definition.Name)
	if req.Definition.Name == "" {
		return "", NmapEntry{}, fmt.Errorf("%w: product name is required", ErrBadInput)
	}
	if err := local.CheckProduct(req.Definition); err != nil {
		return "", NmapEntry{}, fmt.Errorf("%w: %v", ErrBadInput, err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", NmapEntry{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return "", NmapEntry{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)

	if _, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: req.Kind, Key: req.Key}); errors.Is(err, sql.ErrNoRows) {
		return "", NmapEntry{}, ErrNotFound
	} else if err != nil {
		return "", NmapEntry{}, db.CleanError(err)
	}

	normName := namerules.Normalize(req.Definition.Name)
	if existing, err := entryNamed(ctx, q, normName); err != nil {
		return "", NmapEntry{}, err
	} else if existing != "" {
		return "", NmapEntry{}, fmt.Errorf("%w: product name %q already belongs to %q", ErrClaimConflict, req.Definition.Name, existing)
	}

	if err := s.removeNmapIgnoreInTx(ctx, q, req.Kind, req.Key, by, now); err != nil {
		return "", NmapEntry{}, err
	}

	base := namerules.Slug(req.Definition.Name)
	if base == "" {
		return "", NmapEntry{}, fmt.Errorf("%w: product name %q cannot form a key", ErrBadInput, req.Definition.Name)
	}
	recKey, err := freeLocalKey(ctx, q, base)
	if err != nil {
		return "", NmapEntry{}, err
	}
	doc, err := json.Marshal(req.Definition)
	if err != nil {
		return "", NmapEntry{}, err
	}
	_, importID, err := s.WriteLocalDefinition(ctx, q, recKey, doc, by, now)
	if err != nil {
		return "", NmapEntry{}, err
	}
	rep, err := s.mergeIn(ctx, q, importID, now)
	if err != nil {
		return "", NmapEntry{}, err
	}
	if err := verifyClaimedProductIdentifiers(rep, req.Definition); err != nil {
		return "", NmapEntry{}, fmt.Errorf("%w: %v", ErrClaimConflict, err)
	}
	productKey, err := entryNamed(ctx, q, normName)
	if err != nil {
		return "", NmapEntry{}, err
	}
	updated, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: req.Kind, Key: req.Key})
	if err != nil {
		return "", NmapEntry{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return "", NmapEntry{}, db.CleanError(err)
	}
	return productKey, nmapEntryFromKeyRow(updated), nil
}

// SetNmapIgnore adds or updates an ignore entry in the single aggregate local nmap_ignores
// record, stamps a fresh edit mark on (nmap_ignore, nmap_ignores), and re-merges.
func (s *Store) SetNmapIgnore(ctx context.Context, kind, key, reason, note, by string, now time.Time) (NmapEntry, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)

	if _, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key}); errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, ErrNotFound
	} else if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}

	items, err := loadLocalNmapIgnores(ctx, q)
	if err != nil {
		return NmapEntry{}, err
	}
	updatedItem := local.NmapIgnore{Kind: kind, Key: key, Reason: reason, Note: note}
	found := false
	for i := range items {
		if items[i].Kind == kind && items[i].Key == key {
			items[i] = updatedItem
			found = true
			break
		}
	}
	if !found {
		items = append(items, updatedItem)
	}
	if _, err := local.NormalizeNmapIgnores(items); err != nil {
		return NmapEntry{}, fmt.Errorf("%w: %v", ErrBadInput, err)
	}
	_, importID, err := s.WriteLocalNmapIgnores(ctx, q, items, by, now)
	if err != nil {
		return NmapEntry{}, err
	}
	if _, err := s.mergeIn(ctx, q, importID, now); err != nil {
		return NmapEntry{}, err
	}
	row, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key})
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	return nmapEntryFromKeyRow(row), nil
}

// DeleteNmapIgnore removes (kind, key) from the single aggregate local nmap_ignores record
// (writing explicit "[]" when it becomes empty), stamps a fresh edit mark on
// (nmap_ignore, nmap_ignores) so older Git checkouts cannot re-apply the deleted ignore,
// and re-merges.
func (s *Store) DeleteNmapIgnore(ctx context.Context, kind, key, by string, now time.Time) (NmapEntry, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)
	now = now.UTC().Truncate(time.Millisecond)

	if _, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key}); errors.Is(err, sql.ErrNoRows) {
		return NmapEntry{}, ErrNotFound
	} else if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}

	items, err := loadLocalNmapIgnores(ctx, q)
	if err != nil {
		return NmapEntry{}, err
	}
	kept := make([]local.NmapIgnore, 0, len(items))
	for _, it := range items {
		if it.Kind == kind && it.Key == key {
			continue
		}
		kept = append(kept, it)
	}
	_, importID, err := s.WriteLocalNmapIgnores(ctx, q, kept, by, now)
	if err != nil {
		return NmapEntry{}, err
	}
	if _, err := s.mergeIn(ctx, q, importID, now); err != nil {
		return NmapEntry{}, err
	}
	row, err := q.NmapEntryByKey(ctx, dbq.NmapEntryByKeyParams{Kind: kind, Key: key})
	if err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return NmapEntry{}, db.CleanError(err)
	}
	return nmapEntryFromKeyRow(row), nil
}

func (s *Store) removeNmapIgnoreInTx(ctx context.Context, q *dbq.Queries, kind, key, by string, now time.Time) error {
	items, err := loadLocalNmapIgnores(ctx, q)
	if err != nil {
		return err
	}
	kept := make([]local.NmapIgnore, 0, len(items))
	removed := false
	for _, it := range items {
		if it.Kind == kind && it.Key == key {
			removed = true
			continue
		}
		kept = append(kept, it)
	}
	if !removed {
		return nil
	}
	_, _, err = s.WriteLocalNmapIgnores(ctx, q, kept, by, now)
	return err
}

func loadLocalNmapIgnores(ctx context.Context, q *dbq.Queries) ([]local.NmapIgnore, error) {
	all, err := records(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, r := range all[source.Local] {
		if r.Kind == local.KindNmapIgnore && r.Key == local.NmapIgnoresKey {
			return local.DecodeNmapIgnores(r.Document)
		}
	}
	return []local.NmapIgnore{}, nil
}

// verifyClaimedProductIdentifiers checks the merge report produced inside the uncommitted
// transaction to ensure none of prod's declared CPE keys or normalized Nmap aliases
// triggered or joined a DuplicateProductCPEs or DuplicateNmapAliases collision.
func verifyClaimedProductIdentifiers(rep merge.Report, prod local.Product) error {
	cpes, err := local.ProductCPEKeys(prod)
	if err != nil {
		return err
	}
	if len(cpes) > 0 && len(rep.DuplicateProductCPEs) > 0 {
		dup := map[string][]string{}
		for _, c := range rep.DuplicateProductCPEs {
			dup[c.CPE] = c.Products
		}
		for _, k := range cpes {
			fs := k.FormattedString()
			if owners, ok := dup[fs]; ok {
				return fmt.Errorf("CPE %q is contested by products: %s", fs, strings.Join(owners, ", "))
			}
		}
	}
	if len(prod.NmapAliases) > 0 && len(rep.DuplicateNmapAliases) > 0 {
		dup := map[string][]string{}
		for _, a := range rep.DuplicateNmapAliases {
			dup[a.Alias] = a.Products
		}
		for _, raw := range prod.NmapAliases {
			norm := namerules.Normalize(strings.TrimSpace(raw))
			if owners, ok := dup[norm]; ok {
				return fmt.Errorf("nmap_alias %q is contested by products: %s", raw, strings.Join(owners, ", "))
			}
		}
	}
	return nil
}

func mergeProductFieldsIntoObject(obj map[string]json.RawMessage, prod local.Product) (json.RawMessage, error) {
	setJSON := func(field string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		obj[field] = b
		return nil
	}
	if err := setJSON("name", prod.Name); err != nil {
		return nil, err
	}
	if prod.CPEPart != nil && prod.CPEVendor != nil && strings.TrimSpace(*prod.CPEVendor) != "" {
		if err := setJSON("cpe_part", *prod.CPEPart); err != nil {
			return nil, err
		}
	} else {
		delete(obj, "cpe_part")
	}
	if prod.CPEVendor != nil && strings.TrimSpace(*prod.CPEVendor) != "" {
		if err := setJSON("cpe_vendor", *prod.CPEVendor); err != nil {
			return nil, err
		}
	} else {
		delete(obj, "cpe_vendor")
	}
	if prod.CPEProduct != nil && strings.TrimSpace(*prod.CPEProduct) != "" {
		if err := setJSON("cpe_product", *prod.CPEProduct); err != nil {
			return nil, err
		}
	} else {
		delete(obj, "cpe_product")
	}
	if len(prod.CPEAliases) > 0 {
		if err := setJSON("cpe_aliases", prod.CPEAliases); err != nil {
			return nil, err
		}
	} else {
		delete(obj, "cpe_aliases")
	}
	if len(prod.NmapAliases) > 0 {
		if err := setJSON("nmap_aliases", prod.NmapAliases); err != nil {
			return nil, err
		}
	} else {
		delete(obj, "nmap_aliases")
	}
	return json.Marshal(obj)
}

func decodeJSONStrings(raw json.RawMessage) []string {
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func decodeEvidenceLines(raw json.RawMessage) []nmap.EvidenceLine {
	var out []nmap.EvidenceLine
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return []nmap.EvidenceLine{}
	}
	return out
}

func nmapEntryFromKeyRow(r dbq.NmapEntryByKeyRow) NmapEntry {
	return NmapEntry{
		Kind:                r.Kind,
		Key:                 r.Key,
		DisplayName:         r.DisplayName,
		CPEVendor:           r.CpeVendor,
		CPEProduct:          r.CpeProduct,
		MatchCount:          int(r.MatchCount),
		SoftmatchCount:      int(r.SoftmatchCount),
		Services:            decodeJSONStrings(r.Services),
		EvidenceLines:       decodeEvidenceLines(r.EvidenceLines),
		SingleCPENames:      decodeJSONStrings(r.SingleCpeNames),
		CoOccurringCPEs:     decodeJSONStrings(r.CoOccurringCpes),
		LinesWithNoAppCPE:   int(r.LinesWithNoAppCpe),
		LinesWithDynamicCPE: int(r.LinesWithDynamicCpe),
		LinesWithMultiCPE:   int(r.LinesWithMultiCpe),
		ApprovedProductKey:  r.ApprovedProductKey,
		ApprovedProductName: r.ApprovedProductName,
		ApprovedVia:         r.ApprovedVia,
		Resolution:          r.Resolution,
		InferredProductKey:  r.InferredProductKey,
		InferredProductName: r.InferredProductName,
		ResolutionDetail:    r.ResolutionDetail,
		Ignored:             r.Ignored,
		IgnoreReason:        r.IgnoreReason,
		IgnoreNote:          r.IgnoreNote,
	}
}

func nmapEntryFromListRow(r dbq.ListNmapEntriesRow) NmapEntry {
	return NmapEntry{
		Kind:                r.Kind,
		Key:                 r.Key,
		DisplayName:         r.DisplayName,
		CPEVendor:           r.CpeVendor,
		CPEProduct:          r.CpeProduct,
		MatchCount:          int(r.MatchCount),
		SoftmatchCount:      int(r.SoftmatchCount),
		Services:            decodeJSONStrings(r.Services),
		EvidenceLines:       decodeEvidenceLines(r.EvidenceLines),
		SingleCPENames:      decodeJSONStrings(r.SingleCpeNames),
		CoOccurringCPEs:     decodeJSONStrings(r.CoOccurringCpes),
		LinesWithNoAppCPE:   int(r.LinesWithNoAppCpe),
		LinesWithDynamicCPE: int(r.LinesWithDynamicCpe),
		LinesWithMultiCPE:   int(r.LinesWithMultiCpe),
		ApprovedProductKey:  r.ApprovedProductKey,
		ApprovedProductName: r.ApprovedProductName,
		ApprovedVia:         r.ApprovedVia,
		Resolution:          r.Resolution,
		InferredProductKey:  r.InferredProductKey,
		InferredProductName: r.InferredProductName,
		ResolutionDetail:    r.ResolutionDetail,
		Ignored:             r.Ignored,
		IgnoreReason:        r.IgnoreReason,
		IgnoreNote:          r.IgnoreNote,
	}
}

func nmapEntryFromEntryRow(r dbq.EntryNmapEntriesRow) NmapEntry {
	return NmapEntry{
		Kind:                r.Kind,
		Key:                 r.Key,
		DisplayName:         r.DisplayName,
		CPEVendor:           r.CpeVendor,
		CPEProduct:          r.CpeProduct,
		MatchCount:          int(r.MatchCount),
		SoftmatchCount:      int(r.SoftmatchCount),
		Services:            decodeJSONStrings(r.Services),
		EvidenceLines:       decodeEvidenceLines(r.EvidenceLines),
		SingleCPENames:      decodeJSONStrings(r.SingleCpeNames),
		CoOccurringCPEs:     decodeJSONStrings(r.CoOccurringCpes),
		LinesWithNoAppCPE:   int(r.LinesWithNoAppCpe),
		LinesWithDynamicCPE: int(r.LinesWithDynamicCpe),
		LinesWithMultiCPE:   int(r.LinesWithMultiCpe),
		ApprovedProductKey:  r.ApprovedProductKey,
		ApprovedProductName: r.ApprovedProductName,
		ApprovedVia:         r.ApprovedVia,
		Resolution:          r.Resolution,
		InferredProductKey:  r.InferredProductKey,
		InferredProductName: r.InferredProductName,
		ResolutionDetail:    r.ResolutionDetail,
		Ignored:             r.Ignored,
		IgnoreReason:        r.IgnoreReason,
		IgnoreNote:          r.IgnoreNote,
	}
}
