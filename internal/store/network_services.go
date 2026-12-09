package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// NetworkServicesPageSize is the fixed page size for the network services list.
const NetworkServicesPageSize = 50

// Sentinel errors returned by SaveNetworkService.
var (
	ErrNetworkServiceExists  = errors.New("a network service with this key already exists")
	ErrNetworkServiceInvalid = errors.New("invalid network service")
	ErrNetworkServiceStale   = errors.New("this network service changed since you opened it")
)

// NetworkServiceFilter filters and sorts ListNetworkServices in SQL.
type NetworkServiceFilter struct {
	Q        string
	Category string
	Exposure string
	Sort     string // "" (name), "exposure", "category"
}

// NetworkServiceRow is one row in the network services list.
type NetworkServiceRow struct {
	Key              string              `json:"key"`
	Name             string              `json:"name"`
	Category         string              `json:"category"`
	Exposure         string              `json:"exposure"`
	Summary          string              `json:"summary"`
	NmapNames        []string            `json:"nmap_names"`
	ImplicitTLSNames []string            `json:"implicit_tls_names"`
	DefaultPorts     []local.DefaultPort `json:"default_ports"`
	Products         []string            `json:"products"`
	SecurityNotes    []string            `json:"security_notes"`
	Notices          []local.Notice      `json:"notices"`
	UpdatedAt        time.Time           `json:"updated_at"`
}

// NetworkServiceList is one page of ListNetworkServices.
type NetworkServiceList struct {
	Items    []NetworkServiceRow `json:"items"`
	Total    int64               `json:"total"`
	Page     int                 `json:"page"`
	PageSize int                 `json:"page_size"`
}

// LinkedProduct resolves one product key listed on a network service.
type LinkedProduct struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Exists  bool   `json:"exists"`
	Retired bool   `json:"retired"`
}

// NetworkServiceDetail is one network service with resolved linked products, edit-mark
// metadata, and an opaque Revision token for optimistic concurrency checks on update.
type NetworkServiceDetail struct {
	NetworkServiceRow
	Revision       string          `json:"revision"`
	LinkedProducts []LinkedProduct `json:"linked_products"`
	EditMark       string          `json:"edit_mark,omitempty"`
	EditedBy       string          `json:"edited_by,omitempty"`
	EditedAt       *time.Time      `json:"edited_at,omitempty"`
}

func networkServiceRevision(contentHash, editMark string) string {
	return contentHash + ":" + editMark
}

// ListNetworkServices returns one page of network services matching f, filtered, sorted,
// and paged in SQL.
func (s *Store) ListNetworkServices(ctx context.Context, f NetworkServiceFilter, page int) (NetworkServiceList, error) {
	if page < 1 {
		page = 1
	}
	if f.Category != "" && !slices.Contains(local.NetworkServiceCategories, f.Category) {
		return NetworkServiceList{}, fmt.Errorf("%w: unknown category %q", ErrNetworkServiceInvalid, f.Category)
	}
	if f.Exposure != "" && !slices.Contains(local.NetworkServiceExposures, f.Exposure) {
		return NetworkServiceList{}, fmt.Errorf("%w: unknown exposure %q", ErrNetworkServiceInvalid, f.Exposure)
	}
	switch f.Sort {
	case "", "name", "exposure", "category":
	default:
		return NetworkServiceList{}, fmt.Errorf("%w: unknown sort %q", ErrNetworkServiceInvalid, f.Sort)
	}

	qStr := strings.TrimSpace(f.Q)
	offset := int32((page - 1) * NetworkServicesPageSize)
	rows, err := s.q.ListNetworkServices(ctx, dbq.ListNetworkServicesParams{
		Q:          qStr,
		Category:   f.Category,
		Exposure:   f.Exposure,
		Sort:       f.Sort,
		PageOffset: offset,
		PageLimit:  NetworkServicesPageSize,
	})
	if err != nil {
		return NetworkServiceList{}, db.CleanError(err)
	}

	items := make([]NetworkServiceRow, 0, len(rows))
	var total int64
	for _, r := range rows {
		total = r.Total
		row, err := decodeNetworkServiceRow(
			r.Key, r.Name, r.Category, r.Exposure, r.Summary,
			r.NmapNames, r.ImplicitTlsNames, r.DefaultPorts,
			r.Products, r.SecurityNotes, r.Notices, r.UpdatedAt,
		)
		if err != nil {
			return NetworkServiceList{}, err
		}
		items = append(items, row)
	}
	if len(rows) == 0 && page > 1 {
		total, err = s.q.CountNetworkServices(ctx, dbq.CountNetworkServicesParams{
			Q: qStr, Category: f.Category, Exposure: f.Exposure,
		})
		if err != nil {
			return NetworkServiceList{}, db.CleanError(err)
		}
	}
	return NetworkServiceList{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: NetworkServicesPageSize,
	}, nil
}

// NetworkService returns one network service by key with its resolved linked products,
// edit mark, and revision token read from one REPEATABLE READ snapshot, or ErrNotFound.
func (s *Store) NetworkService(ctx context.Context, key string) (NetworkServiceDetail, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)

	r, err := q.NetworkServiceByKey(ctx, key)
	if errors.Is(err, sql.ErrNoRows) {
		return NetworkServiceDetail{}, ErrNotFound
	}
	if err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	base, err := decodeNetworkServiceRow(
		r.Key, r.Name, r.Category, r.Exposure, r.Summary,
		r.NmapNames, r.ImplicitTlsNames, r.DefaultPorts,
		r.Products, r.SecurityNotes, r.Notices, r.UpdatedAt,
	)
	if err != nil {
		return NetworkServiceDetail{}, err
	}

	detail := NetworkServiceDetail{
		NetworkServiceRow: base,
		LinkedProducts:    make([]LinkedProduct, 0, len(base.Products)),
	}
	if len(base.Products) > 0 {
		keysJSON, err := json.Marshal(base.Products)
		if err != nil {
			return NetworkServiceDetail{}, fmt.Errorf("network service %q products: %w", key, err)
		}
		found, err := q.LinkedProductsByKeys(ctx, keysJSON)
		if err != nil {
			return NetworkServiceDetail{}, db.CleanError(err)
		}
		byKey := make(map[string]dbq.LinkedProductsByKeysRow, len(found))
		for _, p := range found {
			byKey[p.Key] = p
		}
		for _, pk := range base.Products {
			if p, ok := byKey[pk]; ok {
				detail.LinkedProducts = append(detail.LinkedProducts, LinkedProduct{
					Key: p.Key, Name: p.Name, Exists: true, Retired: p.Retired,
				})
			} else {
				detail.LinkedProducts = append(detail.LinkedProducts, LinkedProduct{
					Key: pk, Name: pk, Exists: false,
				})
			}
		}
	}

	mark, err := q.LocalMarkByKindKey(ctx, dbq.LocalMarkByKindKeyParams{
		Kind: local.KindNetworkService, Key: key,
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return NetworkServiceDetail{}, db.CleanError(err)
	default:
		detail.EditMark = mark.EditMark
		detail.EditedBy = mark.EditedBy
		t := mark.EditedAt.UTC()
		detail.EditedAt = &t
	}

	hash, err := q.LocalNetworkServiceHash(ctx, key)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	detail.Revision = networkServiceRevision(hash, detail.EditMark)
	return detail, nil
}

// SaveNetworkService creates (when createOnly is true) or updates (when createOnly is false)
// one curated network service in a single transaction under the catalogue lock: validates
// the document and global alias uniqueness against all effective local definitions, verifies
// expectedRevision on updates (returning ErrNetworkServiceStale on mismatch), writes the
// local source_record and (network_service, key) edit mark, and runs the full merge so any
// earlier unmerged local folder apply is materialized together with this edit.
func (s *Store) SaveNetworkService(ctx context.Context, key string, in local.NetworkService, createOnly bool, expectedRevision, by string, now time.Time) (NetworkServiceDetail, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	ns := local.NormalizeNetworkService(in)
	if err := local.CheckNetworkService(key, ns); err != nil {
		return NetworkServiceDetail{}, fmt.Errorf("%w: %v", ErrNetworkServiceInvalid, err)
	}
	doc, err := json.Marshal(ns)
	if err != nil {
		return NetworkServiceDetail{}, fmt.Errorf("save network service %q: %w", key, err)
	}

	now = now.UTC().Truncate(time.Millisecond)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockCatalogue); err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	q := s.q.WithTx(tx)

	// Check existence, optimistic revision, and alias uniqueness against all local
	// network_service records (including any unmerged folder apply) before writing.
	existing, err := q.LocalNetworkServiceRecords(ctx)
	if err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	exists := false
	currentHash := ""
	claimed := make(map[string]string)
	for _, r := range existing {
		if r.Key == key {
			exists = true
			currentHash = r.ContentHash
			continue
		}
		other, err := local.DecodeNetworkService(r.Document)
		if err != nil {
			continue
		}
		other = local.NormalizeNetworkService(other)
		for _, a := range other.NmapNames {
			claimed[a] = r.Key
		}
	}
	if exists && createOnly {
		return NetworkServiceDetail{}, ErrNetworkServiceExists
	}
	if !exists && !createOnly {
		return NetworkServiceDetail{}, ErrNotFound
	}
	if !createOnly {
		currentMark := ""
		mark, err := q.LocalMarkByKindKey(ctx, dbq.LocalMarkByKindKeyParams{
			Kind: local.KindNetworkService, Key: key,
		})
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return NetworkServiceDetail{}, db.CleanError(err)
		default:
			currentMark = mark.EditMark
		}
		if expectedRevision == "" || expectedRevision != networkServiceRevision(currentHash, currentMark) {
			return NetworkServiceDetail{}, ErrNetworkServiceStale
		}
	}
	for _, a := range ns.NmapNames {
		if owner, ok := claimed[a]; ok {
			return NetworkServiceDetail{}, fmt.Errorf("%w: nmap_names: %q is already claimed by network service %q", ErrNetworkServiceInvalid, a, owner)
		}
	}

	_, importID, err := s.WriteLocalNetworkService(ctx, q, key, doc, by, now)
	if err != nil {
		return NetworkServiceDetail{}, err
	}
	if _, err := s.mergeIn(ctx, q, importID, now); err != nil {
		return NetworkServiceDetail{}, fmt.Errorf("save network service %q: %w", key, err)
	}
	if err := tx.Commit(); err != nil {
		return NetworkServiceDetail{}, db.CleanError(err)
	}
	return s.NetworkService(ctx, key)
}

func decodeNetworkServiceRow(
	key, name, category, exposure, summary string,
	nmapRaw, tlsRaw, portsRaw, productsRaw, notesRaw, noticesRaw json.RawMessage,
	updatedAt time.Time,
) (NetworkServiceRow, error) {
	row := NetworkServiceRow{
		Key:              key,
		Name:             name,
		Category:         category,
		Exposure:         exposure,
		Summary:          summary,
		NmapNames:        []string{},
		ImplicitTLSNames: []string{},
		DefaultPorts:     []local.DefaultPort{},
		Products:         []string{},
		SecurityNotes:    []string{},
		Notices:          []local.Notice{},
		UpdatedAt:        updatedAt.UTC(),
	}
	for _, item := range []struct {
		field string
		raw   json.RawMessage
		dst   any
	}{
		{"nmap_names", nmapRaw, &row.NmapNames},
		{"implicit_tls_names", tlsRaw, &row.ImplicitTLSNames},
		{"default_ports", portsRaw, &row.DefaultPorts},
		{"products", productsRaw, &row.Products},
		{"security_notes", notesRaw, &row.SecurityNotes},
		{"notices", noticesRaw, &row.Notices},
	} {
		if len(item.raw) == 0 || string(item.raw) == "null" {
			continue
		}
		if err := json.Unmarshal(item.raw, item.dst); err != nil {
			return NetworkServiceRow{}, fmt.Errorf("network service %q %s: %w", key, item.field, err)
		}
	}
	return row, nil
}
