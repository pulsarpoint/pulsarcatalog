package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
)

// SecNamesBuild is the last build of the names for search: the CVE-list and NVD versions it
// read, when it ran, and what it counted ({"vendors":N,"names":N,"pairs":N}).
type SecNamesBuild struct {
	CVEListVersion, NVDVersion string
	BuiltAt                    time.Time
	Counts                     json.RawMessage
}

// SecNamesBuild reads the last build; ok is false when the names were never built.
func (s *Store) SecNamesBuild(ctx context.Context) (SecNamesBuild, bool, error) {
	r, err := s.q.SecNamesBuild(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return SecNamesBuild{}, false, nil
	}
	if err != nil {
		return SecNamesBuild{}, false, db.CleanError(err)
	}
	return SecNamesBuild{CVEListVersion: r.CvelistVersion, NVDVersion: r.NvdVersion, BuiltAt: r.BuiltAt.UTC(), Counts: r.Counts}, true, nil
}

// BuildSecNames rebuilds the names for search (sec_vendor_spellings, sec_product_spellings,
// sec_cve_names, sec_vendors, sec_names) from sec_cna_affected and sec_cpe_matches, and records
// the build with the versions of the CVE list and NVD in sec_feeds and now as built_at. It all
// happens in one repeatable-read transaction, so the versions recorded are those of the rows it
// read; readers keep the old rows until the commit (the tables are emptied by DELETE). step,
// when set, is told each stage as it begins.
//
// Each table is analysed before a statement reads it: measured on 2026-12-11 (spec, findings),
// a statement on a freshly filled table without statistics ran over 10 minutes against 0.5 s
// with them. After the commit a VACUUM (ANALYZE) frees the rows the rebuild left dead; when it
// fails, the build stays recorded and is returned with the error.
func (s *Store) BuildSecNames(ctx context.Context, now time.Time, step func(string)) (SecNamesBuild, error) {
	if step == nil {
		step = func(string) {}
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	analyze := func(tables string) error {
		_, err := tx.ExecContext(ctx, `ANALYZE `+tables)
		return db.CleanError(err)
	}

	cvelist, err := feedVersion(ctx, q, security.CVEList)
	if err != nil {
		return SecNamesBuild{}, err
	}
	nvdVersion, err := feedVersion(ctx, q, security.NVD)
	if err != nil {
		return SecNamesBuild{}, err
	}
	step("reading the names")
	vendors, err := q.SecVendorSpellingsInUse(ctx)
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	products, err := q.SecProductSpellingsInUse(ctx)
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}

	type vendorRow struct {
		Vendor string `json:"vendor"`
		Key    string `json:"vendor_key"`
		Words  string `json:"vendor_words"`
	}
	type productRow struct {
		Product string `json:"product"`
		Key     string `json:"product_key"`
	}
	vrows := make([]vendorRow, len(vendors))
	for i, v := range vendors {
		vrows[i] = vendorRow{v, namekey.VendorKey(v), namekey.VendorWords(v)}
	}
	prows := make([]productRow, len(products))
	for i, p := range products {
		prows[i] = productRow{p, namekey.ProductKey(p)}
	}
	if err := q.DeleteSecVendorSpellings(ctx); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := q.DeleteSecProductSpellings(ctx); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := insertBatches(vrows, func(data []byte) error { return q.InsertSecVendorSpellings(ctx, data) }); err != nil {
		return SecNamesBuild{}, err
	}
	if err := insertBatches(prows, func(data []byte) error { return q.InsertSecProductSpellings(ctx, data) }); err != nil {
		return SecNamesBuild{}, err
	}
	if err := analyze(`sec_vendor_spellings, sec_product_spellings`); err != nil {
		return SecNamesBuild{}, err
	}

	step("writing the pairs")
	if err := q.DeleteSecCVENames(ctx); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	pairs, err := q.InsertSecCVENames(ctx)
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := analyze(`sec_cve_names`); err != nil {
		return SecNamesBuild{}, err
	}

	step("writing the names")
	if err := q.DeleteSecVendors(ctx); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	vendorCount, err := q.InsertSecVendors(ctx)
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := analyze(`sec_vendors`); err != nil { // InsertSecNames reads it
		return SecNamesBuild{}, err
	}
	if err := q.DeleteSecNames(ctx); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	names, err := q.InsertSecNames(ctx)
	if err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := analyze(`sec_names`); err != nil {
		return SecNamesBuild{}, err
	}

	counts, err := json.Marshal(struct {
		Vendors int64 `json:"vendors"`
		Names   int64 `json:"names"`
		Pairs   int64 `json:"pairs"`
	}{vendorCount, names, pairs})
	if err != nil {
		return SecNamesBuild{}, err
	}
	b := SecNamesBuild{CVEListVersion: cvelist, NVDVersion: nvdVersion, BuiltAt: now.UTC().Truncate(time.Millisecond), Counts: counts}
	if err := q.SaveSecNamesBuild(ctx, dbq.SaveSecNamesBuildParams{CvelistVersion: b.CVEListVersion, NvdVersion: b.NVDVersion,
		BuiltAt: b.BuiltAt, Counts: b.Counts}); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}
	if err := tx.Commit(); err != nil {
		return SecNamesBuild{}, db.CleanError(err)
	}

	// VACUUM cannot run inside a transaction: it runs on the pool after the commit.
	step("cleaning up")
	if _, err := s.db.ExecContext(ctx, `VACUUM (ANALYZE) sec_cve_names, sec_names, sec_vendors, sec_vendor_spellings, sec_product_spellings`); err != nil {
		return b, fmt.Errorf("the names were built; cleaning up after them failed: %w", db.CleanError(err))
	}
	return b, nil
}

// feedVersion is the version of the feed's last import in the transaction's snapshot; "" when
// the feed was never imported.
func feedVersion(ctx context.Context, q *dbq.Queries, feed security.Feed) (string, error) {
	r, err := q.SecFeed(ctx, string(feed))
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", db.CleanError(err)
	}
	return r.Version, nil
}
