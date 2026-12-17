package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/security"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
)

// SecNamesBuild is the last build of the names for search: the CVE-list and NVD versions it
// read, when it ran, and what it counted ({"vendors":N,"names":N,"pairs":N,"skipped":N}; skipped:
// the spellings too long for the tables' indexes, left out), and the rule of the keys it used
// (namekey.Version).
type SecNamesBuild struct {
	CVEListVersion, NVDVersion string
	BuiltAt                    time.Time
	Counts                     json.RawMessage
	Rule                       int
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
	return SecNamesBuild{CVEListVersion: r.CvelistVersion, NVDVersion: r.NvdVersion, BuiltAt: r.BuiltAt.UTC(), Counts: r.Counts, Rule: int(r.Rule)}, true, nil
}

// The longest vendor and product, spelling or key, in bytes, the build writes. Longer ones are
// left out and counted (the build's "skipped"), so no insert of the build can fail on an index
// entry; the CVE page shows a row with one of them without links (secNameKeys). Postgres refuses a btree entry over 2,704 bytes (a third of an 8 kB page, less its
// headers). Measured on 2026-12-11 on the development Postgres 18.6 in Docker on a laptop (Apple
// M3 Pro; temporary tables in the copy database, text no compressor shrinks): one text column
// holds a value of up to 2,692 bytes; a key of three text columns (vendor 512 bytes, product, CVE
// id 28 bytes), as sec_cve_names' (vendor_key, product_key, cve_id), holds a product of up to
// 2,147 bytes, 2,687 together. So with a vendor of at most 512 bytes and a product of at most
// 2,147, every key fits: sec_vendor_spellings (vendor), sec_product_spellings (product),
// sec_cve_names, sec_names (vendor_key, product_key) and sec_vendors (vendor_key). 28 bytes is the
// longest id the CVE schema's pattern allows; 512 is its longest vendor (characters: bytes in
// ASCII), and the product takes the rest. secNameKeyMaxBytes keeps a pair of a longer id out
// (InsertSecCVENames); such a pair is NOT counted in skipped, and the sum leaves out the entry's
// alignment padding, so an id over 28 bytes beside names at both limits could still be refused
// (the longest id that day: 16 bytes). The lists of that day: longest product spelling 2,048 bytes (the schema's
// 2,048 characters, in ASCII; 12 over 1,000), longest vendor spelling 232 bytes, vendor key 197,
// the three keys of a pair together 2,061: all kept. The trigram indexes (GIN) hold one entry per
// trigram, not the text: 8,500-byte texts went into one the same day.
const (
	secNameVendorMaxBytes  = 512
	secNameProductMaxBytes = 2147
	secNameKeyMaxBytes     = 2687
)

// secVendorName is a vendor spelling's words and key as the names build writes them; ok is false
// when the spelling or its key is longer than secNameVendorMaxBytes (the build leaves it out).
// The spelling's length is checked before it is folded. The CVE page's rows use it too, so a
// name the build left out is no link there.
func secVendorName(v string) (words, key string, ok bool) {
	if len(v) > secNameVendorMaxBytes {
		return "", "", false
	}
	words, key = namekey.Vendor(v)
	if len(key) > secNameVendorMaxBytes {
		return "", "", false
	}
	return words, key, true
}

// secProductName is a product spelling's key as the names build writes it; ok is false when the
// spelling or its key is longer than secNameProductMaxBytes, as for secVendorName.
func secProductName(p string) (key string, ok bool) {
	if len(p) > secNameProductMaxBytes {
		return "", false
	}
	key = namekey.ProductKey(p)
	if len(key) > secNameProductMaxBytes {
		return "", false
	}
	return key, true
}

// secNameKeys is the keys of a row's vendor and product for the CVE page's links: both empty
// when the build leaves out either spelling (secVendorName, secProductName), as the row then
// gives no pair and a link would lead to a list without the CVE.
func secNameKeys(vendor, product string) (vendorKey, productKey string) {
	_, vk, vok := secVendorName(vendor)
	pk, pok := secProductName(product)
	if !vok || !pok {
		return "", ""
	}
	return vk, pk
}

// SecNamesBuilt says whether the names were ever built: false before the first build, after a
// first build that failed and after a restore (backups leave sec_names_build's row out).
func (s *Store) SecNamesBuilt(ctx context.Context) (bool, error) {
	ok, err := s.q.SecNamesBuilt(ctx)
	return ok, db.CleanError(err)
}

// BuildSecNames rebuilds the names for search (sec_vendor_spellings, sec_product_spellings,
// sec_cve_names, sec_vendors, sec_names) from sec_cna_affected and sec_cpe_matches, and records
// the build with the versions of the CVE list and NVD in sec_feeds, now as built_at and the rule
// of the keys (namekey.Version). It all happens in one repeatable-read transaction, so the
// versions recorded are those of the rows it read; readers keep the old rows until the commit
// (the tables are emptied by DELETE). step, when set, is told each stage as it begins.
//
// Each table is analysed before a statement reads it: measured on 2026-12-11 (spec, findings),
// a statement on a freshly filled table without statistics ran over 10 minutes against 0.5 s
// with them. After the commit a VACUUM (ANALYZE) frees the rows the rebuild left dead; when it
// fails, the build stays recorded and is returned with the error.
//
// Measured on 2026-12-11 on the copy database (the CVE list and NVD of that day; a laptop's
// Docker Postgres 18 with fsync off): 1,479,990 pairs, 206,163 names, 55,719 vendors from 64,663
// vendor and 202,457 product spellings. Three builds took 32.3, 40.5 and 36.2 s: reading the
// spellings 2.5 to 3 s, the pairs 10 to 16 s, the vendors 6 to 7 s, the names 10 to 11 s, the
// vacuum 1.0 to 2.3 s. The five tables took 339 MB after the first build, 564 MB after the second and 568 MB
// after the third: a rebuild writes its rows beside the old ones, which are dead only after the
// commit, and the vacuum leaves their pages for the next build.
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
	var skipped int64 // spellings too long for an index entry (secNameVendorMaxBytes, secNameProductMaxBytes)
	vrows := make([]vendorRow, 0, len(vendors))
	for _, v := range vendors {
		words, k, ok := secVendorName(v)
		if !ok {
			skipped++
			continue
		}
		vrows = append(vrows, vendorRow{v, k, words})
	}
	prows := make([]productRow, 0, len(products))
	for _, p := range products {
		k, ok := secProductName(p)
		if !ok {
			skipped++
			continue
		}
		prows = append(prows, productRow{p, k})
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
	pairs, err := q.InsertSecCVENames(ctx, secNameKeyMaxBytes)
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
		Skipped int64 `json:"skipped"`
	}{vendorCount, names, pairs, skipped})
	if err != nil {
		return SecNamesBuild{}, err
	}
	b := SecNamesBuild{CVEListVersion: cvelist, NVDVersion: nvdVersion, BuiltAt: now.UTC().Truncate(time.Millisecond), Counts: counts,
		Rule: namekey.Version}
	if err := q.SaveSecNamesBuild(ctx, dbq.SaveSecNamesBuildParams{CvelistVersion: b.CVEListVersion, NvdVersion: b.NVDVersion,
		BuiltAt: b.BuiltAt, Counts: b.Counts, Rule: int32(b.Rule)}); err != nil {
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

// The thresholds of pg_trgm's % (vendors) and <% (products) in the suggestions. Measured on
// 2026-12-11 on the copy database: 25 example product searches gave the right first suggestion 21
// times at 0.6, 23 at 0.45 and 22 at 0.35; 0.3 is the extension's default, with which the vendor
// examples of the spec were measured. On the built tables, through the API, the same 25 at 0.45
// gave 23 (chorme and ngnix wrong), 2026-12-11.
const (
	secNamesSimilarityThreshold     = "0.3"
	secNamesWordSimilarityThreshold = "0.45"
)

// secNamesRankWords is how many distinct words of a typed text the products' similarity test
// and ranking use, the first ones (the containing test uses the whole text). Measured on
// 2026-12-11 on the copy database (206,163 names): the search text of a name holds at most 268
// words, 157 of them distinct (99.9th percentile 42 words, 38 distinct; the longest 2,048
// characters), so a text with more distinct words is the name of nothing. "server" and 1,000
// times one token took 5.4 s before the bound and DISTINCT and 61 ms after (the statement
// PREPAREd on the copy, three runs, median, custom plan); a text of many distinct words costs
// what the statement's shape lets it (SearchSecNames: generic plans, each test from its index).
const secNamesRankWords = 157

// rankWords is the first secNamesRankWords distinct words of a product key, in their order,
// joined by one space (a product key's words are separated by one space).
func rankWords(p string) string {
	seen := map[string]bool{}
	var words []string
	for _, w := range strings.Split(p, " ") {
		if seen[w] {
			continue
		}
		seen[w] = true
		words = append(words, w)
		if len(words) == secNamesRankWords {
			break
		}
	}
	return strings.Join(words, " ")
}

// VendorHit is a vendor suggested for a typed text: its key, shown spelling and CVE count.
type VendorHit struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	CVEs int64  `json:"cves"`
}

// NameHit is a product suggested for a typed text: its vendor's and its own key and shown
// spelling, and its CVE count.
type NameHit struct {
	VendorKey  string `json:"vendor_key"`
	Vendor     string `json:"vendor"`
	ProductKey string `json:"product_key"`
	Product    string `json:"product"`
	CVEs       int64  `json:"cves"`
}

// likeEscaper escapes the characters LIKE treats specially (the statements say ESCAPE '\'). A "_"
// never reaches it from SearchSecNames: ProductKey turns "_" into a space; it is escaped all the
// same, so the escaper is right for any text.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// NameSuggestions is what SearchSecNames answers: whether the names were ever built (false: the
// page says so instead of "no match", and both groups are empty), and the suggestions. The
// slices are never nil.
type NameSuggestions struct {
	Built    bool        `json:"built"`
	Vendors  []VendorHit `json:"vendors"`
	Products []NameHit   `json:"products"`
}

// SearchSecNames suggests up to 10 vendors and up to 10 products for a typed text (spec, "API"):
// vendors by VendorKey of the text, contained in or similar to their key, the exact key first;
// products by ProductKey of the text, contained in or similar to a word of their search text,
// nearest by edit distance first. A key of fewer than three characters matches by containing
// only, ordered by CVE count (the vendors' exact key first); an empty key gives its group empty. Whether the names are built and
// the suggestions are read in one read-only repeatable-read transaction (one snapshot: a build
// that commits meanwhile is seen by both or by neither), which sets the two similarity
// thresholds; when nothing is built nothing is searched. A text with a NUL character finds
// nothing.
//
// The statements of three characters and more (SearchSecVendors, SearchSecProducts) run under
// generic plans (plan_cache_mode, set for the transaction), the short ones under the plans
// Postgres chooses. Measured on 2026-12-11 on the copy database (Docker Postgres 18 on the
// laptop, Apple M3 Pro): a custom plan sees a long text, prices the trigram index of its
// thousands of trigrams above a sequential scan, and then runs the similarity test, which makes
// the typed text's trigrams again for every row, on the whole table: the vendor key of "server"
// and 1,000 two-letter tokens (2,006 characters) took 4.7 s in a custom plan (in the OR form and
// in the UNION form alike) and 11 ms in a generic one, which reads the index whatever the text.
// The short statements' custom plans are the faster (the trigram index cannot narrow one or two
// characters): their figures are in security_names.sql.
func (s *Store) SearchSecNames(ctx context.Context, text string) (NameSuggestions, error) {
	out := NameSuggestions{Vendors: []VendorHit{}, Products: []NameHit{}}
	if notUTF8(text) || len(text) > maxTextBytes {
		return NameSuggestions{}, ErrBadFilter
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return NameSuggestions{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	if out.Built, err = q.SecNamesBuilt(ctx); err != nil {
		return NameSuggestions{}, db.CleanError(err)
	}
	if !out.Built || strings.ContainsRune(text, 0) { // no name holds a NUL, and Postgres refuses it in a text
		return out, nil
	}
	k, p := namekey.VendorKey(text), namekey.ProductKey(text)
	if k == "" && p == "" {
		return out, nil
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('pg_trgm.similarity_threshold', $1, true),
		set_config('pg_trgm.word_similarity_threshold', $2, true)`,
		secNamesSimilarityThreshold, secNamesWordSimilarityThreshold); err != nil {
		return NameSuggestions{}, db.CleanError(err)
	}

	vendorRows := func(rows []dbq.SecVendor) {
		for _, r := range rows {
			out.Vendors = append(out.Vendors, VendorHit{Key: r.VendorKey, Name: r.Vendor, CVEs: int64(r.Cves)})
		}
	}
	shortVendor, shortProduct := k != "" && utf8.RuneCountInString(k) < 3, p != "" && utf8.RuneCountInString(p) < 3
	longVendor, longProduct := k != "" && !shortVendor, p != "" && !shortProduct
	pattern := likeEscaper.Replace(p)

	// the short statements first, under the plans Postgres chooses
	if shortVendor {
		rows, err := q.SearchSecVendorsShort(ctx, k)
		if err != nil {
			return NameSuggestions{}, db.CleanError(err)
		}
		vendorRows(rows)
	}
	if shortProduct {
		rows, err := q.SearchSecProductsShort(ctx, pattern)
		if err != nil {
			return NameSuggestions{}, db.CleanError(err)
		}
		for _, r := range rows {
			out.Products = append(out.Products, NameHit{VendorKey: r.VendorKey, Vendor: r.Vendor, ProductKey: r.ProductKey, Product: r.Product, CVEs: int64(r.Cves)})
		}
	}
	// then the long ones, under generic plans (see above)
	if longVendor || longProduct {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('plan_cache_mode', 'force_generic_plan', true)`); err != nil {
			return NameSuggestions{}, db.CleanError(err)
		}
	}
	if longVendor {
		rows, err := q.SearchSecVendors(ctx, k)
		if err != nil {
			return NameSuggestions{}, db.CleanError(err)
		}
		vendorRows(rows)
	}
	if longProduct {
		rows, err := q.SearchSecProducts(ctx, dbq.SearchSecProductsParams{Pattern: pattern, Q: rankWords(p)})
		if err != nil {
			return NameSuggestions{}, db.CleanError(err)
		}
		for _, r := range rows {
			out.Products = append(out.Products, NameHit{VendorKey: r.VendorKey, Vendor: r.Vendor, ProductKey: r.ProductKey, Product: r.Product, CVEs: int64(r.Cves)})
		}
	}
	if err := tx.Commit(); err != nil {
		return NameSuggestions{}, db.CleanError(err)
	}
	return out, nil
}
