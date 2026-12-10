# Security lists, part A: import and show — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PulsarCatalog imports the CVE list, NVD, CISA KEV, EPSS and endoflife.date once a day, stores all of it, and shows it in the admin, with each catalogue product linked to its CVEs and end-of-life dates through the CPEs it already has.

**Architecture:** Each feed has a small reader package under `internal/security/` that turns the public file into Go values, and the store writes them into `sec_` tables that the feed owns alone, so feeds import in any order. Five jobs run on serve's existing 5-minute tick through the existing `schedule` package (own lock, own `schedule_runs` row, "Import now" on the Imports page). Product links are two SQL views over `product_cpes`, so nothing is rebuilt when a product gains a CPE.

**Tech Stack:** Go (module `github.com/pulsarpoint/pulsarcatalog`), Postgres 18 through `database/sql` + pgx and sqlc (`internal/db/queries` → `internal/db/dbq`), SvelteKit + TypeScript in `web/` (vitest for `src/lib`), the repository's own `cpe` package.

**Spec:** `docs/superpowers/specs/2026-12-10-security-lists-design.md`

## Global Constraints

- Nothing here publishes anything and nothing changes in PulsarProtect. No issue, alert or score is produced from this data, in any part.
- Security data is never limited to catalogue products: every CVE and every CPE match row is stored.
- Every action is a button in the admin. No page shows a command line.
- Lists are filtered, searched, sorted and paged in SQL; a page is `store.PageSize` (50) rows.
- The migration is `0024_security` (`.up.sql` and `.down.sql`). If `main` has taken 0024 by the time this merges, renumber; never edit a migration that is on `main`.
- SQL goes in `internal/db/queries/security.sql`; run `make gen` after changing it; `make sqlc-check` must pass. This module uses `pgx/v5/stdlib` (never `lib/pq`), so `TEXT[]` columns (`cwes`) are written via `jsonb_to_recordset` and read via `to_jsonb(...)`.
- The `sec_` table prefix is strictly reserved for re-importable public feed data excluded from backups (`pg_dump --exclude-table-data=sec_*`). Never name human-curated state tables `sec_*`.
- Tests never use the network: readers take an `*http.Client` and a base address, tests use `httptest`. Tests never sleep: the clock is injected.
- Database tests use the tests' Postgres (`make test-db`, port 55444) through `internal/db/dbtest`; run Go tests with `-count=1 -p 2`. Never touch the `pulsarprotect-dev-*` containers, and never migrate the development database `pc` (the local stack runs on it).
- A size cap on a download is four times the size measured on 2026-12-10 (the spec's table), written as a constant whose comment names the measurement. The error of a download over its cap names the cap.
- Outgoing requests send `User-Agent: pulsarcatalog` and nothing else about this installation.
- Vendor and product of a CPE are stored as decoded lowercase literals, the form `product_cpes` uses. Only the `cpe` package reads CPE strings.
- Texts in the admin are plain English; say "Import now", "CVE", "End of life".
- Commit after every task; end each commit message with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`.
- Before the branch is called done: `make check` passes (read its output).

## Review Focus

1. **A download cut off part way** (connection reset, truncated gzip, an archive smaller than the release says). Expected: the run fails with a text that names the feed; nothing is recorded as imported; the next run works. Tests: Task 5 (`TestATruncatedYearIsAnError`), Task 6 (`TestAnArchiveOfTheWrongSizeIsDownloadedAgain`).
2. **A feed answers 200 with something else** (an HTML error page, valid JSON with no entries). Expected: the run fails and the table keeps yesterday's rows; a whole-table replace never empties a table. Tests: Task 2 (`TestAnEmptyCatalogueIsRefused`), Task 3 (`TestAFileWithoutScoresIsRefused`), Task 4 (`TestAnAnswerWithoutProductsIsRefused`).
3. **serve stops in the middle of an import.** Expected: the work already committed stays (NVD years, CVE batches), the lock is released, the next start continues and skips what is unchanged. Test: Task 7 (`TestACancelledRunKeepsWhatItCommitted`).
4. **CPE strings that are not plain** (upper case, escaped colon, a wildcard in the product). Expected: equal names get equal stored vendor and product, so the join to `product_cpes` works; a name that is not concrete is counted as refused, never guessed. Test: Task 1 (`TestReadCPEMatch`).
5. **Empty security tables** (a fresh install, or after a restore, which leaves them empty). Expected: every page answers with zeros and "not imported yet"; no 500. Tests: Task 9 (`TestVulnerabilitiesOnAnEmptyDatabase`), Task 10 (`TestEntrySecurityOnAnEmptyDatabase`).

---

## File structure

| File | Responsibility |
| --- | --- |
| `internal/db/migrations/0024_security.up.sql`, `.down.sql` | the `sec_` tables and the two views |
| `internal/security/security.go` | the feeds' names and the values the readers produce; `ReadCPEMatch` |
| `internal/security/kev/kev.go`, `epss/epss.go`, `eol/eol.go` | one small feed each: fetch and read |
| `internal/security/nvd/nvd.go` | a year's `.meta`, its download, the streaming reader |
| `internal/security/cvelist/release.go`, `archive.go`, `record.go` | newest release, download into the temp folder, the archive walk, one record |
| `internal/security/testdata/` | small real-shaped fixtures |
| `internal/db/queries/security.sql` | every statement on the `sec_` tables |
| `internal/store/security.go` | writes and feed state |
| `internal/store/security_lists.go` | the reads of the pages |
| `internal/schedule/security.go` | the five jobs, "Import now", their last runs |
| `internal/api/security.go` | the routes |
| `web/src/lib/security.ts` (+ `.test.ts`) | cards, filters, address builders, texts |
| `web/src/routes/vulnerabilities/`, `end-of-life/` | the pages |

Existing files changed: `cpe/cpe.go` (`ParsePrefix`), `internal/store/schedule.go` (locks), `internal/schedule/schedule.go` (config), `internal/schedule/backup.go` (dump leaves the rows out), `internal/schedule/restore.go` (clears `security-*` rows of `schedule_runs`), `cmd/pulsarcatalog/serve.go` (own goroutine for `sched.Security`), `internal/api/server.go` and `imports.go`, `web/src/lib/{api,types,nav,imports}.ts`, `web/src/routes/imports/+page.svelte`, `web/src/routes/entries/[key]/+page.{ts,svelte}`.

---

### Task 1: Tables, values and feed state

**Files:**
- Create: `internal/db/migrations/0024_security.up.sql`, `internal/db/migrations/0024_security.down.sql`
- Create: `internal/security/security.go`, `internal/security/security_test.go`
- Create: `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Produces (package `security`):

```go
type Feed string
const (CVEList Feed = "cvelist"; NVD Feed = "nvd"; KEV Feed = "kev"; EPSS Feed = "epss"; EOL Feed = "eol")
var Feeds = []Feed{CVEList, NVD, KEV, EPSS, EOL} // the order of the cards

// CVSS is one score; Version "" means none. Severity is lower case ("critical", "high", "medium", "low", "none").
type CVSS struct{ Version string; Score float64; Severity, Vector string }

// CPEMatch is one "affected" statement by CPE. Vendor and Product are decoded lowercase literals.
// Version and Update are "" for logical ANY, "-" for logical NA, else the canonical CPE 2.3 formatted
// string (Attr.FormattedString), so literal "\-" never collides with NA "-" and escaped wildcards
// stay distinct from wildcard patterns. Start*/End* are raw strings as NVD/CNA write them (two forms;
// the UI unescapes Version/Update for display, and Part C's matcher handles both).
// Rest is edition:language:sw_edition:target_sw:target_hw:other as formatted, "" when all are ANY.
type CPEMatch struct {
	Source                                                     string // "nvd", "cna", "adp"
	Part, Vendor, Product, Version, Update                     string // Part: "a", "o" or "h"
	StartIncluding, StartExcluding, EndIncluding, EndExcluding string
	Rest                                                       string
}

// ReadCPEMatch reads criteria with cpe.Parse. An error when the string is refused, the part is not
// a/o/h, or vendor or product is not a concrete literal.
func ReadCPEMatch(source, criteria, startIncl, startExcl, endIncl, endExcl string) (CPEMatch, error)

type NameAffected struct{ Vendor, Product, DefaultStatus, Version, LessThan, LessThanOrEqual, VersionType, Status string }

type CVE struct {
	ID, State          string // State: "published" or "rejected"
	Published, Updated time.Time
	Assigner, Title, Summary string
	CWEs               []string
	CVSS               CVSS
	CVSSSource         string // "", "cna", "adp"
	Affected           []NameAffected
	CPEs               []CPEMatch // Source "cna" or "adp"
	Hash               string     // sha256 (hex) of the record's file
}
type NVDItem struct{ ID, Status string; Modified time.Time; CVSS CVSS; Matches []CPEMatch; Hash string }
type KEVEntry struct{ CVE, VendorProject, Product, Name, DateAdded, DueDate string; Ransomware bool; ShortDescription, RequiredAction, Notes string }
type EPSSScore struct{ CVE, Score, Percentile string } // the file's own decimal texts
type EOLCPE struct{ Part, Vendor, Product string }
type EOLRelease struct{ Cycle, Label, ReleaseDate, EOLFrom, EOASFrom string; IsEOL, IsMaintained, IsLTS bool; Latest, LatestDate string }
type EOLProduct struct{ Name, Label, Category, Link string; CPEs []EOLCPE; Releases []EOLRelease }
```

- Produces (package `store`):

```go
type SecFeed struct{ Name, Version string; ImportedAt time.Time; Counts json.RawMessage }
func (s *Store) SecFeed(ctx context.Context, name string) (SecFeed, bool, error)
func (s *Store) SaveSecFeed(ctx context.Context, f SecFeed) error // upsert
```

- [ ] **Step 1: Write the migration.** Tables, exactly these names and keys (all text columns `NOT NULL DEFAULT ''` unless said):

| Table | Columns | Keys and indexes |
| --- | --- | --- |
| `sec_feeds` | `name` (CHECK in the five feed names), `version`, `imported_at TIMESTAMPTZ(3) NOT NULL`, `counts JSONB NOT NULL DEFAULT '{}'` | PK `name` |
| `sec_nvd_files` | `year INT`, `sha256`, `imported_at TIMESTAMPTZ(3) NOT NULL` | PK `year` |
| `sec_cves` | `id` (CHECK `id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'`), `state` (CHECK `published`/`rejected`), `published_at TIMESTAMPTZ(3)`, `updated_at TIMESTAMPTZ(3)`, `assigner`, `title`, `summary`, `cwes TEXT[] NOT NULL DEFAULT '{}'`, `cvss_version`, `cvss_score NUMERIC(3,1)` (nullable), `cvss_severity`, `cvss_vector`, `cvss_source` (CHECK `''`/`cna`/`adp`), `record_hash` | PK `id`; index `(published_at DESC, id DESC) WHERE state = 'published'`; index `(id text_pattern_ops)` |
| `sec_cna_affected` | `cve_id` REFERENCES `sec_cves` ON DELETE CASCADE, `ord INT`, `vendor`, `product`, `default_status`, `version`, `less_than`, `less_than_or_equal`, `version_type`, `status` | PK `(cve_id, ord)` |
| `sec_nvd` | `cve_id`, `status`, `modified_at TIMESTAMPTZ(3)`, `cvss_version`, `cvss_score NUMERIC(3,1)` (nullable), `cvss_severity`, `cvss_vector`, `item_hash` | PK `cve_id`; no reference to `sec_cves` (feeds import in any order) |
| `sec_cpe_matches` | `cve_id`, `source` (CHECK `nvd`/`cna`/`adp`), `ord INT`, `part` (CHECK `a`/`o`/`h`), `vendor`, `product`, `version`, `update`, `start_including`, `start_excluding`, `end_including`, `end_excluding`, `rest` | PK `(cve_id, source, ord)`; index `(vendor, product, part, cve_id)` |
| `sec_kev` | `cve_id`, `vendor_project`, `product`, `name`, `date_added DATE NOT NULL`, `due_date DATE`, `ransomware BOOLEAN NOT NULL`, `short_description`, `required_action`, `notes` | PK `cve_id` |
| `sec_epss` | `cve_id`, `score NUMERIC(6,5) NOT NULL`, `percentile NUMERIC(6,5) NOT NULL` | PK `cve_id`; index `(score DESC, cve_id)` |
| `sec_eol_products` | `name`, `label`, `category`, `link` | PK `name` |
| `sec_eol_cpes` | `name` REFERENCES `sec_eol_products` ON DELETE CASCADE, `part`, `vendor`, `product` | PK `(name, part, vendor, product)`; index `(vendor, product)` |
| `sec_eol_releases` | `name` REFERENCES `sec_eol_products` ON DELETE CASCADE, `ord INT`, `cycle`, `label`, `release_date DATE`, `eol_from DATE`, `eoas_from DATE`, `is_eol BOOLEAN NOT NULL`, `is_maintained BOOLEAN NOT NULL`, `is_lts BOOLEAN NOT NULL`, `latest`, `latest_date DATE` | PK `(name, ord)` |

Views:

```sql
CREATE VIEW sec_product_cves AS
SELECT DISTINCT pc.product_key, m.cve_id
FROM product_cpes pc
JOIN sec_cpe_matches m ON m.part = 'a' AND m.vendor = pc.cpe_vendor AND m.product = pc.cpe_product
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published';

CREATE VIEW sec_product_eol AS
SELECT DISTINCT pc.product_key, e.name
FROM product_cpes pc JOIN sec_eol_cpes e ON e.part = 'a' AND e.vendor = pc.cpe_vendor AND e.product = pc.cpe_product;
```

The down migration drops the views, then the tables.

- [ ] **Step 2: Write the failing tests.**

`internal/security/security_test.go`:

```go
func TestReadCPEMatch(t *testing.T) {
	m, err := security.ReadCPEMatch("nvd", `cpe:2.3:a:OpenBSD:OpenSSH:*:*:*:*:*:*:*:*`, "8.5", "", "", "9.8")
	// m == CPEMatch{Source:"nvd", Part:"a", Vendor:"openbsd", Product:"openssh", Version:"", Update:"", StartIncluding:"8.5", EndExcluding:"9.8"}
	m, err = security.ReadCPEMatch("nvd", `cpe:2.3:a:example:foo\:bar:1.2:p1:*:*:*:wordpress:*:*`, "", "", "", "")
	// Vendor "example", Product "foo:bar", Version "1.2", Update "p1", Rest "*:*:*:wordpress:*:*"
	m, err = security.ReadCPEMatch("cna", `cpe:/o:linux:linux_kernel:-`, "", "", "", "")
	// Part "o", Version "-" (NA)
	m, err = security.ReadCPEMatch("nvd", `cpe:2.3:a:example:tool:\-:*:*:*:*:*:*:*`, "", "", "", "")
	// Version `\-` (literal hyphen stays distinct from NA "-")
	for _, bad := range []string{`cpe:2.3:a:*:openssh:*:*:*:*:*:*:*:*`, `cpe:2.3:a:openbsd:open*:*:*:*:*:*:*:*:*`, `cpe:2.3:x:a:b:*:*:*:*:*:*:*:*`, `not a cpe`} {
		// err != nil for each
	}
}
```

`internal/store/security_test.go` (package `store_test`, `newStore(t)` of `imports_test.go`):

```go
func TestSecFeedIsSavedAndReadBack(t *testing.T) {
	// SecFeed("kev") -> ok == false
	// SaveSecFeed({Name:"kev", Version:"2026.12.10", ImportedAt: t0, Counts: `{"entries":1824}`})
	// SecFeed("kev") -> ok, Version "2026.12.10", ImportedAt t0 (UTC, millisecond), Counts as saved
	// SaveSecFeed again with Version "2026.12.11" -> read back "2026.12.11" (one row)
	// SaveSecFeed({Name:"other"}) -> an error (the CHECK), cleaned by db.CleanError
}
```

- [ ] **Step 3: Run them to see them fail.** `make test-db && go test -count=1 -p 2 ./internal/security/ ./internal/store/ -run 'TestReadCPEMatch|TestSecFeed'` — expected: does not compile.
- [ ] **Step 4: Implement** `internal/security/security.go`, the two queries (`SecFeed :one`, `SaveSecFeed :exec`) in `security.sql`, `make gen`, and the two store functions.
- [ ] **Step 5: Run them to see them pass**, then `go test -count=1 -p 2 ./internal/db/` (the migration tests) and `make sqlc-check`.
- [ ] **Step 6: Commit** — `git commit -m "Security lists: tables, values and feed state"`.

---

### Task 2: CISA KEV

**Files:**
- Create: `internal/security/kev/kev.go`, `internal/security/kev/kev_test.go`, `internal/security/testdata/kev.json`
- Modify: `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Consumes: `security.KEVEntry`, `store.SaveSecFeed`.
- Produces:

```go
// package kev
const URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
// Fetch reads the catalogue; version is its catalogVersion.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, entries []security.KEVEntry, err error)

// package store: replaces the whole table and saves the feed's state in one transaction.
func (s *Store) ReplaceKEV(ctx context.Context, version string, entries []security.KEVEntry, now time.Time) error
```

- [ ] **Step 1: Write the fixture** `testdata/kev.json`: the real shape with two entries.

```json
{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"2026.12.10","dateReleased":"2026-12-10T17:25:26.4772Z","count":2,
 "vulnerabilities":[
  {"cveID":"CVE-2024-6387","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH Race Condition","dateAdded":"2024-07-02","shortDescription":"d1","requiredAction":"a1","dueDate":"2024-07-23","knownRansomwareCampaignUse":"Known","notes":"n1","cwes":["CWE-364"]},
  {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10","shortDescription":"d2","requiredAction":"a2","dueDate":"","knownRansomwareCampaignUse":"Unknown","notes":""}]}
```

- [ ] **Step 2: Write the failing tests.**

```go
// kev_test.go, an httptest server serving the fixture
func TestFetchReadsTheCatalogue(t *testing.T)   // version "2026.12.10"; 2 entries; entries[0].Ransomware == true, DueDate "2024-07-23"; entries[1].Ransomware == false, DueDate ""
func TestAnEmptyCatalogueIsRefused(t *testing.T) // {"catalogVersion":"x","vulnerabilities":[]} -> error containing "no entries"
func TestAnAnswerThatIsNotTheCatalogueIsRefused(t *testing.T) // "<html>…" with 200 -> error; a 503 -> error containing "503"
func TestAnAnswerOverTheCapIsRefused(t *testing.T) // lower the cap variable in the test; error names the cap
func TestTheRequestNamesOnlyTheService(t *testing.T) // User-Agent == "pulsarcatalog"

// store/security_test.go
func TestReplaceKEV(t *testing.T) {
	// ReplaceKEV("v1", two entries, t0): 2 rows; due_date NULL for the entry with DueDate ""; SecFeed("kev").Version == "v1", Counts {"entries":2}
	// ReplaceKEV("v2", one entry, t1): 1 row, the other gone; version "v2"
	// ReplaceKEV("v3", an entry with DateAdded "not a date", t2): error, and the table still has v2's row and version "v2"
}
```

- [ ] **Step 3: Run to see them fail.** `go test -count=1 -p 2 ./internal/security/kev/ ./internal/store/ -run 'KEV|Catalogue|Cap|Request'`
- [ ] **Step 4: Implement.** `kev.Fetch`: GET with the User-Agent, read through a capped reader (`var maxBytes int64 = 4 * 1_933_675`, comment: "1,933,675 bytes with 1,824 entries on 2026-12-10"), decode, refuse zero entries. `ReplaceKEV`: one transaction: delete all, insert from `jsonb_to_recordset` (the pattern of `InsertProviderRanges` in `queries/ranges.sql`), `SaveSecFeed` through the transaction's queries.
- [ ] **Step 5: Run to see them pass.**
- [ ] **Step 6: Commit** — `"Security lists: CISA KEV is read and stored"`.

---

### Task 3: EPSS

**Files:**
- Create: `internal/security/epss/epss.go`, `internal/security/epss/epss_test.go`
- Modify: `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Produces:

```go
// package epss
const URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
// Fetch reads the gzipped CSV; version is the score_date of its first line.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, scores []security.EPSSScore, err error)

// package store: replaces the whole table (in statements of batchRows rows) and saves the feed's state, one transaction.
func (s *Store) ReplaceEPSS(ctx context.Context, version string, scores []security.EPSSScore, now time.Time) error
```

- [ ] **Step 1: Write the failing tests.** The test builds the gzip in memory from:

```
#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z
cve,epss,percentile
CVE-1999-0001,0.04753,0.92221
CVE-2024-6387,0.61234,0.98765
```

```go
func TestFetchReadsTheScores(t *testing.T)        // version "2026-12-10T12:00:21Z"; 2 scores; scores[1] == {"CVE-2024-6387","0.61234","0.98765"}
func TestAFileWithoutScoresIsRefused(t *testing.T) // the two header lines only -> error containing "no scores"
func TestAFileWithoutTheDateLineIsRefused(t *testing.T)
func TestALineThatIsNotAScoreIsAnError(t *testing.T) // "CVE-2024-1,abc,0.5" -> error naming line 3
func TestReplaceEPSS(t *testing.T) {
	// ReplaceEPSS("d1", 3 scores): 3 rows, score read back as "0.61234"; feed version "d1", Counts {"scores":3}
	// ReplaceEPSS("d2", 2 scores): 2 rows; a third CVE gone
	// with batchRows lowered to 2 in the test (export_test.go) and 5 scores: 5 rows
}
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** Cap on the downloaded bytes `4 * 2_973_250` (comment: "2,973,250 bytes, 424,895 rows on 2026-12-10"); the scores are validated as decimals between 0 and 1 and kept as text. `ReplaceEPSS` inserts `batchRows` rows a statement: `var batchRows = 5000`, comment "a starting value; Task 14 writes the measured time of a full replace here (and checks whether staging into a TEMP TABLE to apply only changed/deleted rows is needed to reduce daily WAL and index bloat)".
- [ ] **Step 4: Run to see them pass.**
- [ ] **Step 5: Commit** — `"Security lists: EPSS scores are read and stored"`.

---

### Task 4: endoflife.date

**Files:**
- Create: `internal/security/eol/eol.go`, `internal/security/eol/eol_test.go`, `internal/security/testdata/eol.json`
- Modify: `cpe/cpe.go`, `cpe/cpe_test.go`, `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Produces:

```go
// package cpe
// ParsePrefix parses a full CPE (2.3 or URI) or a 3-component CPE 2.3 prefix ("cpe:2.3:<part>:<vendor>:<product>")
// and returns concrete lowercase literal (part, vendor, product), with part in a/o/h.
func ParsePrefix(s string) (part, vendor, product string, err error)

// package eol
const URL = "https://endoflife.date/api/v1/products/full"
// Fetch reads every product; version is the sha256 (hex) of the answer; refused counts CPE identifiers not read.
func Fetch(ctx context.Context, client *http.Client, url string) (version string, products []security.EOLProduct, refused int, err error)

// package store
func (s *Store) ReplaceEOL(ctx context.Context, version string, products []security.EOLProduct, refused int, now time.Time) error
```

- [ ] **Step 1: Write the fixture** `testdata/eol.json` with two products in the real shape:

```json
{"schema_version":"1.2.1","generated_at":"2026-12-10T15:17:33+00:00","total":2,"result":[
 {"name":"nginx","label":"nginx","category":"server-app","aliases":[],"tags":["web-server"],
  "identifiers":[{"type":"purl","id":"pkg:generic/nginx"},{"type":"cpe","id":"cpe:2.3:a:f5:nginx"},{"type":"cpe","id":"cpe:/a:f5:nginx"},{"type":"cpe","id":"cpe:/a:F5:NGINX_Plus"}],
  "links":{"html":"https://endoflife.date/nginx"},
  "releases":[
   {"name":"1.31","label":"1.31","releaseDate":"2026-05-13","isLts":false,"isEol":false,"eolFrom":null,"isEoas":false,"eoasFrom":null,"isMaintained":true,"latest":{"name":"1.31.11","date":"2026-12-09","link":"https://nginx.org/en/CHANGES"}},
   {"name":"1.28","label":"1.28","releaseDate":"2025-04-23","isLts":false,"isEol":true,"eolFrom":"2026-04-21","isMaintained":false,"latest":{"name":"1.28.3","date":"2026-03-10","link":null}}]},
 {"name":"almalinux","label":"AlmaLinux OS","category":"os","identifiers":[{"type":"cpe","id":"cpe:2.3:o:almalinux:almalinux"},{"type":"cpe","id":"cpe:broken"}],
  "links":{"html":"https://endoflife.date/almalinux"},"releases":[{"name":"9","label":"9","releaseDate":"2022-05-26","isLts":false,"isEol":false,"eolFrom":"2032-05-31","isMaintained":true,"latest":null}]}]}
```

- [ ] **Step 2: Write the failing tests.**

```go
func TestFetchReadsTheProducts(t *testing.T) {
	// 2 products, refused == 1 ("cpe:broken")
	// nginx: Link "https://endoflife.date/nginx"; CPEs == [{a f5 nginx} {a f5 nginx_plus}] (the two spellings of f5:nginx are one; lower case)
	// nginx.Releases[0] == {Cycle "1.31", Label "1.31", ReleaseDate "2026-05-13", EOLFrom "", IsMaintained true, Latest "1.31.11", LatestDate "2026-12-09"}
	// nginx.Releases[1].IsEOL == true, EOLFrom "2026-04-21"
	// almalinux: CPEs == [{o almalinux almalinux}]; Releases[0].Latest == ""
	// version == sha256 of the fixture's bytes
}
func TestAnAnswerWithoutProductsIsRefused(t *testing.T) // {"result":[]} -> error containing "no products"
func TestReplaceEOL(t *testing.T) {
	// ReplaceEOL("h1", both products, 1, t0): 2 products, 3 CPE rows, 3 releases in the file's order (ord 0,1); eol_from NULL where ""; Counts {"products":2,"releases":3,"cpes":3,"cpes_refused":1}
	// ReplaceEOL("h2", nginx only, 0, t1): almalinux and its rows gone
	// with a product_cpes row (f5, nginx) for a catalogue product (use catalogue(t)/importAll of the store tests): SELECT from sec_product_eol gives (that product, "nginx"), and nothing for the "o" row
}
```

- [ ] **Step 3: Run to see them fail.**
- [ ] **Step 4: Implement.** Add `cpe.ParsePrefix` in `cpe/` (accepts full `cpe:2.3:...`, 3-component `cpe:2.3:<part>:<vendor>:<product>` by padding 8 `:*` attributes before `parseFormattedString`, and `cpe:/...` via `parseURI`, so all CPE 2.3 `\` escapes and CPE 2.2 `%xx` escapes decode identically to `cpe.Parse` — test `cpe:2.3:a:foo:c\+\+` and `cpe:/a:foo:c%2b%2b` both producing `("a", "foo", "c++")`). `eol.Fetch` reads every `type == "cpe"` identifier exclusively through `cpe.ParsePrefix`; anything it refuses is counted as refused. Cap `4 * 3_086_712` (comment: "3,086,712 bytes, 490 products, 9,520 releases on 2026-12-10").
- [ ] **Step 5: Run to see them pass.**
- [ ] **Step 6: Commit** — `"Security lists: end-of-life dates are read and stored"`.

---

### Task 5: NVD

**Files:**
- Create: `internal/security/nvd/nvd.go`, `internal/security/nvd/nvd_test.go`, `internal/security/testdata/nvd-2024.json`
- Modify: `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Produces:

```go
// package nvd
const Base = "https://nvd.nist.gov/feeds/json/cve/2.0"
const FirstYear = 2002 // the first yearly file; it also holds the CVEs published before 2002

// ErrNotFound is returned by Meta when a yearly file returns 404 (e.g. the current year on Jan 1).
var ErrNotFound = errors.New("nvd year not found")

// Meta reads nvdcve-2.0-<year>.meta and returns its sha256 line (upper-case hex as served).
func Meta(ctx context.Context, client *http.Client, base string, year int) (sha256 string, err error)
// Open downloads nvdcve-2.0-<year>.json.gz and returns the unpacked JSON as a stream.
func Open(ctx context.Context, client *http.Client, base string, year int) (io.ReadCloser, error)
// Read streams the "vulnerabilities" array and calls fn for each item; it never holds the file in memory.
// refused counts CPE strings ReadCPEMatch refused. An item whose vulnStatus is "Rejected" is passed on
// with no matches.
func Read(r io.Reader, fn func(security.NVDItem) error) (refused int, err error)

// package store
// WriteNVD writes the items whose Hash differs from the stored item_hash (or that are new): the sec_nvd row,
// and the item's rows of sec_cpe_matches with source 'nvd' replaced. One transaction. changed is how many it wrote.
func (s *Store) WriteNVD(ctx context.Context, items []security.NVDItem) (changed int, err error)
func (s *Store) NVDFileHash(ctx context.Context, year int) (string, error) // "" when the year was never imported
func (s *Store) SaveNVDFile(ctx context.Context, year int, sha256 string, now time.Time) error
```

- [ ] **Step 1: Write the fixture** `testdata/nvd-2024.json`: the real shape with three items.

```json
{"resultsPerPage":3,"startIndex":0,"totalResults":3,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-10T08:00:00.000","vulnerabilities":[
 {"cve":{"id":"CVE-2024-6387","published":"2024-07-01T13:15:06.467","lastModified":"2025-09-30T13:52:23.540","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"A race condition in sshd."}],
  "metrics":{"cvssMetricV31":[{"source":"secalert@redhat.com","type":"Secondary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":7.0,"baseSeverity":"HIGH"}},
                              {"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":8.1,"baseSeverity":"HIGH"}}],
             "cvssMetricV2":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"2.0","vectorString":"AV:N/AC:M/Au:N/C:C/I:C/A:C","baseScore":9.3},"baseSeverity":"HIGH"}]},
  "configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionStartIncluding":"8.5","versionEndExcluding":"9.8","matchCriteriaId":"A"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:4.4:p1:*:*:*:*:*:*","matchCriteriaId":"B"},
    {"vulnerable":false,"criteria":"cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*","matchCriteriaId":"C"},
    {"vulnerable":true,"criteria":"cpe:2.3:a:*:broken:*:*:*:*:*:*:*:*","matchCriteriaId":"D"}]},
    {"operator":"OR","negate":true,"cpeMatch":[
    {"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:ignored_negated:1.0:*:*:*:*:*:*:*","matchCriteriaId":"E"}]}]}]}},
 {"cve":{"id":"CVE-2024-0001","published":"2024-01-02T00:00:00.000","lastModified":"2024-01-03T00:00:00.000","vulnStatus":"Awaiting Analysis","descriptions":[{"lang":"en","value":"No data yet."}],"metrics":{}}},
 {"cve":{"id":"CVE-2024-0002","published":"2024-01-02T00:00:00.000","lastModified":"2024-02-01T00:00:00.000","vulnStatus":"Rejected","descriptions":[{"lang":"en","value":"Rejected reason: not a vulnerability."}],"metrics":{}}}]}
```

- [ ] **Step 2: Write the failing tests.**

```go
func TestReadGivesEveryItem(t *testing.T) {
	// 3 items, refused == 1 (the "*" vendor)
	// item 0: Status "Analyzed"; Modified 2025-09-30T13:52:23.540Z (NVD's times carry no zone: they are UTC);
	//   CVSS == {"3.1", 8.1, "high", "CVSS:3.1/AV:N/…"} (the newest version present, and of that version the "Primary" entry);
	//   Matches == [{nvd a openbsd openssh "" "" 8.5 "" "" 9.8 ""}, {nvd a openbsd openssh "4.4" "p1" "" "" "" "" ""}]  (vulnerable:false and negate:true nodes are left out)
	// item 1: no CVSS (Version ""), no matches; item 2: Status "Rejected", no matches
	// item.Hash is the sha256 of the item's own JSON, so reading the fixture twice gives equal hashes and editing one item changes only its hash
}
func TestAnItemWithOnlyVersion2IsScored(t *testing.T) // only cvssMetricV2 -> {"2.0", 9.3, "high", …} (severity is beside cvssData there)
func TestATruncatedYearIsAnError(t *testing.T)        // the fixture cut in the middle of the array -> error; fn was called only for whole items
func TestMetaAndOpen(t *testing.T)                    // httptest: .meta with the five lines -> the sha256 line's value; Open on the gzipped fixture then Read -> 3 items; a 404 -> errors.Is(err, nvd.ErrNotFound) containing the year
func TestAYearOverTheCapIsRefused(t *testing.T)

// store
func TestWriteNVD(t *testing.T) {
	// WriteNVD(the 3 items) -> changed 3; sec_nvd 3 rows; sec_cpe_matches 2 rows, source 'nvd', ord 0 and 1
	// WriteNVD(the same) -> changed 0
	// item 0 with one match removed and a new Hash -> changed 1; its matches are exactly the new ones
	// a row with source 'cna' for the same CVE (inserted by the test) is untouched by all of this
	// with a product_cpes row (openbsd, openssh) and a published sec_cves row for CVE-2024-6387: sec_product_cves gives (that product, "CVE-2024-6387") once; if CVE-2024-6387 is rejected in sec_cves, sec_product_cves does not include it
}
func TestNVDFileHash(t *testing.T) // "" first; SaveNVDFile(2024,"ABC",t0) -> "ABC"; saved again with "DEF" -> "DEF"
```

- [ ] **Step 3: Run to see them fail.**
- [ ] **Step 4: Implement.** `Read` walks the top object with `json.Decoder` tokens to the `vulnerabilities` array and decodes one element at a time into `json.RawMessage` (hashed, then decoded). CVSS order: `cvssMetricV40`, `cvssMetricV31`, `cvssMetricV30`, `cvssMetricV2`; inside one, the entry with `"type":"Primary"`, else the first. Matches come from every `cpeMatch` with `vulnerable: true` inside configurations and nodes whose `negate` is false (skipping any `negate: true` configuration or node; `AND` running-on preconditions are flattened for Part A as documented in the spec). `Open`'s cap is on the unpacked bytes: `4 * 296_947_923` (comment: "the 2025 file unpacks to 296,947,923 bytes, per its .meta of 2026-12-10; the largest year then was 2026").
- [ ] **Step 5: Run to see them pass.**
- [ ] **Step 6: Commit** — `"Security lists: NVD's yearly files are read and stored"`.

---

### Task 6: The CVE list

**Files:**
- Create: `internal/security/cvelist/release.go`, `archive.go`, `record.go`, `cvelist_test.go`
- Create: `internal/security/testdata/cve/CVE-2024-6387.json`, `CVE-2024-0002.json` (rejected), `CVE-2025-1000.json` (no CNA score, an ADP score and ADP CPEs)
- Modify: `internal/db/queries/security.sql`, `internal/store/security.go`, `internal/store/security_test.go`

**Interfaces:**
- Produces:

```go
// package cvelist
const GitHubAPI = "https://api.github.com"
const Repo = "CVEProject/cvelistV5"

type Release struct{ Name, URL string; Size int64 } // the asset whose name ends "_all_CVEs_at_midnight.zip.zip"
func Latest(ctx context.Context, client *http.Client, apiBase string) (Release, error)

// Download saves the asset into a dedicated subdirectory/prefix under dir (cleaning up archives of
// another name, .part files, and leftover inner zips from earlier runs first) and returns its path.
// rel.Name must be a clean base filename (no path separators) and rel.Size must be within
// maxArchiveBytes (4 × measured). A file already there with exactly rel.Size bytes is used as it is;
// one of another size is replaced. Downloads write to a .part file capped at rel.Size+1 bytes and
// atomically rename on exact size match; a mismatch is an error and removes the .part file.
func Download(ctx context.Context, client *http.Client, rel Release, dir string) (path string, err error)

// ErrBadArchive wraps errors opening or unpacking the outer/inner zip (as opposed to fn errors),
// so the caller removes a corrupt archive instead of reusing it on the next retry.
var ErrBadArchive = errors.New("cvelist: unreadable archive")

type Stats struct{ Records, Unchanged, Refused, CPERefused int }
// ReadArchive unpacks the inner zip beside the archive (removed when it returns), and for every entry named
// */CVE-*.json computes the sha256 of its bytes; an entry whose id is in known with the same hash is counted
// as unchanged and not parsed; the others are parsed and passed to fn. A record Parse refuses is counted, not fatal.
// An error opening or unpacking the outer or inner zip wraps ErrBadArchive.
func ReadArchive(path string, known map[string]string, fn func(security.CVE) error) (Stats, error)

// Parse reads one CVE record (format 5.x). cpeRefused counts CPE strings ReadCPEMatch refused.
func Parse(raw []byte) (c security.CVE, cpeRefused int, err error)

// package store
func (s *Store) CVEHashes(ctx context.Context) (map[string]string, error) // every id -> record_hash
// WriteCVEs upserts the records and replaces, for each, its sec_cna_affected rows and its sec_cpe_matches rows
// with source 'cna' or 'adp'. A rejected record keeps its sec_cves row and has no rows in the two others. One transaction.
func (s *Store) WriteCVEs(ctx context.Context, recs []security.CVE) error
```

- [ ] **Step 1: Write the fixtures.** `CVE-2024-6387.json`:

```json
{"dataType":"CVE_RECORD","dataVersion":"5.1",
 "cveMetadata":{"cveId":"CVE-2024-6387","assignerShortName":"redhat","state":"PUBLISHED","datePublished":"2024-07-01T12:37:25.431Z","dateUpdated":"2025-09-25T03:55:18.000Z"},
 "containers":{"cna":{"title":"Openssh: regresshion","descriptions":[{"lang":"es","value":"otro"},{"lang":"en","value":"A race condition in sshd."}],
  "affected":[
   {"vendor":"OpenBSD","product":"OpenSSH","defaultStatus":"unaffected","versions":[{"version":"8.5p1","lessThan":"9.8p1","status":"affected","versionType":"custom"},{"version":"4.4p1","lessThanOrEqual":"4.4p1","status":"affected","versionType":"custom"}],
    "cpes":["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","cpe:/a:broken"]},
   {"vendor":"Red Hat","product":"Red Hat Enterprise Linux 9","defaultStatus":"affected"},
   {"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}],
  "metrics":[{"cvssV3_1":{"version":"3.1","baseScore":8.1,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
  "problemTypes":[{"descriptions":[{"cweId":"CWE-364","lang":"en","description":"Signal Handler Race Condition"},{"lang":"en","description":"no id"}]}]}}}
```

`CVE-2024-0002.json`: `"state":"REJECTED"` with `"containers":{"cna":{"rejectedReasons":[{"lang":"en","value":"Not a vulnerability."}]}}`.

`CVE-2025-1000.json`: published, `cna` with a description, no `title`, no `metrics`, one affected `{"vendor":"Acme","product":"Widget","versions":[{"version":"0","lessThan":"2.0.1","status":"affected","versionType":"semver"}]}`, a `cpeApplicability` block `[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0.1"}]}]}]`, and `"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{}}},{"cvssV3_1":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],"affected":[{"vendor":"acme","product":"widget","cpes":["cpe:2.3:a:acme:widget_pro:*:*:*:*:*:*:*:*"]}]}]`.

- [ ] **Step 2: Write the failing tests.**

```go
func TestParseAPublishedRecord(t *testing.T) {
	// ID "CVE-2024-6387", State "published", Published 2024-07-01T12:37:25.431Z, Updated 2025-09-25T03:55:18Z, Assigner "redhat"
	// Title "Openssh: regresshion", Summary "A race condition in sshd." (the English description), CWEs ["CWE-364"]
	// CVSS {"3.1", 8.1, "high", …}, CVSSSource "cna"
	// Affected (one row per version entry; an affected with no versions gives one row; "n/a" names are left out):
	//   {OpenBSD OpenSSH unaffected 8.5p1 9.8p1 "" custom affected}, {OpenBSD OpenSSH unaffected 4.4p1 "" 4.4p1 custom affected}, {Red Hat, Red Hat Enterprise Linux 9, affected, "", "", "", "", ""}
	// CPEs [{cna a openbsd openssh "" …}], cpeRefused == 1
}
func TestParseARejectedRecord(t *testing.T)        // State "rejected"; no Affected, no CPEs; Summary "Not a vulnerability."
func TestParseTakesAnADPScoreWhenThePublisherGivesNone(t *testing.T) {
	// CVE-2025-1000: Title "", CVSS {"3.1", 9.8, "critical", …}, CVSSSource "adp"
	// CPEs: {cna a acme widget "" "" "" "" "" 2.0.1 ""} (from cpeApplicability) and {adp a acme widget_pro …}
}
func TestParseHandlesZonelessDatesCVSSv2AndMultipleADPs(t *testing.T) {
	// datePublished "2019-11-14T18:15:00" (no zone) -> UTC; missing dateUpdated -> zero time
	// cvssV2_0 with baseScore 7.5 and no baseSeverity -> Severity "high" (<4 low, <7 medium, >=7 high)
	// affected with product "n/a" but valid cpes -> no NameAffected row, CPE still extracted
	// two ADP containers each with CPEs -> distinct ord values (no PK collision when written)
}
func TestParseRefusesWhatIsNotARecord(t *testing.T) // `{}`, a record without cveId, an id that is not CVE-n-n -> error
func TestReadArchive(t *testing.T) {
	// the test builds the archive: an outer zip holding "cves.zip", which holds cves/2024/6xxx/CVE-2024-6387.json,
	// cves/2024/0xxx/CVE-2024-0002.json, cves/2025/1xxx/CVE-2025-1000.json, cves/delta.json, cves/deltaLog.json and cves/2025/1xxx/CVE-2025-1001.json holding "not json"
	// known = {"CVE-2024-0002": <its hash>, "CVE-2025-1000": "another hash"}
	// -> fn got CVE-2024-6387 and CVE-2025-1000 (Hash set); Stats{Records: 4, Unchanged: 1, Refused: 1, CPERefused: 1}
	// -> no file is left beside the archive
}
func TestLatestFindsTheMidnightAsset(t *testing.T) // httptest /repos/CVEProject/cvelistV5/releases/latest with three assets -> Name "2026-12-10_all_CVEs_at_midnight.zip.zip", its browser_download_url and size; none such -> error
func TestDownloadUsesAFileOfTheRightSize(t *testing.T)       // a file of rel.Size already in dir -> no request is made
func TestAnArchiveOfTheWrongSizeIsDownloadedAgain(t *testing.T) // a shorter file in dir -> one request, the file replaced
func TestADownloadCutShortIsAnErrorAndLeavesNoFile(t *testing.T) // the server sends fewer bytes than rel.Size
func TestDownloadRefusesOverCapOrBadNameAndCleansStaleFiles(t *testing.T) // rel.Size > cap -> error naming cap; "../x" -> error; an archive of another name and leftover inner zip removed before download (an archive of the same name and rel.Size is kept)

// store
func TestWriteCVEs(t *testing.T) {
	// WriteCVEs(the three parsed fixtures): sec_cves 3 rows; sec_cna_affected 3 + 1 rows; sec_cpe_matches: 1 'cna' for 6387, 1 'cna' + 1 'adp' for 1000
	// CVEHashes() has the three ids with their hashes
	// CVE-2024-6387 again as rejected (new hash): its sec_cves row says rejected; its affected and its 'cna' matches are gone; a 'nvd' match of it (inserted by the test) stays
	// cvss_score NULL and cvss_source '' for a record with no score
}
```

- [ ] **Step 3: Run to see them fail.**
- [ ] **Step 4: Implement.** `Parse`: accepts RFC3339 and zone-less ISO-8601 timestamps (assumed UTC) and missing `datePublished`/`dateUpdated`; the English description is the first with `lang` starting `en` case-insensitively (else the first description); CVSS order `cvssV4_0`, `cvssV3_1`, `cvssV3_0`, `cvssV2_0` over `cna.metrics`, then over the `adp` containers in order, deriving `Severity` from `baseScore` for `cvssV2_0` when `baseSeverity` is absent (`< 4.0` low, `< 7.0` medium, `>= 7.0` high); a product that is empty or `n/a` (any case) omits the `NameAffected` row without skipping any `affected[].cpes` on that entry; CPEs come from `cna.affected[].cpes`, `cna.cpeApplicability` (skipping `negate: true`, `vulnerable: true` only) and the same two places of each `adp` container (keeping `ord` monotonic per `(cve_id, source)` across all `adp` containers). `Download` validates `filepath.Base(rel.Name) == rel.Name`, enforces `var maxArchiveBytes int64 = 4 * 694_939_266` (comment: "694,939,266 bytes on 2026-12-10") before downloading and via `io.LimitReader(resp.Body, rel.Size+1)`, cleans up archives of another name, `.part` files, and leftover inner zips under its prefix in `dir`, and writes atomically via `.part` + rename. `Latest` reads at most 1 MiB of the API's answer (the existing `maxAPIAnswer` rule of `internal/sources/wappalyzer/github.go`) and sends `Accept: application/vnd.github+json`. `ReadArchive` caps the inner zip's unpacked size at `maxArchiveBytes` (refusing overflow rather than truncating) and wraps zip open/unpack failures in `ErrBadArchive`. Write `cwes TEXT[]` via `jsonb_to_recordset` and read via `to_jsonb`.
- [ ] **Step 5: Run to see them pass.**
- [ ] **Step 6: Commit** — `"Security lists: the CVE list's archive is read and stored"`.

---

### Task 7: The five jobs

**Files:**
- Create: `internal/schedule/security.go`, `internal/schedule/security_test.go`
- Modify: `internal/store/schedule.go` (locks), `internal/schedule/schedule.go` (config), `internal/schedule/backup.go:244` (dump), `internal/schedule/backup_test.go`, `internal/schedule/restore.go` (`record` clears `security-*` rows in `schedule_runs`), `internal/schedule/restore_test.go`, `cmd/pulsarcatalog/serve.go` (`openSchedules` and a third goroutine for `sched.Security`)

**Interfaces:**
- Consumes: everything Tasks 1 to 6 produce; `Schedules.finished`, `ScheduleStep`, `view`, `Run` of `internal/schedule` (security jobs use their own `runSecurity` helper with their own due check rather than `Schedules.run`, because `Schedules.run` retries failed runs on the very next tick).
- Produces:

```go
// SecuritySources is where the feeds are read from; serve uses DefaultSecuritySources, tests their httptest servers.
type SecuritySources struct {
	Client                                      *http.Client // built with NewSecurityClient so tests and DefaultSecuritySources exercise the same stall guard
	GitHubAPI, NVDBase, KEVURL, EPSSURL, EOLURL string
	NVDLastYear                                 func() int // the newest yearly file; default: the clock's year
}
func DefaultSecuritySources() *SecuritySources
// NewSecurityClient returns an *http.Client wrapping base (http.DefaultTransport when nil) with a
// no-bytes-read stall guard of stall (applied to response headers and between body reads).
func NewSecurityClient(base http.RoundTripper, stall time.Duration) *http.Client

// in Config: Security *SecuritySources (nil: the security jobs are off) — TempDir is used for the archive.

// Security is serve's tick (in its own goroutine): each feed runs when due under securityDue, checked
// in this exact order:
//   1. failed or cut-off last run -> due 1 hour after LastStarted (a rate-limit/churn policy, not a measured limit);
//   2. no sec_feeds row for this feed (fresh install or after restore) -> due immediately;
//   3. otherwise -> due 24 hours after LastStarted.
func (s *Schedules) Security(ctx context.Context)

var ErrSecurityBusy = errors.New("this import is running already")
var ErrSecurityOff  = errors.New("the security lists are not set up in this process")
func (s *Schedules) StartSecurity(ctx context.Context, feed security.Feed, by string) (func(), error) // logs by on start

type SecurityRun struct{ Feed security.Feed; Run Run; Version string; ImportedAt time.Time; Counts json.RawMessage }
func (s *Schedules) SecurityRuns(ctx context.Context) ([]SecurityRun, error) // one per feed, in security.Feeds order
```

Schedule names and lock keys (add to `scheduleLocks`): `security-cvelist` 7050231, `security-nvd` 7050232, `security-kev` 7050233, `security-epss` 7050234, `security-eol` 7050235.

What each job does and the text it returns as its result:

| Feed | Work | Result text |
| --- | --- | --- |
| `kev` | `kev.Fetch`; version equal to `SecFeed`'s → nothing; else `ReplaceKEV` | `no change (2026.12.10)` or `1,824 entries (2026.12.10)` |
| `epss` | the same with `epss.Fetch` / `ReplaceEPSS` | `no change (…)` or `424,895 scores (…)` |
| `eol` | the same with `eol.Fetch` / `ReplaceEOL` | `no change` or `490 products, 9,520 releases, 1 CPE identifier not read` |
| `nvd` | for each year from `nvd.FirstYear` to `NVDLastYear()`: `nvd.Meta` (skipping `nvd.ErrNotFound` only when `year == NVDLastYear()`, e.g. Jan 1); equal to `NVDFileHash` → skip; else update `ScheduleStep` (`year <Y> of <last>`), `nvd.Open` + `nvd.Read`, `WriteNVD` when batch reaches `secBatch` items or `secBatchRows` match rows, then `SaveNVDFile`. At the end `SaveSecFeed` with version = sha256 over all `(year, sha256)` pairs and counts `{"years_read":n,"items_changed":n,"cpe_refused":n,"with_cpe":<count of distinct cve_id with source 'nvd'>}` | `no change` or `3 of 25 years read, 1,204 CVEs changed` |
| `cvelist` | `cvelist.Latest`; name equal to `SecFeed`'s version → nothing; else `ScheduleStep("downloading archive")`, `cvelist.Download` into `TempDir`, `CVEHashes`, `ReadArchive` with `ScheduleStep` progress updates and `WriteCVEs` when batch reaches `secBatch` records or `secBatchRows` child rows, `SaveSecFeed` (version = the asset's name, counts `{"records":n,"changed":n,"unchanged":n,"refused":n,"cpe_refused":n,"published":<count of sec_cves published>}`), then the archive file is removed | `no change (<name>)` or `444,165 records, 2,310 changed, 0 not read (<name>)` |

`var secBatch = 1000` and `var secBatchRows = 10000`, comment "starting values; Task 14 writes the measured time of a first full import here (secBatchRows caps huge single-CVE CPE fan-out batches)".

- [ ] **Step 1: Write the failing tests** (`security_test.go`; one `httptest` server serves all five feeds from the fixtures of Tasks 2 to 6, with a counter per path; the clock is a variable).

```go
func TestEveryFeedImportsOnTheFirstTick(t *testing.T) {
	// Security(ctx) once -> sec_kev 2 rows, sec_epss 2, sec_eol_products 2, sec_nvd 3, sec_cves 3
	// SecurityRuns: 5 runs in Feeds order, each Ran, finished, Error "", Version set, Result as the table says
}
func TestAFeedIsNotAskedAgainBeforeADayHasPassed(t *testing.T) // a second Security(ctx) 5 minutes later -> no request at all; 24 hours later -> each feed asked, every result starts "no change"
func TestAnUnchangedNVDYearIsNotDownloaded(t *testing.T)       // second day: the .meta is asked, the .json.gz is not
func TestAFailedFeedDoesNotStopTheOthers(t *testing.T)         // KEV answers 503 -> its run has the error; the four others imported; KEV is NOT retried 5 minutes later, and retries + imports after 1 hour when the server answers again
func TestAMissingSecFeedImportsImmediatelyAfterRestore(t *testing.T) // schedule_runs shows a recent finish for KEV, but sec_feeds has no row (manual pg_restore) -> Security(ctx) imports KEV immediately
func TestNVDCurrentYear404IsSkipped(t *testing.T)              // NVDLastYear returns 404 (Jan 1) while prior year returns 200 -> run succeeds without failing
func TestACancelledRunKeepsWhatItCommitted(t *testing.T) {
	// two NVD years served; the context is cancelled by the server's handler when the second year is asked
	// -> the first year's items and its sec_nvd_files row are there; the run has an error; the lock is free
	// -> Security(ctx) with a fresh context: only the second year's .json.gz is downloaded
}
func TestImportNowRunsOneFeed(t *testing.T) {
	// StartSecurity(ctx, security.KEV, "goran") -> a func; while it has not been called, a second StartSecurity(KEV) is ErrSecurityBusy and StartSecurity(EPSS) succeeds
	// calling it imports KEV; SecurityRuns shows it finished
	// with Config.Security nil: ErrSecurityOff, and Security(ctx) does nothing
}
func TestTheArchiveIsRemovedAfterAnImportOrBadArchiveAndKeptAfterDownstreamFailure(t *testing.T) // TempDir empty after a good run; when the served archive's inner file is not a zip (ErrBadArchive), the run fails and the corrupt archive is removed so the next run downloads again; when the test installs a BEFORE INSERT trigger on sec_cves that raises, the verified archive is kept, and after dropping the trigger the next run succeeds with no download request
func TestAStalledDownloadFailsWithoutHoldingTheLock(t *testing.T) // server sends headers then blocks without sending bytes; SecuritySources uses NewSecurityClient(srv.Client().Transport, shortStall) so the real production guard fires, the run fails, and the lock is released
```

`backup_test.go`: `TestTheDumpLeavesTheSecurityRowsOut` — the arguments of the dump command include `--exclude-table-data=sec_*` (the way the existing backup tests replace `pg_dump` with a script that records how it was called).

- [ ] **Step 2: Run to see them fail.** `go test -count=1 -p 2 ./internal/schedule/`
- [ ] **Step 3: Implement** `internal/schedule/security.go`:
  - `runSecurity` with `securityDue` in the exact precedence: (1) failed or cut-off run → `1 * time.Hour` after `LastStarted` (comment: "policy choice to stay inside GitHub's 60 req/hr unauthenticated window and avoid repeated 1.4 GB archive unpacks, not a measured limit"); (2) no `sec_feeds` row → due immediately; (3) else `24 * time.Hour` after `LastStarted`.
  - `NewSecurityClient(base, stall)` wraps `base` (`http.DefaultTransport` when nil) with a no-bytes-read stall guard (applied both while waiting for response headers via `ResponseHeaderTimeout` and between body reads via a timer wrapper on `resp.Body` so a slow 695 MB transfer never hits a total-duration cap while a stalled connection fails and releases the lock). `DefaultSecuritySources` calls `NewSecurityClient(nil, stallTimeout)` (`var stallTimeout = 60 * time.Second`, comment: "starting value; Task 14 records the measured longest pause between response headers/chunks across the five feeds and adjusts this as 10× the measured pause, the rule of serve.go").
  - Delete the `cvelist` archive both after a successful import and when `ReadArchive` returns `errors.Is(err, cvelist.ErrBadArchive)`; keep it only when an already-valid archive fails downstream (cancelled context, DB error).
  - `ScheduleStep` progress updates; log `by` on manual starts.
  - Add the five locks; add `Security *SecuritySources` to `Config`; in `backup.go` add the argument `--exclude-table-data=sec_*` to `pg_dump` with the comment "public lists the feeds bring back (sec_* is strictly reserved for re-importable public feed tables, never human-curated state); after a restore they are empty and the next tick imports them"; in `restore.go` (`restoreRun.record`) delete the five `security-*` rows from `schedule_runs` (and test it in `restore_test.go`); in `serve.go` set `sc.Security = schedule.DefaultSecuritySources()` in `openSchedules` and run `sched.Security` in its **own** third goroutine (`jobs.Add(3)`, `periodic(ctx, periodicEvery, sched.Security)`, separate from `publishTick`/`sched.Registry` so a long import never blocks publishing). The five feeds run one after another inside `Security`, each with its own lock and `schedule_runs` row.
- [ ] **Step 4: Run to see them pass**, then `go test -count=1 -p 2 ./cmd/... ./internal/schedule/`.
- [ ] **Step 5: Commit** — `"Security lists: the five daily jobs, and backups leave their rows out"`.

---

### Task 8: Imports API

**Files:**
- Create: `internal/api/security.go`, `internal/api/security_test.go`
- Modify: `internal/api/server.go` (routes, the package comment's 409 list), `internal/api/imports.go` (the `imports` answer)

**Interfaces:**
- Consumes: `Schedules.SecurityRuns`, `StartSecurity`, `ErrSecurityBusy`, `ErrSecurityOff`; `viewRun`, `s.background`, `newEnv`, `get`, `errCode` of the API tests.
- Produces:
  - `GET /api/imports` gains `"security": [{"feed":"cvelist","run":<runView or null>,"version":"","imported_at":<time or null>,"counts":{}} …]` (five, in `security.Feeds` order; `[]` when the jobs are off).
  - `POST /api/imports/security/{feed}` → 202 `{"ok":true}`; 404 `not_found` for a name that is no feed; 409 `conflict` with the error's text for `ErrSecurityBusy` and `ErrSecurityOff`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestImportsListsTheSecurityFeeds(t *testing.T)        // no run yet: 5 items, run null, version "", imported_at null, counts {}
func TestImportNowStartsAFeed(t *testing.T)                // POST …/security/kev -> 202; Server.Wait(); GET /api/imports shows kev with a finished run and its version
func TestImportNowOfAnUnknownFeedIsNotFound(t *testing.T)  // POST …/security/other -> 404 not_found
func TestImportNowWhileItRunsIsAConflict(t *testing.T)     // the feed's server blocks on a channel; the second POST -> 409 conflict "this import is running already"
func TestImportNowNeedsASignIn(t *testing.T)               // no cookie -> 401
func TestImportNowFromAnotherOriginIsRefused(t *testing.T) // Origin of another host -> 403
```

- [ ] **Step 2: Run to see them fail.** `go test -count=1 -p 2 ./internal/api/ -run 'Security|ImportNow'`
- [ ] **Step 3: Implement.** `startSecurity` follows `startRegistry` in `imports.go`. The tests give the test environment's server (`newEnv`) schedules made with `SecuritySources` pointing at an `httptest` server, through `Server.SetSchedules`, and wait for the background work with `Server.Wait`.
- [ ] **Step 4: Run to see them pass.**
- [ ] **Step 5: Commit** — `"Security lists: the Imports API shows the feeds and starts them"`.

---

### Task 9: Vulnerabilities API

**Files:**
- Create: `internal/store/security_lists.go`, `internal/store/security_lists_test.go`
- Modify: `internal/db/queries/security.sql`, `internal/api/security.go`, `internal/api/security_test.go`, `internal/api/server.go`

**Interfaces:**
- Produces (package `store`):

```go
type CVEFilter struct {
	Query      string // a CVE id or its beginning ("CVE-2024-63" or "2024-63", auto-prefixed with "CVE-"); any other text matches nothing
	Severity   string // "", "critical", "high", "medium", "low", "none" (CVSS 0.0), "unscored" (no score)
	KEV        bool
	Linked     bool   // only CVEs of a catalogue product
	Product    string // a product key
	CPEPart    string // "", "a", "o", "h"; only allowed when both CPEVendor and CPEProduct are set
	CPEVendor  string // decoded lowercase literal; CPEVendor and CPEProduct must be both set or both empty (else ErrBadFilter)
	CPEProduct string // decoded lowercase literal
	Sort       string // "" (published, newest first) or "epss" (highest first, CVEs without a score last)
}
type ProductRef struct{ Key, Name string }
type CVERow struct {
	ID          string     `json:"id"`
	PublishedAt *time.Time `json:"published_at"`
	Title       string     `json:"title"`
	Summary     string     `json:"summary"`
	Severity    string     `json:"severity"`     // NVD's when NVD has a score, else the record's
	Score       *float64   `json:"score"`
	ScoreSource string     `json:"score_source"` // "nvd", "cna", "adp", ""
	KEV         bool       `json:"kev"`
	EPSS        *float64   `json:"epss"`
	Products    []ProductRef `json:"products"`
}
func (s *Store) CVEs(ctx context.Context, f CVEFilter, page int64) ([]CVERow, bool, error) // ErrBadFilter for a value outside the lists
func (s *Store) CountCVEs(ctx context.Context, f CVEFilter) (int64, error)

type CVESummary struct{ Published, WithCPE, InKEV, Linked int64 } // Published comes from cvelist's sec_feeds count; WithCPE comes from nvd's sec_feeds count (may briefly include a CVE rejected since NVD last updated or published after midnight UTC); InKEV and Linked are counted over sec_cves WHERE state = 'published' so they match the filtered lists
func (s *Store) CVESummary(ctx context.Context) (CVESummary, error)

type CVSSView struct{ Version string; Score float64; Severity, Vector string }
type KEVView struct{ VendorProject, Product, Name, DateAdded string; DueDate *string; Ransomware bool; ShortDescription, RequiredAction, Notes string }
type CVEDetail struct {
	CVERow // embedded: the list row's fields
	State, Assigner string; UpdatedAt *time.Time; CWEs []string
	Record, NVD *CVSSView // the record's score and NVD's; nil when none
	NVDStatus string; NVDModifiedAt *time.Time
	KEVEntry *KEVView // the sec_kev row; nil when not in KEV
	EPSSPercentile *float64
}
func (s *Store) CVE(ctx context.Context, id string) (CVEDetail, error) // ErrNotFound; a rejected CVE is found, with State "rejected"
type CPEMatchRow struct{ Source, Part, Vendor, Product, Version, Update, StartIncluding, StartExcluding, EndIncluding, EndExcluding, Rest string; Owner *ProductRef }
func (s *Store) CVEMatches(ctx context.Context, id string, page int64) (rows []CPEMatchRow, more bool, total int64, err error) // by source, ord
type AffectedRow struct{ Vendor, Product, DefaultStatus, Version, LessThan, LessThanOrEqual, VersionType, Status string }
func (s *Store) CVEAffected(ctx context.Context, id string, page int64) (rows []AffectedRow, more bool, total int64, err error)
```

- Routes:
  - `GET /api/vulnerabilities?q=&severity=&kev=1&linked=1&product=&cpe_part=&cpe_vendor=&cpe_product=&sort=&page=` → `listFrame` + `"summary": {"published","with_cpe","in_kev","linked"}`; 400 `bad_request` on `ErrBadFilter`.
  - `GET /api/vulnerabilities/{id}?mpage=&apage=` → the detail, with `"matches": {"items","page","has_more","total"}` and `"affected": {…}`; 404 for an unknown id.

- [ ] **Step 1: Write the failing tests.** A helper `securityFixture(t, st)` in `security_lists_test.go` writes, through the store functions of Tasks 2 to 6: the catalogue of `catalogue(t)` plus one product with `product_cpes` (openbsd, openssh); CVEs `CVE-2024-6387` (published 2024-07-01, record score 8.1 high, NVD score 9.1 critical, matches nvd openbsd:openssh and nvd o redhat:enterprise_linux, in KEV, EPSS 0.61234), `CVE-2025-1000` (published 2025-03-01, record score 9.8 critical from ADP, no NVD row, a 'cna' match acme:widget, EPSS 0.00100), `CVE-2025-2000` (published 2025-06-01, no score, no matches, no EPSS), `CVE-2024-0002` (rejected).

```go
func TestCVEsAreListedNewestFirst(t *testing.T)   // ids == [CVE-2025-2000, CVE-2025-1000, CVE-2024-6387]; the rejected one never appears; count 3
func TestCVEFilters(t *testing.T) {
	// Query "CVE-2025" -> the two of 2025; "cve-2024-6387" (lower case) -> that one; "2024-6387" (no prefix) -> that one; "openssh" -> none
	// Severity "critical" -> [1000, 6387] (6387 by NVD's score); "high" -> none; "unscored" -> [2000]; "none" -> only CVSS 0.0 (none here)
	// KEV -> [6387]; Linked -> [6387]; Product <the product's key> -> [6387]; Product "no-such" -> none
	// CPEVendor "redhat", CPEProduct "enterprise_linux" -> [6387]; CPEVendor "acme", CPEProduct "widget" -> [1000]; CPEVendor "acme" alone, CPEProduct "widget" alone, CPEPart "a" alone, or CPEPart "x" -> ErrBadFilter
	// Severity "urgent" and Sort "name" -> ErrBadFilter
	// Sort "epss" -> [6387, 1000, 2000]
	// every case: CountCVEs equals the number of ids
}
func TestCVEsUseIndexesInAGenericPlan(t *testing.T) // SET LOCAL plan_cache_mode = force_generic_plan: default list uses published_at index, sort=epss uses sec_epss index, Query prefix uses text_pattern_ops index, KEV filter drives from sec_kev, Product filter drives from sec_product_cves, CPE filter drives from sec_cpe_matches (pattern of ranges_test.go)
func TestACVERowSaysWhereItsScoreIsFrom(t *testing.T) // 6387: Score 9.1, Severity "critical", ScoreSource "nvd", KEV true, EPSS 0.61234, Products [{key, name}]; 1000: ScoreSource "adp"; 2000: Score nil, Severity "", EPSS nil, Products []
func TestCVEsArePaged(t *testing.T)                   // PageSize+1 published CVEs written by the test: page 1 has PageSize and more == true; page 2 has 1
func TestCVESummary(t *testing.T)                     // Published and WithCPE as the test saved them in sec_feeds counts; InKEV 1; Linked 1
func TestCVEDetail(t *testing.T) {
	// CVE("CVE-2024-6387"): Record {3.1 8.1 high}, NVD {… 9.1 critical}, KEVEntry.DateAdded 2024-07-02, EPSSPercentile set
	// CVEMatches: 2 rows, total 2; the openssh row's Owner is the product; the redhat row's Owner nil
	// CVEAffected: the rows of the record, total as written
	// CVE("CVE-2024-0002"): State "rejected"; CVE("CVE-1999-9999"): ErrNotFound
}
func TestVulnerabilitiesOnAnEmptyDatabase(t *testing.T) // CVEs -> [], count 0, CVESummary all zero, no error

// api/security_test.go
func TestVulnerabilitiesAPI(t *testing.T) // GET /api/vulnerabilities?kev=1 -> 1 item with the JSON names above and "summary"; ?severity=urgent -> 400 bad_request; no cookie -> 401
func TestVulnerabilityAPI(t *testing.T)   // GET /api/vulnerabilities/CVE-2024-6387 -> detail with "matches".total 2; /CVE-1999-9999 -> 404; a time is UTC
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** Split index-sensitive list statements in `security.sql` so `pgx` generic prepared plans always choose the right index and driving table (never `ORDER BY CASE WHEN @sort = ...` on the full `sec_cves` scan, never `@q = '' OR c.id LIKE @q || '%'`, and never `@product = '' OR EXISTS (...)`, `@cpe_vendor = '' OR EXISTS (...)`, or `(NOT @kev OR EXISTS ...)` which can walk all 425k `sec_cves` for a selective filter). When multiple filters apply, dispatch in this fixed order and apply all other active filters (and sort, inside the small driven sets) as plain conditions in that statement:
  1. `Product != ""` → drives from `sec_product_cves` (`product_key = @product`);
  2. `CPEVendor != ""` → drives from `sec_cpe_matches (vendor, product, part, cve_id)`;
  3. `Query != ""` → drives from `sec_cves` prefix (`c.id LIKE @q || '%'`, `text_pattern_ops`);
  4. `KEV` → drives from `sec_kev` (~1,824 rows);
  5. otherwise → `Sort == "epss"` drives from `sec_epss (score DESC, cve_id)`, else default `sec_cves (published_at DESC, id DESC) WHERE state = 'published'`.
  Validate CPE filter: `CPEVendor` and `CPEProduct` must be both set or both empty, and `CPEPart` (`""`, `"a"`, `"o"`, `"h"`) is only allowed when both are set (else `ErrBadFilter`). The effective score/severity is `COALESCE(n.cvss_score, c.cvss_score)` / `COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)` over `sec_cves c LEFT JOIN sec_nvd n`; `Severity == "unscored"` checks `n.cvss_score IS NULL AND c.cvss_score IS NULL`. `Query` is trimmed and upper-cased; if it matches `^[0-9]{4}(-[0-9]*)?$`, prepend `"CVE-"`; when it does not match `^CVE-[0-9]{0,4}(-[0-9]*)?$` the answer is empty without asking the database; else `c.id LIKE @q || '%'`. `CVESummary` reads `Published` from `cvelist`'s `sec_feeds` counts, `WithCPE` from `nvd`'s `sec_feeds` counts, and counts `InKEV` and `Linked` over published `sec_cves`. The products of a page's rows are read with one more statement for the page's ids. Read `cwes` via `to_jsonb(c.cwes)`.
- [ ] **Step 4: Run to see them pass**; `make sqlc-check`.
- [ ] **Step 5: Commit** — `"Security lists: the vulnerabilities list and a CVE's page in the API"`.

---

### Task 10: An entry's security and end of life in the API

**Files:**
- Modify: `internal/db/queries/security.sql`, `internal/store/security_lists.go`, `internal/store/security_lists_test.go`, `internal/api/security.go`, `internal/api/security_test.go`, `internal/api/server.go`

**Interfaces:**
- Produces (package `store`):

```go
type EOLReleaseRow struct{ Cycle, Label string; ReleaseDate, EOLFrom, EOASFrom *string; IsEOL, IsMaintained, IsLTS bool; Latest string; LatestDate *string } // dates as "2026-05-13"
type EOLProductRow struct{ Name, Label, Category, Link string; Releases int; CPEs []string; Products []ProductRef } // CPEs as "a:f5:nginx"
type EOLFilter struct{ Query string; Linked string } // Query: part of the name or label, any case; Linked: "", "yes", "no"
func (s *Store) EOLProducts(ctx context.Context, f EOLFilter, page int64) ([]EOLProductRow, bool, error) // by name
func (s *Store) CountEOLProducts(ctx context.Context, f EOLFilter) (int64, error)
func (s *Store) EOLProduct(ctx context.Context, name string) (EOLProductRow, []EOLReleaseRow, error) // ErrNotFound

type EntryEOL struct{ Name, Label, Link string; Releases []EOLReleaseRow }
type EntrySecurity struct{ CVEs, KEV int64; Newest []CVERow; EOL []EntryEOL } // Newest: the newest newestCVEs (10) published CVEs of the product
func (s *Store) EntrySecurity(ctx context.Context, productKey string) (EntrySecurity, error) // ErrNotFound for an unknown key
```

- Routes: `GET /api/entries/{key}/security`; `GET /api/end-of-life?q=&linked=&page=` (`listFrame`); `GET /api/end-of-life/{name}` → `{"product":…, "releases":[…]}`.

- [ ] **Step 1: Write the failing tests** (they extend `securityFixture` with the two end-of-life products of Task 4's fixture and a catalogue product holding `product_cpes` (f5, nginx)).

```go
func TestEntrySecurity(t *testing.T) {
	// the openssh product: CVEs 1, KEV 1, Newest [CVE-2024-6387], EOL []
	// the nginx product: CVEs 0, KEV 0, Newest [], EOL [{nginx, 2 releases in the file's order}]
	// "no-such" -> ErrNotFound
}
func TestEntrySecurityCountsEveryCVEAndShowsTheNewest(t *testing.T) // newestCVEs+2 CVEs for one product: CVEs == newestCVEs+2, len(Newest) == newestCVEs, newest first
func TestEntrySecurityOnAnEmptyDatabase(t *testing.T)              // a product of catalogue(t), no security rows at all: zeros and empty lists, no error
func TestEOLProducts(t *testing.T) {
	// no filter -> [almalinux, nginx]; nginx.Releases 2, CPEs ["a:f5:nginx","a:f5:nginx_plus"], Products [the nginx product]; almalinux.Products []
	// Linked "yes" -> [nginx]; "no" -> [almalinux]; "maybe" -> ErrBadFilter; Query "ALMA" -> [almalinux]
}
func TestEOLProduct(t *testing.T) // EOLProduct("nginx") -> the row and 2 releases; "nope" -> ErrNotFound
// api
func TestEntrySecurityAPI(t *testing.T) // GET /api/entries/<key>/security -> {"cves":1,"kev":1,"newest":[…],"eol":[]}; unknown key 404
func TestEndOfLifeAPI(t *testing.T)     // list, ?linked=maybe -> 400, /api/end-of-life/nginx -> product + releases, /nope -> 404
```

- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.** `const newestCVEs = 10` with the comment "a preview; the section links to the full list filtered by the product".
- [ ] **Step 4: Run to see them pass**; `make sqlc-check`; `go test -count=1 -p 2 ./internal/...`.
- [ ] **Step 5: Commit** — `"Security lists: an entry's security and the end-of-life list in the API"`.

---

### Task 11: Imports page — the Security lists cards

**Files:**
- Create: `web/src/lib/security.ts`, `web/src/lib/security.test.ts`
- Modify: `web/src/lib/types.ts`, `web/src/lib/api.ts`, `web/src/lib/imports.ts` (`anyRunning`), `web/src/lib/imports.test.ts`, `web/src/routes/imports/+page.svelte`

**Interfaces:**
- Consumes: Task 8's answer; `BackupRun`, `ImportList` of `types.ts`; `api` of `api.ts`.
- Produces (`types.ts`): `SecurityFeedName = 'cvelist' | 'nvd' | 'kev' | 'epss' | 'eol'`; `SecurityFeed = { feed: SecurityFeedName; run: BackupRun | null; version: string; imported_at: string | null; counts: Record<string, number> }`; `ImportList.security: SecurityFeed[]`. (`api.ts`): `startSecurity(feed: SecurityFeedName)`. (`security.ts`):

```ts
export type FeedCard = { feed: SecurityFeedName; title: string; from: string; line: string; disabled: string };
/** The five cards in the server's order; when formats a time. */
export function feedCards(list: ImportList, when: (t: string) => string): FeedCard[];
/** The sentence beside the section's title. */
export const SECURITY_SCHEDULE = 'The service imports each list once a day.';
```

Titles and `from`: `cvelist` "CVE list" / "cve.org, the archive of midnight UTC"; `nvd` "NVD" / "nvd.nist.gov, the yearly files"; `kev` "CISA KEV" / "Known exploited vulnerabilities"; `epss` "EPSS" / "Probability of exploitation, FIRST"; `eol` "End of life" / "endoflife.date".

`line` (the same wording as `registryCheckLine`): never run → "Not imported yet."; running → "Importing since {when}" (plus `": " + run.result` when `ScheduleStep` has recorded a step) + "."; error → "The import of {when} failed: {error}."; no end → "The import of {when} was cut off by a stop of the service."; else "Last run {when}: {result}." `disabled` is "This import is running." while it runs, else "".

- [ ] **Step 1: Write the failing tests** in `security.test.ts`: `feedCards` for a list with one feed in each of the five states gives the five titles in order and the five lines above, word for word; `disabled` only for the running one; an empty `security` gives `[]`. In `imports.test.ts`: `anyRunning` is true when only a security feed runs.
- [ ] **Step 2: Run to see them fail.** `pnpm --dir web test`
- [ ] **Step 3: Implement** the lib code, then the page: under the three source cards, a section titled "Security lists" with `SECURITY_SCHEDULE`, one card per `FeedCard` in the cards' existing markup (title, `from`, `line`, the "Import now" button with its `disabled` reason as the existing buttons show theirs). The page's existing action handler gains the five feeds; a 409 shows the server's text the way the other buttons do.
- [ ] **Step 4: Run to see them pass.** `pnpm --dir web test && pnpm --dir web check`
- [ ] **Step 5: Commit** — `"Admin: the Imports page shows the security lists and starts them"`.

---

### Task 12: Vulnerabilities pages

**Files:**
- Modify: `web/src/lib/security.ts`, `security.test.ts`, `types.ts`, `api.ts`, `nav.ts`, `nav.test.ts`
- Create: `web/src/routes/vulnerabilities/+page.ts`, `+page.svelte`, `web/src/routes/vulnerabilities/[id]/+page.ts`, `+page.svelte`

**Interfaces:**
- Consumes: Task 9's routes; `pageFromURL` of `entries.ts`, `signedIn`, `FilterSelect.svelte`, the pager markup of `routes/vendors/+page.svelte`.
- Produces (`types.ts`): `CveRow`, `CveList` (with `summary`), `CveDetail`, `CpeMatch`, `AffectedName`, named field for field after the JSON of Task 9 (snake case, as the file's other types); (`api.ts`): `vulnerabilities(params)`, `vulnerability(id, params)`.
- Produces (`security.ts`):

```ts
export type VulnFilters = { q: string; severity: string; kev: boolean; linked: boolean; product: string; cpe_part: string; cpe_vendor: string; cpe_product: string; sort: string };
export const emptyVulnFilters: VulnFilters;
export function vulnFiltersFromURL(url: URL): VulnFilters;
export function vulnParams(f: VulnFilters, page: number): URLSearchParams; // the API's names; empty and false values left out
export function vulnsHref(f: VulnFilters, page: number): string;           // "/vulnerabilities?…"
export function severityLabel(s: string): string;   // "Critical", "High", "Medium", "Low", "None", "unscored" / "" -> "Not scored"
export function scoreSourceLabel(s: string): string; // nvd "NVD", cna "Publisher", adp "CISA or another ADP", "" ""
export function epssPercent(v: number | null): string; // 0.61234 -> "61.2%", null -> "—"
export function versionRange(m: CpeMatch): string;  // "from 8.5 up to (not including) 9.8"; exact "4.4" (with update: "4.4 p1"; unescapes CPE 2.3 backslashes such as "1.0\\+build" -> "1.0+build" for display); "" -> "All versions"; "-" -> "No version"
export function affectedRange(a: AffectedName): string; // version "8.5p1" lessThan "9.8p1" -> "from 8.5p1 up to (not including) 9.8p1"; version "*"/"unspecified" with lessThan -> "up to (not including) …"; lessThanOrEqual -> "up to and including"; only version -> the version; none -> "All versions"
```

`versionRange` words: `start_including` "from X", `start_excluding` "after X", `end_including` "up to and including Y", `end_excluding` "up to (not including) Y", joined with a space.

Navigation: a new group "Security" between "Curation" and "Operations" with `{ href: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlertIcon }` (`@lucide/svelte/icons/shield-alert`). Breadcrumb item of a CVE's page is the id.

- [ ] **Step 1: Write the failing tests**: each function above with the values in its comment; `vulnFiltersFromURL(new URL('http://x/vulnerabilities?q=CVE-2024&kev=1&sort=epss'))` round-trips through `vulnsHref`; `vulnParams(emptyVulnFilters, 1).toString() === ''`; page 3 adds `page=3`; `nav.test.ts`: `activeHref('/vulnerabilities/CVE-2024-6387') === '/vulnerabilities'` and the breadcrumb is `[Vulnerabilities, CVE-2024-6387]`.
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement** the lib code, the loaders (the pattern of `routes/providers/+page.ts`; a 404 of the detail becomes `error(404, 'No such CVE.')` as `entries/[key]/+page.ts` does) and the pages:

  - **List.** On top four counts from `summary`: "Published", "With CPE data in NVD", "In CISA KEV", "Of catalogue products". Filters, all kept in the address: a search field "CVE id" (placeholder `CVE-2024-6387`), a severity select (including "None (0.0)" and "Not scored"), "In CISA KEV" and "Of catalogue products" switches, a sort select ("Newest", "Highest EPSS"); when `product` or `cpe_vendor`/`cpe_product` is set, a removable chip names it. Table columns: CVE (link), Published (date), Severity with score and its source, KEV (a badge when true), EPSS, Products (links to `/entries/{key}`), Title or the summary's beginning. An empty list says "No CVE matches." and, when `summary.published` is 0, "The CVE list has not been imported yet." with a link to `/imports`.
  - **Detail.** Header: id, title, state badge when rejected, links "cve.org" (`https://www.cve.org/CVERecord?id={id}`) and "NVD" (`https://nvd.nist.gov/vuln/detail/{id}`). Summary. A row of facts: published, updated, publisher (assigner), CWE ids. "Scores": the publisher's (or ADP's) and NVD's, each with version, score, severity, vector; NVD's status. "CISA KEV" block when in KEV (added, due, ransomware use known/unknown, required action). "EPSS" score and percentile. "Affected, by the publisher" table (vendor, product, `affectedRange`, status falling back to `default_status`) with its pager (`apage`, preserving `mpage`). "Affected, by CPE" table (source, part as Application / Operating system / Device, vendor, product — linking to `/vulnerabilities?cpe_part=…&cpe_vendor=…&cpe_product=…`, `versionRange`, other attributes, catalogue product link or "—") with its pager (`mpage`, preserving `apage`).
- [ ] **Step 4: Run to see them pass.** `pnpm --dir web test && pnpm --dir web check`
- [ ] **Step 5: Commit** — `"Admin: the Vulnerabilities list and a CVE's page"`.

---

### Task 13: An entry's Security section and the End of life pages

**Files:**
- Modify: `web/src/lib/security.ts`, `security.test.ts`, `types.ts`, `api.ts`, `nav.ts`, `nav.test.ts`, `web/src/routes/entries/[key]/+page.ts`, `+page.svelte`
- Create: `web/src/routes/end-of-life/+page.ts`, `+page.svelte`, `web/src/routes/end-of-life/[name]/+page.ts`, `+page.svelte`

**Interfaces:**
- Consumes: Task 10's routes; Task 12's `vulnsHref`, `severityLabel`.
- Produces (`types.ts`): `EntrySecurity`, `EolProduct`, `EolRelease`, `EolList`, after the JSON of Task 10; (`api.ts`): `entrySecurity(key)`, `endOfLife(params)`, `endOfLifeProduct(name)`.
- Produces (`security.ts`):

```ts
export type EolFilters = { q: string; linked: '' | 'yes' | 'no' };
export function eolFiltersFromURL(url: URL): EolFilters; export function eolParams(f: EolFilters, page: number): URLSearchParams; export function eolHref(f: EolFilters, page: number): string;
/** A release's state on a day (today as "YYYY-MM-DD"). */
export function releaseState(r: EolRelease, today: string): 'Supported' | 'End of life' | 'Ends soon' | 'Unknown';
```

`releaseState`: `is_eol` or (`eol_from` set and `eol_from <= today`) → "End of life"; `eol_from` set and strictly after `today` within 90 days → "Ends soon" (90 days is the text's own rule, a display hint, not a limit: write that in its comment); `is_maintained` → "Supported"; else "Unknown".

Navigation: the "Security" group gains `{ href: '/end-of-life', label: 'End of life', icon: CalendarClockIcon }` (`@lucide/svelte/icons/calendar-clock`).

- [ ] **Step 1: Write the failing tests**: `releaseState` for the four cases (including `eol_from` in the past with `is_eol: false` → "End of life", `eol_from` exactly 90 days ahead → "Ends soon", 91 → "Supported"); the filters' round trip; the nav entry and breadcrumb `[End of life, nginx]`.
- [ ] **Step 2: Run to see them fail.**
- [ ] **Step 3: Implement.**
  - **Entry page.** The loader also asks `api.entrySecurity(key)` (in the same `Promise.all`). A "Security" section after the existing sections: "N known CVEs, M in CISA KEV" with a link "See all" to `vulnsHref({ …emptyVulnFilters, product: key }, 1)`; a table of `newest` (CVE, published, severity, KEV, EPSS); "End of life" tables, one per linked endoflife.date product (release, released, end of life date, `releaseState`, latest version), each titled with the product's label and a link to its page. A product with no CPE says "This product has no CPE, so no CVE can be linked to it yet." (the entry's own data says whether it has one); a product with a CPE and nothing found says "No CVE is known for this product's CPE."
  - **End of life list.** Search field, a "Linked" select (All / To a catalogue product / To none); columns: Product (link), Category, Releases, CPE names, Catalogue product (links or "—").
  - **End of life product.** Label, link to endoflife.date, its CPE names, the linked catalogue products, the releases table of the entry page.
- [ ] **Step 4: Run to see them pass.** `pnpm --dir web test && pnpm --dir web check`
- [ ] **Step 5: Commit** — `"Admin: an entry's Security section and the End of life pages"`.

---

### Task 14: A full import on real data, measured, and seen in a browser

**Files:**
- Modify: the constants' comments named below; `deploy/README.md` (a "Security lists" paragraph)

This task downloads about 950 MB of public files and writes about 4 million rows. It uses a copy of the development database; the database `pc` is not touched.

- [ ] **Step 1: Make the copy.** In the container `pulsarcatalog-dev-postgres-1`: create the database `pc_security` and fill it from `pc` with `pg_dump | psql`. Build (`make build`) and start `bin/pulsarcatalog serve` from this branch with `PC_DATABASE_URL` naming `pc_security` and `PC_LISTEN=127.0.0.1:9021`. Add a user with `user-add`.
- [ ] **Step 2: Import NVD first and check the space.** Press "Import now" on NVD. When the years up to 2010 are read (the run's log), read `pg_total_relation_size` of `sec_cpe_matches` and `sec_nvd` and the row counts, project to the spec's 2,697,753 rows, and compare with the free space of Docker's disk (`docker system df`). If the projection does not fit, stop the service and report the numbers; do not continue.
- [ ] **Step 3: Import the other four** from the page. Expected, within the day's drift of the spec's table: about 1,824 KEV entries, 424,895 EPSS scores, 490 end-of-life products, about 444,000 CVE records.
- [ ] **Step 4: Record what was measured**, each as a comment beside the constant or statement it belongs to:
  - the time of the first full import of each feed, and of a second run with nothing changed → `secBatch` (`internal/schedule/security.go`) and `batchRows` (`internal/store/security.go`), plus whether `ReplaceEPSS` daily replace warrants staging into a `TEMP TABLE` diff/upsert to reduce WAL and index bloat; and the longest pause waiting for response headers or between read chunks across the five feeds → `stallTimeout` (`internal/schedule/security.go`, set to 10× the measured pause, following `serve.go`'s timeout rule);
  - the count of CPE strings refused per feed (`cpe_refused` in the counts). If it is more than a handful, list the ten most frequent refused strings in the task's report: it means the `cpe` package refuses something NVD writes, which is a finding for the owner, not something to work around here;
  - the largest number of `sec_cpe_matches` rows of one CVE and of `sec_cna_affected` rows of one CVE;
  - `EXPLAIN (ANALYZE, BUFFERS)` times (under `plan_cache_mode = force_generic_plan` as well as default) of: the default list page, the list with `linked`, with `kev=1`, with `severity=critical`, with `sort=epss`, with a `q` prefix, **with a selective `product` (a product with only a few old CVEs) and with a rare `cpe_vendor`+`cpe_product`**, the count of each, `CVESummary`, and `EntrySecurity` of the product with the most CVEs → as a comment above the list statement in `security.sql`. Each must be far inside the server's 22 s write timeout (`cmd/pulsarcatalog/serve.go`); one that is over 1 second is reported with its plan.
  - the size of `pg_dump --format=custom` with and without `--exclude-table-data=sec_*` → the comment in `backup.go`.
- [ ] **Step 5: Look at every page in a browser** at `http://127.0.0.1:9021`: the Imports page's five cards after the runs; the Vulnerabilities list with each filter and both sorts; `CVE-2024-6387`; a CVE with no CPE in NVD from 2026; a rejected id typed into the address; the entry page of nginx or OpenSSH (CVE count, newest CVEs, end-of-life table); an entry with no CPE; the End of life list and one product. Take a screenshot of each for the report. Fix what is wrong and add a test for it where a test can hold it.
- [ ] **Step 6: Write the paragraph in `deploy/README.md`**: the five lists are imported once a day by the service and started by hand on the Imports page; the first run needs about 1.4 GB of temporary disk in the container's `/tmp` (note overlayfs/tmpfs sizing) and the measured time; the database grows by the measured size; backups leave these rows out (`sec_*` is reserved for public feed data) and a restored database imports them again by itself on the next tick.
- [ ] **Step 7: Run the whole check.** `make check` — read its output; expected last line `check: all passed`.
- [ ] **Step 8: Drop the copy** (`DROP DATABASE pc_security`), stop the service on 9021, and commit — `"Security lists: measured on a full import; the deploy notes"`.
