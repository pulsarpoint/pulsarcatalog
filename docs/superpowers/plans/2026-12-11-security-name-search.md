# Search the vulnerabilities by vendor and product — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The Vulnerabilities page finds CVEs by a vendor or product name typed with or without a mistake, whether the name comes from a CPE or from the publisher.

**Architecture:** Two Go functions turn any vendor or product spelling into a key. A sixth security job, "Names for search", rebuilds three `sec_` tables from the two "affected" tables in one repeatable-read transaction: the (name, CVE) pairs the list filters through, and the names and vendors with trigram indexes that the suggestions search. The list gets a statement that starts from the pairs; the exact CPE filter is removed.

**Tech Stack:** Go (module `github.com/pulsarpoint/pulsarcatalog`), Postgres 18 with `pg_trgm` and `fuzzystrmatch`, `database/sql` + pgx and sqlc (`internal/db/queries` → `internal/db/dbq`), `golang.org/x/text` (already a dependency), SvelteKit + TypeScript in `web/` (vitest for `src/lib`).

**Spec:** `docs/superpowers/specs/2026-12-11-security-name-search-design.md`

## Global Constraints

- Nothing here publishes anything and nothing changes in PulsarProtect.
- A name filter covers publisher names and CPE names alike; nothing is limited to catalogue products.
- Every action is a button in the admin. No page shows a command line.
- Lists are filtered, searched, sorted and paged in SQL; a page is `store.PageSize` (50) rows. Suggestions are 10 vendors and 10 products.
- No cap, timeout or threshold without a measurement named in its comment. The spec's table (2026-12-11) holds the measurements this plan uses; Task 7 replaces trial figures with figures from the built tables.
- The migration is `0025_security_names` (`.up.sql` and `.down.sql`). If `main` has taken 0025 by the time this merges, renumber; never edit a migration that is on `main`.
- New statements go in `internal/db/queries/security_names.sql`; run `make gen` after changing any `.sql`; `make sqlc-check` must pass. Utility statements sqlc cannot hold (`ANALYZE`, `VACUUM`, `set_config`) are run with `ExecContext`, as the store already does for advisory locks.
- The `sec_` prefix is reserved for data rebuilt from the public lists and left out of backups. All four new tables qualify.
- The rule that makes a key lives only in `internal/security/namekey`. No SQL and no TypeScript repeats it.
- An import never waits for the names build and never fails because of it.
- Tests never use the network and never sleep. Database tests use the tests' Postgres (`make test-db`, port 55444) through `internal/db/dbtest`; run Go tests with `-count=1 -p 2`, one test command at a time. Never touch the `pulsarprotect-dev-*` containers and never migrate or write to the development database `pc`.
- Statements the driver keeps prepared run under generic plans: a selective filter never sits in an optional `(@x = '' OR ...)` form on the driving table (see the header of `internal/db/queries/security.sql`).
- Texts in the admin are plain English: "Vendor or product", "Names for search", "Build now", "Not built yet".
- Commit after every task; end each commit message with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`. Never `git add -A`.
- Before the branch is called done: `make check` passes (read its output; last line `check: all passed`).

## Review Focus

1. **An import commits while the names are being built.** Expected: the build never loses a name for a row it read, `sec_names_build` records the versions the build's snapshot saw, and the build runs once more when the versions moved. Test: Task 3 (`TestABuildRunsAgainWhenAVersionMovedMeanwhile`), Task 2 (`TestTheBuildRecordsTheVersionsItRead`).
2. **Empty and placeholder names** (vendor "n/a", product "unspecified", a typed text whose key is empty such as "n/a" or "-"). Expected: no row with two empty keys, no placeholder among the suggestions, an empty key gives an empty group and never the whole table. Tests: Task 1 (key tables), Task 2 (`TestPlaceholdersAreNoNames`), Task 4 (`TestAnEmptyKeyFindsNothing`).
3. **Characters that mean something to SQL or to the trigram functions** in a typed text (`%`, `_`, `\`, one letter, a name in a non-Latin script). Expected: no error, `%` is searched as a character, one or two letters answer by containing only. Test: Task 4 (`TestSearchTakesAnyText`).
4. **Rows the publisher marked unaffected.** Expected: a CVE is not found under a name it has only through such rows; it is still found under its other names. Test: Task 2 (`TestUnaffectedRowsAreNoNames`).
5. **Addresses typed by hand** (`vendor=` empty, `vproduct` with two vendors, a vendor key that does not exist, the removed `cpe_vendor`). Expected: the API answers 400 for the first two and an empty list for an unknown key; the page drops what is invalid and shows the list; `cpe_*` parameters are ignored. Tests: Task 5 (`TestBadNameFilters`), Task 6 (`cleanVulnFilters` cases).

---

## File structure

| File | Responsibility |
| --- | --- |
| `internal/security/namekey/namekey.go` (+ test) | the keys of a vendor and a product spelling |
| `internal/db/migrations/0025_security_names.up.sql`, `.down.sql` | the extensions and the four tables (and the two spelling tables the build fills) |
| `internal/db/queries/security_names.sql` | the build's statements, the two searches, the list driven by names |
| `internal/store/security_names.go` (+ test) | the build, its state, the searches |
| `internal/schedule/security_names.go` (+ test) | the sixth job: due rule, tick, "Build now", its last run |
| `internal/api/security_names.go` (+ test) | the suggestions route, "Build now", the card's view |
| `web/src/lib/components/NameSearch.svelte` | the search field with its two groups of suggestions |

Existing files changed: `internal/db/queries/security.sql` and `internal/store/security_lists.go` (CPE filter out, name filter in, keys on a CVE's rows), `internal/schedule/security.go` (an import of the CVE list or NVD ends by looking at the names job), `internal/schedule/restore.go`, `cmd/pulsarcatalog/serve.go` (the tick), `internal/api/security.go`, `imports.go`, `server.go`, `web/src/lib/{security,types,api}.ts` and their tests, `web/src/routes/vulnerabilities/+page.svelte`, `vulnerabilities/[id]/+page.svelte`, `imports/+page.svelte`, `deploy/README.md`.

---

### Task 1: The keys

**Files:**
- Create: `internal/security/namekey/namekey.go`
- Test: `internal/security/namekey/namekey_test.go`

**Interfaces:**
- Produces: `namekey.VendorWords(s string) string`, `namekey.VendorKey(s string) string`, `namekey.ProductKey(s string) string`.

The rule (spec, "Keys"):

- Fold, for all three: Unicode NFKD, drop every combining mark (`unicode.Mn`), NFKC, `cases.Fold()` (read `internal/names/names.go` for the existing use of these packages).
- `VendorWords`: after the fold, delete every `.`; every rune that is not a letter or a digit (`unicode.IsLetter`, `unicode.IsDigit`) separates words; drop a first word `the` when another word follows; drop the last word while it is one of `inc incorporated corp corporation ltd limited llc gmbh co company plc ag sa bv srl pty` and another word remains; join the words with one space. When the words joined without spaces are one of `na unknown unspecified none notapplicable`, or there is no word, the result is `""`.
- `VendorKey`: `VendorWords` with the spaces removed.
- `ProductKey`: after the fold, `_` becomes a space, runs of white space become one space, trimmed. When the result is one of `n/a na unknown unspecified none "not applicable" - *` or empty, the result is `""`.

- [ ] **Step 1: Write the failing tests**

`TestVendorWords` (input → want): `"Fortinet, Inc."` → `fortinet`; `"Palo Alto Networks"` → `palo alto networks`; `"TP-Link Technologies Co., Ltd."` → `tp link technologies`; `"The Apache Software Foundation"` → `apache software foundation`; `"Müller GmbH"` → `muller`; `"SICK AG"` → `sick`; `"SA"` → `sa`; `"Company"` → `company`; `"The"` → `the`; `"Foo Pty. Ltd."` → `foo`; `"S.A."` → `sa`; `"Intel®"` → `intel`; `"trend_micro"` → `trend micro`; `"node.js"` → `nodejs`; `"华为"` → `华为`; `"ＦＵＬＬ　ＷＩＤＴＨ"` → `full width`; and `""` for each of `"n/a"`, `"N/A"`, `"Unknown"`, `"unspecified"`, `"none"`, `"Not Applicable"`, `"-"`, `"*"`, `""`, `"  "`.

`TestVendorKey`: `"D-Link"` → `dlink`; `"dlink"` → `dlink`; `"Red Hat"` → `redhat`; `"redhat"` → `redhat`; `"Fortinet, Inc."` → `fortinet`; `"Microsoft Corporation"` → `microsoft`; `"Fox-IT"` → `foxit` (the known wrong merge, kept as a test so a rule change shows it); `"n/a"` → `""`.

`TestProductKey`: `"internet_explorer"` → `internet explorer`; `"Internet  Explorer "` → `internet explorer`; `"FortiOS-6K7K"` → `fortios-6k7k`; `"Élan 100%"` → `elan 100%`; `"linux_kernel"` → `linux kernel`; and `""` for each of `"n/a"`, `"NA"`, `"unknown"`, `"Unspecified"`, `"none"`, `"not applicable"`, `"-"`, `"*"`, `""`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/security/namekey/ -count=1`
Expected: FAIL, the package has no functions.

- [ ] **Step 3: Implement the three functions** as the rule above says; the package comment states the rule and that it is the only place it lives.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/security/namekey/ -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/security/namekey
git commit -m "Security names: the keys of a vendor and a product spelling"
```

---

### Task 2: The tables and the build

**Files:**
- Create: `internal/db/migrations/0025_security_names.up.sql`, `.down.sql`
- Create: `internal/db/queries/security_names.sql`
- Create: `internal/store/security_names.go`
- Test: `internal/store/security_names_test.go`

**Interfaces:**
- Consumes: `namekey.VendorWords`, `namekey.VendorKey`, `namekey.ProductKey`; `Store.SecFeed(ctx, name) (SecFeed, bool, error)`.
- Produces:
  - `type SecNamesBuild struct { CVEListVersion, NVDVersion string; BuiltAt time.Time; Counts json.RawMessage }`
  - `func (s *Store) SecNamesBuild(ctx context.Context) (SecNamesBuild, bool, error)` (false when never built)
  - `func (s *Store) BuildSecNames(ctx context.Context, now time.Time, step func(string)) (SecNamesBuild, error)`; `now` becomes `built_at` (as `ReplaceKEV` takes its time, so the schedule's clock rules it); `Counts` is `{"vendors":N,"names":N,"pairs":N}`.

The migration, exactly:

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS fuzzystrmatch;

-- The spellings the lists use and the key of each (internal/security/namekey); filled by the build.
CREATE TABLE sec_vendor_spellings (
    vendor       TEXT PRIMARY KEY,
    vendor_key   TEXT NOT NULL,
    vendor_words TEXT NOT NULL
);
CREATE TABLE sec_product_spellings (
    product     TEXT PRIMARY KEY,
    product_key TEXT NOT NULL
);
CREATE TABLE sec_cve_names (
    vendor_key  TEXT NOT NULL,
    product_key TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    PRIMARY KEY (vendor_key, product_key, cve_id)
);
CREATE TABLE sec_names (
    vendor_key    TEXT NOT NULL,
    product_key   TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    product       TEXT NOT NULL,
    search        TEXT NOT NULL,
    cves          INT NOT NULL,
    has_cpe       BOOLEAN NOT NULL,
    has_publisher BOOLEAN NOT NULL,
    PRIMARY KEY (vendor_key, product_key)
);
CREATE INDEX sec_names_search_trgm ON sec_names USING gin (search gin_trgm_ops);
CREATE TABLE sec_vendors (
    vendor_key TEXT PRIMARY KEY,
    vendor     TEXT NOT NULL,
    cves       INT NOT NULL
);
CREATE INDEX sec_vendors_key_trgm ON sec_vendors USING gin (vendor_key gin_trgm_ops);
CREATE TABLE sec_names_build (
    one             BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
    cvelist_version TEXT NOT NULL,
    nvd_version     TEXT NOT NULL,
    built_at        TIMESTAMPTZ(3) NOT NULL,
    counts          JSONB NOT NULL DEFAULT '{}'
);
```

The down migration drops the six tables and leaves the extensions.

What `BuildSecNames` does, in this order, in ONE transaction opened with `sql.TxOptions{Isolation: sql.LevelRepeatableRead}`:

1. Read the versions of `cvelist` and `nvd` from `sec_feeds` (a missing row is `""`). `step("reading the names")`.
2. Read the distinct vendor spellings and the distinct product spellings of the rows that count: `sec_cna_affected` rows except `status = 'unaffected' OR (status = '' AND default_status = 'unaffected')`, and every `sec_cpe_matches` row.
3. Empty `sec_vendor_spellings` and `sec_product_spellings`, and write each spelling with its key(s) from `namekey` (in batches, by the pattern `InsertCVEMatches` uses). `ANALYZE` both.
4. `step("writing the pairs")`. Empty `sec_cve_names` and fill it: one row per distinct (vendor_key, product_key, cve_id) of the rows that count, joined to their spellings' keys, for CVEs with `state = 'published'`, except rows whose two keys are both `""`. `ANALYZE sec_cve_names`.
5. `step("writing the names")`. Empty and fill `sec_names` (pairs with `product_key <> ''`, grouped) and `sec_vendors` (pairs with `vendor_key <> ''`, `cves` = distinct CVEs). The spelling shown, for a vendor key and for the product of a (vendor key, product key): among the publisher's spellings with that key, the one most distinct CVEs use; when no publisher spelling has the key, among the CPE spellings; equal counts are settled by the spelling's byte order (`COLLATE "C"`, smallest first). `sec_names.vendor` is the vendor key's shown spelling, the same as in `sec_vendors` (`''` for the empty key). `sec_names.search` is `vendor_words` of that spelling, a space, and the product key, trimmed. The empty vendor key has no row in `sec_vendors` and no shown spelling (its spellings are "n/a", "Unknown" and the like): its names are written with `vendor = ''` and `search` = the product key, so the statement must not lose them through an inner join. `has_cpe` and `has_publisher` say which source has the name. `ANALYZE` both.
6. Write `sec_names_build` (one row, replaced) with the versions read in step 1, `now` and the counts. Commit.
7. After the commit, outside any transaction: `step("cleaning up")` and `VACUUM (ANALYZE) sec_cve_names, sec_names, sec_vendors, sec_vendor_spellings, sec_product_spellings`. A failed vacuum is returned as the build's error text but the build stays recorded.

Emptying is `DELETE`, never `TRUNCATE`: readers keep the old rows until the commit (spec, "The build"). Each `ANALYZE` comes before the statement that reads the table: measured, a statement on a freshly filled table without statistics ran over 10 minutes against 0.5 s with them (spec, findings).

- [ ] **Step 1: Write the failing tests** (`internal/store/security_names_test.go`, rows written straight into `sec_cves`, `sec_cna_affected`, `sec_cpe_matches`, `sec_feeds` with the helpers of `security_test.go`)

- `TestTheBuildWritesPairsNamesAndVendors`: published `CVE-2026-0001` with publisher rows (`Fortinet, Inc.`, `FortiOS`, status `affected`) twice with different versions, and CPE row (`fortinet`, `fortios`); published `CVE-2026-0002` with CPE row (`fortinet`, `fortios`) only; published `CVE-2026-0003` with publisher row (`Fortinet`, `FortiManager`). After the build: `sec_cve_names` is exactly (`fortinet`, `fortios`, 0001), (`fortinet`, `fortios`, 0002), (`fortinet`, `fortimanager`, 0003); `sec_names` row (`fortinet`, `fortios`) has `cves = 2`, `has_cpe` and `has_publisher` true, `product = 'FortiOS'`, `search = 'fortinet fortios'`; `sec_vendors` row `fortinet` has `cves = 3`; counts are `{"vendors":1,"names":2,"pairs":3}`.
- `TestTheShownSpellingIsThePublishersMostUsed`: vendor key `paloaltonetworks` from CPE rows on five CVEs (`paloaltonetworks`) and publisher rows `Palo Alto Networks` on two CVEs and `Palo Alto Networks, Inc.` on one: shown vendor is `Palo Alto Networks`. One CVE with 300 publisher rows of spelling `PALO ALTO NETWORKS` does not change it (rows are not counted, CVEs are). With equal CVE counts for `Acme` and `ACME`, `ACME` is shown (byte order). A key with CPE spellings only shows the CPE spelling.
- `TestUnaffectedRowsAreNoNames`: a CVE whose only row for (`Red Hat`, `Red Hat Enterprise Linux 8`) has `status = 'unaffected'`, a second name with `status = ''` and `default_status = 'unaffected'`, a third with `status = 'affected'` and `default_status = 'unaffected'`, a fourth with `status = 'unknown'`: only the third and fourth are pairs.
- `TestPlaceholdersAreNoNames`: rows (`n/a`, `n/a`), (`n/a`, `Widget`), (`Unknown`, `Gadget`), (`Acme`, `unspecified`), and no row whose vendor is the empty text: pairs are (``, `widget`), (``, `gadget`) and (`acme`, ``); `sec_names` has exactly (``, `widget`) and (``, `gadget`), each with `vendor = ''` and `search` equal to its product key; `sec_vendors` has only `acme`.
- `TestRejectedCVEsHaveNoNames`: a CVE with `state = 'rejected'` and a CPE row gives no pair.
- `TestTheBuildRecordsTheVersionsItRead`: `sec_feeds` has `cvelist` version `a` and no `nvd` row: `SecNamesBuild` returns (`a`, ``), `BuiltAt` equal to the `now` passed in, and true; before any build it returns false.
- `TestASecondBuildReplacesTheFirst`: build, delete one CVE's rows, build again: its pairs, and a name and a vendor only it had, are gone.
- `TestTheBuildOnEmptyTablesWritesNothing`: no error, three empty tables, counts all zero.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-db && go test ./internal/store/ -run 'Build|Spelling|Unaffected|Placeholders|RejectedCVEsHaveNoNames' -count=1 -p 2`
Expected: FAIL, `BuildSecNames` undefined.

- [ ] **Step 3: Write the migration** (above), **the statements** in `security_names.sql` (header comment: what the tables are for and the spec's path) and run `make gen`.

- [ ] **Step 4: Implement `SecNamesBuild` and `BuildSecNames`** as the seven steps above say.

- [ ] **Step 5: Run the store's tests and the migration tests**

Run: `go test ./internal/store/ ./internal/db/... -count=1 -p 2`
Expected: PASS (the migration up/down test included).

- [ ] **Step 6: Commit**

```bash
git add internal/db/migrations/0025_security_names.up.sql internal/db/migrations/0025_security_names.down.sql internal/db/queries/security_names.sql internal/db/dbq internal/store/security_names.go internal/store/security_names_test.go
git commit -m "Security names: the tables and the build from the two lists"
```

---

### Task 3: The sixth job

**Files:**
- Create: `internal/schedule/security_names.go`
- Test: `internal/schedule/security_names_test.go`
- Modify: `internal/schedule/security.go` (`StartSecurity`), `internal/schedule/restore.go` (the loop near line 343), `cmd/pulsarcatalog/serve.go` (lines 104-105), `internal/api/imports.go`, `internal/api/server.go`
- Create: `internal/api/security_names.go`, test `internal/api/security_names_test.go`

**Interfaces:**
- Consumes: `Store.BuildSecNames`, `Store.SecNamesBuild`, `Store.SecFeed`, `Store.TryLockSchedule`, `Schedules.finished`, `Schedules.step`, `Schedules.lastRun`, `securityRetry`, `ErrSecurityBusy`.
- Produces:
  - `const securityNamesName = "security-names"`
  - `func (s *Schedules) SecurityNames(ctx context.Context)`: the tick's part; builds when due.
  - `func (s *Schedules) StartSecurityNames(ctx context.Context, by string) (func(), error)`: "Build now", due or not; `ErrSecurityBusy` when it runs.
  - `type SecurityNamesRun struct { Run Run; Built bool; CVEListVersion, NVDVersion string; BuiltAt time.Time; Counts json.RawMessage }` and `func (s *Schedules) SecurityNamesRun(ctx context.Context) (SecurityNamesRun, error)`.
  - API: `GET /api/imports` gains `security_names` (`{"run": runView|null, "built": bool, "cvelist_version", "nvd_version", "built_at": time|null, "counts": {...}}`); `POST /api/imports/security-names` answers 202, or 409 with the reason when it runs.

Behaviour:

- The lock's number: the next free one after the five lists' (7050231 to 7050235 in `internal/store/schedule.go`): 7050236.
- Due (`namesDue(prev store.ScheduleRun, built store.SecNamesBuild, cvelist, nvd string, now time.Time) bool`): after a run that failed or was cut off, `securityRetry` after its start; otherwise when `built.CVEListVersion != cvelist || built.NVDVersion != nvd` (a missing row on either side is `""`).
- `SecurityNames` needs no sources and ignores `SecurityScheduleOff`: it downloads nothing. Lock (return when taken elsewhere), due check, `ScheduleStarted`, build, `finished`.
- The build's work, shared by the tick and "Build now": call `BuildSecNames` with the schedule's clock and a `step` that records the step under `securityNamesName`; then read the two versions again; while they differ from what the build recorded and the context lives, build again. The result text: `1,501,825 pairs, 209,738 names, 55,879 vendors` (the counts with thousands separators, by the helper the other results use).
- `serve`'s security goroutine calls `sched.Security(ctx)` and then `sched.SecurityNames(ctx)`, at start and on every tick.
- `StartSecurity`'s work ("Import now") only: when the feed is `cvelist` or `nvd`, after `finished` and after the feed's lock is released, call `s.SecurityNames(ctx)`. The import's card says done before the build starts; a names lock held elsewhere means that build's own second look sees the new version. `runSecurity` (the tick's path) does NOT call it: the tick builds once, after all five lists, so a day on which both the CVE list and NVD changed costs one build and not two.
- The restore clears the `security-names` row of `schedule_runs` with the five lists' rows.

- [ ] **Step 1: Write the failing tests** (the patterns of `internal/schedule/security_test.go`: fake clock, the tests' database)

- `TestNamesDue`: table: never built and both versions empty → false; never built, `cvelist` = `a` → true; built from (`a`, `b`) and feeds (`a`, `b`) → false; feeds (`a`, `c`) → true; last run failed 30 minutes ago with versions differing → false; failed 61 minutes ago → true; failed 61 minutes ago with versions equal → true (a failed build is tried again).
- `TestTheTickBuildsTheNamesWithTheDailyImportOff`: `SecurityScheduleOff: true`, `Security: nil`, a `sec_feeds` row for `cvelist` and one CVE with a CPE row: after `SecurityNames`, `sec_vendors` has its vendor and the run's result names the counts.
- `TestAFreshDatabaseBuildsNothing`: no `sec_feeds` row: after `SecurityNames`, no `schedule_runs` row for `security-names`.
- `TestABuildRunsAgainWhenAVersionMovedMeanwhile`: the `step` hook of the test changes the `nvd` version in `sec_feeds` (through a second connection) during the first build: `sec_names_build` ends with the new version and the build ran twice.
- `TestBuildNowWhileBuildingIsBusy`: hold the lock from a second session: `StartSecurityNames` returns `ErrSecurityBusy`.
- `TestTheTickBuildsOnceAfterBothLists`: with `httptest` sources where the CVE list and NVD both have new data, run `Security` and then `SecurityNames` as `serve` does, with a counting `step` hook: the names were built exactly once, and `sec_names_build` holds both new versions. Running `Security` alone builds nothing.
- `TestAnImportNowOfTheCVEListEndsWithTheNames`: with `httptest` sources (the helpers of `security_test.go`), run the work of `StartSecurity(cvelist)`: afterwards `sec_names_build` has the CVE list's version, and the list's own run finished without error before the names run started (compare the two rows' times with the fake clock).
- `TestAFailedBuildLeavesTheImportDone`: make `BuildSecNames` fail (drop `sec_names` in the test database before the run): the CVE list's run has no error, the names run has one.
- `TestARestoreClearsTheNamesRun`: in the restore test's pattern, a `security-names` row before, none after.
- API (`internal/api/security_names_test.go`): `GET /api/imports` carries `security_names` with `built: false` and `run: null` on a fresh database, and with counts after a build; `POST /api/imports/security-names` → 202 and a build; a second while the lock is held → 409; without a session → 401.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/schedule/ ./internal/api/ -run 'Names|RestoreClears' -count=1 -p 2`
Expected: FAIL, undefined names.

- [ ] **Step 3: Implement** the job, the change in `StartSecurity`, the restore's line, `serve.go`'s two calls, the route and the view.

- [ ] **Step 4: Run the packages' whole tests**

Run: `go test ./internal/schedule/ ./internal/api/ ./cmd/... -count=1 -p 2` and `go vet ./...`
Expected: PASS. An existing test that ran the tick with the daily import off or without sources and expected no `schedule_runs` row at all is corrected only if it fails, and the report says which.

- [ ] **Step 5: Commit**

```bash
git add internal/schedule internal/api cmd/pulsarcatalog/serve.go internal/store/schedule.go
git commit -m "Security names: the sixth job, on the tick, after an import and by a button"
```

---

### Task 4: The suggestions

**Files:**
- Modify: `internal/db/queries/security_names.sql`, `internal/store/security_names.go`, `internal/api/security_names.go`, `internal/api/server.go`
- Test: `internal/store/security_names_search_test.go`, `internal/api/security_names_test.go`

**Interfaces:**
- Consumes: the tables of Task 2; `namekey.VendorKey`, `namekey.ProductKey`.
- Produces:
  - `type VendorHit struct { Key string "json:\"key\""; Name string "json:\"name\""; CVEs int64 "json:\"cves\"" }`
  - `type NameHit struct { VendorKey string "json:\"vendor_key\""; Vendor string "json:\"vendor\""; ProductKey string "json:\"product_key\""; Product string "json:\"product\""; CVEs int64 "json:\"cves\"" }`
  - `func (s *Store) SearchSecNames(ctx context.Context, text string) ([]VendorHit, []NameHit, error)`: never nil slices.
  - `GET /api/vulnerabilities/names?q=` → `{"vendors": [...], "products": [...]}` (registered before `GET /api/vulnerabilities/{id}`; Go's mux prefers the literal path).

The rule (spec, "API"):

- Vendors: `k = VendorKey(text)`; `k == ""` → none. A vendor matches when `vendor_key LIKE '%' || k || '%'`, or, for a key of three or more characters, `vendor_key % k`. Order: `vendor_key = k` first, then `cves DESC`, then `vendor_key`. 10 rows.
- Products: `p = ProductKey(text)`; `p == ""` → none. A name matches when `search LIKE '%' || esc(p) || '%' ESCAPE '\'` (`\`, `%`, `_` escaped in Go), or, for three or more characters, `p <% search`. 10 rows, ordered as below.
- One or two characters: a statement of its own for each group, containing only, ordered by `cves DESC` then the key(s). (Measured: with the similarity test a two-letter product search took 500 ms against 130 ms.)
- Both searches run in one read-only transaction that first sets the two thresholds with `set_config(..., true)`: `pg_trgm.similarity_threshold` to `0.3` and `pg_trgm.word_similarity_threshold` to `0.45`, each a constant in the store with this comment: measured on 2026-12-11 on the copy database, 25 example product searches gave the right first suggestion 21 times at 0.6, 23 at 0.45 and 22 at 0.35; 0.3 is the extension's default, with which the vendor examples of the spec were measured.

The product order for three or more characters (an algorithm the tests alone do not fix):

```sql
ORDER BY (SELECT sum(d) FROM (
            SELECT (SELECT min(CASE WHEN left(sw, length(qw)) = qw THEN 0
                               ELSE levenshtein(left(qw, 64), left(sw, 64)) END)
                    FROM unnest(string_to_array(n.search, ' ')) AS sw) AS d
            FROM unnest(string_to_array(@q::text, ' ')) AS qw) x),
         n.cves DESC, n.vendor_key, n.product_key
```

For each typed word the nearest word of the name counts; a word of the name that begins with the typed word counts as zero (so a name still being typed is found). `left(..., 64)` on both words, in the SQL, keeps `levenshtein` inside its 255-character limit for any word; Go never cuts the typed text (a cut in bytes could split a character, and the whole text is needed for the `LIKE`).

"Characters" everywhere in this task are Unicode characters, not bytes: the three-character rule uses `utf8.RuneCountInString` of the key ("华为" is two characters).

- [ ] **Step 1: Write the failing tests** (rows written straight into `sec_vendors` and `sec_names`)

Vendors fixture (key, name, cves): (`microsoft`, `Microsoft`, 20499), (`microfocus`, `Micro Focus`, 304), (`apple`, `Apple`, 9558), (`hongmaple`, `hongmaple`, 3), (`cisco`, `Cisco`, 7072), (`cisa`, `CISA`, 44), (`redhat`, `Red Hat`, 8760), (`apache`, `Apache`, 3623), (`apachesoftwarefoundation`, `Apache Software Foundation`, 3288), (`fortinet`, `Fortinet`, 1288), (`fortra`, `Fortra`, 68), (`mullertest`, `Müller Test`, 2).

Names fixture (vendor key, product key, search, cves): (`redhat`, `openshift`, `red hat openshift`, 875), (`openbsd`, `openssh`, `openbsd openssh`, 152), (`opensuse`, `leap`, `opensuse leap`, 1898), (`microsoft`, `windows server 2019`, `microsoft windows server 2019`, 7784), (`microsoft`, `windows server 2016`, `microsoft windows server 2016`, 7554), (`microsoft`, `exchange server`, `microsoft exchange server`, 263), (`oracle`, `exchange`, `oracle exchange`, 1), (`fortinet`, `fortios`, `fortinet fortios`, 295), (`fortinet`, `fortimanager`, `fortinet fortimanager`, 169), (`google`, `chrome`, `google chrome`, 8447), (``, `100% widget`, `100% widget`, 4), (`acme`, `a b`, `acme a b`, 1), (`acme`, `axb`, `acme axb`, 1).

- `TestVendorSuggestions` (typed → first key): `microsft` → `microsoft`; `aple` → `apple`; `cisko` → `cisco`; `red hat` → `redhat`; `RedHat` → `redhat`; `fortin` → `fortinet`; `Muller` → `mullertest`; `Müller` → `mullertest`; `apache` → `apache`, then `apachesoftwarefoundation`.
- `TestProductSuggestions` (typed → first (vendor key, product key)): `openshh` → (`openbsd`, `openssh`); `windws server` → (`microsoft`, `windows server 2019`); `exchange` → (`microsoft`, `exchange server`); `exchnage server` → (`microsoft`, `exchange server`); `fortinet fortios` → (`fortinet`, `fortios`); `fortin` → (`fortinet`, `fortios`); `chrome` → (`google`, `chrome`).
- `TestShortTexts`: with one more vendor (`华为技术`, `华为技术`, 5) in the fixture, `华为` (two characters, six bytes) takes the short statement and finds it; `a` gives the vendors whose key contains `a`, by `cves` (first `apple`, then `redhat`; `microsoft` is not among them), and the products whose `search` contains `a` (first (`opensuse`, `leap`)); `op` gives (`opensuse`, `leap`) before (`redhat`, `openshift`).
- `TestAnEmptyKeyFindsNothing`: for each of `""`, `"  "`, `"n/a"`, `"-"`, `"*"`: both groups are empty, non-nil slices.
- `TestSearchTakesAnyText`: `%` finds exactly (``, `100% widget`) among products and no vendor; `a_b` finds (`acme`, `a b`) and not (`acme`, `axb`); `\`, `'`, `100%`, a single word of 300 characters, a 300-character text of many words, and a word of 100 four-byte characters give no error.
- `TestSuggestionsAreTen`: 15 vendors containing `test`: 10 returned.
- API: `GET /api/vulnerabilities/names?q=fortin` → 200 with the two groups in snake case; without `q` → 200 with two empty arrays; without a session → 401.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/store/ -run 'Suggestions|ShortTexts|EmptyKey|SearchTakes' -count=1 -p 2`
Expected: FAIL, `SearchSecNames` undefined.

- [ ] **Step 3: Write the four statements** (`SearchSecVendors`, `SearchSecVendorsShort`, `SearchSecProducts`, `SearchSecProductsShort`), `make gen`, **implement `SearchSecNames`** and the route.

- [ ] **Step 4: Run the tests**

Run: `go test ./internal/store/ ./internal/api/ -count=1 -p 2`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/db/queries/security_names.sql internal/db/dbq internal/store/security_names.go internal/store/security_names_search_test.go internal/api
git commit -m "Security names: suggestions of vendors and products for a typed text"
```

---

### Task 5: The list filtered by names

**Files:**
- Modify: `internal/db/queries/security.sql`, `internal/db/queries/security_names.sql`, `internal/store/security_lists.go`, `internal/api/security.go`
- Test: `internal/store/security_lists_test.go`, `internal/api/security_test.go`

**Interfaces:**
- Consumes: `sec_cve_names`, `sec_vendors`, `sec_names`; `namekey`.
- Produces:
  - `store.CVEFilter` loses `CPEPart`, `CPEVendor`, `CPEProduct` and gains `Vendors []string` (vendor keys) and `VProduct string` (a product key).
  - `type FilterNames struct { Vendors []VendorLabel "json:\"vendors\""; Product *NameLabel "json:\"product\"" }`, `type VendorLabel struct { Key, Name string }` (json `key`, `name`), `type NameLabel struct { VendorKey, Vendor, ProductKey, Product string }` (json `vendor_key`, `vendor`, `product_key`, `product`); `func (s *Store) FilterNames(ctx context.Context, f CVEFilter) (FilterNames, error)`: the shown spelling of every active name filter; a key the tables do not hold is shown as itself.
  - `store.CPEMatchRow` and `store.AffectedRow` gain `VendorKey string "json:\"vendor_key\""` and `ProductKey string "json:\"product_key\""`, computed with `namekey` when the rows are read.
  - `GET /api/vulnerabilities`: parameters `vendor` (may repeat) and `vproduct`; the answer gains `"names"` (the `FilterNames`). `cpe_part`, `cpe_vendor`, `cpe_product` are no longer read.

Behaviour:

- `CVEFilter.check`: duplicates in `Vendors` count once; `ErrBadFilter` when a vendor is `""` or when `VProduct != ""` with two or more vendors. `VProduct` with no vendor means the vendor key `""`.
- Two new pairs of statements, each starting from `sec_cve_names`, tried before every other driving filter:
  - `ListCVEsOfVendors` / `CountCVEsOfVendors`: `FROM (SELECT DISTINCT cn.cve_id FROM sec_cve_names cn WHERE cn.vendor_key = ANY(ARRAY(SELECT jsonb_array_elements_text(@vendors::jsonb)))) d JOIN sec_cves c ON c.id = d.cve_id ... WHERE c.state = 'published' AND ...`. The vendors travel as a JSON array, the repository's way for a list parameter (`icons.sql`, `merged.sql`): a `text[]` parameter would make sqlc generate `pq.Array` and bring in `lib/pq`, which this module does not use. Measured on the copy database under a generic plan, 2026-12-11: this form reads the pairs' key for microsoft in 49 ms and for the three largest vendors in 71 ms; `IN (SELECT jsonb_array_elements_text(...))` took 52 ms and 116 ms. If sqlc refuses the `ANY(ARRAY(...))` form, use the `IN` form and say so in the report.
  - `ListCVEsOfName` / `CountCVEsOfName`: `... WHERE cn.vendor_key = @vendor::text AND cn.product_key = @vproduct::text`, the same join and `c.state = 'published'`.
  - `c.state = 'published'` stays in all four: between an import that rejects a CVE and the end of the next names build, the pairs still hold it.
  - Inside both, as plain conditions over the set: the catalogue product (`EXISTS` on `sec_product_cves`), the CVE id prefix, KEV, severity, "of catalogue products"; both sorts. Same SELECT list as every list statement (the KEEP IN STEP note).
- `ListCVEsOfCPE` and `CountCVEsOfCPE` are deleted, and the `@cpe_*` conditions leave `ListCVEsOfProduct` and its count. The header comment of `security.sql` is updated: the order of driving filters, and the CPE lines of the measured list marked as removed (Task 7 writes the new figures).

- [ ] **Step 1: Write the failing tests**

Store (fixture: three published CVEs and one rejected, pairs written by a `BuildSecNames` run over rows of both sources, one CVE in KEV, one linked to a catalogue product):
- `TestCVEsOfAVendor`: `Vendors: {"fortinet"}` lists the vendor's CVEs newest first, with the count; two vendors list the union once each; a CVE named only by its publisher (no CPE row) is in it.
- `TestCVEsOfAName`: `Vendors: {"fortinet"}, VProduct: "fortios"`; and `VProduct: "widget"` with no vendor finds the CVE whose vendor is "n/a".
- `TestNameFiltersCombine`: a vendor with `KEV`, with `Severity: "critical"`, with `Linked`, with `Product` (a catalogue product key), with `Query: "CVE-2026"`, with `Sort: "epss"`: each list equals the vendor's list narrowed by hand, and `CountCVEs` agrees.
- `TestARejectedCVEWithOldPairsIsNotListed`: after the build, set one CVE's `state` to `rejected` without building again: it is in neither list nor count, for a vendor and for a name.
- `TestBadNameFilters`: `Vendors: {""}` → `ErrBadFilter`; `Vendors: {"a","b"}, VProduct: "x"` → `ErrBadFilter`; `Vendors: {"nosuchvendor"}` → empty list, count 0, no error; `Vendors: {"fortinet","fortinet"}` equals `{"fortinet"}`.
- `TestFilterNames`: for (`fortinet`) → `Fortinet`; for (`fortinet`, `fortios`) → the product's shown spelling; for an unknown key → the key.
- `TestACVEsRowsCarryTheirKeys`: `CVEMatches` and `CVEAffected` rows have `VendorKey`/`ProductKey` equal to `namekey` of their spellings; a row with vendor `n/a` has `VendorKey == ""`.
- `TestCVEsUseIndexesInAGenericPlan` (existing): add the two new list statements; each plan under `force_generic_plan` names `sec_cve_names_pkey` and has no `Seq Scan on sec_cve_names`.
- Remove the tests of the CPE filter; `rg -n "CPEVendor|cpe_vendor" internal/store internal/api` shows only `product_cpes` uses afterwards.

API: `GET /api/vulnerabilities?vendor=fortinet&vendor=fortra` → 200, `names.vendors` has both with names; `?vproduct=fortios&vendor=fortinet` → 200 with `names.product`; `?vendor=` → 400 `bad_request`; `?vendor=a&vendor=b&vproduct=x` → 400; `?cpe_vendor=x&cpe_product=y` → 200 and the unfiltered list; `GET /api/vulnerabilities/{id}` rows carry `vendor_key` and `product_key`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/store/ -run 'CVEsOfA|NameFilters|FilterNames|CarryTheirKeys|GenericPlan' -count=1 -p 2`
Expected: FAIL, unknown fields.

- [ ] **Step 3: Change the statements, `make gen`, the store and the handler.**

- [ ] **Step 4: Run the tests and the checks**

Run: `go test ./internal/store/ ./internal/api/ -count=1 -p 2`, `go vet ./...`, `make sqlc-check`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/db/queries internal/db/dbq internal/store internal/api
git commit -m "Vulnerabilities: filter by vendor and product names; the exact CPE filter goes"
```

---

### Task 6: The pages

**Files:**
- Modify: `web/src/lib/security.ts`, `web/src/lib/security.test.ts`, `web/src/lib/types.ts`, `web/src/lib/api.ts`, the function behind the Imports page's `looking` (and its test)
- Create: `web/src/lib/components/NameSearch.svelte`
- Modify: `web/src/routes/vulnerabilities/+page.svelte`, `web/src/routes/vulnerabilities/[id]/+page.svelte`, `web/src/routes/imports/+page.svelte`

**Interfaces:**
- Consumes: `GET /api/vulnerabilities/names?q=`, the `names` object of the list's answer, `vendor_key`/`product_key` on a CVE's rows, `security_names` of `GET /api/imports`, `POST /api/imports/security-names`.
- Produces (in `security.ts`):
  - `VulnFilters` loses `cpe_part`, `cpe_vendor`, `cpe_product` and gains `vendors: string[]` and `vproduct: string`; `emptyVulnFilters` has `vendors: []`, `vproduct: ''`.
  - `vulnFiltersFromURL` reads every `vendor` and `vproduct`; `vulnParams` writes one `vendor` per key and `vproduct`.
  - `cleanVulnFilters`: drops empty and repeated vendors; with `vproduct` and two or more vendors, drops `vproduct`.
  - `pickVendor(f, key)`: adds the key (once); when a product is set, the product goes and the picked vendor is the only one. `pickProduct(f, vendorKey, productKey)`: vendors become `[vendorKey]` (or `[]` for an empty vendor key) and `vproduct` the product. `removeVendor(f, key)`, `removeProduct(f)` (vendors and `vproduct` both go).
  - `type NameChip = { label: string; remove: VulnFilters }` and `nameChips(f, names)`: one chip "vendor · product" when `vproduct` is set (just the product for an empty vendor), else one chip per vendor, labels from `names`.
  - `productLabel(hit)`: "vendor · product", or the product alone for an empty vendor; used by the suggestions and by the product chip.
  - `namesCard(list, when)`: the Imports card's title "Names for search", its line ("Not built yet", or the run's line like the feeds' cards), `failed`.
  - `api.vulnerabilityNames(q)`, `api.startSecurityNames()`.
  - `cpeChip` and `PARTS` go.

Pages:

- **Vulnerabilities:** `NameSearch` above the filters: an input labelled "Vendor or product"; typing asks `api.vulnerabilityNames` (the delay-and-sequence pattern of `CpeFilterSheet.svelte`: only the newest answer is shown); a panel with "Vendors" and "Products", each row the name and its CVE count (`num`), "No vendor matches." / "No product matches." for an empty group; a product's row shows "vendor · product" (the product alone when the vendor is empty), so two products of one name from different vendors can be told apart; a row is a link built with `vulnsHref(pickVendor(...))` / `vulnsHref(pickProduct(...))`, so picking is a navigation and works with the keyboard; a click on a row also empties the input and closes the panel (the page component is reused when only the address's query changes, so its state does not reset by itself); Escape and a click outside close it. Chips from `nameChips` in the place of the CPE chip, each with "Remove".
- **A CVE:** in the publisher's table and in the CPE table, the vendor is a link to `vulnsHref` with that vendor, the product a link with that vendor and product; a cell whose key is `""` is plain text. The old CPE link goes.
- **Imports:** under the five cards, the "Names for search" card with "Build now" (`api.startSecurityNames`, errors shown as the feeds' are); the page keeps looking while `security_names.run` is running.

- [ ] **Step 1: Write the failing tests** (`web/src/lib/security.test.ts`)

`vulnFiltersFromURL` with `?vendor=a&vendor=b&vproduct=x&cpe_vendor=z` → `vendors: ['a','b']`, `vproduct: 'x'`, no `cpe_vendor` key; `cleanVulnFilters` of that → `vproduct: ''`; of `vendors: ['', 'a', 'a']` → `['a']`; `vulnParams` round trip for two vendors and for an empty-vendor product (`?vproduct=widget` only); `pickVendor` on a product filter replaces it; `pickVendor` twice with one key keeps one; `pickProduct` on two vendors leaves one; `removeProduct` clears both; `nameChips` labels from `names` and falls back to the key; `productLabel` with and without a vendor; the chip's `remove` filters keep the other filters; `namesCard` texts for never built, running (the step), failed, built. Update the existing tests that name `cpe_*`.

- [ ] **Step 2: Run them and see them fail**

Run: `pnpm --dir web test`
Expected: FAIL on the new cases.

- [ ] **Step 3: Implement** the lib, the types, the two API calls, the component and the three pages.

- [ ] **Step 4: Run the web checks**

Run: `pnpm --dir web check && pnpm --dir web test`
Expected: 0 errors, all tests pass.

- [ ] **Step 5: Commit**

```bash
git add web/src
git commit -m "Vulnerabilities: search by vendor or product on the page; the names card on Imports"
```

---

### Task 7: Measured on real data, and seen in a browser

**Files:**
- Modify: comments in `internal/db/queries/security.sql`, `security_names.sql`, `internal/store/security_names.go`; `deploy/README.md` (the Security lists section); the spec's measured table (a dated second column where a figure changed)

The database: `pc_names` on the development Postgres container (`pulsarcatalog-dev-postgres-1`, port 55443), a copy that holds the CVE list and NVD of 2026-12-11 at migration 24, plus trial tables named `x_*` from the design's measurements. Drop the `x_*` tables and the functions `x_vendor_key`, `x_product_key` first. If `pc_names` is gone, make it again (`CREATE DATABASE` + `pg_dump pc | psql`) and import NVD through the service. NEVER write to `pc`. Run the service built from this branch on 127.0.0.1:9021 with `PC_DATABASE_URL` pointing at `pc_names`, `PC_LISTEN`, `PC_SECURITY_SCHEDULE=off` and `TMPDIR` in the scratch folder; stop it at the end.

- [ ] **Step 1: The build.** Start the service (the migration runs; the tick builds the names). Record from the card and the log: the build's time, the counts. Press "Build now" and record the second build's time and `pg_total_relation_size` of the five tables after each build. Record the time of the vacuum step.
- [ ] **Step 2: The statements.** For `ListCVEsOfVendors`, `CountCVEsOfVendors`, `ListCVEsOfName`, `CountCVEsOfName`: PREPARE from the generated SQL, EXECUTE under `plan_cache_mode` auto and `force_generic_plan`, plain with `\timing` and with `EXPLAIN (ANALYZE, BUFFERS)`, for: linux; microsoft; linux + microsoft + google; each with `kev`, with `severity=critical`, with `linked`, with `q=CVE-2026`, with `sort=epss`, with a catalogue product; (`linux`, `linux kernel`); (`fortinet`, `fortios`); an empty-vendor product. A statement over one second under either plan is a finding: report it before changing anything.
- [ ] **Step 3: The searches.** Time `SearchSecNames` (through the API, and the statements under a generic plan) for: `microsft`, `fortin`, `a`, `ne`, `soft`, `server`, `openshh`, `windws server`, `fortinet fortios`, `%`, a 300-character text. Run the 25 example product searches of the design run through the API and record how many give the right first suggestion at the store's threshold. The examples (typed → the first suggestion's product must contain): fortios → fortios; fortinet fortios → fortios; windws server → windows server; openshh → openssh; wordpres → wordpress; exchange → exchange server; exchnage server → exchange server; chrome → chrome; chorme → chrome; linux kernl → linux kernel; acrobat reader → acrobat reader; apache http → http server; ngnix → nginx; log4j → log4j; confluense → confluence; internet explorer → internet explorer; ofice → office; tomcat → tomcat; tomcta → tomcat; jenkins → jenkins; fortin → forti; wind → windows; offic → office; sharepoint → sharepoint; sharepiont → sharepoint. The design run got 23 right at 0.45 on trial tables (chorme and ngnix wrong); fewer than 21 is a finding to report before the commit.
- [ ] **Step 4: Write what was measured** into the comments named above (date, machine, the figures), replace the spec table's trial figures where the built tables differ, and add to `deploy/README.md`: what the build adds to the database, that it runs after an import and needs no network, and that the migration switches on two extensions the service's role must be allowed to create (say whether the role on this copy could).
- [ ] **Step 5: The browser.** Signed in on 127.0.0.1:9021, screenshot and read: the Vulnerabilities page with the suggestions open for "microsft" and for "fortinet fortios"; the list for one vendor, for two vendors, for a product, each with a second filter; a CVE's page (links in both tables); the Imports page with the names card built, and while building. Save the screenshots in the run's workspace.
- [ ] **Step 6: The whole check**

Run: `make check`
Expected: last line `check: all passed`.

- [ ] **Step 7: Commit**

```bash
git add internal/db/queries internal/db/dbq internal/store/security_names.go deploy/README.md docs/superpowers/specs/2026-12-11-security-name-search-design.md
git commit -m "Security names: measured on the real lists; the deploy note"
```
