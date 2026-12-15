# The published security set (plan A2) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PulsarCatalog makes its security data into a set of gzip-compressed JSON Lines parts named by their content, with one pointer, and pushes that set to every publish target whose "Security data" switch is on; the Publishing page shows the set and each target's state. Its tests leave a small real set in `testdata/published-security/` for PulsarProtect's plan B.

**Architecture:** A pure package `internal/secset` is the format: the pointer, one Go type per row of each part, and the writer that turns rows into a part's bytes. The store reads every part's rows in one read-only snapshot and keeps the made parts in a `sec_` table by their SHA-256, with one row that holds the pointer of the newest set. A make is needed when the lists' versions or the names build differ from the ones the stored pointer was made from; nothing sets a "make needed" flag. What is stored instead is whether an import of the CVE list or of the NVD has written rows that its recorded version does not cover: while it has, no set is made. A push is the Nuclei templates' push without its "target ahead" rule: upload the parts the target lacks (found by listing, so a lost part is restored), write the pointer, delete the parts neither the new nor the replaced pointer names.

**Tech Stack:** Go (module `github.com/pulsarpoint/pulsarcatalog`), Postgres 18 through `database/sql` + pgx and sqlc (`internal/db/queries` → `internal/db/dbq`), `gocloud.dev/blob` for buckets (`memblob` and `fileblob` in tests), SvelteKit + TypeScript in `web/` (vitest for `src/lib`).

**Spec:** `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md` — "The published set (the contract)", "Making and pushing the set", "Terms of the sources", and the paragraph "What a reader of these tables may rely on after the upgrade". This plan is step 2 of its "Order of work". Task 1 writes this plan's amendments into the spec; where this plan and the spec's older wording differ, the amended spec is the authority.

## Amendments to the spec *(my calls, and from 12 on the owner's review of this plan on 2026-12-15; Task 1 writes them in)*

1. **No "a make is needed" flag.** The spec says an import or a names build that ends sets a flag. Instead the stored pointer already says what it was made from (`feeds`, `names_built_at`), so a make is needed exactly when those differ from `sec_feeds` and `sec_names_build` now, or when the stored set was made by another `Maker` (a number in the code, raised when the make's output changes for the same rows). Nothing to set, nothing to clear. Whether the database is whole is another question, answered by amendment 12.
2. **No make while the names are older than the lists.** The spec forbids a make while the names were never built. This plan also waits while `sec_names_build`'s `cvelist_version` or `nvd_version` is not the one in `sec_feeds`: otherwise every daily import would give two sets (one before the names build, one after) and the first would hold names that do not fit its matches. It waits as well while the names were built by another rule of the keys than the code's (`sec_names_build.rule` is not `namekey.Version`), as the names' own schedule does (`namesDue`). The Publishing page says why the set waits.
3. **Rows not read since the last upgrade are left out, and their CVE says so.** The match, configuration, `affected` and refused-name rows that come from a CVE record whose `record_hash` is empty (`source` `cna` and `adp`), and those from an NVD item whose `item_hash` is empty (`source` `nvd`), are not in the set: they may lack their conditions and would read as unconditional (the spec's "What a reader of these tables may rely on after the upgrade"). The CVE itself stays in `cves-<year>`, and its row carries two marks at its end, always written: `record_pending` (the CVE record has not been read since the last migration that clears the marks) and `nvd_pending` (the same for its NVD item; `false` when the NVD has no item for it). A reader shows "Applicability data pending reimport" for such a CVE and never "no CPE data", and never matches it as unrestricted. The two counts are kept with the set and shown on the Publishing page when above zero. Measured on 2026-12-15: none after a full read of both lists.
4. **Every row of every part names a CVE that a `cves-<year>` part holds.** A match of the NVD, a refused name, a KEV entry, an EPSS score, an exploit or a name whose CVE the CVE list does not have is left out (the admin shows none of them either). A reader may rely on it. `names` and `vendors` carry no CVE id and are published whole.
5. **`affected-<year>` gains `named`** (after `container`): `false` for a row whose product has no usable name. A CVE's page lists every row of the part, the ADPs' and the ones with `named` false included, exactly as the admin's CVE page does (`CVEAffected` has no such filter); the search by name and its counts read only rows with `named` true, as `sec_cve_names` is built; matching reads all.
6. **What cannot be read is carried, not dropped, and its mark is never empty.** A match inside a `configuration` that the `cpe` package refused is `{"vulnerable": …, "unreadable": "<the criteria as written>"}` with no name fields; the text has each U+0000 replaced by U+FFFD and is `(no criteria)` (`security.NoCriteria`) when the source gave none, so `unreadable` is never `""`. A stored match that has neither a `part` nor an `unreadable` text (written before that rule; `ConfigMatch.Readable()` is false for it) is published as `{"vulnerable": …, "unreadable": "(no criteria)"}`. A configuration that could not be kept whole is `{"unreadable": "<why>", "negate": false}` with no `operator` and no `nodes`. A reader answers "cannot say" for all three, and treats a match without `part` as unreadable whatever else it holds.
7. **Order is by bytes.** "In the order of the part's key" means each text key compared byte by byte (`COLLATE "C"`), so `CVE-2024-10000` comes before `CVE-2024-9999`, and `adp` before `cna` before `nvd`. Numbers (`ord`, `configuration_ord`) are compared as numbers.
8. **Numbers that are decimals** (`cvss_score`, `nvd_cvss_score`, `score`, `percentile`) are written as JSON numbers with exactly the digits Postgres prints (`7.5`, `10.0`, `0.00043`), never through a float.
9. **The pointer is made once, by the make**, and every target is written the same bytes. Its `feeds` has exactly the seven keys `cvelist, nvd, kev, epss, exploitdb, metasploit, pocgithub`, each `{"version", "imported_at"}`.
10. **A push does not make.** The tick makes when needed, then pushes; "Publish security data now" pushes the set that is stored. A target is never written while no set is stored.
11. **The refused names are one part, `refused`** (the spec's parts table has had its row since migration `0031`): every row of `sec_cpe_refused` whose CVE is in the set and whose record or item is not pending (amendment 3), in the order `cve_id, source, ord`. `configuration_ord` and `affected_entry` are left out when NULL (exactly one is there). A `configuration_ord` may name a configuration that no `configurations` part holds (a plain list of vulnerable names has none). Nothing is matched against this part; a reader shows the names on the CVE's page, as text, so "the source named something that could not be read" is never shown as "the source named nothing". The part is not made when the table is empty.
   *From here on: the corrections of the owner's review of this plan.*
12. **A list whose import is not whole stops the make.** Both big importers commit their batches before they record the list's version, so one consistent view of the database can hold half of an import: a run that failed on a file's checksum after writing, a run cut off, a run still going. A table `sec_imports_open (feed, opened_at)` holds a row for `cvelist` or `nvd` from before the run's first write until the statement that records the list's version, which deletes it in the same statement. No set is made while either row exists; the set stored before stays and is still pushed. While a list's row exists, its next run takes no shortcut: the CVE list's run reads its archive even when the release is the one recorded, and the NVD's run reads every year whatever its file's saved hash, so rows a failed run left are written over by a whole read before the row goes. Migration `0032` opens both (nothing says whether an earlier run of this database failed half-way), which costs one read of each list in which records already stored whole are skipped by their hash. The five small lists replace their rows and record their version in one transaction and need no row (Task 2 checks this in the code and says so in a test). *(The review proposed a column on `sec_feeds`; a table is used because a list that was never imported has no row there.)*
13. **A target's set is checked, and a lost part is put back.** A part "is there" when a listing of `v1/security/parts/` has its key with the pointer's `bytes`. Before a pointer is written, every part it names is there (not only the ones the target's old pointer lacked). When the target already holds the stored pointer, a tick's push does nothing more than read it, except when the target's parts were last checked more than `securityVerifyEvery = 24 * time.Hour` ago or never: then it lists, uploads what is missing or of another size, and records the check. "Publish security data now" always checks. The target's card says when its parts were last checked.
14. **The pointer is refused unless it is whole.** Besides an unknown field, another format, two parts of one name and a bad hash, `ParsePointer` refuses: a text that is not exactly what `Marshal` gives for the pointer it decodes to (so a missing field, a field written twice, a key in another case or order, white space); a list among the seven with an empty `version` or an `imported_at` that is not a time in `TimeFormat`; a `made_at` or `names_built_at` that is not one; `parts` missing, `null` or empty; no `cves-<year>` part; a part with `bytes` or `rows` below 1. `Marshal` refuses the same. A reader (plan B) drops a part it had loaded only when a pointer that passes all this no longer names it: a pointer that is not whole is never read as "this data was removed".
15. **The pointer written is the stored one at the moment of writing.** A push reads the stored set again immediately before it writes `latest.json`; when the text is no longer the one it uploaded parts for, it starts again (the same three tries), so a set made during a push is never followed by the older pointer.

Not in this plan, and still open for the owner: a bound in bytes on one statement of an import; a reader version inside the stored hashes; the unreadable-configurations count on a feed's card. None of them changes the set's format.

## Global Constraints

- Nothing changes in PulsarProtect, nothing is exposed over MCP, and no issue, alert or score comes from this data. No existing list, count, filter, import or names query changes its result.
- **The format is the contract.** `format` is `pulsarcatalog-security/v1`. Keys: pointer `v1/security/latest.json`; part `v1/security/parts/<sha256>.jsonl.gz`, `<sha256>` the lowercase hex SHA-256 of the object's bytes; both under the target's prefix.
- **A part is gzip-compressed JSON Lines**: one JSON object per line, UTF-8, `\n` after every line (the last too), keys in the fixed order of the row's Go type, no insignificant white space, `<`, `>` and `&` not escaped. The gzip header carries no name and no time. The same rows give the same bytes within one build of the service. A part with no rows is not made.
- **What is left out of a row and what is not.** A time, a date or a number that is NULL is left out. A text is always written, empty or not. A list (`cwes`, `platforms`, `changes`, `sources`) is always written, `[]` when empty. Inside a `configuration`, a match's empty texts are left out, as `sec_cpe_configurations` stores them; `vulnerable`, and for a readable match `part`, `vendor`, `product`, `version_form` and `version`, are always written.
- Times are RFC 3339 UTC with milliseconds (`2006-01-02T15:04:05.000Z`); dates are `YYYY-MM-DD`.
- `<year>` is the four digits after `CVE-` in the id. Part names are `cves-<year>`, `matches-<year>`, `configurations-<year>`, `affected-<year>`, `cve-names-<year>`, `kev`, `epss`, `exploits`, `exploit-levels`, `names`, `refused`, `vendors`: twelve kinds. The pointer's `parts` is sorted by name, byte by byte.
- **Never an empty or a half set.** No set is made while any of the seven lists has no row in `sec_feeds` or an empty `version`, while `sec_imports_open` has a row (amendment 12), while `sec_names_build` has no row, or while the names are older than the lists or built by another rule (amendment 2). All parts of one pointer come from one `REPEATABLE READ, READ ONLY` transaction. The stored pointer is replaced in one transaction, after every part it names is stored.
- **On a target:** every part the pointer names is there, by a listing made in this push, with the pointer's `bytes`, before the pointer is written (amendment 13); the pointer written is the stored one at that moment (amendment 15); a part is deleted only when neither the pointer just written nor the one it replaced names it, and only after the pointer is written; the only keys ever deleted are of the form `v1/security/parts/<64 hex>.jsonl.gz`. A pointer on the target that cannot be read as `pulsarcatalog-security/v1` is not written over: the push fails and says so.
- A push's error text names no endpoint, bucket or key. A security push never touches a target's catalogue or template state (`last_error`, `nuclei_error`, their versions and pointers), and the catalogue's and the templates' pushes never touch the security state.
- Memory: at most one part's rows and bytes are held at a time, in the make and in a push.
- The migration is `0032_security_set` (`.up.sql` and `.down.sql`; `0031` is `0031_cpe_refused`, on `main`). If `main` has taken 0032 by the time this merges, renumber; never edit a migration that is on `main`. The three new tables are `sec_` tables: left out of backups by the existing `--exclude-table-data=sec_*`, empty after a restore, filled again by the imports and the next make.
- SQL goes in `internal/db/queries/security_set.sql` (new) and `targets.sql`; run `make gen` after changing it; `make sqlc-check` must pass.
- Session locks: `lockSecurityMake = 7050246`, and a target's security push lock `lockSecurityPushes<<32 | id` with `lockSecurityPushes = 7050247` (the forms `lockNucleiMake` and `lockNucleiPushes` have in `internal/store/nuclei.go`).
- The model for the make's and the push's structure, error texts and tests is the Nuclei templates' (`internal/catalog/nuclei.go`, `nuclei_push.go`, `internal/publish/publish.go` from `NucleiLatestKey` on, `internal/store/targets.go`, `internal/api/targets.go`, `web/src/lib/publishing.ts`). Where this plan is silent, do what that code does; do not copy its "ahead", "floor" and "Publish anyway".
- Tests never use the network and never sleep (the clock is injected). Only Task 7 uses the network, and the controller runs it, not a subagent. No task downloads a tool or a package.
- Database tests use the tests' Postgres (`make test-db`, port 55444) through `internal/db/dbtest`; run Go tests with `-count=1 -p 2`. Never touch the `pulsarprotect-dev-*` containers or the container `pulsarcatalog-dev-app-1`, and never write to or migrate the development database `pc` (port 55443).
- Existing fixtures (`internal/security/testdata/`, `testdata/published/`) are not changed. No existing assertion may change; one that fails is a defect in the change. The one exception is named in Task 2: a test that expects an NVD or CVE-list run to end as "no change" right after a run that failed half-way now expects a whole read; list each such test in the report.
- Texts in the admin are plain English. Every link out of the admin has `target="_blank" rel="noopener noreferrer"`.
- Work in the worktree `.worktrees/security-set`, branch `security-set`. Commit after every task; end each commit message with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`. Never push and never merge without asking.
- Before the branch is called done: `make check` passes (read its output).

## Review Focus

1. **A CVE whose rows were not read since the last upgrade.** Expected: its `cna`/`adp` (or `nvd`) match, configuration, affected and refused rows are in no part; the CVE is in `cves-<year>` with `record_pending` (or `nvd_pending`) true; the counts say so. Test: Task 2 (`TestRowsNotReadSinceTheUpgradeAreLeftOut`).
2. **A database that is not whole**: after a restore (every `sec_` table empty), with one list never imported, with the CVE list's version empty (right after 0030), with names older than the lists or of another rule, **and with an import that wrote rows and did not record its version** (an NVD file whose checksum failed after its items were written, a run cut off, a run still going) while another list has moved on. Expected: no set is made, the stored set (if any) stays and is still pushed, the page says what is waited for; the next whole run of the list lets the make go on. Tests: Task 2 (`TestNoSetWhileAListIsMissing`, `TestAnImportThatDidNotFinishStopsTheSet`, `TestARunAfterAFailedOneTakesNoShortcut`), Task 3 (`TestNoMakeAfterAnImportThatDidNotFinish`), Task 4 (`TestNothingIsPushedWhileNoSetIsStored`).
3. **A push that is cut off, a make that replaces the set during a push, and a part that is lost on the target.** Expected: the target's pointer never names a part that is not there; the parts of the pointer it held are still there after the next push; a set made again under the push (while a part is read, or after the last upload) makes the push start again, at most three times, and the older pointer is never written after the newer set is stored; a part deleted or cut short on the target is put back by "Publish security data now", by the daily check, and before any new pointer that names it. Tests: Task 4 (`TestThePointerIsWrittenAfterItsParts`, `TestThePartsOfTheReplacedPointerStay`, `TestAPushStartsAgainWhenTheSetWasMadeAgain`, `TestASetMadeAfterTheLastUploadIsNotOvertaken`, `TestAPushRepairsAMissingPart`, `TestANewPointerNeverNamesAMissingPart`).
4. **Versions and expressions nobody decodes by eye**: `1.0\+build`, `1.*`, `-`, empty, a version the `cpe` package cannot parse back, an unreadable match, a stored match with no `part`, an unreadable expression, an `AND` inside a node. Expected: `value` with the decoded literal, `pattern` as stored, `na`, `any`, `pattern` as stored, and the unreadable shapes of amendment 6, never an empty `unreadable`; nothing dropped. Test: Task 1 (`TestVersionForm`, `TestAnExpressionIsPublishedWhole`).
5. **Text that breaks a line format**: a summary with `\n`, `\r`, U+2028, a quote, `<script>`, an astral character; a title of 100,000 characters. Expected: one line per row; decoding the line gives the text back exactly. Test: Task 1 (`TestEveryRowIsOneLine`).

---

### Task 1: The format (`internal/secset`) and the spec's amendments

**Files:**
- Create: `internal/secset/secset.go` (pointer, part names, the writer), `internal/secset/rows.go` (the row types), `internal/secset/secset_test.go`
- Modify: `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md` ("The published set" and "Making and pushing the set": the fifteen amendments above, each where it belongs, marked *(my call)* or *(owner's review, 2026-12-15)*; in the parts table the `affected` row gains `named` and the `cves` row gains `record_pending, nvd_pending` at its end)

**Interfaces:**
- Consumes: `security.ConfigExpr`, `ConfigNode`, `ConfigMatch` (`internal/security/conditions.go`); `cpe.Parse`, `Name.Version()`, `Attr.IsAny/IsNA/Literal/FormattedString` (package `cpe`). `secset` imports nothing else of this module (not `store`, not `publish`).
- Produces:

```go
const Format = "pulsarcatalog-security/v1"
const Maker = 1                       // raised when the make's bytes change for the same rows
const TimeFormat = "2006-01-02T15:04:05.000Z07:00" // equal to publish.TimeFormat (a test in Task 4 pins it)
const MaxPointer = 1 << 20

type Feed struct { Version string `json:"version"`; ImportedAt string `json:"imported_at"` }
type Feeds struct { // exactly these seven keys, in this order
    CVEList Feed `json:"cvelist"`; NVD Feed `json:"nvd"`; KEV Feed `json:"kev"`; EPSS Feed `json:"epss"`
    ExploitDB Feed `json:"exploitdb"`; Metasploit Feed `json:"metasploit"`; PoCGitHub Feed `json:"pocgithub"`
}
type PartRef struct { Name string `json:"name"`; SHA256 string `json:"sha256"`; Bytes int64 `json:"bytes"`; Rows int64 `json:"rows"` }
type Pointer struct {
    Format string `json:"format"`; MadeAt string `json:"made_at"`; Feeds Feeds `json:"feeds"`
    NamesBuiltAt string `json:"names_built_at"`; Parts []PartRef `json:"parts"`
}
func (p Pointer) Marshal() ([]byte, error)      // parts sorted by name; one line, no trailing newline; refuses what Validate refuses
func (p Pointer) Validate() error                // amendment 14: format; the seven lists each with a version and a time; made_at and names_built_at times; at least one part and one cves-<year> part; each part a KnownPart name, once, a sha256 of 64 lowercase hex, bytes >= 1, rows >= 1
func ParsePointer(raw []byte) (Pointer, error)   // refuses: over MaxPointer, not JSON, an unknown field, trailing data, what Validate refuses, and any text that is not byte for byte Marshal of what it decoded
func (p Pointer) SameInputs(q Pointer) bool      // equal Feeds and NamesBuiltAt
func KnownPart(name string) bool                 // one of the twelve kinds; a yearly kind with a year of four digits
func YearOf(cveID string) (year string, ok bool)

type Row interface{ PartName() string } // "matches-2024", "kev", …; "" when the row's CVE id has no year
type Decimal string                      // a JSON number with the digits given; "" is left out (omitempty); MarshalJSON refuses anything that is not -?digits(.digits)?

func VersionForm(stored string) (form, version string)
func PublishExpr(e security.ConfigExpr) Expr

type PartWriter struct{ … }
func NewPartWriter(name string) *PartWriter
func (w *PartWriter) Add(r Row) error            // refuses a row of another part
func (w *PartWriter) Finish() (ref PartRef, data []byte, err error)
func ReadPart(data []byte, each func(line []byte) error) (rows int64, err error) // for tests and the fixture check
```

The row types, in `rows.go`, are the contract: one struct per part, fields in the order of the spec's table, JSON names as the spec writes them, each implementing `Row`. `CVE` (`cves`; `RecordPending` and `NVDPending bool` last, never `omitempty`), `Match` (`matches`; `ConfigurationOrd`, `AffectedEntry` are `*int` with `omitempty`), `Configuration` (`configurations`; `Configuration Expr`), `Affected` (`affected`; with `Named bool` after `Container`, `Platforms []string`, `Changes []Change{At, Status}`), `CVEName`, `KEV`, `EPSS`, `Exploit` (`Details json.RawMessage`, compacted by the encoder), `ExploitLevel`, `Name`, `Refused` (`refused`; `ConfigurationOrd`, `AffectedEntry` are `*int` with `omitempty`), `Vendor`. `Expr`/`Node`/`ExprMatch` mirror `security.ConfigExpr`/`ConfigNode`/`ConfigMatch` field for field, with `VersionForm string` after `Product`, and `version_form` and `version` not `omitempty` on a readable match. Times and dates are strings the store has already formatted, `omitempty`; decimals are `Decimal`.

- [ ] **Step 1: Write the failing tests** in `secset_test.go`:
  - `TestVersionForm`: `""` → (`any`, `""`); `"-"` → (`na`, `""`); `"2.4.60"` → (`value`, `2.4.60`); `` `1.0\+build` `` → (`value`, `1.0+build`); `"1.*"` and `"1.?"` → (`pattern`, as stored); `` `1\.0` `` → (`value`, `1.0`); a text `cpe.Parse` refuses as a version (`"a b"`) → (`pattern`, as stored).
  - `TestAnExpressionIsPublishedWhole`: the spec's Apache-on-Windows example as a `security.ConfigExpr` marshals, through `PublishExpr`, to exactly the spec's JSON (one line, no spaces); an `AND` inside a node and both `negate` flags survive; a match with `Unreadable` gives `{"vulnerable":false,"unreadable":"cpe:2.3:a:bad"}`; a match with `Unreadable` `security.NoCriteria` gives `{"vulnerable":true,"unreadable":"(no criteria)"}`; a match with neither `Part` nor `Unreadable` (and one with a `Vendor` but no `Part`) gives `{"vulnerable":…,"unreadable":"(no criteria)"}` and no name field; an expression with `Unreadable` gives `{"unreadable":"over the cap of matches","negate":false}`.
  - `TestEveryRowIsOneLine`: a `CVE` whose summary is ``"a\nb\r \"<script>&\U0001F600"`` and whose title is 100,000 `x` gives one line ending in `\n`, holding `<script>&` unescaped, and `json.Unmarshal` of the line gives both texts back exactly.
  - `TestARowsFieldsAreInTheContractsOrder`: for each of the twelve row types, the keys of a marshalled row with every field set are exactly the spec's list for that part, in order (the lists are written out in the test); a `Match` with nil `ConfigurationOrd` has no `configuration_ord` key; a `CVE` with empty `PublishedAt` has no `published_at` key and still has `"title":""`, `"cwes":[]`, `"record_pending":false` and `"nvd_pending":false`; a `Refused` with nil `AffectedEntry` has no `affected_entry` key.
  - `TestADecimalIsWrittenAsPostgresPrintsIt`: `Decimal("10.0")` → `10.0`, `Decimal("0.00043")` → `0.00043`, `Decimal("")` left out, `Decimal("1e3")` and `Decimal("NaN")` are errors.
  - `TestTheSameRowsGiveTheSameBytes`: two `PartWriter`s fed the same 1,000 rows give equal `data`, `ref.SHA256` is the SHA-256 of `data`, `ref.Bytes` its length, `ref.Rows` 1,000; byte 3 of `data` (the gzip flags: no name, no comment) and bytes 4 to 7 (the time) are zero; `ReadPart` gives the 1,000 lines back; a writer for `matches-2024` refuses a row of `matches-2023`; `Finish` with no row is an error.
  - `TestThePointerIsStrict`: a pointer with parts given out of order marshals sorted; `ParsePointer(Marshal(p))` equals `p`; each of these is refused: `format` `pulsarcatalog-security/v2`, an extra top-level field, an extra field inside a part, a part named `secrets`, `cves-24`, two parts named `kev`, a `sha256` of 63 characters or with an upper-case letter, a text over `MaxPointer`, `{}` followed by a second JSON value.
  - `TestAPointerThatIsNotWholeIsRefused` (table; each case is a whole valid pointer's text with one change, refused by `ParsePointer`, and where it can be built as a value, by `Marshal`): `feeds` without `epss`; `feeds.nvd.version` `""`; `feeds.kev.imported_at` `""`, `"yesterday"` and a time without milliseconds; `made_at` missing, `""` and `"2026-12-15"`; `names_built_at` missing; `parts` missing, `null` and `[]`; parts that hold no `cves-<year>` (only `kev` and `epss`); a part with `bytes` 0, `bytes` -1, `rows` 0, no `rows`, no `sha256`; the key `"Format"` in place of `"format"`; `"made_at"` written twice; the same pointer with a space after a colon, with a trailing newline, and with its keys in another order. The valid text itself parses. `KnownPart` is true for the twelve kinds with `cves-1999` and `matches-2026`, false for `kev-2024`, `refused-2024` and `cves-`.
- [ ] **Step 2: Run them** — `go test ./internal/secset -count=1`. Expected: FAIL (the package does not compile).
- [ ] **Step 3: Implement** `secset.go` and `rows.go`. `VersionForm` decodes through the public `cpe` package only (a name `cpe:2.3:a:x:y:<stored>:*:*:*:*:*:*:*`, then `Version()`): `IsNA` → `na`; `Literal()` ok → `value` with the literal; anything else, a parse error included → `pattern` with the text as stored. The writer uses one `json.Encoder` with `SetEscapeHTML(false)` over a `gzip.Writer` at `gzip.DefaultCompression` (Task 7 measures and may change the level, raising `Maker` if it does) and hashes what it writes.
- [ ] **Step 4: Run** — `go test ./internal/secset -count=1`, `go vet ./internal/secset`. Expected: PASS.
- [ ] **Step 5: Write the amendments into the spec** (documentation only; no figure is changed).
- [ ] **Step 6: Commit** — `"Security set: the format, and what the design now says about it"`.

### Task 2: The tables, the mark of an import that is not whole, and reading the set in one snapshot

**Files:**
- Create: `internal/db/migrations/0032_security_set.up.sql`, `.down.sql`; `internal/db/queries/security_set.sql`; `internal/store/security_set.go`, `internal/store/security_set_test.go`
- Modify: `internal/db/dbq/*` (generated); `internal/db/queries/security.sql` (`SaveSecFeed` also deletes the list's `sec_imports_open` row, in the one statement; new `OpenSecImport`, `SecImportsOpen`); `internal/store/security.go`; `internal/schedule/security.go` (`importCVEList`, `importNVD`, `readNVDYear`) and `internal/schedule/security_test.go`

**Interfaces:**
- Consumes: Task 1's row types, `Feeds`, `PartRef`, `Pointer`; `namekey.Version` (passed in by the callers as `rule`; the store does not import `namekey`).
- Produces:

```sql
CREATE TABLE sec_set_parts (
    sha256  TEXT PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    name    TEXT NOT NULL,
    bytes   BIGINT NOT NULL,
    rows    BIGINT NOT NULL,
    data    BYTEA NOT NULL,
    made_at TIMESTAMPTZ(3) NOT NULL
);
-- A list whose import has written rows that its recorded version does not cover (amendment 12).
CREATE TABLE sec_imports_open (
    feed      TEXT PRIMARY KEY CHECK (feed IN ('cvelist', 'nvd')),
    opened_at TIMESTAMPTZ(3) NOT NULL
);
INSERT INTO sec_imports_open (feed, opened_at) VALUES ('cvelist', now()), ('nvd', now());
CREATE TABLE sec_set (
    "only"           BOOLEAN PRIMARY KEY DEFAULT true CHECK ("only"),
    pointer          TEXT NOT NULL,      -- latest.json exactly as a push writes it
    made_at          TIMESTAMPTZ(3) NOT NULL,
    maker            INT NOT NULL,
    left_out_records BIGINT NOT NULL DEFAULT 0,
    left_out_nvd     BIGINT NOT NULL DEFAULT 0
);
```

```go
// SecSetInputs is what a set is made from, read in the same view as its rows. NotReady, when not
// empty, says in plain English what is waited for; nothing else is then meaningful.
type SecSetInputs struct {
    Feeds          secset.Feeds
    NamesBuiltAt   string // secset.TimeFormat
    NotReady       string
    Open           []string // the lists with a sec_imports_open row, in the order cvelist, nvd
    LeftOutRecords int64  // sec_cves rows with an empty record_hash
    LeftOutNVD     int64  // sec_nvd rows with an empty item_hash
}
// SecSet is the stored set, without its parts' bytes.
type SecSet struct {
    Pointer        secset.Pointer
    Raw            string
    MadeAt         time.Time
    Maker          int
    LeftOutRecords, LeftOutNVD int64
}

func (s *Store) SecuritySetInputs(ctx context.Context, rule int) (SecSetInputs, error)  // one statement or one read-only transaction; no rows read
func (s *Store) ReadSecuritySet(ctx context.Context, rule int, each func(secset.Row) error) (SecSetInputs, error)
// OpenSecImport says, in a statement of its own that is committed before it returns, that an
// import of the list is about to write rows (feed is "cvelist" or "nvd"; a row already there stays
// as it is). SaveSecFeed removes the row in the statement that records the version.
func (s *Store) OpenSecImport(ctx context.Context, feed string, at time.Time) error
func (s *Store) SecImportOpen(ctx context.Context, feed string) (bool, error)
func (s *Store) KeepSecurityPart(ctx context.Context, ref secset.PartRef, data []byte, at time.Time) error // INSERT … ON CONFLICT (sha256) DO NOTHING
func (s *Store) SaveSecuritySet(ctx context.Context, raw string, p secset.Pointer, in SecSetInputs, at time.Time) error
func (s *Store) SecuritySet(ctx context.Context) (set SecSet, ok bool, err error)
func (s *Store) SecurityPartData(ctx context.Context, sha string) (data []byte, ok bool, err error)
func (s *Store) TryLockSecurityMake(ctx context.Context) (l *SessionLock, taken bool, err error)
```

`ReadSecuritySet` opens one `REPEATABLE READ, READ ONLY` transaction, reads the inputs in it, and when ready hands every row to `each`: the parts in the order `cves`, `matches`, `configurations`, `affected`, `cve-names` (each of these in key order, so year by year), then `kev`, `epss`, `exploits`, `exploit-levels`, `names`, `refused`, `vendors`. All rows of one part come together. It applies amendments 3, 4, 7 and 11 in SQL. `NotReady` texts, exactly, the first that applies in this order: `"the list <name> was never imported"`, `"the list <name> has had no complete import since the last upgrade"` (a row with an empty version; the first such list in the order of `Feeds` is named), `"an import of the list <name> is running or did not finish"` (a `sec_imports_open` row; `cvelist` before `nvd`), `"the names for search were never built"`, `"the names for search are older than the lists"`, `"the names for search were built by an older rule"` (`sec_names_build.rule` is not `rule`). The open rows are read in the same view as the parts' rows: that is what makes the check hold (a run's `OpenSecImport` is committed before its first batch, and its version and the row's removal are one statement, so a view without the row holds no batch that a recorded version does not cover).

The importers (`internal/schedule/security.go`), and nothing else of them, change like this:
- `importCVEList`: `OpenSecImport` once, before the run's first `WriteCVEs`. When `SecImportOpen("cvelist")` is true at the start, the "same release, no change" return is not taken: the archive is read (records stored whole are skipped by their hash as always), the levels rebuilt and the version saved, which removes the row. A run that changes no record and whose row is not open writes nothing more than today.
- `importNVD`: `OpenSecImport` once, before the run's first `WriteNVD`. When `SecImportOpen("nvd")` is true at the start, every year is read whatever `sec_nvd_files` says, the "no change" return is not taken, and `SaveSecFeed` ends the run.
- Nothing else removes a row: not a failed run, not a cut-off one, not a start of the service. `SaveSecuritySet` upserts the one row and deletes every `sec_set_parts` row whose `sha256` the pointer does not name, in one transaction; it fails, storing nothing, when a part the pointer names is not in `sec_set_parts`.

- [ ] **Step 1: Write the migration** (the three tables above, with the two opened rows; the down drops all three).
- [ ] **Step 2: Write the failing tests** in `security_set_test.go`, each on a database filled through the real readers and store writes (the helpers `writeCVEFixture` and `WriteNVD` of `security_lists_test.go`, the conditions fixtures `cve-conditions/CVE-2099-1001…1006.json` and `nvd-conditions.json`, `kev.json`, and `ReplaceEPSS` / `ReplaceExploits` / `BuildSecNames` with a few rows), plus one helper `readSet(t, st) (SecSetInputs, map[string][]secset.Row)` that groups by `PartName()`:
  - `TestNoSetWhileAListIsMissing` (table): nothing imported; six lists imported and `epss` not; all seven and the CVE list's version set to `''` by SQL; all seven and `OpenSecImport("nvd")`; all seven and both opened (the text names `cvelist`); all seven and no names build; all seven, names built, then the NVD's version changed by SQL; all seven, names built, and `rule` given as `namekey.Version + 1` → each gives its exact `NotReady` text and `each` is never called. With everything in place `NotReady` is `""` and `Open` is empty. (The helper that fills a database closes the two rows the migration opened by importing through `SaveSecFeed`.)
  - `TestTheMarkOfAnImportIsKeptAndRemovedInOneStatement` (store): `OpenSecImport` twice keeps the first `opened_at`; `SaveSecFeed` of `nvd` removes `nvd`'s row and leaves `cvelist`'s; `SaveSecFeed` of `epss` removes neither; a `SaveSecFeed` that fails (a transaction rolled back around it, or a bad `counts`) leaves the row; right after migrating an empty database both rows are there.
  - `TestTheSmallListsRecordTheirVersionWithTheirRows` (store): for `ReplaceKEV`, `ReplaceEPSS` and `ReplaceExploits` of each of the three sources, a second connection that reads `sec_feeds.version` and the list's rows in one `REPEATABLE READ` view, taken at any point the test can reach (before, and after), never sees the new rows with the old version or the reverse. If one of them does not hold, it gets `OpenSecImport` like the two big lists, and the report says so.
  - In `internal/schedule/security_test.go`, with the package's own fake sources:
    - `TestAnImportThatDidNotFinishStopsTheSet` — the owner's reproduction, step for step: all seven lists imported and the names built (`SecuritySetInputs` ready); a second NVD run whose year file holds two new matches and whose bytes do not hash to its `.meta` (the run fails after the items were written, as `readNVDYear`'s comment says); EPSS imported at a new version. Then: `sec_feeds.version` of `nvd` is the old one, the two matches are in `sec_cpe_matches`, `SecuritySetInputs` gives `"an import of the list nvd is running or did not finish"`, and `ReadSecuritySet` never calls `each`. Then a third NVD run with a good file ends well: the row is gone, the inputs are ready, and `matches-<year>` holds the two matches.
    - The same for the CVE list: a run cut off (the context cancelled from the callback after the first batch was written) leaves the row and stops the set; the next run reads the archive, ends well and removes it.
    - `TestARunAfterAFailedOneTakesNoShortcut`: after an NVD run that failed as above, the source serves the year's old file again (the hash `sec_nvd_files` has): the next run still reads the year (the fake counts the downloads), writes the old items back over the two matches' item, records the version and removes the row. For the CVE list: after a cut-off run of release B, the source names release A again (the recorded one): the next run reads the archive and removes the row; its result is not "no change".
    - `TestARunThatWritesNothingOpensNothing`: an NVD run in which no year's file changed, and a CVE-list run whose release is the recorded one, with no row open, leave `sec_imports_open` empty and end as "no change", as today.
    - `TestAMakeDuringARunSeesNoHalf`: from the callback of the CVE-list fake, between two batches of one run, `SecuritySetInputs` gives the "running or did not finish" text.
  - `TestTheSetHoldsEveryPart`: with everything in place the map has every one of the twelve kinds (a refused name is written through the store for it), the yearly ones as `…-2099` (and one more year from a second record written inline, e.g. `CVE-2098-0001`); the rows of `matches-2099` equal, field by field, the rows `CVEMatches` gives for those CVEs (`version_form` aside); `Feeds` and `NamesBuiltAt` equal `sec_feeds` and `sec_names_build`.
  - `TestRowsAreInByteOrder`: with `CVE-2099-10000` and `CVE-2099-9999` both written, `cves-2099` lists `CVE-2099-10000` first; in `matches-2099` one CVE's rows come `adp`, `cna`, `nvd`, and inside a source by `ord` as a number (a CVE with 11 matches of one source: 0,1,2,…,10, not 0,1,10,2).
  - `TestRowsNotReadSinceTheUpgradeAreLeftOut`: `UPDATE sec_cves SET record_hash = '' WHERE id = 'CVE-2099-1004'` and `UPDATE sec_nvd SET item_hash = ''` for one item → the first CVE has no `cna`/`adp` row in `matches`, `configurations` or `affected` and is still in `cves-2099` with its NVD rows untouched; the second has no `nvd` row in `matches` or `configurations` and keeps its `cna` rows; a refused name written for each of the two (source `cna` for the first, `nvd` for the second) is not in `refused`, while a refused name of a third CVE is; in `cves-2099` the first has `record_pending` true and `nvd_pending` false, the second the reverse, every other CVE both false (also a CVE the NVD has no item for); `LeftOutRecords` and `LeftOutNVD` are 1 and 1.
  - `TestEveryRowNamesACVEOfTheSet`: an NVD item, a refused name, a KEV entry, an EPSS score, an exploit and an exploit level for `CVE-2097-0001`, which has no `sec_cves` row → none of them is in any part; every `cve_id` in every part is an `id` of a `cves` part.
  - `TestARowKeptOnlyForMatchingSaysSo`: the ADP entry of fixture `CVE-2099-1001` (or whichever of the six has one; read the fixtures) is in `affected-2099` with `named` false, `entry_ord`, `container`, `platforms` and `changes` as stored; the publisher's row has `named` true.
  - `TestTheSetIsOneView`: a second connection writes a new CVE and commits while `each` is in the middle of `cves` (the callback does it once) → the new CVE is in no part of this read, and is in the next.
  - `TestKeepingAndSavingTheSet`: `KeepSecurityPart` twice with the same part stores one row; `SaveSecuritySet` with a pointer naming a part not kept fails and leaves the stored set as it was; a save of pointer B after pointer A removes A's parts that B does not name and keeps the shared one; `SecuritySet` gives back `Raw` byte for byte; `SecurityPartData` of a removed part is `ok == false`.
- [ ] **Step 3: Run them** — `go test ./internal/store -run 'TestNoSetWhile|TestTheSet|TestRowsAre|TestRowsNotRead|TestEveryRowNames|TestARowKept|TestKeepingAndSaving|TestTheMark|TestTheSmallLists' -count=1` and `go test ./internal/schedule -run 'TestAnImportThatDidNotFinish|TestARunAfterAFailedOne|TestARunThatWritesNothing|TestAMakeDuringARun' -count=1`. Expected: FAIL.
- [ ] **Step 4: Implement.** One query per kind, streamed (`QueryContext` and `rows.Next`, never a slice of a whole table); decimals selected as `::text`; times formatted in Go with `secset.TimeFormat` in UTC; the stored `configuration` JSONB decoded into `security.ConfigExpr` and passed through `secset.PublishExpr` (which applies amendment 6 to a match without `part`); a `configuration` that does not decode is published as the unreadable expression `{"unreadable":"not readable as stored","negate":false}` (never an error of the whole set). How the queries are cut (one per kind, or one per kind and year) is the builder's; the order and the single transaction are not.
- [ ] **Step 5: Run** — `make gen && make sqlc-check && go test ./internal/store ./internal/schedule -count=1 -p 2` (the store alone is about seven minutes). Every existing test passes unchanged, except one that expects "no change" from a run right after a failed one (Global Constraints): name each in the report, with its old and new expectation.
- [ ] **Step 6: Commit** — `"Security set: its tables, the mark of an import that is not whole, and the rows of every part read in one view"`.

### Task 3: The make, and the fixture set

**Files:**
- Create: `internal/catalog/security_set.go`, `internal/catalog/security_set_test.go`; `testdata/published-security/latest.json`, `testdata/published-security/parts/<sha256>.jsonl.gz` (made by the test, never by hand), `testdata/published-security/README.md`
- Modify: `Makefile` (target `security-fixture`), `testdata/` embed or path helper if one is needed for the new folder

**Interfaces:**
- Consumes: Task 2's store functions; `secset.PartWriter`, `Pointer.Marshal`, `SameInputs`, `Maker`.
- Produces:

```go
// MakeSecuritySet makes the set when one is needed, under the make lock taken without waiting.
// made says a new set was stored. waits, when not empty, is why none can be made now (the
// store's NotReady text). Neither is an error.
func (s *Service) MakeSecuritySet(ctx context.Context) (made bool, waits string, err error)
```

A make is needed when no set is stored, or the stored set's `Maker` is not `secset.Maker`, or the stored pointer's inputs differ from `SecuritySetInputs` now (`SameInputs`). The service passes `namekey.Version` as `rule`. The make: take the lock (not taken: nothing, no error); read the inputs (not ready: `waits`); not needed: return; `ReadSecuritySet`, one `PartWriter` at a time, each finished part kept with `KeepSecurityPart` before the next begins; when the read ends, check the lock is still held, build the pointer (`made_at` the clock's now, the inputs the read returned, the parts) and `SaveSecuritySet`. A failure anywhere leaves the stored set as it was. A row whose `PartName()` is `""` fails the make with the row's CVE id in the error.

- [ ] **Step 1: Write the failing tests** in `security_set_test.go` (the catalog tests' `newEnv`, a fixed clock, the database filled as in Task 2 through one shared helper `fillSecurity(t, st, at)`):
  - `TestAMakeStoresTheSet`: `made` true; the stored pointer parses strictly; each part it names is stored with that SHA-256, length and row count; `ReadPart` of each gives lines that decode, with `DisallowUnknownFields`, into the part's row type; `made_at` is the clock's.
  - `TestASecondMakeDoesNothing`: a make right after a make gives `made` false and reads no part (a seam counts `ReadSecuritySet` calls, as `nucleiAfterSet` is a seam).
  - `TestAMakeFollowsAnImport`: after `ReplaceEPSS` with a new version and one changed score, a make gives a new pointer whose `epss` part has a new SHA-256 and whose `cves-2099` part keeps the old one, and the old `epss` part is no longer stored; `made_at` moved.
  - `TestAMakeFollowsTheMaker`: with the stored row's `maker` set to 0 by SQL, a make runs and stores `secset.Maker`.
  - `TestNoMakeWhileTheDatabaseIsNotWhole`: with the CVE list's version emptied, `waits` is the store's text, `made` false, and the set stored before is byte for byte what it was.
  - `TestNoMakeAfterAnImportThatDidNotFinish`: a set is stored; then `OpenSecImport("nvd")`, two more matches written through `WriteNVD` without a `SaveSecFeed`, and `ReplaceEPSS` at a new version (so a make is needed) → `made` false, `waits` is `"an import of the list nvd is running or did not finish"`, the stored set and its parts are byte for byte what they were; after `SaveSecFeed` of `nvd` and a names build, a make stores a set whose `matches` part holds the two.
  - `TestTwoMakesGiveTheSameBytes`: a make, then `DELETE FROM sec_set` and `sec_set_parts`, then a make at the same clock → the same pointer text.
  - `TestAMakeThatFailsLeavesTheSet`: with a seam that fails after the third part, `err` is that failure and the stored set is unchanged.
  - `TestOnlyOneMakeRuns`: with the make lock held by the test, `made` false, `waits` empty, `err` nil.
  - `TestTheSecurityFixtureIsWhatTheMakeGives`: fills a database with `fillSecurity` at the fixed time `2026-12-15T00:00:00.000Z`, makes, and compares with `testdata/published-security/`: the pointer's text, the list of part files, and each part's decoded lines. With `PC_UPDATE_SECURITY_FIXTURE=1` it writes the folder instead (removing part files the pointer no longer names). It also asserts the fixture exercises the contract: every one of the twelve kinds; two years; a match of each `version_form`; a match with `configuration_ord` and one with `affected_entry`; a kept configuration with an `AND` and a not-vulnerable match; a kept configuration with an unreadable match and one whose `unreadable` is `(no criteria)`; a refused name that stood in a configuration, one from an `affected` entry's list and one that was only a requirement (`vulnerable` false); a CVE with `record_pending` true and one with `nvd_pending` true (their hashes emptied by SQL in `fillSecurity`), neither with a row of that source in any other part; an `affected` row with `named` false, one with `platforms`, one with `changes`; a rejected CVE; a CVE with SSVC and one with an NVD score; a KEV entry with and without `due_date`; an exploit of each of the three sources. Where the existing fixtures lack a case, `fillSecurity` writes it inline through the store.
- [ ] **Step 2: Run them** — `go test ./internal/catalog -run 'Security' -count=1`. Expected: FAIL.
- [ ] **Step 3: Implement** `security_set.go`.
- [ ] **Step 4: Make the fixture** — `make security-fixture` (the test with `PC_UPDATE_SECURITY_FIXTURE=1`), then the test without it. Write `README.md`: what the folder is, for whom (PulsarProtect's plan B copies it), the fixed clock, what it was built from, the table of parts with their rows, how to build it again, and that a new Go release may change the gzip bytes (then build it again; the decoded lines are what the test compares).
- [ ] **Step 5: Run** — `go test ./internal/catalog -count=1 -p 2 && go vet ./...`.
- [ ] **Step 6: Commit** — `"Security set: the make, and a small real set for PulsarProtect's tests"`.

### Task 4: The push

**Files:**
- Create: `internal/publish/security.go`, `internal/publish/security_test.go`; `internal/catalog/security_push.go`, `internal/catalog/security_push_test.go`
- Modify: `internal/db/migrations/0032_security_set.up.sql` and `.down.sql` (the target's columns; the migration is not on `main` yet), `internal/db/queries/targets.sql`, `internal/store/targets.go` (+ its test), `internal/catalog/push.go` (one new `Outcome`)

**Interfaces:**
- Consumes: `SecuritySet`, `SecurityPartData`; the catalog service's `openBucket`, `clock`, `background`, `wg`, `logf`, `PushResult`.
- Produces:

```sql
ALTER TABLE publish_targets
    ADD COLUMN security BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN security_pointer TEXT NOT NULL DEFAULT '',
    ADD COLUMN security_pushed_at TIMESTAMPTZ(3),
    ADD COLUMN security_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN security_cleanup_failed INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN security_verified_at TIMESTAMPTZ(3);  -- when a listing last showed every part of security_pointer there
```

```go
// internal/publish
const SecurityLatestKey = "v1/security/latest.json"
const SecurityPartsPrefix = "v1/security/parts/"
func SecurityPartKey(sha string) string
func ReadSecurityPointer(ctx context.Context, b *blob.Bucket) (p secset.Pointer, raw string, ok bool, err error) // bounded by secset.MaxPointer, strict
func WriteSecurityPointer(ctx context.Context, b *blob.Bucket, raw string) error // refuses a text ParsePointer refuses
func PutSecurityPart(ctx context.Context, b *blob.Bucket, sha string, data []byte) error // sha must be data's; written whatever is there (the caller has listed)
func ListSecurityParts(ctx context.Context, b *blob.Bucket) (map[string]int64, error) // key → size, only keys of the part form
func DeleteSecurityPart(ctx context.Context, b *blob.Bucket, key string) error // only a key of the part form

// internal/store: PublishTarget gains Security bool, SecurityPointer string, SecurityPushedAt time.Time,
// SecurityError string, SecurityCleanupFailed int, SecurityVerifiedAt time.Time, SecurityRunning bool
func (s *Store) TryLockSecurityPush(ctx context.Context, id int32) (l *SessionLock, taken bool, err error)
func (s *Store) EnabledSecurityTargets(ctx context.Context) ([]TargetRef, error)
func (s *Store) SecurityTargetPushed(ctx context.Context, t PublishTarget, pointer string, cleanupFailed int, verified bool, at time.Time) (bool, error) // verified: this push listed the parts; security_verified_at moves
func (s *Store) SecurityTargetFailed(ctx context.Context, t PublishTarget, lastError string) (bool, error)

// internal/catalog
const NoSet Outcome = "no_set" // no security set is stored yet; nothing written
const securityVerifyEvery = 24 * time.Hour
func (s *Service) PushSecurity(ctx context.Context, id int32, verify bool) PushResult // verify: list and restore even when the pointer is the stored one
func (s *Service) StartSecurityPush(id int32)   // "Publish security data now": verify true
func (s *Service) StartSecurityPushAll()        // the tick: verify false
// PushResult gains Restored int: parts that were missing or of another size on a target that already held the pointer.
```

One push, under the target's security push lock taken without waiting (`Busy` otherwise): the target (`Gone`; `Off` unless enabled and `security`); the stored set (`NoSet` when none: nothing is opened, nothing recorded); the bucket (`Unreadable` as the templates' push does it); the target's pointer (one it cannot read: fail, nothing written); **equal text, `verify` false and `security_verified_at` within `securityVerifyEvery` of the clock → `UpToDate`**, recorded, nothing else read; otherwise the parts are listed once (`ListSecurityParts`) and every part our pointer names that the listing does not have with the pointer's `bytes` is read from the store and uploaded (not stored any more, or its bytes not its name: `moved`); when the text was equal the push ends here: `UpToDate` with nothing uploaded, `Pushed` with `Restored` otherwise, `security_verified_at` recorded, the pointer not written again. For a new pointer: the lock is checked; **the stored set is read again and, when its text is not the one in hand, the push is `moved`** (amendment 15); the pointer's stored text is written; the parts neither pointer names are deleted (lock checked first; failures counted, never an error of the push); the result is recorded (`security_pushed_at` moves only when the pointer's text is new to the target; `security_verified_at` moves). `moved` starts the push again, at most three times. A listing that fails is a failed push: nothing is written. A target moved to another place (`UpdatePublishTarget`) loses its security pointer, time, error and count, as it loses the templates'.

- [ ] **Step 1: Write the failing tests.**
  - `internal/publish/security_test.go` (on `memblob`): `TestASecurityPartIsWrittenUnderItsHash` (a wrong `sha` is refused; a put over an object of the same key that was cut short leaves the whole part); `TestTheListingGivesEachPartsSize`; `TestOnlySecurityPartsAreListedAndDeleted` (objects `v1/security/parts/x.txt`, `v1/security/latest.json`, `v1/nuclei/archives/<sha>.tar.gz` and `v1/latest.json` are neither listed nor deletable through `DeleteSecurityPart`); `TestASecurityPointerIsReadStrictly` (none → `ok` false; a v2 format, an unknown field and an object over the cap are errors whose text names no bucket); `TestThePointerIsWrittenAsMade` (`WriteSecurityPointer` then `ReadSecurityPointer` gives the same text; a text that does not parse is refused and nothing is written); `TestTheTimeFormatsAreOne` (`secset.TimeFormat == publish.TimeFormat`).
  - `internal/store` (in `targets_test.go` or a new file): `TestASecurityPushIsRecordedOnItsOwn` (`SecurityTargetPushed` and `SecurityTargetFailed` leave `last_error`, `pushed_version`, `nuclei_error`, `nuclei_pointer` untouched, and the catalogue's and templates' records leave the security columns untouched; a target edited to another bucket is not recorded and has its security columns cleared; `security_pushed_at` does not move when the same pointer is recorded again; `security_verified_at` moves only with `verified` true, and is cleared with the rest when the target moves to another place).
  - `internal/catalog/security_push_test.go` (a target on `memblob` or `fileblob` as `nuclei_push` tests build theirs, a set made by Task 3's helper):
    - `TestAFirstPushWritesEveryPartThenThePointer`: `Pushed`; the bucket holds exactly the pointer's parts and the pointer with the stored text; the target's row has the pointer, the time, no error.
    - `TestThePointerIsWrittenAfterItsParts`: with a bucket wrapper (or seam) that fails the put of the last part, the result is `Failed`, the bucket has no pointer, and the target's `security_error` is set while `last_error` and `nuclei_error` are empty; the next push completes it and clears the error.
    - `TestAPushOfTheSameSetReadsOnlyThePointer`: a second push by the tick (`verify` false), the clock one hour on, is `UpToDate` and makes no put, list or delete call (count them through the wrapper).
    - `TestAPushRepairsAMissingPart`: after a first push, one part is deleted from the bucket and another is replaced by its first ten bytes. A tick's push one hour later is `UpToDate` and puts nothing (the cheap path, pinned as it is). "Publish security data now" (`verify` true) is `Pushed` with `Restored` 2, both objects are whole again, the pointer was not written again, `security_pushed_at` did not move and `security_verified_at` did; its line says two parts were put back. The same from the state before, with the clock 25 hours on and `verify` false: restored by the tick. A target whose parts are all there: `UpToDate`, `Restored` 0, `security_verified_at` moves.
    - `TestANewPointerNeverNamesAMissingPart`: set A pushed; a part that set B also names is deleted from the bucket; B is made and pushed by the tick → the part is back before the pointer is written (the wrapper records the order), and the bucket holds every part B names.
    - `TestASetMadeAfterTheLastUploadIsNotOvertaken`: a seam replaces the stored set A by B after the push of A has uploaded its last part and before it writes the pointer → the target ends with B's pointer and B's parts, and A's pointer was never written (the wrapper records every pointer write).
    - `TestAListingThatFailsWritesNothing`: `Failed`, no put, no pointer, `security_error` set.
    - `TestThePartsOfTheReplacedPointerStay`: set A pushed, set B (another `epss`) made and pushed → the bucket holds A's `epss` part and B's; set C made and pushed → A's `epss` part is gone, B's and C's are there.
    - `TestAPartThatCannotBeDeletedIsCounted`: with a delete that fails, the push is `Pushed`, `security_cleanup_failed` is 1 and the result's line says one old part could not be deleted.
    - `TestAPushStartsAgainWhenTheSetWasMadeAgain`: a seam replaces the stored set after the push has read it and before it reads a part's bytes → the push ends `Pushed` with the newer pointer on the target; when the seam does it every time, the push ends `Failed` after three tries, the target's pointer is the one it had, and every part that pointer names is still there.
    - `TestNothingIsPushedWhileNoSetIsStored`: `NoSet`; the bucket is never opened; nothing is recorded; a pointer the target already held (from before a restore) is untouched.
    - `TestAPointerThatCannotBeReadIsNotWrittenOver`: the target holds `{"format":"pulsarcatalog-security/v2"}` → `Failed`, the object is unchanged, no part was uploaded.
    - `TestATargetThatDoesNotTakeSecurityDataIsOff`: `Off` for `security` false and for `enabled` false; nothing opened.
    - `TestASecurityPushRunsBesideTheOthers`: with the target's catalogue push lock and its template push lock held, `PushSecurity` still pushes; with its security push lock held, `Busy`.
    - `TestPushAllPushesEveryTargetThatTakesIt`: three targets (on with security, on without, off with) → after `StartSecurityPushAll` and the wait, only the first holds the set.
    - `TestAFailureNamesNoPlace`: a failing bucket whose error text holds the endpoint and bucket name → neither appears in `security_error` nor in the log line.
- [ ] **Step 2: Run them** — `go test ./internal/publish ./internal/catalog ./internal/store -run 'Security' -count=1 -p 2`. Expected: FAIL.
- [ ] **Step 3: Implement**, mirroring `nuclei_push.go` step for step without its `ahead` branches and without making; `securityLine(r PushResult) string` and `logSecurity` as `nucleiLine` and `logNuclei` (a `NoSet` and an `UpToDate` are not logged in the background).
- [ ] **Step 4: Run** — `make gen && make sqlc-check && go test ./internal/publish ./internal/catalog ./internal/store -count=1 -p 2 && go vet ./...`.
- [ ] **Step 5: Commit** — `"Security set: pushed to the targets that take it, parts first, old parts cleaned up"`.

### Task 5: The tick and the API

**Files:**
- Modify: `cmd/pulsarcatalog/serve.go` (`publishTick`), `internal/catalog/security_set.go` (`StartSecuritySet`, `SecurityDelivery`), `internal/api/targets.go`, `internal/api/server.go` (routes), their tests

**Interfaces:**
- Consumes: `MakeSecuritySet`, `StartSecurityPushAll`, `StartSecurityPush`, `SecuritySet`, `SecuritySetInputs`.
- Produces:

```go
// StartSecuritySet does, in the background, what a tick does for the security data: a make when
// one is needed, then a push of every target that takes it. A make that fails is logged and
// nothing is pushed in that round; a set that waits is logged once per reason, not every tick.
func (s *Service) StartSecuritySet()

type SecuritySetView struct {
    MadeAt time.Time; Parts int; Bytes, Rows int64 // zero MadeAt: none stored
    Waits  string                                   // why a make cannot run now; "" when it can or none is needed
    Due    bool                                     // a make is needed and can run
    LeftOutRecords, LeftOutNVD int64
}
func (s *Service) SecurityDelivery(ctx context.Context, targets []store.PublishTarget) (SecuritySetView, map[int32]bool, error) // pending: on, and its pointer is not the stored one
```

API, added to what `internal/api/targets.go` answers today:
- `GET /api/publish-targets`: each item gains `"security": {"on", "pushed_at"?, "verified_at"?, "made_at"?, "parts", "bytes", "error", "cleanup_failed", "pending", "running"}` (`made_at`, `parts` and `bytes` read from the target's recorded pointer); the answer gains `"security_set": {"made_at"?, "parts", "bytes", "rows", "waits", "due", "left_out_records", "left_out_nvd"}`.
- `POST` and `PUT` of a target accept `"security"` (a bool; left out on a `PUT` keeps the stored value, on a `POST` is off), exactly as `"nuclei"`.
- `POST /api/publish-targets/{id}/security/push` → 202 and `StartSecurityPush` (which checks the target's parts and puts back what is missing); 409 `conflict` "This target does not take the security data: switch it on, with its Security data, to publish it there." when the target is off or does not take it; 404 for no such target.
- `POST /api/publish-targets/security/push` → 202 and `StartSecuritySet`.
- A saved target whose `security` went from off to on starts a push of it, as the templates' switch does.

- [ ] **Step 1: Write the failing tests.**
  - `internal/catalog`: `TestTheTickMakesThenPushes` (a database that is whole, one target that takes it: after `StartSecuritySet` and the wait the target holds the set; a second call writes nothing); `TestTheTickPushesNothingWhenTheMakeFails` (a make seam that fails: the target is not written, its `security_error` is empty, one line is logged); `TestASetThatWaitsIsSaidOnce` (three calls while the CVE list's version is empty: one log line with the store's text; after the reason changes, one more); `TestDeliverySaysWhatWaits` (`Waits` for a database that is not whole, and the "running or did not finish" text while a list's import is open; `Due` when an import ended since the set; `pending` true for a target on with an older pointer, false for the same pointer and for a target that does not take it).
  - `cmd/pulsarcatalog` (where `publishTick` is tested today, if it is; otherwise `internal/catalog`): `TestTheSecurityStepRunsWhileAnImportOfTemplatesIsWritten` — the tick's early return on `store.ErrNucleiWriting` must not skip the security step.
  - `internal/api`: `TestTheTargetsListCarriesSecurity` (the JSON above for a target never pushed, one pushed, one with an error and a count; `security_set` with and without a stored set); `TestATargetSavesItsSecuritySwitch` (POST with and without the field; PUT without it keeps the stored value; a non-bool is a 400 with the body's shape in the message); `TestPublishSecurityNow` (202; 409 with the text above; 404); `TestSwitchingSecurityOnStartsAPush`; and the existing permission test of the targets routes gains the two new routes (they need what the templates' push routes need).
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Implement.** In `publishTick`, `svc.StartSecuritySet()` is called before the Nuclei step, so that step's early return cannot skip it.
- [ ] **Step 4: Run** — `go test ./internal/catalog ./internal/api ./cmd/... -count=1 -p 2 && go vet ./... && staticcheck ./...` (as `make check` runs it).
- [ ] **Step 5: Commit** — `"Security set: made and pushed at every tick, and the API of a target's switch"`.

### Task 6: The Publishing page

**Files:**
- Modify: `web/src/lib/publishing.ts`, `web/src/lib/publishing.test.ts`, `web/src/routes/publishing/+page.svelte` (and the target's sheet component it uses)

**Interfaces:**
- Consumes: the API of Task 5.
- Produces, in `publishing.ts`: `PublishTarget.security` and `Publishing.security_set` (the JSON of Task 5); `TargetForm.security: boolean` (off in a new form, the stored value in an edit, sent on save); and

```ts
export const SECURITY_NOTE: string      // beside the sheet's "Security data" checkbox
export function securitySetLine(v: SecuritySet, at: (s: string) => string): string
export function securityTargetLine(t: PublishTarget, at: (s: string) => string): string
export function securityLeftOut(v: SecuritySet): string // '' when both counts are 0
```

Texts, exactly:
- `SECURITY_NOTE`: `'A target that takes the security data is also written v1/security/latest.json and v1/security/parts/<sha256>.jsonl.gz (the CVE list, NVD, CISA KEV, EPSS and the exploit lists, about 150 parts); its key then needs to list and delete under v1/security/parts/ (without the delete, old parts stay and are counted here). Once a day, and whenever "Publish security data now" is pressed, the parts on the target are checked and a missing one is put back. Switching this off stops the pushes and deletes nothing.'`
- `securitySetLine`: no set and `waits` → `'Security data: no set yet — ' + waits + '.'`; no set and no `waits` → `'Security data: no set yet; one is made at the next tick.'`; a set → `` `Security data: set of ${at(made_at)} · ${parts} parts, ${size}, ${rows} rows` `` with `size` from the page's existing byte formatter and `rows` with thousands separators, then `'; a newer one is made at the next tick'` when `due`, or `` `; a newer one waits: ${waits}` `` when `waits`.
- `securityTargetLine`: not `on` → `''`; `running` → `'Security data: being pushed now'`; never pushed and no error → `'Security data: not pushed yet'`; pushed → `` `Security data: set of ${at(made_at)}, pushed ${at(pushed_at)}` ``, then `' · a newer set waits to be pushed'` when `pending`; then `` ` · parts checked ${at(verified_at)}` `` when `verified_at` is there; then `` ` · ${n} old part(s) could not be deleted` `` when `cleanup_failed > 0`. The error is shown as the templates' error is, on its own line, never inside this one.
- `securityLeftOut`: `` `${a} CVE record(s) and ${b} NVD item(s) were not read since the last upgrade; what they say about affected software is left out of the set.` `` (the part with a zero count is left out of the sentence).

The page: the set's line (and the left-out line when not empty) in the header beside the templates' line; in each target's card, the target's line and its error under the templates'; a button "Publish security data now" where "Publish templates now" is, shown when the target takes it, calling `POST /api/publish-targets/{id}/security/push`; the sheet's checkbox "Security data" with the note. The page's existing refresh while something runs also counts `security.running`. No `{@html}`.

- [ ] **Step 1: Write the failing tests** in `publishing.test.ts`: every branch of the three line functions with the exact strings above (singular and plural of the left-out sentence, each count alone, both zero); a new form has `security: false`; a form of a stored target has its value; the save's body carries `security`; the "anything running" helper is true for `security.running` alone.
- [ ] **Step 2: Run them** — `pnpm --dir web test -- publishing`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — `pnpm --dir web check && pnpm --dir web test`, then `make check` on the whole tree (read its output to `check: all passed`).
- [ ] **Step 5: Commit** — `"Security set: the Publishing page shows the set and each target's state"`.

### Task 7 (the controller, not a subagent): a real set, measured, and the notes

Uses the network (the two big lists are downloaded) and the development Postgres **server** for a throwaway database, as plan A1's last task did: the tests' Postgres is a 512 MB tmpfs and cannot hold a full import. The database `pc` is never written or migrated, the container `pulsarcatalog-dev-app-1` is not touched, the service runs with an empty environment, `PC_SECURITY_SCHEDULE=off`, a throwaway `PC_SECRET_KEY`, no `PC_REGISTRY_S3_*` and no `PC_BACKUP_S3_*`, on a local port of its own, and the throwaway database is dropped at the end.

- [ ] **Step 1:** In a new empty database, migrate to head with the branch's build and import all seven lists ("Import now"), then let the names build run. Before the last list ends, confirm the Publishing page says what the set waits for.
- [ ] **Step 2: The first make.** Time it; record the service's peak memory, the WAL it writes, the number of parts, each part's rows and bytes, the set's total bytes, `sec_set_parts`' size on disk, and the largest part. Confirm on the page.
- [ ] **Step 2b: An import that does not finish.** Start "Import now" on the NVD and stop the service while it writes (the throwaway service, by its process id); start it again: the Publishing page says the set waits for the NVD, `sec_imports_open` has the row, the set of Step 2 is still stored. Let the NVD's run end: the row is gone and the next tick makes.
- [ ] **Step 3: A make with nothing changed is not run** (the tick does nothing); **a make after one list changed** (import EPSS again when its file has changed, or change one feed's version by SQL in the throwaway database and say so): time it, and count the parts that got a new hash.
- [ ] **Step 4: Check the set against the tables**: for every part, its rows equal the count the matching SQL gives; ten CVEs picked across years, sources and shapes (a kept `AND` configuration, an ADP entry, a `pattern` version, an unreadable match if one exists, a CVE with refused names such as CVE-2025-20292, and one that has only refused names such as CVE-2021-24087) are compared field by field between a part's line and the admin's CVE page; the `refused` part's rows equal `sec_cpe_refused` (415 rows on 55 CVEs on 2026-12-15); every `cve_id` of every part is in a `cves` part (a script over the parts, `python3 -I`, the parts read as untrusted data in a folder of their own).
- [ ] **Step 5: A push to a target on this machine.** With a publish target whose bucket is a local S3 stand-in if one is already installed here (nothing is downloaded for it); otherwise this step is left to the design's step 4 (the end-to-end check) and the notes say so. When run: time of the first push, objects and bytes written, a second push that writes nothing, a push after Step 3's make (parts uploaded, parts deleted), and one part removed by hand from the stand-in and put back by "Publish security data now" (time of the listing and of the check).
- [ ] **Step 6: Notes.** `deploy/README.md`: the new switch, the delete right under `v1/security/parts/`, the measured sizes and times, what a first push uploads, that a restore leaves no set until the lists are imported again, that migration `0032` makes both big lists be read once more (records already stored whole are skipped; measure it), what "an import of the list … is running or did not finish" means and that the next run of the list ends it, the daily check of a target's parts, and the database's growth (`sec_set_parts`). The spec's "What was found" gains the measured figures; if the gzip level is changed for what was measured, `secset.Maker` is raised and the fixture built again.
- [ ] **Step 7:** `make check`; `go test -race ./internal/secset ./internal/store ./internal/catalog ./internal/publish -count=1 -p 2`. Commit — `"Security set: measured on a real set; the notes for an operator"`.

---

## What plan B gets from this plan

`testdata/published-security/` (copied into PulsarProtect as `testdata/published` was), the amended contract in the spec, and the measured sizes. Nothing has to be pushed from PulsarCatalog for plan B to be built.

Plan B also takes over what the admin's CVE page learned in plan A1's corrections, since its own pages show the same data: a CVE with `record_pending` or `nvd_pending` says "Applicability data pending reimport" and is never matched as unrestricted; an unreadable match or expression is "cannot say"; the refused names are listed as text, each in an element of its own, with control and format characters replaced; a required name keeps its update and its other attributes ("… windows_server_2008 sp2 (x64)"), an update of NA is "update: none", and a vulnerable row keeps its own update.
