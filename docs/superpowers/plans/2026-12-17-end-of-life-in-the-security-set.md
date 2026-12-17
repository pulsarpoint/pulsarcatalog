# End-of-life in the published security set (PulsarCatalog) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The security set PulsarCatalog makes and pushes carries end-of-life as an eighth list, in format `pulsarcatalog-security/v2`, and a target that holds a v1 set is written over.

**Architecture:** The format package gets the new format name, the eighth list and three whole kinds (`eol-products`, `eol-cpes`, `eol-releases`); the make reads them in the same database view as the other kinds; the push reads a v1 pointer on a target as "holds none". The fixture is made again by its own generator. PulsarProtect's half is a plan of its own, built from this plan's fixture.

**Tech Stack:** Go, PostgreSQL through database/sql and sqlc (`make gen`, `make sqlc-check`), SvelteKit + vitest for the one page text.

**Spec:** `docs/superpowers/specs/2026-12-17-end-of-life-in-the-security-set-design.md` (it changes the contract in `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md`).

## Global Constraints

- `format` is `pulsarcatalog-security/v2`. The object keys do not move: `v1/security/latest.json`, `v1/security/parts/<sha256>.jsonl.gz`.
- `feeds` has eight keys in this order: `cvelist`, `nvd`, `kev`, `epss`, `exploitdb`, `metasploit`, `pocgithub`, `eol`.
- Three new whole kinds, their rows the columns of the three tables, all of them, in this order:
  - `eol-products`: `name`, `label`, `category`, `link`; sorted by `name`.
  - `eol-cpes`: `name`, `part`, `vendor`, `product`; sorted by `name`, `part`, `vendor`, `product`.
  - `eol-releases`: `name`, `ord`, `cycle`, `label`, `release_date`, `eol_from`, `eoas_from`, `is_eol`, `is_maintained`, `is_lts`, `latest`, `latest_date`; sorted by `name`, `ord`.
- The format's existing rules hold for them: a text is always written; a date is `YYYY-MM-DD` and left out when NULL; a boolean and `ord` are always written; every sort is `COLLATE "C"`.
- The bytes of every existing part must not change for the same rows. `Maker` stays 1 unless a test shows an existing part's bytes changed; then stop and report.
- A pointer on a target whose `format` is exactly `pulsarcatalog-security/v1` is written over like a target that holds none. Any other pointer that cannot be read is still never written over.
- Nothing is shown to a customer, nothing is matched, nothing goes over MCP.
- The tests' Postgres is the one of `make test-db` (port 55444). The development database `pc` (port 55443) and the containers `pulsarcatalog-dev-*` are never written to, restarted or stopped. No network in a task but Task 4.
- Commit messages follow the repository's: `Security set: <what is true now>`, ending with the `Co-Authored-By` line the dispatch gives.
- Before a commit: `make fmt-check`, `make sqlc-check`, `go vet ./...`, `staticcheck ./...`, and the tests of the packages the task touches. The whole `go test ./...` runs once per task, at its end, never two at a time.

## Review Focus

1. **End-of-life never imported**: the set must wait and say so, not be made without the list. Test in Task 1: `TestTheSetWaitsForEndOfLife`.
2. **End-of-life imported with no rows** (the source answered an empty list): a set is made, has no `eol-*` part, and its pointer is whole. Test in Task 1: `TestASetWithoutEndOfLifeRowsHasNoEOLParts`.
3. **A release without any date and without a latest version**: its row has none of the four date keys, `latest` is `""`, and the line reads back as the same bytes. Test in Task 1: `TestTheEOLRowsAreWrittenAsTheContractSays`.
4. **Another end-of-life answer**: a new set is made, and every part that is not `eol-*` keeps its SHA-256. Test in Task 1: `TestAnotherEndOfLifeAnswerKeepsTheOtherParts`.
5. **A target pushed to before the upgrade** (it holds a v1 pointer and v1's parts): the push succeeds, and the parts the new pointer does not name are gone after the next set. Test in Task 2: `TestATargetThatHoldsAV1SetIsWrittenOver`.

## File Structure

- `internal/secset/secset.go`, `rows.go` — the format: name, lists, kinds, the three row types, `IsOlderFormat`.
- `internal/db/queries/security_set.sql` (+ generated `internal/db/dbq/security_set.sql.go`) — the eighth list in `SecSetFeeds`.
- `internal/store/security_set.go` — the eighth list in the inputs, three kind reads and their scans.
- `internal/publish/security.go` — a v1 pointer read as none.
- `internal/catalog/security_set_test.go` — the fixture's end-of-life rows, the contract check.
- `testdata/published-security/` — the fixture, made again, and its README.
- `web/src/lib/publishing.ts` (+ test), `deploy/README.md`, the two specs — texts.

---

### Task 1: The format, the make and the fixture

**Files:**
- Modify: `internal/secset/secset.go`, `internal/secset/rows.go`, `internal/secset/secset_test.go`
- Modify: `internal/db/queries/security_set.sql`; regenerate `internal/db/dbq/` with `make gen`
- Modify: `internal/store/security_set.go`, `internal/store/security_set_test.go`
- Modify: `internal/catalog/security_set_test.go`, and the tests with a `secset.Feeds{…}` literal: `cmd/pulsarcatalog/tick_security_test.go`, `internal/api/security_set_test.go`, `internal/publish/security_test.go`
- Regenerate: `testdata/published-security/` (`make security-fixture`), then edit `testdata/published-security/README.md`

**Interfaces:**
- Produces, in `internal/secset`:
  - `const Format = "pulsarcatalog-security/v2"` and `const FormatV1 = "pulsarcatalog-security/v1"`
  - `Feeds` with an eighth field, last: `EOL Feed` with tag `json:"eol"`; `named()` ends with `{"eol", f.EOL}`
  - `wholeKinds` ends with `"eol-products", "eol-cpes", "eol-releases"`
  - the row types below, each with `PartName()` returning its kind

```go
// EOLProduct is a row of eol-products (sec_eol_products, all its columns).
type EOLProduct struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Category string `json:"category"`
	Link     string `json:"link"`
}

// EOLCPE is a row of eol-cpes (sec_eol_cpes, all its columns).
type EOLCPE struct {
	Name    string `json:"name"`
	Part    string `json:"part"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// EOLRelease is a row of eol-releases (sec_eol_releases, all its columns).
type EOLRelease struct {
	Name         string `json:"name"`
	Ord          int    `json:"ord"`
	Cycle        string `json:"cycle"`
	Label        string `json:"label"`
	ReleaseDate  string `json:"release_date,omitempty"`
	EOLFrom      string `json:"eol_from,omitempty"`
	EOASFrom     string `json:"eoas_from,omitempty"`
	IsEOL        bool   `json:"is_eol"`
	IsMaintained bool   `json:"is_maintained"`
	IsLTS        bool   `json:"is_lts"`
	Latest       string `json:"latest"`
	LatestDate   string `json:"latest_date,omitempty"`
}
```

- [ ] **Step 1: Write the failing tests of the format** in `internal/secset/secset_test.go`

`TestTheEOLRowsAreWrittenAsTheContractSays`: each row is marshalled the way the package's other row tests marshal a row, and the line must be exactly:

```go
EOLProduct{Name: "acme-widget", Label: "Acme <Widget> & Co", Category: "app", Link: "https://endoflife.date/acme-widget"}
// {"name":"acme-widget","label":"Acme <Widget> & Co","category":"app","link":"https://endoflife.date/acme-widget"}

EOLCPE{Name: "acme-widget", Part: "a", Vendor: "acme", Product: "widget"}
// {"name":"acme-widget","part":"a","vendor":"acme","product":"widget"}

EOLRelease{Name: "acme-widget", Ord: 0, Cycle: "3", Label: "3", ReleaseDate: "2025-03-01", EOLFrom: "2099-01-01",
	EOASFrom: "2027-06-01", IsMaintained: true, IsLTS: true, Latest: "3.4.1", LatestDate: "2026-11-20"}
// {"name":"acme-widget","ord":0,"cycle":"3","label":"3","release_date":"2025-03-01","eol_from":"2099-01-01","eoas_from":"2027-06-01","is_eol":false,"is_maintained":true,"is_lts":true,"latest":"3.4.1","latest_date":"2026-11-20"}

EOLRelease{Name: "acme-widget", Ord: 2, Cycle: "1", Label: "1", IsEOL: true}
// {"name":"acme-widget","ord":2,"cycle":"1","label":"1","is_eol":true,"is_maintained":false,"is_lts":false,"latest":""}
```

and `PartName()` of the three is `eol-products`, `eol-cpes`, `eol-releases`.

`TestTheEOLPartsAreKnown`: `KnownPart` is true for the three names and false for `eol`, `eol-products-2024`, `eol-release`.

`TestAPointerWithoutEOLIsNotWhole`: the package's valid test pointer with `Feeds.EOL` zeroed fails `Validate` with an error containing `feeds.eol has no version`.

In the existing tests: the case named "format v2" that uses `pulsarcatalog-security/v2` as an unknown format becomes "format v3" with `pulsarcatalog-security/v3`, and a new case "format v1" with `FormatV1` is refused the same way; `len(lists) != 7` becomes `8` with `eol` last; `validPointer` gets `EOL: Feed{Version: strings.Repeat("0e0f", 16), ImportedAt: <a time in TimeFormat, 7 minutes after the fixture's first>}`; `TestARowsFieldsAreInTheContractsOrder` gets the three types.

- [ ] **Step 2: Run them and see them fail**

Run: `go test -count=1 ./internal/secset/`
Expected: FAIL (the types and `FormatV1` are not defined).

- [ ] **Step 3: Change the format package**

`Format`, `FormatV1`, the eighth list in `Feeds` and `named()`, the three kinds at the end of `wholeKinds`, the three row types in `rows.go`. Every comment in the package that says "seven" says eight; the comment on the rule "every row names a CVE" names the three kinds beside `names` and `vendors`.

- [ ] **Step 4: Run the format's tests**

Run: `go test -count=1 ./internal/secset/`
Expected: PASS.

- [ ] **Step 5: Write the failing tests of the make**

In `internal/catalog/security_set_test.go`, `fillSecurity` imports end-of-life after PoC-in-GitHub, at `at.Add(7*time.Minute)`, through the store:

```go
var fixtureEOL = []security.EOLProduct{
	{Name: "acme-widget", Label: "Acme Widget", Category: "app", Link: "https://endoflife.date/acme-widget",
		CPEs: []security.EOLCPE{{Part: "a", Vendor: "acme", Product: "widget"}, {Part: "a", Vendor: "acme", Product: "widget_pro"}},
		Releases: []security.EOLRelease{
			{Cycle: "3", Label: "3", ReleaseDate: "2025-03-01", EOLFrom: "2099-01-01", EOASFrom: "2027-06-01",
				IsMaintained: true, IsLTS: true, Latest: "3.4.1", LatestDate: "2026-11-20"},
			{Cycle: "2", Label: "2 (Legacy)", ReleaseDate: "2022-01-15", EOLFrom: "2024-01-15", IsEOL: true,
				Latest: "2.9.9", LatestDate: "2023-12-01"},
			{Cycle: "1", Label: "1", IsEOL: true},
		}},
	{Name: "orphan-os", Label: "Orphan OS", Category: "os",
		Releases: []security.EOLRelease{
			{Cycle: "2026.1", Label: "2026.1", ReleaseDate: "2026-01-10", IsMaintained: true, Latest: "2026.1.3"},
		}},
}
// e.st.ReplaceEOL(ctx, strings.Repeat("0e0f", 16), fixtureEOL, 0, 0, at.Add(7*time.Minute))
```

`TestTheEOLRowsOfTheSet`: after `fillSecurity` and a make, the three parts decode (with the file's `decodePart`) to exactly: 2 `EOLProduct` (`acme-widget`, `orphan-os`, the second with `Link: ""`); 2 `EOLCPE` (`widget` before `widget_pro`); 4 `EOLRelease` in the order `acme-widget` 0, 1, 2, `orphan-os` 0, with the fields of `fixtureEOL` and `Ord` 0, 1, 2, 0.

`TestAnotherEndOfLifeAnswerKeepsTheOtherParts`: make; `ReplaceEOL` with version `strings.Repeat("1e1f", 16)` and the same products but `Latest: "3.4.2"` on the first release, one minute later; the next make returns `made == true`; in the new pointer every part whose name does not start with `eol-` has the SHA-256 it had, `eol-products` and `eol-cpes` have theirs too, `eol-releases` has another, and `Feeds.EOL.Version` is the new one.

`TestASetWithoutEndOfLifeRowsHasNoEOLParts`: as `fillSecurity`, then `ReplaceEOL(ctx, strings.Repeat("2e2f", 16), nil, 0, 0, …)`; the make succeeds, the pointer passes `Validate`, and no part's name starts with `eol-`.

`decodeRow` and the switch of `checkContract` get the three types; `len(kinds) != 12` becomes `15` with the three names in its list; `TestAMakeStoresTheSet`'s `len(parts) < 12` becomes `< 15`.

In `internal/store/security_set_test.go`: `fillSet` imports end-of-life (one product with one release is enough), `setKinds` and `cveOf` know the three kinds (they name no CVE), the feed table has `eol`, the `secset.Feeds{…}` literal has `EOL`. New `TestTheSetWaitsForEndOfLife`: with everything of `fillSet` but end-of-life, `SecuritySetInputs` gives `NotReady == "the list eol was never imported"`. `TestNoSetWhileAListIsMissing` gets `eol` as one more missing list.

The other `secset.Feeds{…}` literals (`cmd/pulsarcatalog/tick_security_test.go`, `internal/api/security_set_test.go`, `internal/publish/security_test.go`) get `EOL`, and their use of `…/v2` as an unknown format becomes `…/v3`.

- [ ] **Step 6: Run them and see them fail**

Run: `go test -count=1 -p 2 ./internal/store/ ./internal/catalog/ -run 'EOL|EndOfLife|TheSetWaits|NoSetWhileAList'`
Expected: FAIL (the set has no `eol-*` part; `NotReady` is empty).

- [ ] **Step 7: The make reads the eighth list and the three kinds**

- `internal/db/queries/security_set.sql`: `SecSetFeeds` reads `'eol'` too, its comment says eight; `make gen`.
- `internal/store/security_set.go`: the `order` slice ends with `{"eol", &in.Feeds.EOL}`; `setKindReads` ends with the three kinds, in the order `eol-products`, `eol-cpes`, `eol-releases`:

```sql
SELECT name, label, category, link FROM sec_eol_products ORDER BY name COLLATE "C"

SELECT name, part, vendor, product FROM sec_eol_cpes
ORDER BY name COLLATE "C", part COLLATE "C", vendor COLLATE "C", product COLLATE "C"

SELECT name, ord, cycle, label, release_date, eol_from, eoas_from, is_eol, is_maintained, is_lts, latest, latest_date
FROM sec_eol_releases ORDER BY name COLLATE "C", ord
```

  with a scan function each; the four dates go through `setDate`. The comments that say "seven lists", "the five small lists" and "every row but those of names and vendors names a CVE" are brought in line.

- [ ] **Step 8: Run the make's tests**

Run: `go test -count=1 -p 2 ./internal/secset/ ./internal/store/ ./internal/catalog/ ./internal/publish/ ./internal/api/ ./cmd/pulsarcatalog/`
Expected: PASS but `TestTheSecurityFixtureIsWhatTheMakeGives` (the fixture on disk is v1).

- [ ] **Step 9: Make the fixture again**

Run: `make security-fixture`, then `go test -count=1 -run '^TestTheSecurityFixtureIsWhatTheMakeGives$' ./internal/catalog/`
Expected: PASS. `testdata/published-security/` now has 29 parts and 135 rows (26 and 127 before; 2 products, 2 CPE names, 4 releases), and `git diff --stat` shows `latest.json` changed and three part files added and **no other part file changed, added or removed**. If any other part changed, stop and report: an existing part's bytes moved.

- [ ] **Step 10: Bring the fixture's README in line**

`testdata/published-security/README.md`: the format (v2), the numbers of parts and bytes (read them from the new `latest.json`), the fixed-clock table with the eighth list (version `0e0f…` 64 characters, +7 min), fifteen kinds, the three parts in the parts table with what their rows show (a product with two CPE names; a product with none and no link; a release with all four dates, LTS, end-of-life in the future; a release with no date, `is_eol` true and no latest; a release with a release date only), and the rule "every row names a CVE" with its exception. If a test reads the README's tables, it must pass.

- [ ] **Step 11: The whole check**

Run: `make fmt-check && make sqlc-check && go vet ./... && staticcheck ./... && go test -count=1 -p 2 ./...`
Expected: all pass.

- [ ] **Step 12: Commit**

```bash
git add -A internal testdata/published-security cmd
git commit -m "Security set: end-of-life is the eighth list, in three parts, and the format is v2"
```

---

### Task 2: A target that holds a v1 set is written over

**Files:**
- Modify: `internal/secset/secset.go`, `internal/secset/secset_test.go`
- Modify: `internal/publish/security.go`, `internal/publish/security_test.go`
- Modify: `internal/catalog/security_push_test.go` (and `security_push.go` only if a caller needs it)

**Interfaces:**
- Consumes: `secset.FormatV1` (Task 1).
- Produces: `func IsOlderFormat(raw []byte) bool` in `internal/secset`: true when `raw` is a JSON object whose `format` is the string `FormatV1`, whatever else it holds; false for anything else (not JSON, no `format`, another text, a `format` that is not a string).
- `publish.ReadSecurityPointer` keeps its signature. For a text `IsOlderFormat` accepts it returns `ok == false` and `err == nil`: the target holds no set of this format.

- [ ] **Step 1: Write the failing tests**

`internal/secset`: `TestIsOlderFormat` — true for `{"format":"pulsarcatalog-security/v1"}` and for a whole v1 pointer (the text below); false for `{"format":"pulsarcatalog-security/v2"}`, `{"format":"pulsarcatalog-security/v3"}`, `{"format":1}`, `{}`, `[]`, `not json`, and the empty text.

A whole v1 pointer, for the tests (one line, as v1 wrote it):

```
{"format":"pulsarcatalog-security/v1","made_at":"2026-12-15T09:11:00.000Z","feeds":{"cvelist":{"version":"a","imported_at":"2026-12-15T09:00:00.000Z"},"nvd":{"version":"b","imported_at":"2026-12-15T09:01:00.000Z"},"kev":{"version":"c","imported_at":"2026-12-15T09:02:00.000Z"},"epss":{"version":"d","imported_at":"2026-12-15T09:03:00.000Z"},"exploitdb":{"version":"e","imported_at":"2026-12-15T09:04:00.000Z"},"metasploit":{"version":"f","imported_at":"2026-12-15T09:05:00.000Z"},"pocgithub":{"version":"g","imported_at":"2026-12-15T09:06:00.000Z"}},"names_built_at":"2026-12-15T09:10:00.000Z","parts":[{"name":"cves-2024","sha256":"<64 × 'a'>","bytes":10,"rows":1}]}
```

`internal/publish`: `TestAV1PointerIsReadAsNone` — a bucket whose `v1/security/latest.json` is that text gives `ok == false, err == nil`; one whose pointer is `{"format":"pulsarcatalog-security/v3"}` still gives an error (the existing cases that used v2 as the unknown format use v3 since Task 1).

`internal/catalog`: `TestATargetThatHoldsAV1SetIsWrittenOver` — a target's bucket holds the v1 pointer above and one part object `v1/security/parts/<64 × 'a'>.jsonl.gz` that the stored set does not name. A push ends `Pushed`; the bucket's pointer is the stored set's text; the old part is still there. Then the set changes (one EPSS score, as the file's other tests change a set) and the next push ends `Pushed`; the old part is gone, and every part the new pointer names is there. The existing test that writes a v1 pointer (around `security_push_test.go:573`) and the one that holds `{"format":"pulsarcatalog-security/v2"}` as a pointer that is never written over (around `:638`) are brought in line: the second uses v3.

- [ ] **Step 2: Run them and see them fail**

Run: `go test -count=1 -p 2 ./internal/secset/ ./internal/publish/ ./internal/catalog/ -run 'OlderFormat|V1'`
Expected: FAIL (`IsOlderFormat` is not defined; the push fails with "is not a pointer of").

- [ ] **Step 3: Implement** `IsOlderFormat` and its use in `ReadSecurityPointer`, before the strict parse. Check every caller of `ReadSecurityPointer` (`grep -rn ReadSecurityPointer internal cmd`): each must be right when a v1 pointer reads as none. The function's comment says what a v1 pointer is and why it is written over (no reader of v1 remains; its parts go when the set next changes).

- [ ] **Step 4: Run the tests**

Run: `go test -count=1 -p 2 ./internal/secset/ ./internal/publish/ ./internal/catalog/`
Expected: PASS.

- [ ] **Step 5: The whole check and commit**

Run: `make fmt-check && go vet ./... && staticcheck ./... && go test -count=1 -p 2 ./...`

```bash
git add -A internal
git commit -m "Security set: a target that holds a v1 set is written over"
```

---

### Task 3: The texts

**Files:**
- Modify: `web/src/lib/publishing.ts`, `web/src/lib/publishing.test.ts`
- Modify: `deploy/README.md`
- Modify: `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md`

- [ ] **Step 1: The page's note.** In `publishing.test.ts` the exact-text test of `SECURITY_NOTE` expects the parenthesis `(the CVE list, NVD, CISA KEV, EPSS, the exploit lists and end-of-life, about 150 parts)`; run `pnpm --dir web test` and see it fail; change `SECURITY_NOTE`; run it and see it pass. (`pnpm --dir web install --frozen-lockfile --offline` first when `web/node_modules` is missing.)

- [ ] **Step 2: The operator's notes** (`deploy/README.md`): every passage that says seven lists or names the seven says eight and names end-of-life (endoflife.date) — the publish targets item (around lines 133-147), "The published security set" (around 371-480: when a set is made, the sentences a set waits with, now also "the list eol was never imported"; with `PC_SECURITY_SCHEDULE=off` each of the eight needs "Import now"). The paragraph on a pointer that cannot be read gets one sentence: a pointer of the format before (`pulsarcatalog-security/v1`) is written over by itself, and its parts go when the set next changes. A short paragraph "The upgrade to format v2": no migration; the stored set is made again at the next tick; three more parts, about 10,000 rows; the existing parts keep their names, so a target is uploaded the pointer and the three new parts only; a PulsarProtect that reads v1 fails its sync with `format_unsupported` until it is upgraded and keeps what it has.

- [ ] **Step 3: The first design** (`2026-12-14-…-design.md`): a line under its title pointing to the 2026-12-17 design; the non-goal "end-of-life data" becomes "showing end-of-life data (it is in the set since format v2, loaded and not shown)"; the *(my call)* line "End-of-life data is not in this set" is replaced by a pointer to the new design; "The published set (the contract)" is brought in line: the format's name, the eight keys, the three parts in the parts table with their fields and sort, the reader's rule with its exception, and under "What a reader may rely on" the three sentences of the new design (names are products of the same set; `(name, ord)` unique and `ord` the source's order; `is_eol` and `is_maintained` are as of the read). For `eol-cpes.vendor` and `.product`, read how `sec_eol_cpes` is written (`internal/security/eol/eol.go`, `cpe.ParsePrefix`) and how `sec_cpe_matches.vendor` and `.product` are, and say in the contract's words whether the form is the same; if it is not, say how it differs.

- [ ] **Step 4: The checks and commit**

Run: `pnpm --dir web check && pnpm --dir web test`
Expected: PASS.

```bash
git add web/src/lib/publishing.ts web/src/lib/publishing.test.ts deploy/README.md docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md
git commit -m "Security set: the page's note, the operator's notes and the contract say eight lists"
```

---

### Task 4 (the controller's): the real lists, before and after

No subagent: it reads the development database and starts a service.

- [ ] **Step 1:** In the tests' Postgres (port 55444) create a throwaway database and fill its `sec_` tables from the development database `pc`, read only on `pc` (`pg_dump --data-only` of the `sec_*` tables but `sec_set`, `sec_set_parts` and the `sec_nuclei_*`, into a database migrated by this branch's binary). If the tests' Postgres has no room for it (it is in memory, 512 MB), say so and use the fixture's numbers of Task 1 as the only evidence.
- [ ] **Step 2:** In the throwaway database only: close what holds a make back (the marks of `sec_imports_open`, an empty version), so the service's own tick builds the names and makes the set. Start `main`'s binary on it with `PC_SECURITY_SCHEDULE=off` on a free port, wait for the set, and keep the pointer; stop it; start this branch's binary, wait for the next set, and keep its pointer.
- [ ] **Step 3:** Compare: every part of v1 is in v2 under the same SHA-256; v2 has `eol-products`, `eol-cpes` and `eol-releases` with the row counts of the three tables. Write the figures into the 2026-12-17 design under a heading "Measured during the build", and commit.
- [ ] **Step 4:** Stop what was started and drop the throwaway database.

## What PulsarProtect's plan gets

- `testdata/published-security/` as Task 1 left it: 29 parts, 135 rows, format v2, to be copied byte for byte into `internal/secfmt/testdata/published-security`.
- The contract's new text in the first design, to be copied with it.
