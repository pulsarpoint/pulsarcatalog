# The importers keep the conditions (plan A1) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PulsarCatalog's NVD and CVE list imports keep the whole applicability expression of every CVE (operators, negation, the names that are only a requirement), the publisher's platforms, the status changes inside a version range, and the link from a CPE name to the `affected` entry that restricts its versions; every stored record is read again once; the admin's CVE page shows the condition.

**Architecture:** One reader in `internal/security` turns an expression, as NVD and a CVE record both write it, into the rows `sec_cpe_matches` already holds plus one JSON expression; both importers call it. A new table `sec_cpe_configurations` holds the expressions that say more than their vulnerable matches; `sec_cpe_matches` and `sec_cna_affected` gain columns and keep their meaning for every existing reader. Migration `0030` clears the four "unchanged" marks so the next run of each import writes every record again.

**Tech Stack:** Go (module `github.com/pulsarpoint/pulsarcatalog`), Postgres 18 through `database/sql` + pgx and sqlc (`internal/db/queries` → `internal/db/dbq`), SvelteKit + TypeScript in `web/` (vitest for `src/lib`).

**Spec:** `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md` — decision 13, "What was found" (the figures of 2026-12-14 and 2026-12-15), "The published set" (the shape of `configuration`, `configuration_ord`, `affected_entry`, `entry_ord`, `container`, `changes`), "Keeping the conditions". This plan is step 1 of its "Order of work"; nothing of steps 2 to 4 is built here.

## Global Constraints

- Nothing here publishes anything, nothing is shown over MCP, and nothing changes in PulsarProtect. No issue, alert or score is produced from this data.
- **`sec_cpe_matches` keeps its meaning: one row per vulnerable match that the `cpe` package reads.** No existing list, count, filter or names query may change its result because of this plan, except that the vulnerable matches of a negated configuration or node are now rows (none exists in the files measured).
- **A reader of `sec_cna_affected` that existed before this plan reads only rows with `named`** (the publisher's own rows with a usable product name: what the table held until now). The CVE page's "Affected, by the publisher" card is the one place that lists the other rows.
- A new field must never cost a record or an NVD item that imports today. `platforms` and `changes` are read leniently (Task 4). An expression is never cut and never dropped: over a cap, or with an operator that is not `AND` or `OR`, it is stored as unreadable and counted.
- `ord`, `entry_ord` and `configuration_ord` are each one counter per CVE and source, starting at 0 and running on through the containers of that source in the record's order (a CVE can have several ADP containers; all are `source = 'adp'`). `entry_ord` counts every element of `affected`, stored or not; `configuration_ord` counts every configuration, stored or not.
- A stored expression has exactly the shape of the spec's example, with each match's `version` and `update` as `sec_cpe_matches` stores them (`''` ANY, `'-'` NA, else the formatted string) and empty strings left out. `version_form` is not stored (plan A2 adds it when it makes the set).
- The migration is `0030_cpe_conditions` (`.up.sql` and `.down.sql`). If `main` has taken 0030 by the time this merges, renumber; never edit a migration that is on `main`.
- The new table is a `sec_` table: public, importable again, left out of backups by the existing `--exclude-table-data=sec_*`. No human-curated state goes into it.
- SQL goes in `internal/db/queries/security.sql` and `security_names.sql`; run `make gen` after changing it; `make sqlc-check` must pass. This module uses `pgx/v5/stdlib`: rows are written through `jsonb_to_recordset`; a list is stored as JSONB.
- A cap is four times a figure measured, a variable whose comment names the measurement, so a test can lower it. The values in Task 1 are from the files measured on 2026-12-15; Task 8 measures a full read and sets them again.
- Postgres refuses U+0000 in a text and in JSONB. `security.HasNUL` already walks every exported field; the new fields must be exported so it sees them, and each reader keeps its test that such a record or item is left out.
- Tests never use the network (readers take an `*http.Client` and an address; tests use `httptest`) and never sleep (the clock is injected). Only Task 8 uses the network, and the controller runs it, not a subagent. No task downloads a tool or a package.
- Database tests use the tests' Postgres (`make test-db`, port 55444) through `internal/db/dbtest`; run Go tests with `-count=1 -p 2`. Never touch the `pulsarprotect-dev-*` containers or the container `pulsarcatalog-dev-app-1`, and never write to or migrate the development database `pc` (port 55443).
- Existing fixtures in `internal/security/testdata/` are not changed (other packages count their rows); new cases are new files.
- **Four existing assertions change, deliberately, and no other count may move.** The fixture `nvd-2024.json` has a negated node whose vulnerable match (`openbsd:ignored_negated:1.0`) was skipped and is now a row, and its configuration is kept; `cve/CVE-2025-1000.json` has an ADP entry with a CPE name, which now gives a row. So: `internal/security/nvd/nvd_test.go:58` (2 matches → 3, each with `ConfigurationOrd` 0), `internal/store/security_test.go:345` (2 NVD match rows → 3), `internal/schedule/security_test.go:1071` (5 match rows → 6) change in Task 3; `internal/store/security_test.go:475` (4 `sec_cna_affected` rows → 5) changes in Task 4. Each task that changes one adds, beside it, the assertion that what a person sees did not move (given in the task). Any other existing assertion that fails is a defect in the change, not in the test.
- Texts in the admin are plain English. Every link out of the admin has `target="_blank" rel="noopener noreferrer"`.
- Work in a git worktree under `.worktrees/` (superpowers:using-git-worktrees), on a branch from `main`; the spec and this plan are committed there first. Commit after every task; end each commit message with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`. Never push and never merge without asking.
- Before the branch is called done: `make check` passes (read its output).

## Review Focus

1. **A record stored before the upgrade whose source has not changed.** Four checks would each skip it (the NVD year file's hash, the NVD item's hash, the CVE list release already imported, the CVE record's hash). Expected: after migration `0030` the next run of each import writes every such record again, and the run's figures say so. Test: Task 5 (`TestRecordsImportedBeforeTheUpgradeGetTheirConditions`).
2. **Two ADP containers, each with an `affected` entry at position 0 and a CPE name.** Expected: two different `entry_ord`, each match's `affected_entry` leads to its own entry's version rows, never the other's. Test: Task 4 (`TestTwoADPContainersNumberTheirEntriesOn`).
3. **An expression nobody planned for**: an operator `XOR`, an `AND` inside one node, a negated node, a not-vulnerable name the `cpe` package refuses, 5,000 matches in a kept expression. Expected: the record or item imports; the expression is stored whole or as unreadable, never cut, never taken for "no condition"; its vulnerable matches are rows as before. Tests: Task 1 (`TestAnUnknownOperatorMakesTheExpressionUnreadable`, `TestAnAndInsideANodeIsKept`, `TestANegationIsKept`, `TestANameThatIsRefusedIsMarkedNotDropped`, `TestAnExpressionOverACapIsUnreadableNotCut`).
4. **A CVE that loses its conditions** (the next NVD item has no configuration; the record becomes rejected). Expected: its rows of `sec_cpe_configurations` for that source go in the same transaction; the NVD's rows and the CVE list's never delete each other. Tests: Task 2 (`TestAnItemThatLosesItsConfigurationsLosesTheRows`, `TestTheNVDAndTheCVEListKeepTheirOwnConfigurations`, `TestARejectedRecordHasNoConfigurations`).
5. **The rows added for matching leak into today's lists**: an ADP's version rows counted by the names build, offered by the vendor filter, or counted in a list total. Expected: no change to any of them. Tests: Task 2 (`TestRowsThatAreNotNamedAreNotInTheNames`).
6. **`platforms` or `changes` of another type than the format gives** (a string in place of a list, a number in the list, a change without `at`). Expected: the record imports as it does today; unreadable platforms are left out; an unreadable `changes` is stored as the one change `{"at":"","status":"unknown"}`, so a reader cannot take the row's status for settled. Test: Task 4 (`TestOddPlatformsAndChangesNeverCostTheRecord`).
7. **A match row whose configuration row is missing, and a CVE with nothing at all.** Expected: the page answers; the first says the condition cannot be shown, never that there is none. Test: Task 6 (`TestAMatchWhoseConfigurationIsMissingIsUnclear`, `TestACVEWithoutConditions`).

---

## File structure

| File | Responsibility |
| --- | --- |
| `internal/security/conditions.go` (new, + `_test.go`) | the expression as the sources write it, as it is stored, the reader, the caps, `Requires` |
| `internal/security/security.go` | `CPEMatch`, `NameAffected`, `CVE`, `NVDItem` gain fields; `StatusChange` |
| `internal/db/migrations/0030_cpe_conditions.up.sql`, `.down.sql` | the table, the columns, the key of `sec_cna_affected`, the four marks cleared |
| `internal/store/security.go` | `WriteNVD` and `WriteCVEs` write the new columns and the configurations |
| `internal/db/queries/security.sql`, `security_names.sql` | the writes; `named` in every earlier read of `sec_cna_affected`; the page's reads |
| `internal/security/nvd/nvd.go` | reads every configuration whole |
| `internal/security/cvelist/record.go` | entries, platforms, changes, containers, `cpeApplicability` whole |
| `internal/security/testdata/nvd-conditions.json`, `testdata/cve-conditions/*.json` (new) | the new cases |
| `internal/schedule/security.go` | batch sizes and figures |
| `internal/store/security_lists.go`, `internal/api/security.go` | the CVE page's rows: condition, platforms, changes, source |
| `web/src/lib/{types,security}.ts`, `web/src/routes/vulnerabilities/[id]/+page.svelte` | the page |

---

### Task 1: The expression: types, reader, caps

**Files:**
- Create: `internal/security/conditions.go`, `internal/security/conditions_test.go`
- Modify: `internal/security/security.go`

**Interfaces:**
- Produces:

```go
// package security

// RawMatch, RawNode and RawConfig are an applicability expression as NVD and a CVE record
// both write it (the same field names in both).
type RawMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding"`
	StartExcluding string `json:"versionStartExcluding"`
	EndIncluding   string `json:"versionEndIncluding"`
	EndExcluding   string `json:"versionEndExcluding"`
}
type RawNode struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	Matches  []RawMatch `json:"cpeMatch"`
}
type RawConfig struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []RawNode `json:"nodes"`
}

// ConfigMatch is one name of a stored expression. Unreadable holds the criteria as written
// when ReadCPEMatch refused it; the name fields are then empty.
type ConfigMatch struct {
	Vulnerable     bool   `json:"vulnerable"`
	Unreadable     string `json:"unreadable,omitempty"`
	Part           string `json:"part,omitempty"`
	Vendor         string `json:"vendor,omitempty"`
	Product        string `json:"product,omitempty"`
	Version        string `json:"version,omitempty"`
	Update         string `json:"update,omitempty"`
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
	Rest           string `json:"rest,omitempty"`
}
type ConfigNode struct {
	Operator string        `json:"operator"` // "AND" or "OR"
	Negate   bool          `json:"negate"`
	Matches  []ConfigMatch `json:"matches"`
}

// ConfigExpr is one stored expression. Unreadable says why it could not be kept whole (a cap
// passed, an operator that is not AND or OR); Operator is then "" and Nodes empty.
type ConfigExpr struct {
	Unreadable string       `json:"unreadable,omitempty"`
	Operator   string       `json:"operator,omitempty"`
	Negate     bool         `json:"negate"`
	Nodes      []ConfigNode `json:"nodes,omitempty"`
}

// Configuration is one stored expression of a CVE. Container is the short name of the
// organisation whose container gave it ("" for the NVD).
type Configuration struct {
	Source    string // "nvd", "cna", "adp"
	Ord       int
	Container string
	Expr      ConfigExpr
}

var (
	MaxConfigNodes   = 4 * 262    // CVE-2026-14256, CVE list release of 2026-12-14
	MaxConfigMatches = 4 * 519    // CVE-2022-40982, NVD years 2016, 2022 and 2025
	MaxConfigBytes   = 4 * 83_730 // CVE-2026-14256 as its record writes it; the stored form is smaller
)

// ReadConfiguration reads one expression. matches are its vulnerable matches that ReadCPEMatch
// reads, in order, with Source set (ConfigurationOrd is the caller's to set). keep says the
// expression says more than matches do and must be stored as expr. refused counts the criteria
// ReadCPEMatch refused, vulnerable or not.
func ReadConfiguration(source string, raw RawConfig) (matches []CPEMatch, expr ConfigExpr, keep bool, refused int)

// Requires says what e demands beside the vulnerable match m: one group per other node, m
// applying only together with a name of every group. ok is false when e cannot be put that
// way.
func (e ConfigExpr) Requires(m CPEMatch) (groups [][]ConfigMatch, ok bool)

type StatusChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}
```

- `CPEMatch` gains `ConfigurationOrd *int` (nil: its configuration is not stored, or it has none) and `AffectedEntry *int` (nil: the name did not come from an `affected` entry's `cpes`).
- `NameAffected` gains `Source string` (the readers set `"cna"` or `"adp"`; the store writes `"cna"` for `""`), `EntryOrd int`, `Container string`, `Platforms []string`, `Changes []StatusChange`, `ForMatchOnly bool` (the row is stored only because its entry lists CPE names; no page lists it by name). The zero values are today's rows.
- `CVE` and `NVDItem` each gain `Configurations []Configuration`.

**The rules `ReadConfiguration` implements:**

- An operator is compared without case. None given is `OR`. Anything but `AND` and `OR`, at either level: `expr = ConfigExpr{Unreadable: "operator " + quoted value}`, `keep = true`.
- **Not kept** (`keep = false`, `expr` zero): no negation at either level, every match vulnerable, and no `AND` over more than one operand (the configuration's `AND` over one node, or a node's `AND` over one match, is an `OR`). A vulnerable criteria that is refused is counted and left out, as today.
- **Kept**: anything else. Every match is in `expr`, in order; a refused criteria is a `ConfigMatch` with `Vulnerable` and `Unreadable` (the criteria as written) and nothing else.
- A kept expression with more than `MaxConfigNodes` nodes, more than `MaxConfigMatches` matches in all, or whose JSON is over `MaxConfigBytes`: `expr = ConfigExpr{Unreadable: "over the cap of N nodes"}` (or `matches`, `bytes`), `keep = true`.
- `matches` is the same in every case: each vulnerable match that reads, of every node, negated or not.

**The rules `Requires` implements:** `ok = false` when `e.Unreadable != ""`, when anything is negated, when a node's operator is `AND` over more than one match, when no node holds a vulnerable match equal to `m` in all of part, vendor, product, version, update, the four bounds and rest, or when a group would hold an unreadable name. Otherwise: when `e.Operator` is `OR` or `e` has one node, no groups (a not-vulnerable name beside `m` in its own `OR` node demands nothing); when it is `AND`, one group per node that does not hold `m`, in order.

- [ ] **Step 1: Write the failing tests** in `conditions_test.go`. `raw(...)` helpers are the test's own. Exact assertions:

```go
func TestAPlainListIsNotKept(t *testing.T)
// one node OR of cpe:2.3:a:nginx:nginx:1.18.0 and :1.19.0, both vulnerable → 2 matches, keep false, refused 0

func TestRunningOnIsKept(t *testing.T)
// AND( OR(apache http_server * endExcluding 2.4.60, vulnerable), OR(microsoft windows_10, windows_11, not vulnerable) )
// → 1 match (apache), keep true, and json.Marshal(expr) is exactly:
// {"operator":"AND","negate":false,"nodes":[{"operator":"OR","negate":false,"matches":[{"vulnerable":true,"part":"a","vendor":"apache","product":"http_server","end_excluding":"2.4.60"}]},{"operator":"OR","negate":false,"matches":[{"vulnerable":false,"part":"o","vendor":"microsoft","product":"windows_10"},{"vulnerable":false,"part":"o","vendor":"microsoft","product":"windows_11"}]}]}

func TestAnAndOverOneOperandIsAPlainList(t *testing.T)
// configuration operator "AND" with one node, all vulnerable → keep false

func TestAnAndInsideANodeIsKept(t *testing.T)
// one node, operator "and", two vulnerable matches → keep true, expr.Nodes[0].Operator == "AND", 2 matches

func TestANegationIsKept(t *testing.T)
// (a) configuration negate, (b) node negate; all vulnerable → keep true both times, the vulnerable matches still returned

func TestANameThatIsRefusedIsMarkedNotDropped(t *testing.T)
// second node holds criteria "cpe:2.3:x:bad" not vulnerable → refused 1, keep true,
// expr.Nodes[1].Matches[0] == ConfigMatch{Unreadable: "cpe:2.3:x:bad"}

func TestAnUnknownOperatorMakesTheExpressionUnreadable(t *testing.T)
// operator "XOR" → keep true, expr.Unreadable == `operator "XOR"`, expr.Nodes == nil, the vulnerable matches still returned

func TestAnExpressionOverACapIsUnreadableNotCut(t *testing.T)
// lower MaxConfigMatches to 2 (restore with t.Cleanup): running-on with 3 matches →
// expr.Unreadable == "over the cap of 2 matches"; the same for nodes and bytes

func TestAPlainListOverTheCapsIsStillNotKept(t *testing.T)
// MaxConfigMatches lowered to 2, one OR node of 5 vulnerable matches → 5 matches, keep false

func TestRequires(t *testing.T)
// running-on, m = the apache match → one group of two names, ok
// one OR node holding m and a not-vulnerable name → no groups, ok
// AND of two vulnerable nodes, m in the first → one group (the second node's names), ok
// negated; AND inside a node; unreadable; m in no node; a group with an unreadable name → ok false
```

- [ ] **Step 2: Run them** — `go test ./internal/security -run 'Kept|Requires|Refused|Unreadable|PlainList' -count=1` — expected: FAIL, undefined names.
- [ ] **Step 3: Implement** `conditions.go` and the new fields in `security.go`.
- [ ] **Step 4: Run** `go test ./internal/security/... -count=1` — expected: PASS (the readers do not use the new names yet).
- [ ] **Step 5: Commit** — `"Conditions: the expression, its reader and its caps"`.

---

### Task 2: The tables and the writes

**Files:**
- Create: `internal/db/migrations/0030_cpe_conditions.up.sql`, `0030_cpe_conditions.down.sql`
- Modify: `internal/db/queries/security.sql`, `internal/db/queries/security_names.sql`, `internal/store/security.go`, `internal/store/security_test.go`, `internal/store/security_names_test.go`

**Interfaces:**
- Consumes: Task 1's types.
- Produces: `WriteNVD` and `WriteCVEs` keep their signatures and write the new fields; `sec_cpe_configurations`; `sec_cna_affected.named`.

- [ ] **Step 1: Write the migration.** The up file, with a comment over each part saying why:

```sql
ALTER TABLE sec_cpe_matches
    ADD COLUMN configuration_ord INT,
    ADD COLUMN affected_entry INT;

CREATE TABLE sec_cpe_configurations (
    cve_id            TEXT NOT NULL,
    source            TEXT NOT NULL CHECK (source IN ('nvd', 'cna', 'adp')),
    configuration_ord INT NOT NULL,
    container         TEXT NOT NULL DEFAULT '',
    configuration     JSONB NOT NULL,
    PRIMARY KEY (cve_id, source, configuration_ord)
);

ALTER TABLE sec_cna_affected
    ADD COLUMN source    TEXT NOT NULL DEFAULT 'cna' CHECK (source IN ('cna', 'adp')),
    ADD COLUMN entry_ord INT NOT NULL DEFAULT 0,
    ADD COLUMN container TEXT NOT NULL DEFAULT '',
    ADD COLUMN platforms JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN changes   JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN named     BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE sec_cna_affected DROP CONSTRAINT sec_cna_affected_pkey, ADD PRIMARY KEY (cve_id, source, ord);

-- Every stored record is read again once: all four "unchanged" marks.
UPDATE sec_cves SET record_hash = '';
UPDATE sec_nvd SET item_hash = '';
DELETE FROM sec_nvd_files;
UPDATE sec_feeds SET version = '' WHERE name IN ('cvelist', 'nvd');
```

  No reference from `sec_cpe_configurations` to `sec_cves` (the feeds are imported in any order, as `sec_cpe_matches`). The down file removes the rows that are not `named` or not of source `cna`, puts the key back to `(cve_id, ord)`, and drops the columns and the table; it does not restore the marks.

- [ ] **Step 2: Write the failing store tests** (`internal/store/security_test.go`, with the file's existing helpers):

```go
func TestWriteNVDStoresConfigurations(t *testing.T)
// an item with Matches[0].ConfigurationOrd = &0 and one Configuration{Source:"nvd", Ord:0, Expr: running-on} →
// sec_cpe_matches row has configuration_ord 0 and affected_entry NULL; sec_cpe_configurations has one row
// whose configuration, read back and unmarshalled, equals the Expr

func TestAnItemThatLosesItsConfigurationsLosesTheRows(t *testing.T)
// write the item, then write it with a new Hash and no Configurations → no row of source 'nvd' for the CVE

func TestTheNVDAndTheCVEListKeepTheirOwnConfigurations(t *testing.T)
// one CVE with a configuration from each of nvd, cna, adp; WriteNVD of a changed item leaves cna and adp;
// WriteCVEs of a changed record leaves nvd

func TestARejectedRecordHasNoConfigurations(t *testing.T)
// a record with a configuration, then the same id rejected → no cna or adp row

func TestWriteCVEsStoresEntriesPlatformsAndChanges(t *testing.T)
// Affected: a cna row {EntryOrd:1, Platforms:["Windows","Linux"], Changes:[{At:"1.5",Status:"unaffected"}]},
// an adp row {Source:"adp", EntryOrd:0, Container:"CISA-ADP", ForMatchOnly:true}; a CPE match with AffectedEntry=&0, Source "adp" →
// the columns hold exactly those; named is true for the first and false for the second;
// two rows of the same ord and different source both exist

func TestAnUnchangedItemIsStillSkipped(t *testing.T)
// WriteNVD twice with the same Hash → changed is 0 the second time (the item check itself is not removed)
```

  And in `security_names_test.go`:

```go
func TestRowsThatAreNotNamedAreNotInTheNames(t *testing.T)
// a CVE whose only publisher's row has ForMatchOnly (vendor "zzcorp", product "zzwidget") and no CPE match:
// after the names build, sec_cve_names has no row for it, and SecVendorSpellingsInUse / SecProductSpellingsInUse do not give the spellings
```

- [ ] **Step 3: Run them** — `go test ./internal/store -run 'Configurations|NotNamed|PlatformsAndChanges|StillSkipped' -count=1 -p 2` — expected: FAIL.
- [ ] **Step 4: Change the SQL and the store.**
  - `InsertNVDMatches` and `InsertCVEMatches` write `configuration_ord` and `affected_entry` (JSON null is SQL NULL).
  - New: `DeleteNVDConfigurations` (source `nvd`, by ids), `DeleteCVEConfigurations` (sources `cna` and `adp`, by ids), `InsertConfigurations` (`cve_id, source, configuration_ord, container, configuration`).
  - `InsertCVEAffected` writes `source` (`'cna'` when the row gives none), `entry_ord`, `container`, `platforms`, `changes`, `named`. A row's `ord` is its position among the CVE's rows of the same source.
  - `WriteNVD` and `WriteCVEs` delete and insert the configurations beside the matches, in the same transaction and for the same ids (a rejected record: deleted, none inserted).
  - **Every earlier read of `sec_cna_affected` gains `AND named`**: `SecVendorSpellingsInUse`, `SecProductSpellingsInUse` and the three statements of the names build in `security_names.sql`. `grep -n sec_cna_affected internal` afterwards: every read either has `named` or is `CVEAffected` / `CountCVEAffected` (Task 6).
  - `make gen`.
- [ ] **Step 5: Run** `go test ./internal/store ./internal/db/... -count=1 -p 2` and `make sqlc-check` — expected: PASS.
- [ ] **Step 6: Commit** — `"Conditions: the table, the columns and the writes; every stored record is read again"`.

---

### Task 3: The NVD reader keeps every configuration

**Files:**
- Modify: `internal/security/nvd/nvd.go`, `internal/security/nvd/nvd_test.go`
- Create: `internal/security/testdata/nvd-conditions.json`

**Interfaces:**
- Consumes: `security.RawConfig`, `security.ReadConfiguration`.
- Produces: `nvd.Read` (signature unchanged) gives items with `Configurations` filled and each match's `ConfigurationOrd` set when its configuration is kept.

- [ ] **Step 1: Write the fixture** `nvd-conditions.json`, a feed file of four items in NVD's own shape: `CVE-2099-0001` (one configuration, `AND` of a vulnerable `apache:http_server` node `versionEndExcluding 2.4.60` and a not-vulnerable node of `microsoft:windows_10`, `windows_11`); `CVE-2099-0002` (two configurations: apache below 2.4.60 with `microsoft:windows`, apache below 2.4.55 with `linux:linux_kernel`); `CVE-2099-0003` (a plain list, no operator); `CVE-2099-0004` (a negated node, and a second configuration with `"operator":"XOR"`).
- [ ] **Step 2: Write the failing tests:**

```go
func TestAConditionIsKeptWithItsMatches(t *testing.T)
// CVE-2099-0001: 1 match with *ConfigurationOrd == 0; 1 configuration {Source:"nvd", Ord:0, Container:""}, operator AND, 2 nodes

func TestEachRangeKeepsItsOwnEnvironment(t *testing.T)
// CVE-2099-0002: matches[0].EndExcluding "2.4.60" with *ConfigurationOrd 0, matches[1] "2.4.55" with 1;
// Configurations[0] names microsoft:windows, [1] names linux:linux_kernel

func TestAPlainListHasNoConfiguration(t *testing.T)
// CVE-2099-0003: matches as before, every ConfigurationOrd nil, no Configurations

func TestANegatedNodeAndAnUnknownOperatorAreStored(t *testing.T)
// CVE-2099-0004: 2 configurations; the first has a node with Negate; the second's Expr.Unreadable == `operator "XOR"`;
// the vulnerable matches of both are in Matches

func TestARejectedItemHasNoConfigurations(t *testing.T)
```

- [ ] **Step 3: Run** — `go test ./internal/security/nvd -count=1` — expected: the new tests FAIL.
- [ ] **Step 4: Implement.** `vulnerability.CVE.Configurations` becomes `[]security.RawConfig`; the local `node` and `cpeMatch` types go. `parseItem` calls `ReadConfiguration("nvd", c)` for each configuration at index `i`, adds `refused`, and when `keep` appends `Configuration{Source: "nvd", Ord: i, Expr: expr}` and sets `ConfigurationOrd` of that configuration's matches to `i`.
- [ ] **Step 5: Change the three existing assertions** named in the Global Constraints (`nvd_test.go:58`: the third match is `{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "ignored_negated", Version: "1.0"}`, and all three have `ConfigurationOrd` pointing at 0; the store's 2 → 3; the schedule's 5 → 6). Beside the store's and the schedule's, add: `SELECT count(DISTINCT cve_id) FROM sec_cpe_matches` is what it was before this task (the same CVEs have CPE rows), and `CVESummary().WithCPE` is unchanged.
- [ ] **Step 6: Run** `go test ./internal/security/... ./internal/store ./internal/schedule -count=1 -p 2` — expected: PASS, no other existing assertion changed.
- [ ] **Step 7: Commit** — `"Conditions: the NVD reader keeps every configuration"`.

---

### Task 4: The CVE list reader keeps entries, platforms, changes and conditions

**Files:**
- Modify: `internal/security/cvelist/record.go`, `internal/security/cvelist/cvelist_test.go`
- Create: `internal/security/testdata/cve-conditions/CVE-2099-1001.json` … `CVE-2099-1006.json`

**Interfaces:**
- Consumes: `security.RawConfig`, `security.ReadConfiguration`, the new fields of `NameAffected` and `CPEMatch`.
- Produces: `cvelist.Parse` (signature unchanged) fills them.

**The rules:**

- Containers are walked in the record's order: the publisher's (`source "cna"`), then each ADP (`source "adp"`). `Container` is the container's `providerMetadata.shortName`, read leniently (anything unreadable is `""`).
- Three counters per source, each running on through that source's containers: `entry` over every element of `affected`, `configuration` over every element of `cpeApplicability`, and the existing order of the CPE matches.
- An entry gives `NameAffected` rows when it is the publisher's with a usable product name (today's rule, `skipName`), or when it lists at least one CPE name. In the second case alone, `ForMatchOnly` is true. One row per version, or one row with no version when the entry has none; every row carries `Source`, `EntryOrd`, `Container` and the entry's `Platforms`; a version row carries its `Changes`.
- A CPE name of an entry's `cpes` is a match with `AffectedEntry` set to the entry's `EntryOrd`.
- A configuration is read with `ReadConfiguration(source, …)`; kept ones are appended with `Ord` and `Container`, and their matches get `ConfigurationOrd`.
- `platforms` and `changes` are decoded leniently, so their shape never costs the record: `platforms` that is not a list is none; an element that is not a string is left out. `changes` that is not a list of objects each with a string `at` and a string `status` becomes the one change `{At: "", Status: "unknown"}`.
- A rejected record has none of this, as today.

- [ ] **Step 1: Write the fixtures** (CVE record format 5.x, minimal): `1001` — a publisher's entry with `platforms ["Windows","Linux"]` and a version row `{version "1.0", lessThan "2.0", status "affected", changes [{at "1.5", status "unaffected"}, {at "1.8", status "affected"}]}`; `1002` — the publisher's entry 0 has product `"n/a"` and no `cpes`, entry 1 has a usable name, a generic CPE name `cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*` and the version row `{version "0", lessThan "1.19.2", status "affected", versionType "semver"}`; `1003` — two ADP containers (`CISA-ADP`, `redhat-SADP`), each with one `affected` entry holding one CPE name and one version row, and an ADP container between them with no `affected`; `1004` — the publisher's `cpeApplicability`: one plain `OR` list, then one `AND` of a vulnerable node and a not-vulnerable node; `1005` — `platforms` a string, a second entry's `platforms` `["Windows", 7]`, a version row with `changes` `[{"status":"unaffected"}]`; `1006` — a rejected record that still carries `affected` and `cpeApplicability`.
- [ ] **Step 2: Write the failing tests:**

```go
func TestPlatformsAndChangesAreKept(t *testing.T)
// 1001: Affected[0].Platforms == ["Windows","Linux"]; Changes == [{"1.5","unaffected"},{"1.8","affected"}]; ForMatchOnly false

func TestAGenericCPENameIsTiedToItsEntry(t *testing.T)
// 1002: one NameAffected row (entry 0 is skipped), with EntryOrd 1 and LessThan "1.19.2";
// CPEs[0] is acme widget with Version "" and *AffectedEntry == 1, ConfigurationOrd nil

func TestTwoADPContainersNumberTheirEntriesOn(t *testing.T)
// 1003: the two ADP rows have Source "adp", EntryOrd 0 and 1, Container "CISA-ADP" and "redhat-SADP", ForMatchOnly true;
// the two CPE matches have *AffectedEntry 0 and 1, in that order

func TestThePublishersConditionIsKept(t *testing.T)
// 1004: Configurations has one element {Source "cna", Ord 1}; the matches of the plain list have ConfigurationOrd nil,
// the vulnerable match of the second has *ConfigurationOrd == 1

func TestOddPlatformsAndChangesNeverCostTheRecord(t *testing.T)
// 1005: Parse succeeds; entry 0 has no Platforms; entry 1 has ["Windows"]; the version row's Changes == [{"", "unknown"}]

func TestARejectedRecordCarriesNoConditions(t *testing.T)
// 1006: no Affected, no CPEs, no Configurations
```

- [ ] **Step 3: Run** — `go test ./internal/security/cvelist -count=1` — expected: the new tests FAIL.
- [ ] **Step 4: Implement** in `record.go`; the local `applicability` type goes. `Parse` and `ReadArchive` keep their signatures.
- [ ] **Step 5: Change the existing assertion** `internal/store/security_test.go:475` (4 → 5: the ADP entry of `CVE-2025-1000`). Beside it add: `SELECT count(*) FROM sec_cna_affected WHERE named` is 4, and after the names build the rows of `sec_cve_names` and of `sec_names` are what they were before this task. In `cvelist_test.go` an existing test changes only where it compares a whole row, and then only by the new fields (`Source` is `"cna"` for the publisher's rows; `EntryOrd`, `Container`, `AffectedEntry`): no existing record may give other names, versions or CPE matches than before, except the one added row.
- [ ] **Step 6: Run** `go test ./internal/security/... ./internal/store ./internal/schedule -count=1 -p 2` — expected: PASS.
- [ ] **Step 7: Commit** — `"Conditions: the CVE list reader keeps entries, platforms, changes and conditions"`.

---

### Task 5: The imports: figures, batch sizes, and the read again

**Files:**
- Modify: `internal/schedule/security.go`, `internal/schedule/security_test.go`

**Interfaces:**
- Consumes: Tasks 2 to 4.
- Produces: the feeds' stored counts gain `configurations` and `configurations_unreadable` (the CVE list's and the NVD's, counted over the records and items written in the run, as `cpe_refused` is).

- [ ] **Step 1: Write the failing tests** with the file's own harness (`httptest` servers for the sources, the injected clock):

```go
func TestRecordsImportedBeforeTheUpgradeGetTheirConditions(t *testing.T)
// dbtest.NewEmpty, db.MigrateTo(ctx, dsn, 29). By SQL, the state the old code left: sec_cves rows for the records of
// testdata/cve-conditions with record_hash = the sha256 of each file; sec_feeds 'cvelist' with version = the release
// name the test's server gives; sec_nvd rows for the items of nvd-conditions.json with item_hash = the sha256 of each
// item's bytes; sec_nvd_files for the year with the .meta's sha256; sec_feeds 'nvd' with any version that is not empty.
// Then db.Migrate, then one run of each import against the unchanged files. Expected:
//   CVE-2099-0001 has a row in sec_cpe_configurations (source 'nvd'); CVE-2099-1004 has one (source 'cna');
//   CVE-2099-1001's row has platforms ["Windows","Linux"];
//   the NVD run's counts have items_changed == the number of items in the file;
//   the CVE list run's counts have changed == the number of records and unchanged == 0.
// A second run of each right after answers "no change" and writes nothing.

func TestTheImportsCountTheirConfigurations(t *testing.T)
// after a first import of both fixtures: the NVD's counts have configurations == 5 (0001: 1, 0002: 2, 0003: 0,
// 0004: 2, of which one is unreadable) and configurations_unreadable == 1;
// the CVE list's have configurations == 1 (1004) and configurations_unreadable == 0
```

- [ ] **Step 2: Run** — `go test ./internal/schedule -run 'BeforeTheUpgrade|CountTheirConfigurations' -count=1 -p 2` — expected: FAIL.
- [ ] **Step 3: Implement.** In both imports a batch's `rows` also counts each record's or item's configuration matches (`len` of every node's matches), so a batch stays bound as `secBatchRows` means it. Count kept and unreadable configurations in the callbacks and add the two figures to each feed's counts; in the NVD's "no year read" branch they are carried over like the others.
- [ ] **Step 4: Run** `go test ./internal/schedule ./cmd/... -count=1 -p 2` — expected: PASS.
- [ ] **Step 5: Commit** — `"Conditions: the imports count them, and read every stored record again after the upgrade"`.

---

### Task 6: The CVE page's rows

**Files:**
- Modify: `internal/db/queries/security.sql`, `internal/store/security_lists.go`, `internal/store/security_lists_test.go`, `internal/api/security.go` (only if a type moves), the API test that reads a CVE

**Interfaces:**
- Consumes: `security.ConfigExpr.Requires`.
- Produces (JSON of `GET` of one CVE, inside `matches.items[]` and `affected.items[]`):

```go
// ConditionName is one name a match requires beside itself.
type ConditionName struct {
	Part           string `json:"part"`
	Vendor         string `json:"vendor"`
	Product        string `json:"product"`
	Version        string `json:"version"`
	Update         string `json:"update"`
	StartIncluding string `json:"start_including"`
	StartExcluding string `json:"start_excluding"`
	EndIncluding   string `json:"end_including"`
	EndExcluding   string `json:"end_excluding"`
	Rest           string `json:"rest"`
}
// ConditionGroup is the names of one other node: the row applies only with one of them. Names
// holds at most conditionNames (10); More is how many are left out.
type ConditionGroup struct {
	Names []ConditionName `json:"names"`
	More  int             `json:"more"`
}
// Condition is what a match's configuration demands beside it. Unclear: it demands something
// this page cannot spell out (a negation, an AND inside a node, an unreadable expression, a
// configuration row that is missing).
type Condition struct {
	Groups  []ConditionGroup `json:"groups"`
	Unclear bool             `json:"unclear"`
}
```

  `CPEMatchRow` gains `Condition *Condition` (`json:"condition"`; nil: the row applies as it stands) and `AffectedEntry *int` (`json:"affected_entry"`; nil: the name did not come from an `affected` entry). `AffectedRow` gains `Source string` (`"cna"` or `"adp"`), `EntryOrd int` (`json:"entry_ord"`), `Container string`, `Platforms []string` (never nil), `Changes []security.StatusChange` (never nil).

  **Why `affected_entry` reaches the page:** a generic CPE name of an `affected` entry has no version and no bound, and the page would say "All versions" beside a publisher's row that says "below 1.19.2" (32,242 such entries in the list; corrected on 2026-12-15 from 76,174, see the design's "What was found"). The page must never say "All versions" for such a row (Task 7).

- [ ] **Step 1: Write the failing tests:**

```go
func TestAMatchShowsWhatItRequires(t *testing.T)
// CVE-2099-0001 written through WriteNVD: the apache row's Condition has one group with names windows_10, windows_11, More 0, Unclear false

func TestAGroupListsTenNamesAndCountsTheRest(t *testing.T)
// a second node of 13 names → len(Names) == 10, More == 3

func TestAMatchWhoseConfigurationIsMissingIsUnclear(t *testing.T)
// a match row with configuration_ord 3 and no configuration row → Condition{Unclear: true}

func TestANegatedExpressionIsUnclear(t *testing.T)

func TestACVEWithoutConditions(t *testing.T)
// every row's Condition is nil; Platforms and Changes are empty lists, not null, in the JSON

func TestAMatchFromAnEntrySaysWhichEntry(t *testing.T)
// CVE-2099-1002 written through WriteCVEs: the acme widget match row has *AffectedEntry == 1 and Source "cna";
// the publisher's row of that entry has EntryOrd 1; a match of the NVD has AffectedEntry nil (JSON null)

func TestTheAffectedCardListsEveryRowThePublishersFirst(t *testing.T)
// CVE-2099-1003 and a publisher's row: the publisher's rows first, then the ADP's by ord; total counts all;
// an ADP row has Source "adp", Container "CISA-ADP", and empty VendorKey and ProductKey
```

- [ ] **Step 2: Run** — `go test ./internal/store -run 'Requires|Unclear|WithoutConditions|PublishersFirst|TenNames' -count=1 -p 2` — expected: FAIL.
- [ ] **Step 3: Implement.** `CVEMatches` also selects `configuration_ord` and `affected_entry`. A new statement reads the configurations of one CVE for a list of `(source, configuration_ord)` (at most a page's worth); `Store.CVEMatches` calls it once for the page's rows and fills `Condition` with `Requires`. `CVEAffected` selects the new columns and orders by `(a.source <> 'cna'), a.ord`; the keys of a row are set only when it is `named` and counts.
- [ ] **Step 4: Run** `go test ./internal/store ./internal/api -count=1 -p 2` and `make sqlc-check` — expected: PASS.
- [ ] **Step 5: Commit** — `"Conditions: the CVE page's rows carry the condition, the platforms and the changes"`.

---

### Task 7: The CVE page

**Files:**
- Modify: `web/src/lib/types.ts`, `web/src/lib/security.ts`, `web/src/lib/security.test.ts`, `web/src/routes/vulnerabilities/[id]/+page.svelte`

**Interfaces:**
- Consumes: Task 6's JSON.
- Produces, in `security.ts`:

```ts
export function conditionText(c: Condition | null): string;
export function matchVersions(m: CpeMatch): string;
export function platformsText(platforms: string[]): string;
export function affectedFrom(a: AffectedName): string;
// affectedRange(a) also says the changes
```

**The texts, exactly:**

- `conditionText(null)` is `''`. Unclear: `'Only under a further condition this page cannot spell out.'`. Otherwise `'Only when running on or with: '` followed by the groups joined with `'; and with: '`. A group is its names joined with `', '`, then `' and N more'` when `more > 0`. A name is `vendor product`, followed by a space and `versionRange(name)` only when the name has a version or a bound.
- `matchVersions(m)` is what the "Affected, by CPE" card shows for a row's versions, in place of `versionRange(m)`: for a row with `affected_entry === null` it is `versionRange(m)`; for a row from an entry it is `versionRange(m)` when the name itself has a version or a bound, and otherwise exactly `"See publisher's version restrictions"` — never "All versions". `versionRange` itself does not change.
- `platformsText([])` is `''`; up to five values joined with `', '`, then `' and N more'`.
- `affectedFrom(a)` is `''` for source `cna`, else `'added by ' + (a.container || 'an ADP')`.
- `affectedRange(a)` appends, for each change in order, `'; from ' + at + ': ' + status`; a change with an empty `at` appends `'; with changes that could not be read'` once.

- [ ] **Step 1: Write the failing tests** in `security.test.ts`, one `it` per sentence above with these values: the running-on condition → `'Only when running on or with: microsoft windows_10, microsoft windows_11'`; two groups → `'Only when running on or with: microsoft windows; and with: intel core_i7 and 3 more'`; unclear; a name with `end_excluding: '5.10'` (the test asserts the name text ends with `versionRange` of that name); `matchVersions` of a generic name with `affected_entry: 1` → `"See publisher's version restrictions"`, of the same name with `affected_entry: null` → `'All versions'`, of a name with version `1.18.0` and `affected_entry: 1` → `'1.18.0'`; six platforms → `'A, B, C, D, E and 1 more'`; `affectedFrom` for `cna`, for `adp` with and without a container; `affectedRange` of a row with the changes `1.5 unaffected`, `1.8 affected` ends with `'; from 1.5: unaffected; from 1.8: affected'`; the unreadable change.
- [ ] **Step 2: Run** — `cd web && npx vitest run src/lib/security.test.ts` — expected: FAIL. (vitest is installed; nothing is downloaded.)
- [ ] **Step 3: Implement** the types (`Condition`, `ConditionGroup`, `ConditionName`; `CpeMatch.condition`, `affected_entry`; `AffectedName.source`, `entry_ord`, `container`, `platforms`, `changes`) and the functions; then the page: in "Affected, by CPE", the versions cell uses `matchVersions(m)`, and under a row's product there is a muted line with `conditionText(m.condition)` when it is not empty; in "Affected, by the publisher", a "Platforms" column with `platformsText`, and under the product a muted line with `affectedFrom(a)` when it is not empty. All of it is text, never HTML.
- [ ] **Step 4: Run** `make check` — expected: `check: all passed` (read the output).
- [ ] **Step 5: Commit** — `"Conditions: the CVE page shows what a match requires, the platforms and the changes"`.

---

### Task 8: A full read on real data, measured (the controller runs it)

**Files:**
- Modify: `internal/security/conditions.go` (the caps and their comments), `internal/schedule/security.go` and `internal/store/security.go` (measured comments, where they already record such figures), the spec ("What was found") and this plan (the figures below)

- [ ] **Step 1: Import everything** on a new, empty database on the tests' Postgres (port 55444), from the public addresses, with a build of the branch: the CVE list and the NVD, each once. Outgoing requests carry `User-Agent: pulsarcatalog` and nothing else about this installation. The database is dropped at the end.
- [ ] **Step 2: Measure and write down:** the time and WAL of each import; rows and size of `sec_cpe_configurations`, by source; how many are unreadable and why; rows of `sec_cpe_matches` with `configuration_ord` and with `affected_entry`; rows of `sec_cna_affected` in all, not `named`, with platforms, with changes; the growth of `sec_cna_affected` and `sec_cpe_matches`; the largest kept expression in nodes, in matches and in stored bytes, and the most kept configurations of one CVE. Compare with the spec's figures of 2026-12-15 (292 kept configurations of publishers; 17,428 version rows with changes; 159,992 entries with platforms) and explain any difference.
- [ ] **Step 3: Set the three caps** to four times the largest measured, with the CVE and the date in each comment. If any expression was stored as unreadable for a cap, raise the cap and read again **on a new, empty database** (a second run on the same one skips every unchanged record by its stored hash and would prove nothing), and confirm none is left. Running the four statements that end migration `0030` on the temporary database is the other allowed way; say which was used.
- [ ] **Step 3b: Measure the size of a batch.** A batch is bound by rows (`secBatch`, `secBatchRows`) and a statement by `batchRows`; with JSONB expressions, platforms and changes a row's size now varies. With a throwaway patch that is not committed, log the largest JSON a single insert statement carries (`insertBatches`) and the largest batch a `WriteNVD` or `WriteCVEs` call takes, in bytes, and take each import's peak memory from `/usr/bin/time -l`. Write the figures into the comment over `secBatch`. **If the largest statement is over 64 MiB or an import's peak memory is over 1 GiB, add a bound in bytes to the batch rule (a batch also ends when its rows' JSON passes a named limit), with its test, and measure again**; otherwise add none and say so in the comment.
- [ ] **Step 4: Prove the read again on real data.** On a second empty database: migrate to 29, import both lists with a build of `main`, migrate to head with the branch, run both imports. Expected: the NVD's `items_changed` equals the rows of `sec_nvd` within the items the run skipped; the CVE list's `changed` equals its `records` less `refused`; the configuration counts equal Step 2's. Write the four figures down. Drop the database.
- [ ] **Step 5: Look in a browser** (the local stack on the measured database): a CVE that needs an operating system (from Step 2), one with a publisher's condition, one with ADP rows and a generic CPE name (a CISA-ADP record of 2024), one with changes, one with many platforms, one with nothing. Check that every text is shown as text.
- [ ] **Step 6: `make check`**, read its output. Run `go test -race ./internal/store ./internal/schedule ./internal/security/... -count=1 -p 2`.
- [ ] **Step 7: Commit** — `"Conditions: measured on the full read; the caps set from it"`.

**Measured on 2026-12-15** (the NVD's 25 years and the CVE list release `2026-12-15_all_CVEs_at_midnight`; the logs are in the session's scratch folder, not in the repository):

- **Where it ran.** Not on the tests' Postgres as Step 1 says: its data directory is a 512 MB memory disk. Two throwaway databases on the development Postgres server were used and dropped; the database `pc` was not touched.
- **Step 2.** CVE list: 119 s with its download, 446,647 records (427,120 published, none refused), 1,893 MiB of WAL. NVD: 97 s, 444,338 items, 2,163 MiB of WAL. `sec_cpe_configurations`: 454,749 rows (NVD 454,457, publishers 292, ADPs none), 248 MB, **none unreadable**. `sec_cpe_matches`: 3,279,063 rows, the same by source as a build of `main` stores; 650,723 carry `configuration_ord` (NVD 649,037, publishers 1,686) and 290,473 carry `affected_entry` (publishers 158,365, ADPs 132,108). `sec_cna_affected`: 1,502,362 rows (1,360,835 before): 141,527 not `named`, all of ADPs; 269,682 rows with platforms (160,001 entries in 19,404 records); 17,432 rows with changes in 14,358 records. The largest kept expression: 18 nodes (CVE-2025-10907), 1,133 names and 126,643 stored bytes (CVE-2023-5113); the most kept configurations of one CVE: 2,879 (CVE-2021-3942). Against the design's figures: 292 publishers' configurations exactly; 17,428 → 17,432 rows with changes and 159,992 → 160,001 entries with platforms, one day of the list later.
- **A figure corrected.** The design's "76,174 entries with a generic CPE name beside restricted versions" was an overcount (the measuring script misread names in the `cpe:/` form): 32,242 entries, 43,921 generic names; stored on this read, 44,032 generic match rows with `affected_entry`.
- **Step 3.** `MaxConfigMatches = 4 * 1133`, `MaxConfigBytes = 4 * 126_643` (both CVE-2023-5113), `MaxConfigNodes` stays `4 * 262` (the largest kept has 18 nodes, but a publisher wrote a 262-node list that one not-vulnerable name would make a kept one). No expression was unreadable and both changed caps went up, so no second read was needed.
- **Step 3b.** The largest statement carries 2,504,175 bytes of JSON (CVE list; NVD 1,653,045), the largest write 6,077,683 (NVD 3,157,554); peak memory 374 MB (CVE list) and 167 MB (NVD). Far under 64 MiB and 1 GiB: no bound in bytes was added.
- **Step 4.** On a second database: migrated to 29 and both lists imported by a build of `main` (446,647 records and 444,338 items, every one with its hash; 25 year files; both versions set). After the branch's migration: every record hash and item hash empty, no year file, both versions empty. The same release and the same year files again: the CVE list's `changed` 446,647 = `records` 446,647 less `refused` 0; the NVD's `items_changed` 444,338 = the rows of `sec_nvd`, `items_skipped` 0; `configurations` 292 and 454,457, as in Step 2. The upgraded database then holds the same configurations (compared by content), the same links and the same rows as the one imported fresh.
- **Step 5.** Looked at CVE-2024-0310, CVE-2014-7874, CVE-2025-10907, CVE-2024-0151, CVE-2024-23982, CVE-2026-10040, CVE-2023-5113, CVE-2019-25777 and CVE-2021-33540. Every text is shown as text. Two display defects were found there and are left to the review's fix wave: a required name without a version says "No version", and the new lines do not wrap, so a table grows wider than its card.

---

## Rulings made in this plan (for the owner to check)

- A configuration is not stored when it is a pure OR of vulnerable matches; an `AND` over one operand counts as an OR (NVD writes that: 6 configurations in the three years measured).
- `sec_cna_affected` keeps one table; the rows added for matching are marked `named = false` and every earlier reader filters on it.
- The CVE page lists the added rows in "Affected, by the publisher", after the publisher's own, each with who added it.
- Migration `0030` also clears the versions of the two feeds, so "Import now" reads again at once; until that run each feed's card shows no version.
- No cap of their own on `platforms` and `changes`: the record's own cap (9.6 MB) bounds them, as it bounds the version rows today.
- The NVD's and the CVE list's "CPE names refused" figures now also count refused names that are only a requirement.

## Order of execution

Tasks 1, 2, 3, 4, 5, 6, 7, 8, one at a time. Tasks 3 and 4 do not depend on each other, but each changes assertions in `internal/store/security_test.go` and `internal/schedule/security_test.go`, and they share one worktree, so they are not run at the same moment. Tasks 1, 2 and 5 decide what every later match rests on: their reviews are done on the most capable model. Task 8 is the controller's.
