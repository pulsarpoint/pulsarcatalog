# Stage 2a: PulsarCatalog publishes, holds its own definitions, unknown names and proposals — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PulsarCatalog runs on its own (scheduled imports, its own `local` definitions, accepted proposals), publishes a versioned snapshot after every merge that changed something, and takes unknown names from clients and proposals from agents.

**Architecture:** The `pulsarprotect` source becomes `local`, read from `definitions/` built into the binary and applied per definition with edit marks (PulsarProtect's rule). A `publish` package builds one snapshot from the joined tables, hashes it, and writes `v1/versions/<n>.json.gz` then `v1/latest.json` to a bucket. `serve` runs the schedules (registry poll, companycollect daily, local apply at start, daily backup). Client and agent keys guard `/api/v1/*` and `/api/mcp`; admin pages list unknown names and proposals.

**Tech Stack:** Go 1.26, Postgres 18, sqlc, gocloud.dev/blob (s3blob; memblob/fileblob in tests), SvelteKit 3 + Svelte 5 + Tailwind 4 + shadcn-svelte, vitest.

**Spec:** `docs/superpowers/specs/2026-12-06-stage-2-pulsarprotect-reads-the-catalogue-design.md` (sections 1, 2, 3, 5, 6 and the PulsarCatalog half of 13). Stage 1: `docs/superpowers/specs/2026-12-06-stage-1-central-catalogue-design.md`.

**Consumer:** plan `pulsarprotectmail/docs/superpowers/plans/2026-12-07-stage-2b-pulsarprotect-reads-the-catalogue.md` reads the snapshot defined in Task 5. That format is the contract between the two plans; change it only in both.

## Global Constraints

- Postgres tables are the only state. One import, one merge, one apply, one accept: one transaction each.
- Never in a log, error text, API answer, snapshot or report: a key, token, bucket name or endpoint, database address. Config values are never printed (`config.Config` comment already says so).
- New migrations are numbered from `0005`; each up has a down unless it says why not.
- Lists filter, search, sort and page in SQL; 50 rows a page (stage 1's `store.Page`).
- No made-up limits: a cap or timeout only from a measurement written next to it.
- Database tests use `internal/db/dbtest`; run with `make test` (`go test -count=1 -p 2 ./...`) — never more than `-p 2`. Never touch `pulsarprotect-dev-*` containers or ports 55433/55434.
- An agent only proposes; a person accepts or rejects in the admin.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A restart between an accept and `pull` must keep the accept (Task 2 test `TestARestartKeepsAnUnpulledAccept`).
2. A publish that fails between the snapshot and the pointer leaves `latest.json` naming the previous, existing snapshot (Task 6 test `TestAFailedPointerWriteLeavesTheOldVersion`).
3. A registry regex rule Go cannot compile is left out of the snapshot, not a reason to fail publishing (Task 5 test `TestARuleGoCannotCompileIsLeftOutAndReported`).
4. An unknown-name list from one client never touches another client's (Task 9 test `TestAListReplacesOnlyItsClientsNames`).
5. An agent key cannot send unknown names and a client key cannot use MCP (Task 4 test `TestKeysAreCheckedForTheirRole`).

---

### Task 1: The `local` source replaces `pulsarprotect`

**Files:**
- Create: `definitions/definitions.go` (`//go:embed products protocols.json pulled.json`), `definitions/products/*.json` (the 15 files of `pulsarprotectmail/catalogue/products/`, plus `apache-tomcat.json`), `definitions/protocols.json`, `definitions/pulled.json` (`{}`)
- Move: `internal/sources/pulsarprotect/` → `internal/sources/local/` (package `local`)
- Create: `internal/db/migrations/0005_local_source.up.sql`, `.down.sql`
- Modify: `internal/source/source.go`, `internal/merge/fields.go`, `internal/merge/merge.go`, `internal/merge/detections.go`, `cmd/pulsarcatalog/imports.go`, `testdata/` (the pulsarprotect checkout fixture becomes a `local` folder fixture)
- Test: `internal/sources/local/read_test.go`, `internal/merge/*_test.go`, `internal/store/merged_test.go`

**Interfaces:**
- Produces: `source.Local = "local"` (replaces `source.PulsarProtect`; `FieldOrder` and `NameOrder` start with `Local`); `local.Read(fsys fs.FS) (source.Batch, error)`; `local.Product` (stage 1's `pulsarprotect.Product` plus `ServerPatterns, PoweredByPatterns, GeneratorPatterns, HTMLPatterns []string` with JSON names `server_patterns`, `powered_by_patterns`, `generator_patterns`, `html_patterns`, and `Protocol bool` stays out — marks are their own file); record kinds `local.KindProduct = "product"`, `local.KindProtocolMark = "protocol_mark"` (the `html_pattern` kind ends: patterns live in the product file); `local.Fingerprint(fsys fs.FS) (string, error)` (sha256 over sorted file names and bytes); `local.CheckGoPatterns(p Product) error`; `definitions.FS() fs.FS`; detection methods `server_regex`, `powered_by_regex`, `generator_regex` (evaluated), `mail_banner` (as today), `html` for `html_patterns` (evaluated, page method).

- [ ] **Step 1: Copy the definitions.** From `/Users/graovic/pulsarpoint/pulsarprotectmail`: `catalogue/products/*.json` as they are; `apache-tomcat.json` = `{"name": "Apache Tomcat", "upstream_fallback": true, "html_patterns": [<the one pattern of browser/extension/local-html-patterns.json>]}`; `protocols.json` = the sorted list of the `technology` of every signal with `protocol: true` in `internal/provrecon/signals/dns_signals.yaml` (12 names). (Task 14 repeats the copy after the owner's `make catalog-pull-prod`.)

- [ ] **Step 2: Write the failing tests** in `internal/sources/local/read_test.go`:
  - `TestReadTheDefinitions`: `local.Read(definitions.FS())` gives 16 `product` records and 12 `protocol_mark` records; the `exim` record's `banner_patterns` equals Exim's file; the `apache-tomcat` record has 1 `html_patterns` entry.
  - `TestReadRefusesAPatternGoCannotCompile`: an `fstest.MapFS` product with `banner_patterns: ["(?=x)"]` → error naming the file and the pattern; Exim's `(?i)\bexim\b(?:\s+(?P<version>\d+(?:\.\d+)+))?` passes. The same for each of the four Go kinds. `html_patterns` are not compiled with Go (they are JavaScript).
  - `TestFingerprintChangesWithAFile`: changing one byte changes `Fingerprint`; the same files in another order give the same one.

- [ ] **Step 3: Run** `go test ./internal/sources/local/` — Expected: FAIL (package missing).

- [ ] **Step 4: Implement** the move and the reader; `CheckGoPatterns` compiles each of the four Go kinds with `regexp.Compile`. The merge reads `local` where it read `pulsarprotect`: field order, aliases, protocol marks; detections: `banner_patterns` → `mail_banner`, `server_patterns` → `server_regex` (subject `Server`), `powered_by_patterns` → `powered_by_regex` (subject `X-Powered-By`), `generator_patterns` → `generator_regex` (subject `generator`), `html_patterns` → `html`; all `Evaluated: true`.

- [ ] **Step 5: Migration 0005.** `imports.source` CHECK becomes `('wappalyzer','registry','companycollect','local','merge')`; `source = 'pulsarprotect'` becomes `'local'` in **every** table that carries it, so nothing between the migration and the first merge (or a retired row a merge never rewrites) keeps the old name: `imports`, `source_records`, `product_names`, `product_aliases`, `product_source_records`, `field_values`, `detections`, and the `sources` arrays of `products` and `vendors` (`array_replace`). The `html_pattern` record folded into the `Apache Tomcat` product record's document as `html_patterns` (a product record keyed `apache-tomcat` is inserted when none exists), the `html_pattern` rows deleted. The down migration reverses the CHECK and the source names (the folding is not reversed; say so in the file).

- [ ] **Step 6: Write the failing store test** `TestTheLocalSourceKeepsEveryKey` in `internal/store/merged_test.go`: import the stage 1 fixtures with the old `pulsarprotect` source, merge, record every product key; run migration 0005's statements; merge again; every key is the same and `Apache Tomcat` still has its `html` rule. Run, see it fail, make it pass.

- [ ] **Step 7: `import pulsarprotect -dir` is removed** from `cmd/pulsarcatalog/imports.go` (usage and tests); the `local` source is not a command (Task 2 applies it).

- [ ] **Step 8: Run** `make test` — Expected: PASS. **Commit** `local: PulsarProtect's definitions become PulsarCatalog's own source, read from definitions/; Go patterns compiled on read`.

### Task 2: Applying `definitions/` per definition, with edit marks

**Files:**
- Create: `internal/db/migrations/0006_local_marks.up.sql`, `.down.sql`; `internal/db/queries/local.sql`; `internal/store/local.go`
- Modify: `cmd/pulsarcatalog/serve.go`
- Test: `internal/store/local_test.go`

**Interfaces:**
- Consumes: `local.Read`, `local.Fingerprint`, `definitions.FS()`, `Store.Merge`.
- Produces:
  - tables `local_marks (key TEXT PRIMARY KEY, edit_mark TEXT NOT NULL, edited_by TEXT NOT NULL, edited_at TIMESTAMPTZ(3) NOT NULL)` — only `product` records carry edit marks (the protocol marks are edited in the folder alone), so a mark is keyed by the product record's key, as `pulled.json` and `LocalExport.Marks` are — and `local_applies (fingerprint TEXT PRIMARY KEY, applied_at TIMESTAMPTZ(3) NOT NULL)`;
  - `local.ReadPulled(fsys fs.FS) (map[string][]string, error)` (`pulled.json`: key → marks git has);
  - `type LocalApply struct { Applied bool; ImportID int64; Added, Changed int; LeftAlone []string }`;
  - `(*Store) ApplyLocal(ctx context.Context, b source.Batch, pulled map[string][]string, fingerprint string, now time.Time) (LocalApply, error)`.

The rule, copied from PulsarProtect's `internal/software/catsync/local.go` (`LeftAlone`, lines ~274–302) and `internal/app/softwaredefs.go`:
- nothing happens when `fingerprint` is in `local_applies` (`Applied: false`);
- in one transaction (with a `pg_advisory_xact_lock` so two starts apply once): for each folder record, when the database has a `local_marks` row for it whose mark is not in `pulled[key]`, the record is left as it is and its key goes to `LeftAlone`; otherwise the record is written (added or changed). Records the folder does not name are left alone (never deleted). An `imports` row (source `local`, version = fingerprint) is written; `local_applies` gets the fingerprint;
- `Store.Import` (wholesale replace) is never used for `local`.

- [ ] **Step 1: Write the failing tests** in `internal/store/local_test.go`:
  - `TestTheFolderIsAppliedOnce`: two calls with the same fingerprint → the second returns `Applied: false` and writes no `imports` row.
  - `TestARestartKeepsAnUnpulledAccept`: apply a folder; set a `local_marks` row for `exim` (mark `m1`) and change its record (as an accept does); apply a new fingerprint of the folder with the old `exim` file and `pulled = {}` → `exim`'s record is the accepted one and `LeftAlone == ["exim"]`. With `pulled = {"exim": ["m1"]}` → the folder's `exim` is written.
  - `TestADefinitionTheFolderDoesNotNameStays`: a `local` record not in the folder survives an apply.
  - `TestTwoAppliesAtOnceApplyOnce`: two goroutines, same fingerprint → one `imports` row.

- [ ] **Step 2: Run** `go test ./internal/store/ -run Local` (only to watch these fail) — Expected: FAIL.

- [ ] **Step 3: Implement** the migration, queries (`make gen`), `ApplyLocal` and `ReadPulled`.

- [ ] **Step 4: Wire into `serve`**: after migrations, `local.Read(definitions.FS())`; a folder at fault (unreadable, a pattern Go cannot compile) is logged with the error and the service starts with what it has; otherwise `ApplyLocal`, and when `Applied`, `Store.Merge(ctx, ImportID, now)` and publish (Task 7 wires publishing; until then merge only). `LeftAlone` is logged as one warning naming the keys and saying to run `make pull-prod`.

- [ ] **Step 5: Run** `make test` — Expected: PASS. **Commit** `local: apply definitions/ per definition at start; an unpulled accept is left as it is`.

### Task 3: Accept writes, `export-local`, `write-local`, `guard`

**Files:**
- Modify: `internal/store/local.go`, `internal/db/queries/local.sql`
- Create: `cmd/pulsarcatalog/local.go`; `internal/sources/local/write.go`
- Modify: `cmd/pulsarcatalog/main.go`, `Makefile`
- Test: `internal/store/local_test.go`, `internal/sources/local/write_test.go`, `cmd/pulsarcatalog/local_test.go`

**Interfaces:**
- Produces:
  - `(*Store) WriteLocalDefinition(ctx context.Context, q *dbq.Queries, key string, doc json.RawMessage, by string, now time.Time) (mark string, importID int64, err error)` — runs inside the caller's transaction (Task 10's accept): first inserts an `imports` row (source `local`, version `accept <mark>`, `imported_by = by`, status `imported`), because `source_records.import_id` is `NOT NULL REFERENCES imports (id)`; then writes the `local` product record with that `import_id` and a new mark (16 random bytes, hex); the caller passes `importID` to `Store.Merge`;
  - `type LocalExport struct { Definitions map[string]json.RawMessage \`json:"definitions"\`; Protocols []string \`json:"protocols"\`; Marks map[string]string \`json:"marks"\` }` and `(*Store) ExportLocal(ctx) (LocalExport, error)`;
  - `local.WriteFolder(dir string, e LocalExport) error` — writes `products/<key>.json` (2-space indent, trailing newline, keys in the order of `local.Product`), `protocols.json`, and merges each mark into `pulled.json` (a mark is appended to its key's list, never removed);
  - `local.Guard(fsys fs.FS, e LocalExport) []string` — the keys whose server mark is not in the folder's `pulled.json`;
  - commands `export-local` (prints `LocalExport` JSON to stdout; reads the database), `write-local -dir CHECKOUT` (reads the export on stdin), `guard -dir CHECKOUT` (reads the export on stdin; exit 1 and names the keys when `Guard` returns any).
  - Makefile: `pull-prod` = `ssh $(PROD) 'docker compose -f /opt/pulsarcatalog/compose.yml exec -T pulsarcatalog pulsarcatalog export-local' | go run ./cmd/pulsarcatalog write-local -dir .`; `deploy` runs the same export into `guard -dir .` first and stops on exit 1. `PROD` comes from the environment, never written in the repo.

- [ ] **Step 1: Write the failing tests:** `TestWriteLocalDefinitionGivesANewMark` (two writes → two different marks and two `imports` rows; `ExportLocal` carries the newest; the record's `import_id` is the new row's); `TestWriteFolderMergesMarks` (an existing `pulled.json` with `{"exim":["m0"]}` and an export mark `m1` → `["m0","m1"]`; a product file round-trips through `local.Read`); `TestGuardNamesUnpulledMarks`; `TestGuardCommandExitsOneOnAnUnpulledMark` (cmd test, stdin export).
- [ ] **Step 2: Run** them — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `make test` — Expected: PASS. **Commit** `local: accepted definitions get edit marks; export-local, write-local and guard keep git in step`.

### Task 4: Client and agent keys

**Files:**
- Create: `internal/db/migrations/0007_api_keys.up.sql`, `.down.sql`; `internal/db/queries/keys.sql`; `internal/store/keys.go`; `internal/api/keys.go`; `cmd/pulsarcatalog/keys.go`
- Modify: `cmd/pulsarcatalog/main.go`
- Test: `internal/store/keys_test.go`, `internal/api/keys_test.go`, `cmd/pulsarcatalog/keys_test.go`

**Interfaces:**
- Produces: table `api_keys (name TEXT PRIMARY KEY, role TEXT NOT NULL CHECK (role IN ('client','agent')), key_hash TEXT NOT NULL UNIQUE, created_at TIMESTAMPTZ(3) NOT NULL)`; `(*Store) AddKey(ctx, name, role, hash string, now time.Time) error`, `RemoveKey(ctx, name string) error`, `Keys(ctx) ([]KeyRow, error)`, `KeyByHash(ctx, hash string) (KeyRow, error)`; `type KeyRow struct { Name, Role string; CreatedAt time.Time }`; middleware `(s *Server) keyed(role string, h http.HandlerFunc) http.Handler` reading `Authorization: Bearer <key>`, hashing with `httpx` (sha256, as session tokens), putting the key name in the context: `api.KeyName(ctx) string`; commands `key-add NAME -role client|agent` (prints the key once, 32 random bytes base64url), `key-remove NAME`, `key-list` (name, role, created; never the hash).

- [ ] **Step 1: Write the failing tests:** `TestKeyAddPrintsTheKeyOnceAndStoresItsHash`; `TestKeyRemoveEndsIt`; `TestKeysAreCheckedForTheirRole` (a `client` key on an `agent` route → 403, an `agent` key on a `client` route → 403, no key → 401, a removed key → 401, a session cookie alone on a keyed route → 401); `TestKeyListNeverShowsAHash`.
- [ ] **Step 2: Run** — Expected: FAIL. **Step 3: Implement.** **Step 4: Run** `make test` — PASS.
- [ ] **Step 5: Commit** `keys: client and agent keys by command; keyed routes check the role`.

### Task 5: The snapshot (format v1)

**Files:**
- Create: `internal/publish/snapshot.go`, `internal/publish/pagerules.go`, `internal/publish/gocheck.go`; `internal/db/queries/publish.sql`
- Test: `internal/publish/snapshot_test.go`, `internal/publish/pagerules_test.go`

**Interfaces:**
- Consumes: the joined tables of stage 1 plus `products.replaced_by`. This task's Step 0 adds that column (migration `0008_replaced_by`, defined in Task 6's Interfaces); Task 6 then adds the rules and the admin control around it.
- Produces: `publish.Build(ctx context.Context, q *dbq.Queries, sources map[string]string) (Snapshot, Report, error)`; `(Snapshot) ContentHash() string`; `type Report struct { LeftOut []LeftOutRule \`json:"left_out"\`; RelationsLeftOut int \`json:"relations_left_out"\` }`; the types below with exactly these JSON names.

**The format** (the contract with plan 2b):

```json
{
  "format": "pulsarcatalog/v1",
  "version": 12,
  "created_at": "2026-12-07T10:00:00.000Z",
  "content_sha256": "<hex of the document without version, created_at, content_sha256>",
  "sources": {"wappalyzer": "<40-hex commit>", "registry": "<run id and time>", "companycollect": "<fingerprint>", "local": "<fingerprint>"},
  "vendors":    [{"key": "", "name": "", "website": "", "icon": "", "aliases": [], "provider_keys": []}],
  "categories": [{"id": 1, "name": "", "groups": [], "priority": 0}],
  "products":   [{"key": "", "name": "", "vendor": "", "description": "", "website": "", "icon": "",
                  "saas": null, "oss": null, "protocol": false, "categories": [],
                  "names": [], "aliases": [], "retired": false, "replaced_by": ""}],
  "services":   [{"key": "", "product": "", "display_name": "", "types": [], "traits": [], "legacy_keys": [], "guidance": {}}],
  "rules":      [{"product": "", "service": "", "source": "", "method": "", "subject": "", "matcher_type": "",
                  "pattern": "", "constraints": {}, "attributes": {}, "confidence": null, "version_capture": ""}],
  "page_rules": {"technologies": {"<central name>": {}}, "categories": {"<id>": {}}}
}
```

- `vendors.provider_keys` is stage 1's `vendors.provider_keys` (exact and `*` glob host keys): PulsarProtect's knowledge index attributes hosts to a provider by them (`exactKeys`, `globKeys` in its `knowledge.go`), so they are part of the contract.
- `products` holds living and retired products; `names` is every declared name of every source (stage 1 `product_names`), `aliases` every alias. Sorted by key; every list sorted, empty lists `[]` never `null`.
- `rules` holds only evaluated rules of the methods PulsarProtect runs in Go: `server_regex`, `powered_by_regex`, `generator_regex`, `mail_banner`, `dns_record`, `ptr`, `asn`, `certificate`, `envelope_from`, `http`, `probe`, `dns_label` (a package constant `publish.GoMethods`). Page methods go only into `page_rules`.
- `page_rules.technologies` is the fork's technology format, keyed by the product's central name. **Which products:** every living product that has evaluated page-method rules, plus every living product reached from those, transitively, through `implies`, `requires` or `excludes` (a target without page rules of its own — a language or platform known only by implication — must be there, or the engine's `technologiesByName.get` drops the implication silently); each with `cats`, `website`, `icon` and its own outgoing relations. **Per product:** each method's patterns rebuilt from the detection rows, the inverse of `internal/sources/wappalyzer/parse.go`: `raw` carries the pattern with its `\;` tags as the source wrote it; `dom` rows have empty `constraints` and carry the check in the subject — `sel` (exists; empty `raw` for a bare `{}`), `sel | text`, `sel | prop:X`, `sel | attr:Y` — rebuilt into the fork's `dom` object (`{"sel": {"exists": "", "text": …, "properties": {X: …}, "attributes": {Y: …}}}`), or the selector list when every rule of the product is a bare selector; a product's Wappalyzer and `local` `html` patterns are one `html` list (Apache Tomcat has both); `implies`/`requires`/`excludes` from `product_relations.target_name` where `target_key IS NOT NULL` (confidence/version tags written back), `requiresCategory` as category ids. A relation without `target_key` is left out and counted. `page_rules.categories` is the fork's `categories.json` shape from `categories`.
- `gocheck.go`: every `rules` row whose method is a regex method (`server_regex`, `powered_by_regex`, `generator_regex`, `mail_banner`, and any row with `matcher_type = 'regex'`) is compiled with `regexp.Compile`; one that fails is left out and listed in `Report.LeftOut` (`product`, `source`, `method`, `pattern`, the compiler's message).

- [ ] **Step 0: Migration `0008_replaced_by`** as Task 6's Interfaces define it (column and CHECK only).

- [ ] **Step 1: Write the failing tests** (`dbtest`, the stage 1 fixtures merged):
  - `TestTheSnapshotHoldsEveryProductWithItsNamesAndAliases` — a retired product is there with `retired: true`.
  - `TestTheSnapshotHoldsNoNotEvaluatedRuleAndNoPageRuleInRules`.
  - `TestVendorsCarryTheirProviderKeys` (an exact and a glob key of a registry provider).
  - `TestTheContentHashIgnoresVersionAndTime`; `TestTheSameTablesGiveTheSameHash`; `TestAChangedAliasChangesTheHash`.
  - `TestARuleGoCannotCompileIsLeftOutAndReported` (a registry `regex` rule `(?<=a)b`).
  - `TestPageRulesRoundTrip`: the repository's small fork copy (stage 1 testdata) imported, merged and written back gives, per technology, the same patterns, tags, `cats`, `implies`/`requires`/`excludes`/`requiresCategory` as the fork's files (compare decoded JSON).
  - `TestARelationIsWrittenWithTheCentralName`: a `Sendgrid` implies-target whose product is named `SendGrid` is written as `SendGrid`; a target with no `target_key` is left out and `RelationsLeftOut == 1`.
  - `TestLocalHTMLPatternsAreInThePageRules`: `Apache Tomcat`'s `html` holds the fork's patterns and the local one, in one list.
  - `TestAnImpliedProductWithoutPageRulesIsInThePageRules`: A (page rules) implies B (none) implies C (none) → B and C are entries with their `cats`; a retired target is not.
  - `TestDomRulesRoundTrip`: each subject form (`sel`, `sel | text`, `sel | prop:X`, `sel | attr:Y`, a bare `{}`) gives back the fork's object.
- [ ] **Step 2: Run** — Expected: FAIL. **Step 3: Implement.** **Step 4: Run** `make test` — PASS.
- [ ] **Step 5: Measure**: build the snapshot from the dev database (`pulsarcatalog-dev-postgres-1`, 55443) with a throwaway program (not committed), and record: build time, JSON size, and gzip size and time at `gzip.DefaultCompression` (6) and at 9. Task 7 uses the level the numbers favour (an accept waits for the merge, not for the publish — Task 7 — so time matters less than size unless level 9 takes seconds). Write the numbers into the spec's "Measured" line (replacing "about 2.5 MB") and into a comment at Task 7's level constant. **Commit** `publish: snapshot format v1 with page rules in the fork's format; rules Go cannot compile left out and reported`.

### Task 6: Replaced by

**Files:**
- Uses: `internal/db/migrations/0008_replaced_by.up.sql` (added in Task 5 Step 0)
- Modify: `internal/store/merged.go` (`writeResult` keeps `replaced_by`), `internal/db/queries/merged.sql`, `internal/store/lists.go` (entry detail), `internal/api/entries.go`, `web/src/routes/entries/[key]/+page.svelte`
- Test: `internal/store/replaced_test.go`, `internal/api/entries_test.go`, the entry page's vitest

**Interfaces:**
- Produces: `products.replaced_by TEXT REFERENCES products (key)` with `CHECK (replaced_by IS NULL OR replaced_by <> key)`; `(*Store) SetReplacedBy(ctx context.Context, q *dbq.Queries, key, target string, by string, now time.Time) error` (`target == ""` clears); route `PUT /api/entries/{key}/replaced-by` (session; body `{"target": "<key>"}`); entry detail gains `replaced_by` (key and name).
- Rules: only a retired product can have one; the target must be a living product; a chain is refused (target with its own `replaced_by`); a product that comes back to life (un-retired by a merge) loses its `replaced_by` in that merge's `writeResult`. Each set or clear is kept in `replaced_by_log (key, target, by, at)` for the entry page's history.
- **Published at once:** the route commits, then calls `catalog.Service.Publish` (Task 7) — the content hash covers `replaced_by`, so PulsarProtect gets the link in the next version without waiting for an import. (Until Task 7 exists, the route only commits; Task 7 adds the call and its test.)

- [ ] **Step 1: Write the failing tests:** `TestReplacedByOnlyOnARetiredProduct`; `TestReplacedByTargetMustLive`; `TestNoChains`; `TestAMergeKeepsReplacedBy`; `TestAProductThatComesBackLosesReplacedBy`; API: 400 for each refusal, 200 and the entry detail shows it.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement**, including the entry page control on a retired entry: a product picker (server-side search, `GET /api/entries?q=` living only) and Clear. **Step 4: Run** `make test` and `pnpm --dir web test` — PASS.
- [ ] **Step 5: Commit** `entries: a person sets which living product replaced a retired one`.

### Task 7: Publishing to the bucket

**Files:**
- Create: `internal/db/migrations/0009_published_versions.up.sql`, `.down.sql`; `internal/publish/publish.go`; `internal/catalog/catalog.go`
- Modify: `internal/config/config.go`, `cmd/pulsarcatalog/imports.go`, `cmd/pulsarcatalog/serve.go`
- Test: `internal/publish/publish_test.go`, `internal/catalog/catalog_test.go`

**Interfaces:**
- Consumes: `publish.Build`, `Store.Merge`, `Store.Import`, `Store.ApplyLocal`. (Later tasks call `catalog.Service.Publish`; there is no `AfterMerge`.)
- Produces:
  - table `published_versions (version BIGINT PRIMARY KEY, content_sha256 TEXT NOT NULL, file_sha256 TEXT NOT NULL, bytes BIGINT NOT NULL, created_at TIMESTAMPTZ(3) NOT NULL, report JSONB NOT NULL)`; sequence `published_version_seq` (versions only grow; a number taken by a publish that failed is never used again, so an uploaded `v1/versions/<n>.json.gz` is never overwritten — gaps are allowed, readers only compare); table `publish_state (only BOOLEAN PRIMARY KEY DEFAULT true CHECK (only), pending BOOLEAN NOT NULL, last_error TEXT NOT NULL DEFAULT '')` — `pending` is set to true in the same transaction as every merge and every `SetReplacedBy`;
  - config `PublishS3 {Endpoint, Region, Bucket, AccessKey, SecretKey}` from `PC_PUBLISH_S3_*` (empty = publishing off, logged once at start);
  - `publish.Write(ctx context.Context, b *blob.Bucket, s Snapshot) (file_sha256 string, bytes int64, err error)` — writes `v1/versions/<version>.json.gz` (gzip at the level Task 5 measured) then `v1/latest.json` = `{"version", "sha256", "bytes", "created_at"}`;
  - `catalog.Service` with `New(st *store.Store, bucket *blob.Bucket, clock func() time.Time) *Service` and `(*Service) Publish(ctx context.Context) (published int64, err error)`. **The whole cycle is one critical section** under a session advisory lock of its own (`lockPublish`, a constant distinct from the migrate and merge locks, taken with `pg_advisory_lock` on a dedicated connection as `internal/db/migrate.go` does): read `pending`; build the snapshot; compare `ContentHash` with the newest `published_versions.content_sha256`; when different take `nextval('published_version_seq')`, write the snapshot, write `latest.json`, insert the row; clear `pending` (and `last_error`); unlock. So a version can never move `latest.json` backwards. Equal → clears `pending`, returns 0. A failure records `last_error` (without bucket or endpoint) and leaves `pending` true.
  - `catalog.Service.Import(ctx, b source.Batch, warnings []string, by string) (store.ImportResult, merge.Report, int64, error)` = `Store.Import` + `Store.Merge` (committed) then `Publish`; a publish failure does not undo the import or merge. The `import` command and every schedule use it.
  - `serve` runs `Publish` every 5 minutes when `pending` is true (the same ticker as the registry check), so a publish that failed during a bucket outage is retried, and an accept or a "replaced by" whose publish failed still reaches PulsarProtect.

- [ ] **Step 1: Write the failing tests** (memblob):
  - `TestAMergeThatChangesNothingWritesNothing`.
  - `TestAChangeWritesTheSnapshotThenThePointer`: version 1 then 2; `latest.json` names 2; `v1/versions/1.json.gz` still there; the file's sha256 equals the pointer's.
  - `TestAFailedPointerWriteLeavesTheOldVersion`: a bucket wrapper that fails the write of `v1/latest.json` → error, no `published_versions` row for the new version, `latest.json` still names the old one, which exists.
  - `TestTwoPublishesAtOnceNeverMoveThePointerBack`: two `Publish` calls racing (a bucket wrapper that delays the first upload) → `latest.json` names the highest version, and its file exists.
  - `TestAVersionNumberIsNeverReused`: a publish that fails after uploading its snapshot (the insert fails) → the next publish takes a higher number; the earlier file is untouched.
  - `TestAPendingPublishIsRetried`: a failing bucket leaves `pending` true and `last_error` set; the next tick with a working bucket publishes.
  - `TestReplacedByIsPublishedAtOnce` (Task 6's route now calls `Publish`).
  - `TestTheBucketsNameIsInNoError`: a failing bucket's error text holds neither bucket nor endpoint.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement**; the `import` command prints `published version N` or `no change, nothing published`. **Step 4: Run** `make test` — PASS.
- [ ] **Step 5: Commit** `publish: after every merge that changed something, a new version in the bucket`.

### Task 8: Schedules in `serve`, the Wappalyzer button, the backup

**Files:**
- Create: `internal/schedule/schedule.go`, `internal/schedule/registry.go`, `internal/schedule/companycollect.go`, `internal/schedule/backup.go`; `internal/db/migrations/0010_schedule_runs.up.sql`, `.down.sql`
- Modify: `cmd/pulsarcatalog/serve.go`, `internal/config/config.go`, `internal/api/imports.go`, `internal/api/server.go`, `web/src/routes/imports/+page.svelte`, `Dockerfile` (adds `git` and `pg_dump` 18)
- Test: `internal/schedule/*_test.go`, `internal/api/imports_test.go`

**Interfaces:**
- Consumes: `catalog.Service.Import`, `registry.OpenBucket`, `registry.ReadBucket`, `companycollect.Read`.
- Produces:
  - table `schedule_runs (name TEXT PRIMARY KEY, last_started TIMESTAMPTZ(3), last_finished TIMESTAMPTZ(3), last_result TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '')` — **no transaction is held across `git pull`, a download, `pg_dump` or the import's own transactions**: a run takes `pg_try_advisory_lock(<the schedule's key>)` on a dedicated connection (as `internal/db/migrate.go` holds its lock), skips when it is taken, writes `last_started` and later `last_finished`/`last_result`/`last_error` in short transactions of their own, and unlocks;
  - migration 0010 also extends `imports.status` CHECK to `('running', 'imported', 'merged', 'merge_failed', 'failed')`: the Wappalyzer button inserts a `running` row before the background download, which becomes `imported`/`merged` (the import uses that row) or `failed` with the error (a download failure is visible on the Imports page);
  - `schedule.Registry(ctx)` every 5 minutes: reads `changes/index.json`; when its run is not the version of the last `registry` import, `ReadBucket` + `Import`;
  - `schedule.CompanyCollect(ctx)` once a day: `git -C $PC_COMPANYCOLLECT_DIR pull --ff-only` (exit status checked, output never logged), `companycollect.Fingerprint` of the files compared with the last import's version; different → `Read` + `Import`;
  - `schedule.Backup(ctx)` once a day: `pg_dump --format=custom` of the database to `backups/<YYYY-MM-DD>.dump` in the bucket of `PC_BACKUP_S3_*`; the connection string is passed through the environment, never on the command line;
  - route `POST /api/imports/wappalyzer` (session; body `{"ref": ""}`): starts the import in the background with the server's context, answers 202 with the `imports` id; a second while one runs → 409. The Imports page gets the button, shows a running import, and lists `published_versions` (version, time, size, left-out rules count);
  - config: `PC_COMPANYCOLLECT_DIR`, `PC_BACKUP_S3_*`; a schedule whose config is empty is off and says so once at start.

- [ ] **Step 0: `pg_dump` 18 in the runtime image.** A `pg_dump` older than the server refuses to dump it. Check Alpine's package index (pkgs.alpinelinux.org, branch of the `Dockerfile`'s runtime base, `alpine:3.22`) for `postgresql18-client`; when 3.22 has none, move the runtime stage to the first Alpine release that has it (or to `postgres:18-alpine`), and write which and why in the `Dockerfile`. The executor does not build the image (the owner's `make up` does); `TestBackupWritesADump` checks `pg_dump --version` is 18 when it runs.
- [ ] **Step 1: Write the failing tests:** `TestAScheduleHoldsNoTransactionWhileItRuns` (while a fake `git pull` blocks, `pg_stat_activity` shows no open transaction of the schedule's connection); `TestAFailedWappalyzerDownloadIsAFailedImport`; `TestRegistryImportsOnlyANewRun` (fake bucket with an index; second tick with the same run imports nothing); `TestCompanyCollectSkipsAnUnchangedFingerprint` (a temp git repo as checkout); `TestAFailedGitPullIsRecordedWithoutItsOutput`; `TestOneServerRunsASchedule` (two runners, one row); `TestTheWappalyzerButtonRefusesASecondRun`; `TestBackupWritesADump` (skips when `pg_dump` is not on PATH, with the skip message saying so).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `make test`, `pnpm --dir web test` — PASS.
- [ ] **Step 5: Commit** `serve: registry and companycollect imports on schedule, a Wappalyzer import button, a daily backup`.

### Task 9: Unknown names

**Files:**
- Create: `internal/db/migrations/0011_unknown_names.up.sql`, `.down.sql`; `internal/db/queries/unknown.sql`; `internal/store/unknown.go`; `internal/api/unknown.go`; `web/src/routes/unknown/+page.svelte`, `+page.ts`
- Modify: `internal/api/server.go`, the navigation in `web/src/routes/+layout.svelte`
- Test: `internal/store/unknown_test.go`, `internal/api/unknown_test.go`, the page's vitest

**Interfaces:**
- Produces:
  - table `unknown_names (client TEXT NOT NULL, normalized TEXT NOT NULL, name TEXT NOT NULL, places TEXT[] NOT NULL, domains INT NOT NULL CHECK (domains >= 0), first_seen TIMESTAMPTZ(3) NOT NULL, last_seen TIMESTAMPTZ(3) NOT NULL, sample TEXT NOT NULL CHECK (char_length(sample) <= 500), received_at TIMESTAMPTZ(3) NOT NULL, PRIMARY KEY (client, normalized))`;
  - `type UnknownName struct { Name, Normalized string; Places []string; Domains int; FirstSeen, LastSeen time.Time; Sample string }` with JSON `name, normalized, places, domains, first_seen, last_seen, sample`;
  - `(*Store) ReplaceUnknownNames(ctx, client string, names []UnknownName, now time.Time) error` (one transaction: delete the client's rows, insert);
  - `POST /api/v1/unknown-names` (client key; body `{"names": [UnknownName…]}`, decoded as a stream; places must be in `server_header`, `powered_by`, `generator`, `mail_greeting`, `browser_page`; `normalized` must equal `names.Normalize(name)`; 400 names the first bad entry by index);
  - `GET /api/unknown-names?q=&place=&sort=domains|name|last_seen&page=` (session) — one row per normalized name across clients, with the clients that sent it and the sum of domains; `GET /api/unknown-names/{normalized}` with each client's row;
  - the page: search, place filter, sort, paging, a row opens the detail with the sample.

- [ ] **Step 1: Write the failing tests:** `TestAListReplacesOnlyItsClientsNames`; `TestAnUnknownPlaceIsRefused`; `TestAWrongNormalizedIsRefused`; `TestAnAgentKeyCannotSendNames` (covered by Task 4's role test, repeat for this route); `TestUnknownNamesListSearchFilterSortPage`; `TestTwoClientsOneRow`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `make test`, `pnpm --dir web test` — PASS.
- [ ] **Step 5: Commit** `unknown names: clients send their list, the admin lists them`.

### Task 10: Proposals

**Files:**
- Create: `internal/db/migrations/0012_proposals.up.sql`, `.down.sql`; `internal/db/queries/proposals.sql`; `internal/store/proposals.go`; `internal/api/proposals.go`; `web/src/routes/proposals/+page.svelte`, `+page.ts`, `web/src/routes/proposals/[id]/+page.svelte`
- Modify: `internal/api/server.go`, navigation
- Test: `internal/store/proposals_test.go`, `internal/api/proposals_test.go`, vitest

**Interfaces:**
- Consumes: `Store.WriteLocalDefinition`, `local.CheckGoPatterns`, `local.Product`, `Store.SetReplacedBy`, `catalog.Service` (merge + publish after an accept).
- Produces:
  - table `proposals` = PulsarProtect's `software_proposals` (its migration 0081, copied with its comments) with `product_key` (central key; for a new product the key it would get is unknown, so a new product's proposal carries `product_key = ''` and `name`), plus `kind TEXT NOT NULL CHECK (kind IN ('definition','replacement'))`, `name TEXT NOT NULL DEFAULT ''`, `normalized_name TEXT NOT NULL DEFAULT ''` (Go's `names.Normalize(name)`, computed by `Propose`), `replaced_by TEXT NOT NULL DEFAULT ''`, `imported_from TEXT NOT NULL DEFAULT ''`, `imported_id BIGINT`; one open proposal per product by two partial unique indexes: `(product_key) WHERE state = 'open' AND product_key <> ''` and `(normalized_name) WHERE state = 'open' AND product_key = ''`; `UNIQUE (imported_from, imported_id)`;
  - `(*Store) Propose(ctx, p NewProposal, by string, now time.Time) (int64, error)`: a `definition` is decoded as `local.Product` and checked with `CheckGoPatterns`; `seen_definition` and `seen_mark` are the product's current `local` record and mark (`''` when none);
  - `(*catalog.Service) Accept(ctx, id int64, by string) (published int64, err error)`: **one transaction** — refuse when the product's current `local` record or mark differs from `seen_*` (`ErrProposalStale`), compile the patterns again, write with `WriteLocalDefinition` (record key = the `local` record key of `product_key` when it has one; for a new product the first free `local` record key among `slug(name)`, `slug(name)-2`, `slug(name)-3`, … — never an existing record's key; the merge gives the product its real key), or `SetReplacedBy` for a `replacement`; mark accepted; `Store.Merge` with the import id — **commit**; then `Publish` outside the transaction. A bucket outage never rolls back a person's accept: the publish failure leaves `pending` true (Task 7) and the answer says "accepted; publishing will be retried";
  - `(*Store) Reject(ctx, id int64, by, reason string, now time.Time) error` (reason required);
  - `(*Store) ImportProposals(ctx, client string, ps []ImportedProposal) (int, error)` — PulsarProtect's switch sends its `software_proposals` once; each row keeps its state, times, `decided_by`, `reject_reason`; `imported_from = client`; a row already imported (same client and original id) is skipped;
  - routes: `GET /api/proposals?state=&q=&page=`, `GET /api/proposals/{id}`, `POST /api/proposals/{id}/accept`, `POST /api/proposals/{id}/reject` (session); `POST /api/v1/proposals/import` (client key).

- [ ] **Step 1: Write the failing tests:** `TestAcceptWhileUnchanged` (writes the definition, a new mark, a new published version); `TestAcceptRefusedWhenTheProductChanged`; `TestOneOpenProposalPerProduct`; `TestOneOpenProposalPerNewProductName` (`Foo` and `foo ` as new products → the second is refused); `TestANewProductNeverOverwritesALocalRecord` (a `local` record `foo` exists for another product → the accepted new `Foo` is written as `foo-2`); `TestAnAcceptSurvivesABucketOutage` (failing bucket: the proposal is accepted, the definition written, `pending` true); `TestRejectNeedsAReason`; `TestAProposalWithAPatternGoCannotCompileIsRefused` (at proposing, and at accepting when the stored one was changed); `TestAReplacementProposalSetsReplacedBy`; `TestImportedProposalsKeepTheirStateAndAreImportedOnce`; API and page tests for the list, detail, accept and reject.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `make test`, `pnpm --dir web test` — PASS.
- [ ] **Step 5: Commit** `proposals: agents propose, a person accepts or rejects; an accept is a new version`.

### Task 11: MCP

**Files:**
- Create: `internal/mcp/server.go`, `internal/mcp/tools.go` (copied in shape from `pulsarprotectmail/internal/mcpserver/server.go` and `tools.go`)
- Modify: `internal/api/server.go` (`/api/mcp` behind `keyed("agent", …)`)
- Test: `internal/mcp/tools_test.go`

**Interfaces:**
- Consumes: `Store.Entries`, `Store.Entry`, unknown names and proposals store functions, `Store.Propose`.
- Produces: tools `list_unknown_names {q, place, page}`, `get_unknown_name {normalized}`, `search_entries {q, page}` (living and retired, with `replaced_by`), `get_entry {key}` (fields, names, aliases, services, rules with source), `propose_definition {product_key | name, definition, reason, source_url}`, `propose_replacement {retired_key, replaced_by, reason, source_url}`, `list_proposals {state, product_key, page}` (decided ones with the reject reason). `proposed_by` is the agent key's name. No tool accepts, rejects or writes anything else.

- [ ] **Step 1: Write the failing tests:** one per tool (shape and paging), `TestNoToolDecides` (the tool list has no accept or reject), `TestProposedByIsTheKeyName`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** `make test` — PASS.
- [ ] **Step 5: Commit** `mcp: agents read entries and unknown names and propose; nothing else`.

### Task 12: Server timeouts and the deploy files

**Files:**
- Create: `deploy/compose.yml`, `deploy/README.md`
- Modify: `cmd/pulsarcatalog/serve.go`, `Makefile`, `README.md`
- Test: `cmd/pulsarcatalog/serve_test.go`

**Interfaces:**
- Produces: `http.Server` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout` set from a measurement: run the largest list page (Entries, no filter, sorted by detections), the largest entry page (the product with the most rules), the unknown-names POST with PulsarProtect's largest list as measured in plan 2b's dry run (until then the dev database's unknown names), and an accept, against the dev database; each timeout is 10× the slowest measured request of its kind, written with the measurement in a comment. The listen address comes from `PC_LISTEN` (the server's tailnet address); `serve` keeps its warning for a non-loopback address only when it is not a tailnet address (100.64.0.0/10 or fd7a:115c:a1e0::/48).
- `deploy/compose.yml`: the service and its Postgres 18, volumes, env file path, no published ports but the tailnet listen; `deploy/README.md`: first deploy steps (Task 14), `tailscale serve` for TLS, the keys to create (`key-add pulsarprotect -role client`, an agent key), restore of a backup (`pg_restore`), and how to run `pull-prod`.

- [ ] **Step 1: Write the failing test** `TestServerHasItsTimeouts` (the constructed server's four timeouts are the named constants, none zero) and `TestATailnetAddressIsNotWarnedAbout`.
- [ ] **Step 2: Measure** (written into the constants' comments). **Step 3: Implement.** **Step 4: Run** `make test` — PASS.
- [ ] **Step 5: Commit** `serve: timeouts from measured requests; deploy files for the companycollect server`.

### Task 13: The whole check

- [ ] **Step 1:** `make check` (fmt, `go vet ./...`, `staticcheck ./...`, sqlc diff, tests at `-p 2`, web build and tests) — Expected: PASS.
- [ ] **Step 2:** On the dev database: apply `definitions/`, import the four sources as in stage 1 (`registry -file` with the snapshot file), confirm one published version in a `fileblob` bucket under the scratch directory, read its `latest.json`, unzip the snapshot, and check: product count equals the living + retired products, `rules` has no page method, `page_rules.technologies` has `Apache Tomcat` with its local pattern, `Report.LeftOut` is listed. Write the numbers into the spec's "Measured" line.
- [ ] **Step 3: The two fixtures plan 2b's Task 1 copies**, each published into a scratch `fileblob` bucket from a fresh test database and copied out as `small.json.gz` and `baseline.json.gz` (with their `latest.json` beside them as `small.latest.json` and `baseline.latest.json`), plus a `README.md` with this repository's commit and the counts of products, rules and page technologies of each:
  - `small`: the stage 1 test fixtures (fork copy, registry snapshot fixture, companycollect fixture) and `definitions/`;
  - `baseline`: `import registry -file /Users/graovic/pulsarpoint/pulsarprotectmail/internal/provrecon/baseline/provider-recon-baseline.json.gz`, the companycollect fixture, `definitions/` (no Wappalyzer).
  Put them under `testdata/published/` in this repository.
- [ ] **Step 4: Commit** the fixtures and any measurement text. Nothing is merged, pushed or deployed by the executor.

### Task 14: First deploy (the owner's steps; the executor writes them, does not run them)

Written into `deploy/README.md` in Task 12, in this order, each the owner's to run:
1. In `pulsarprotectmail`: `make catalog-pull-prod`, commit.
2. Copy `catalogue/products/*.json` from that commit into `definitions/products/` again (and the Tomcat and protocol files if changed); commit.
3. Build and start on the companycollect server (`deploy/compose.yml`), `user-add`, `key-add pulsarprotect -role client`, an agent key.
4. `import wappalyzer` (button), wait for the schedules' first registry and companycollect imports; confirm version 1 in the bucket.
5. Try a backup restore into a scratch database once.

## Self-review notes

- Spec sections 1 (server, sources, schedules, backups, keys), 2 (local, apply, accept, pull, guard, Go patterns), 3 (publishing, format, measurement), 5 (replaced by), 6 (unknown names, proposals, MCP) and the PulsarCatalog tests of 13 each have a task. Masking, layer 2 and everything in PulsarProtect is plan 2b.
- `Store.Import` is never used for `local` (Task 2); every other source keeps it.
