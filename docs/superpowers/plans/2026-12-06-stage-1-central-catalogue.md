# PulsarCatalog stage 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new service that holds every vendor, product, service and detection rule of four sources in one Postgres database and shows them in one admin list, read only.

**Architecture:** Importers store each source's records as they came (`source_records`). A pure merge function joins them into vendors → products → services → detections and the store writes the result in one transaction, remembering keys. A Go binary serves a JSON API and an embedded SvelteKit admin; local users sign in.

**Tech Stack:** Go 1.26, Postgres 18, sqlc, golang-migrate, pgx/v5 through `database/sql`, gocloud.dev/blob (S3), SvelteKit 3 + Svelte 5 (static adapter), Tailwind 4, shadcn-svelte, vitest, pnpm, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-06-stage-1-central-catalogue-design.md` (read it first; section numbers below are its).

## Global Constraints

- Repository: `/Users/graovic/pulsarpoint/pulsarcatalog`, module `github.com/pulsarpoint/pulsarcatalog`, binary `pulsarcatalog`. Work on branch `stage-1` after the first commit; merge into `main` only on the owner's word; never push.
- The checkouts `/Users/graovic/pulsarpoint/pulsarprotectmail` and `/Users/graovic/pulsarpoint/ppoint/companycollect` are **read only**. Code is copied out of them, nothing is written into them.
- Never use PulsarProtect's Postgres containers (ports 55433, 55434). This repository has its own: dev on 55443, tests on 55444 (in memory).
- No key, token, bucket name or endpoint, or database address in a log, an error text, an API answer, a test's output or an import report. `import registry -bucket` against the real bucket is run by the owner, not by an agent.
- One import is one transaction. One merge is one transaction.
- No silent join: every join not by the exact same name and every disagreement goes into the report.
- A product or vendor key never changes and is never given to another.
- A service's display name never joins or takes a product row.
- A rule no scanner evaluates is stored with `evaluated = false` and is in no count of detections.
- Every list filters, searches, sorts and pages in SQL; 50 rows a page.
- No cap or timeout without a measured largest real case written beside it.
- Read only: no endpoint or page changes an entry, a vendor or a rule.
- Environment variables are prefixed `PC_`: `PC_DATABASE_URL`, `PC_LISTEN` (default `127.0.0.1:9020`), `PC_TEST_DATABASE_URL`, `PC_REGISTRY_S3_ENDPOINT`, `PC_REGISTRY_S3_REGION`, `PC_REGISTRY_S3_BUCKET`, `PC_REGISTRY_S3_ACCESS_KEY`, `PC_REGISTRY_S3_SECRET_KEY`.

## Review Focus

1. **A Wappalyzer rule in a shape the parser does not know** (a number, a nested list). Expected: that one rule is skipped and named in the report; the technology's other rules and the rest of the fork import. Test in Task 4.
2. **A NUL character or invalid UTF-8 inside a source's text.** Postgres refuses `\u0000` in JSONB. Expected: the import fails with an error that names the source, the kind and the record's key, and writes nothing. Test in Task 3.
3. **Two commands at once** (two imports, or an import and a merge). Expected: the second waits for the first; neither sees half of the other. Test in Task 11.
4. **A search text with `%` or `_`, and a page number of 0, -1 or 9223372036854775807.** Expected: the text is matched literally; the page becomes 1. Tests in Task 13.
5. **A checkout directory that is the wrong one or lacks a file.** Expected: an error naming the missing path, nothing written, the source's records as they were. Tests in Tasks 6 and 7.

## Plan rulings (where the spec is silent)

- **PulsarProtect product files:** `vendor` (a free text), `provider_key`, `provider_layer`, `eol_slug` and `deprecated` are not carried into the joined tables; they stay in the raw record. `layer` is not carried (spec).
- **CPE** is stored as two columns, `cpe_vendor` and `cpe_product`, so sources can be compared (Wappalyzer's `cpe:2.3:a:V:P:…` is parsed with PulsarProtect's `parseCPE`).
- **A product's declared names** are kept in `product_names`; the identity rule's "names a row carried" reads that table.
- **Denormalised columns** on `products` (`sources`, `methods`, `detection_count`, `service_count`, `disagreement_count`) are written by the merge so the list's filters are plain SQL.
- **`imports.status`** is `imported`, then `merged` or `merge_failed`. `pulsarcatalog merge` alone writes an `imports` row with source `merge`.
- **One detection row per leaf pattern** of a Wappalyzer rule (this is how 15,874 was counted): a string is one, a list one per item, a map one per value, a DOM object one per check.
- **`constraints`** holds what narrows a match and is part of the fingerprint; **`attributes`** holds the rest (priority, note, source URL, purpose) and is not.
- **Import and merge take one advisory lock**, so two commands run one after the other.
- **An empty slug** is `tech` (PulsarProtect's `Slug`), then the numbering applies.
- **A registry service with `removed_at`** stays in the raw record and makes no service, product or detection (the snapshot of 2026-12-06 has none).
- **Fixtures** live in the top-level `testdata/` and are found with `testdata.Path`, so the source, store and command tests share them.

## File Structure

```
go.mod  Makefile  compose.dev.yml  Dockerfile  README.md  .gitignore
cmd/pulsarcatalog/main.go        command dispatch, exit codes
cmd/pulsarcatalog/serve.go       the HTTP server
cmd/pulsarcatalog/imports.go     import <source>, merge
cmd/pulsarcatalog/users.go       user-add, user-password
internal/config/config.go        PC_* settings
internal/db/db.go migrate.go     pools, embedded migrations
internal/db/migrations/          0001_base, 0002_catalogue
internal/db/queries/ dbq/        sqlc
internal/db/dbtest/              a migrated database per test
internal/names/names.go          Normalize, Slug
internal/source/source.go        Record, Batch, the source names
internal/sources/wappalyzer/     fetch.go github.go read.go parse.go
internal/sources/registry/       model.go read.go
internal/sources/companycollect/ read.go
internal/sources/pulsarprotect/  read.go
internal/merge/                  types.go identity.go vendors.go fields.go detections.go report.go merge.go
internal/store/                  store.go imports.go merged.go lists.go users.go
internal/httpx/                  json.go password.go token.go limit.go
internal/api/                    server.go auth.go entries.go vendors.go detections.go imports.go
internal/webui/webui.go dist/    the built admin, embedded
web/                             the SvelteKit app
testdata/testdata.go             Path(elem ...string) string
testdata/                        fork-mini/ registry/ companycollect/ pulsarprotect/
```

## Shared types (every task uses these names)

```go
// internal/source
const (Wappalyzer = "wappalyzer"; Registry = "registry"; CompanyCollect = "companycollect"; PulsarProtect = "pulsarprotect")
var FieldOrder = []string{PulsarProtect, CompanyCollect, Wappalyzer}            // a product's fields
var NameOrder  = []string{PulsarProtect, CompanyCollect, Wappalyzer, Registry}  // the spelling a joined product carries
type Record struct { Kind, Key string; Document json.RawMessage }
type Batch  struct { Source, Version string; Records []Record }
```

Record kinds and keys:

| Source | Kind | Key | Document |
|---|---|---|---|
| wappalyzer | `technology` | the name | the technology's JSON object as the fork has it |
| wappalyzer | `category`, `group` | the id | the object |
| registry | `provider` | the slug | `{"document": <provider-recon/v1 document with every service's evidence.ip_ranges emptied>, "ranges": {"<service_key>": {"active": N, "feeds": ["<collector>", …]}}}` |
| companycollect | `technology` | the name | the object |
| companycollect | `category` | the id | the object |
| companycollect | `vendor` | the vendor key | the object |
| companycollect | `technology_vendor` | the technology name | `{"vendor": "<key>"}` |
| companycollect | `technology_alias` | the alias | the object |
| companycollect | `dns_signal` | `<technology>#<first 12 hex of SHA-256 of the signal's canonical JSON>` | the signal as JSON |
| pulsarprotect | `product` | the file's key | the file's JSON |
| pulsarprotect | `html_pattern` | the technology name | `{"patterns": […]}` |
| pulsarprotect | `protocol_mark` | the technology name | `{}` |

```go
// internal/merge
type Known struct { Products []KnownProduct; VendorKeys []string }
type KnownProduct struct { Key, IdentityKey, Name string; Names []string; Retired bool }

type Result struct {
	Vendors    []Vendor
	Products   []Product   // the living ones; a known product that is not here retires
	Categories []Category
	Detections []Detection
	Report     Report
}
type Vendor struct {
	Key, Name, Description, Website, Country, Icon string
	CPEVendors, ProviderKeys, Aliases, Sources []string
	Fields []FieldValue
}
type Product struct {
	Key, IdentityKey, Name string
	NameFrom  string // "product" or "service"
	Names     []DeclaredName
	VendorKey string // "" = none
	Description, Website, Icon, CPEVendor, CPEProduct string
	Pricing   []string
	SaaS, OSS *bool
	Protocol  bool
	Categories []int
	Aliases   []Alias
	Relations []Relation
	Services  []Service
	Sources   []string
	Records   []SourceRef
	Fields    []FieldValue
}
type DeclaredName struct{ Name, Source string }
type SourceRef struct{ Source, Kind, Key string }
type Alias struct{ Name, Source string }
type Relation struct { Kind, Target string; Confidence *int; Version string } // Kind: implies, requires, requiresCategory, excludes
type Service struct {
	Key, DisplayName string
	Types, Traits, LegacyKeys []string
	Guidance json.RawMessage // help_url, host_hint, fix_text, spf_include
	RangeCount int; RangeFeeds []string
}
type FieldValue struct { Field, Source, Value string; Wins bool }
type Category struct { ID int; Name string; Groups []string; Priority int; Source string }
type Detection struct {
	ProductKey, ServiceKey string // ServiceKey "" = belongs to no service
	Source, Method, Subject, MatcherType, Pattern string
	Constraints, Attributes json.RawMessage // "{}" when empty
	Confidence *float64
	VersionCapture, Raw string
	Evaluated bool
	RecordKind, RecordKey string
}
func (d Detection) Fingerprint() string // hex SHA-256 of ProductKey, ServiceKey, Source, Method, Subject, MatcherType, Pattern, canonical Constraints, joined by "\x00"
func Merge(records map[string][]source.Record, known Known) (Result, error) // records by source
```

---

### Task 1: The repository, its databases and the command frame

**Files:**
- Create: `go.mod`, `.gitignore`, `Makefile`, `compose.dev.yml`, `README.md`, `cmd/pulsarcatalog/main.go`, `internal/config/config.go`, `internal/db/db.go`, `internal/db/migrate.go`, `internal/db/sqlc.yaml`, `internal/db/migrations/0001_base.up.sql`, `internal/db/dbtest/dbtest.go`, `testdata/testdata.go`
- Test: `internal/db/db_test.go`, `cmd/pulsarcatalog/main_test.go`

**Interfaces:**
- Produces: `db.Open(ctx, dsn string) (*sql.DB, error)`, `db.Migrate(ctx, dsn string) error`, `dbtest.New(t testing.TB) string` (the DSN of a fresh migrated database), `testdata.Path(elem ...string) string` (the absolute path of a fixture under the repository's `testdata/`, from `runtime.Caller`), `config.Load() (*config.Config, error)` with fields `DatabaseURL`, `Listen`, `RegistryS3 struct{Endpoint, Region, Bucket, AccessKey, SecretKey string}`; `run(ctx, args []string, stdin io.Reader, stdout, stderr io.Writer) int` in `main.go` with exit status 2 and the line `pulsarcatalog: unknown command "X"` for an unknown command.

- [ ] **Step 1: Create the repository.** `git init -b main` in `/Users/graovic/pulsarpoint/pulsarcatalog`; `.gitignore` with `web/node_modules`, `web/.svelte-kit`, `internal/webui/dist/*` except `.keep`, `/bin`, `.env`. Commit the two documents in `docs/` as the first commit on `main`, then `git checkout -b stage-1`.

- [ ] **Step 2: `compose.dev.yml` and `Makefile`.** Project name `pulsarcatalog-dev`. Service `postgres` (image `postgres:18`, user, password and database `pc`, port `127.0.0.1:${PC_DEV_PG_PORT:-55443}:5432`, a named volume). Service `postgres-test` copied from `pulsarprotectmail/compose.dev.yml` (in memory, `fsync=off`), user `pc`, port `127.0.0.1:${PC_TEST_PG_PORT:-55444}:5432`, tmpfs size `1g`. Makefile targets: `dev-db`, `test-db`, `gen` (`cd internal/db && sqlc generate`), `fmt-check`, `test` (`go test -count=1 ./...`), `check` (gofmt, `go vet ./...`, `staticcheck ./...`, `sqlc diff`, `go test -count=1 ./...`, and from Task 15 `pnpm --dir web check` and `pnpm --dir web test`).

- [ ] **Step 3: Write the failing test `internal/db/db_test.go`.**

```go
func TestMigrateGivesTheBaseTables(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil { t.Fatal(err) }
	defer d.Close()
	for _, table := range []string{"imports", "source_records", "users", "sessions"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_name = $1`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s: %d (%v)", table, n, err)
		}
	}
}
```

- [ ] **Step 4: Run it.** `make test-db && go test -count=1 ./internal/db/` — Expected: FAIL, the packages do not exist.

- [ ] **Step 5: Implement.** Copy `internal/db/db.go` (only `Open` with one pool; no reader pool), `migrate.go` (embedded migrations with golang-migrate; `MigrationsHash`) and `dbtest` from PulsarProtect and reduce them. In `dbtest`: default server `postgres://pc:pc@127.0.0.1:55444/postgres?sslmode=disable`, env `PC_TEST_DATABASE_URL`, template name `pc_template_<hash>`, advisory lock key `7050111`. `0001_base.up.sql`:

```sql
CREATE TABLE imports (
    id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    source      TEXT NOT NULL CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'pulsarprotect', 'merge')),
    version     TEXT NOT NULL,
    started_at  TIMESTAMPTZ(3) NOT NULL,
    finished_at TIMESTAMPTZ(3),
    imported_by TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('imported', 'merged', 'merge_failed')),
    counts      JSONB NOT NULL DEFAULT '{}',
    report      JSONB NOT NULL DEFAULT '{}',
    error       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE source_records (
    source       TEXT NOT NULL,
    kind         TEXT NOT NULL,
    key          TEXT NOT NULL,
    document     JSONB NOT NULL,
    content_hash TEXT NOT NULL,
    import_id    BIGINT NOT NULL REFERENCES imports (id),
    PRIMARY KEY (source, kind, key)
);
CREATE TABLE users (
    id            BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ(3) NOT NULL
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ(3) NOT NULL
);
```

- [ ] **Step 6: The command frame, test first.** `cmd/pulsarcatalog/main_test.go`: `run(ctx, []string{"nope"}, …)` returns 2 with stderr exactly `pulsarcatalog: unknown command "nope"\n` and empty stdout; `run(ctx, nil, …)` prints a usage that names `serve`, `import`, `merge`, `user-add`, `user-password` and returns 2. Implement `main.go` and `config.Load`.

- [ ] **Step 7: Run.** `go test -count=1 ./...` — Expected: PASS. `gofmt -l .` prints nothing; `go vet ./...` is clean.

- [ ] **Step 8: Commit.** `git add -A && git commit -m "the repository: databases, migrations, the command frame"`

---

### Task 2: Names

**Files:**
- Create: `internal/names/names.go`
- Test: `internal/names/names_test.go`

**Interfaces:**
- Produces: `names.Normalize(name string) string` (NFKC, case fold, single spaces), `names.Slug(name string) string`.

- [ ] **Step 1: Write the failing test.**

```go
func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"SendGrid": "sendgrid", "  Plain   PRODUCT ": "plain product", "Cafe\u0301": "caf\u00e9" /* e + combining accent becomes one letter */, "ＡＢＣ": "abc",
	} {
		if got := names.Normalize(in); got != want { t.Errorf("Normalize(%q) = %q, want %q", in, got, want) }
	}
}
func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Apache HTTP Server": "apache-http-server", "Microsoft ASP.NET": "microsoft-asp-net", "titan.sending": "titan-sending",
		"Spin.js": "spin-js", "spin.js": "spin-js", "日本語": "tech",
	} {
		if got := names.Slug(in); got != want { t.Errorf("Slug(%q) = %q, want %q", in, got, want) }
	}
}
```

- [ ] **Step 2: Run.** `go test ./internal/names/` — Expected: FAIL, undefined.
- [ ] **Step 3: Implement** by copying `Normalize` from `pulsarprotectmail/internal/software/keys.go` and `Slug` from `internal/software/bundle/bundle.go`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "names: the normalised form and the key rule"`

---

### Task 3: Raw records: storing one source's batch

**Files:**
- Create: `internal/source/source.go`, `internal/store/store.go`, `internal/store/imports.go`, `internal/db/queries/imports.sql`
- Test: `internal/store/imports_test.go`

**Interfaces:**
- Consumes: `db.Open`, `dbtest.New`.
- Produces: `store.New(d *sql.DB) *Store`; `(*Store) Import(ctx, b source.Batch, by string, now time.Time) (ImportResult, error)` with `ImportResult{ID int64; Added, Changed, Removed, Unchanged int}`; `(*Store) Records(ctx) (map[string][]source.Record, error)` (all records, by source, sorted by kind and key); `(*Store) Imports(ctx, page int64) ([]ImportRow, bool, error)`; `(*Store) ImportByID(ctx, id int64) (ImportRow, error)`; `store.ErrNotFound`; `lockCatalogue = 7050201` (the advisory transaction lock both `Import` and the merge of Task 11 take).

- [ ] **Step 1: Write the failing tests** in `imports_test.go`:

```go
func TestImportReplacesTheSourcesRecords(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	rec := func(kind, key, doc string) source.Record { return source.Record{Kind: kind, Key: key, Document: json.RawMessage(doc)} }
	first, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{
		rec("technology", "Nginx", `{"cats":[22]}`), rec("technology", "Gone", `{}`), rec("category", "22", `{"name":"Web servers"}`)}}, "cli", at)
	if err != nil || first.Added != 3 { t.Fatalf("first: %+v %v", first, err) }
	other, _ := st.Import(ctx, source.Batch{Source: source.Registry, Version: "r1", Records: []source.Record{rec("provider", "acme", `{}`)}}, "cli", at)
	second, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{
		rec("technology", "Nginx", `{"cats":[22,64]}`), rec("technology", "New", `{}`), rec("category", "22", `{"name":"Web servers"}`)}}, "cli", at)
	if err != nil || second.Added != 1 || second.Changed != 1 || second.Removed != 1 || second.Unchanged != 1 {
		t.Fatalf("second: %+v %v", second, err)
	}
	all, _ := st.Records(ctx)
	if len(all[source.Wappalyzer]) != 3 || len(all[source.Registry]) != 1 || other.ID == second.ID { t.Fatalf("records: %+v", all) }
}

// Review Focus 2: text Postgres cannot store fails the whole import and names the record.
func TestImportRefusesTextTheDatabaseCannotStore(t *testing.T) {
	st := newStore(t)
	good := source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{{Kind: "technology", Key: "Nginx", Document: json.RawMessage(`{}`)}}}
	if _, err := st.Import(t.Context(), good, "cli", at); err != nil { t.Fatal(err) }
	bad := source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{
		{Kind: "technology", Key: "Other", Document: json.RawMessage(`{}`)},
		{Kind: "technology", Key: "Broken", Document: json.RawMessage(`{"description":"a\u0000b"}`)}}}
	_, err := st.Import(t.Context(), bad, "cli", at)
	if err == nil || !strings.Contains(err.Error(), `wappalyzer technology "Broken"`) { t.Fatalf("err = %v", err) }
	all, _ := st.Records(t.Context())
	if len(all[source.Wappalyzer]) != 1 || all[source.Wappalyzer][0].Key != "Nginx" { t.Fatalf("the failed import changed the records: %+v", all) }
}
```

Also: an unknown source name is an error; a batch without records is an error ("the source gave no records": an empty source is a failed read, not a source that lost everything).

- [ ] **Step 2: Run.** `go test -count=1 ./internal/store/` — Expected: FAIL, undefined.
- [ ] **Step 3: Implement.** One transaction: `SELECT pg_advisory_xact_lock(7050201)`, insert the `imports` row with status `imported`, compare each record's SHA-256 of its document with the stored hash, upsert the changed and new ones, delete the source's records that are not in the batch, write the counts. A document is checked before it is sent: valid JSON, valid UTF-8, no `\u0000`; the error is `<source> <kind> "<key>": <what>`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "raw records: one source's batch replaces that source's records in one transaction"`

---

### Task 4: The Wappalyzer source

**Files:**
- Create: `internal/sources/wappalyzer/fetch.go`, `github.go`, `read.go`, `parse.go`, and at the top level `testdata/fork-mini/src/{technologies/a.json,technologies/n.json,categories.json,groups.json}`
- Test: `internal/sources/wappalyzer/read_test.go`, `parse_test.go`, `fetch_test.go`

**Interfaces:**
- Produces:
  - `Fetch(ctx, client *http.Client, baseURL, ref, dir string) (fs.FS, error)` and `Newest(ctx, client, apiBase string) (Commit, error)`, copied from `pulsarprotectmail/internal/software/bundle/{fetch.go,github.go}` with their tests, including the size check written as `h.Size < 0 || h.Size > maxUnpacked-total`.
  - `Read(fsys fs.FS, commit string) (source.Batch, []string, error)`: the batch (version = the 40-hex commit) and warnings.
  - `Parse(name string, doc json.RawMessage) (Technology, []string, error)`: the second value is the rules it did not understand.

```go
type Technology struct {
	Name, Description, Website, Icon, CPEVendor, CPEProduct string
	Cats []int; Pricing []string; SaaS, OSS *bool
	Rules []Rule; Relations []Relation
}
type Rule struct { Method, Subject, Pattern, VersionCapture, Raw string; Confidence *int }
type Relation struct { Kind, Target, Version string; Confidence *int }
var Evaluated = map[string]bool{"cookies": true, "dom": true, "js": true, "headers": true, "html": true, "text": true, "css": true,
	"url": true, "xhr": true, "meta": true, "scriptSrc": true, "scripts": true,
	"dns": false, "robots": false, "certIssuer": false, "probe": false}
```

- [ ] **Step 1: Make the fixture.** `testdata/fork-mini` holds two technology files with at least one rule of each of the 16 kinds in `Evaluated`, in every shape the fork uses: a string, a list, a map of name to pattern (`headers`, `cookies`, `meta`, `js`), a map of name to list (`dns`: record type to patterns), and `dom` as a string, a list, and an object `{selector: {exists, text, properties: {…}, attributes: {…}}}`. Include tags `\;confidence:50` and `\;version:\1`, relations `implies` (one with `\;confidence:50`), `requires`, `requiresCategory`, `excludes`, a `pricing` list, `saas`, `oss`, a `cpe`, one exact repeat of a `scriptSrc` pattern, and one rule whose value is a number.

- [ ] **Step 2: Write the failing tests.**

```go
func TestParseSplitsTheTagsOffAPattern(t *testing.T) {
	tech, odd, err := wappalyzer.Parse("Nginx", json.RawMessage(`{"cats":[22],"headers":{"Server":"nginx(?:/([\\d.]+))?\\;version:\\1"},
		"html":["<nginx>\\;confidence:50","plain"],"implies":["PHP\\;confidence:50","Lua"],"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`))
	if err != nil || len(odd) != 0 { t.Fatal(err, odd) }
	want := []wappalyzer.Rule{
		{Method: "headers", Subject: "Server", Pattern: `nginx(?:/([\d.]+))?`, VersionCapture: `\1`, Raw: `nginx(?:/([\d.]+))?\;version:\1`},
		{Method: "html", Pattern: "<nginx>", Confidence: ptr(50), Raw: `<nginx>\;confidence:50`},
		{Method: "html", Pattern: "plain", Raw: "plain"},
	}
	if !reflect.DeepEqual(tech.Rules, want) { t.Fatalf("rules:\n%+v\nwant\n%+v", tech.Rules, want) }
	if tech.CPEVendor != "f5" || tech.CPEProduct != "nginx" { t.Fatalf("cpe %q %q", tech.CPEVendor, tech.CPEProduct) }
	if !reflect.DeepEqual(tech.Relations, []wappalyzer.Relation{{Kind: "implies", Target: "PHP", Confidence: ptr(50)}, {Kind: "implies", Target: "Lua"}}) {
		t.Fatalf("relations: %+v", tech.Relations)
	}
}
```

  More cases, one test each: `dom` in its three shapes gives subjects `div.x` (exists), `div.x | text`, `div.x | attr:href`, `div.x | prop:value`; `dns` gives subject `TXT`; `js`, `cookies`, `meta` give the name as subject; rules come out sorted by method, subject, pattern; **Review Focus 1:** `{"html": 5, "headers": {"Server": "x"}}` gives the header rule and `odd == []string{"html"}`, no error. `Read` on the fixture: the batch has one `technology` record per technology, the `category` and `group` records, version = the commit passed in; a technologies file that is not JSON is an error naming the file; a commit that is not 40 hex is an error.

- [ ] **Step 3: Run.** `go test ./internal/sources/wappalyzer/` — Expected: FAIL, undefined.
- [ ] **Step 4: Implement.** `Read` walks `src/technologies/*.json`, `src/categories.json`, `src/groups.json` and stores each object unchanged. `Parse` is new code (PulsarProtect's `bundle.Read` reads no rules): tags are split at `\;`; a rule value is walked by shape as in "Plan rulings".
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit.** `git commit -am "wappalyzer: fetch a commit of the fork, read it, parse a technology's rules and relations"`

---

### Task 5: The registry source

**Files:**
- Create: `internal/sources/registry/model.go` (copy of `pulsarprotectmail/internal/provrecon/model/document.go`, the types only), `read.go`, and at the top level `testdata/registry/snapshot.json.gz` (copy of `pulsarprotectmail/internal/provrecon/baseline/provider-recon-baseline.json.gz`, 27 KB), `testdata/registry/small.json`
- Test: `internal/sources/registry/read_test.go`

**Interfaces:**
- Produces: `ReadFile(path string) (source.Batch, error)` (a `.json` or `.json.gz` snapshot `{format, run_id, published_at, documents}`); `ReadBucket(ctx, b *blob.Bucket) (source.Batch, error)` (reads `changes/index.json`, then `providers/<slug>/latest.json` for each of its `providers`; the version is the newest run's `run_id` and `published_at`); `OpenBucket(cfg config.RegistryS3) (*blob.Bucket, error)`; `Decode(doc json.RawMessage) (Provider, error)` with `Provider{Document Document; Ranges map[string]RangeSummary}` and `RangeSummary{Active int; Feeds []string}`.

- [ ] **Step 1: Write the failing tests.**

```go
func TestReadFileGivesOneRecordPerProvider(t *testing.T) {
	b, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil { t.Fatal(err) }
	services := 0
	for _, r := range b.Records {
		p, err := registry.Decode(r.Document)
		if err != nil || r.Kind != "provider" || r.Key != p.Document.Slug { t.Fatalf("%s: %v", r.Key, err) }
		services += len(p.Document.Services)
	}
	if b.Source != source.Registry || b.Version == "" || len(b.Records) != 185 || services != 274 {
		t.Fatalf("version %q, %d providers, %d services; want 185 and 274", b.Version, len(b.Records), services)
	}
}
```

  More: `small.json` has a provider with two address ranges from the collector `azure` (one active, one removed) and one from `bgp`: its record has `ranges == {"acme.cloud": {Active: 2, Feeds: ["azure", "bgp"]}}` and the stored document has no range. `ReadBucket` against a `memblob` bucket filled with an index and two documents gives the two records; an index that names a provider whose `latest.json` is missing is an error that names the slug and returns no batch; a slug that is not a plain name (`../x`) is refused.

- [ ] **Step 2: Run.** Expected: FAIL, undefined.
- [ ] **Step 3: Implement.** The document is decoded with unknown fields allowed and stored again with the ranges emptied. `OpenBucket` uses `gocloud.dev/blob/s3blob` as `pulsarprotectmail/internal/blobstore/blobstore.go` `OpenS3` does (path-style addressing for an S3-compatible store). No error text contains the endpoint, the bucket or a key: bucket errors are wrapped as `registry bucket: <operation> <object key>: <kind of failure>`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "registry: read provider-recon's documents from a snapshot file or the bucket"`

---

### Task 6: The companycollect source

**Files:**
- Create: `internal/sources/companycollect/read.go`, and at the top level `testdata/companycollect/` (a small tree in the checkout's shape)
- Test: `internal/sources/companycollect/read_test.go`

**Interfaces:**
- Produces: `Read(dir string) (source.Batch, error)`; decoders `Technology`, `Vendor`, `Signal` structs with `DecodeTechnology(doc)`, `DecodeVendor(doc)`, `DecodeSignal(doc)`.

```go
const CustomDir = "corpscout/services/dagster_v3/src/dagster_v3/defs/technology_catalog/custom"
const SignalsFile = "corpscout/services/provider_recon/detect/signals/dns_signals.yaml"
type Technology struct { Cats []int; Description, Website, Vendor string; SaaS *bool; DNS map[string][]string } // DNS: the legacy block
type Vendor struct { Vendor, Name, Description, Website, Country, Icon string; CPEVendors, Aliases []string }
type Signal struct { Technology string; RecordTypes, Labels, Targets, TargetHosts []string; ServiceType string; Confidence float64 }
```

File shapes (measured): `technologies.json` is `{name: {cats, description, website, saas?, dns?, vendor?}}`; `categories.json` is `{id: {name, priority}}`; `vendors.json` is `{"vendors": [{vendor, name, description, website, country?, cpe_vendors?, aliases?, icon?}]}`; `technology_vendors.json` is `{technology name: vendor key}`; `technology_aliases.json` is `{"schema_version": "1.0", "aliases": []}`; `dns_signals.yaml` is `signals: [{technology, record_types, labels, targets?, target_hosts?, service_type?, confidence}]`.

- [ ] **Step 1: Write the failing tests.** On the fixture: the batch has the six kinds with the keys of the table in "Shared types"; two signals of one technology have different keys and the same signal read twice has the same key; the version is the same for the same files and differs when one byte of one file changes. **Review Focus 5:** `Read` on a directory without `vendors.json` is an error containing the path `…/custom/vendors.json`, and `Read(t.TempDir())` is an error naming the first missing file.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The version is the hex SHA-256 over, for each file in a fixed order, its relative path and its bytes.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "companycollect: read its own technologies, vendors, mappings, categories and DNS signals from a checkout"`

---

### Task 7: The PulsarProtect source

**Files:**
- Create: `internal/sources/pulsarprotect/read.go`, and at the top level `testdata/pulsarprotect/` (`catalogue/products/postfix.json`, `catalogue/products/apache-http-server.json`, `browser/extension/local-html-patterns.json`, `internal/provrecon/signals/dns_signals.yaml`)
- Test: `internal/sources/pulsarprotect/read_test.go`

**Interfaces:**
- Produces: `Read(dir string) (source.Batch, error)`; `DecodeProduct(doc json.RawMessage) (Product, error)`.

```go
type Product struct {
	Name string; Description, Website, Icon, CPEVendor, CPEProduct *string
	SaaS, OSS *bool; Categories []int; Aliases, BannerPatterns []string; UpstreamFallback bool
} // json tags as in pulsarprotectmail/internal/software/bundle/local.go LocalProduct; other fields of the file are ignored here
```

- [ ] **Step 1: Write the failing tests.** The fixture gives 2 `product` records (keys `postfix`, `apache-http-server`), 1 `html_pattern` record (key `Apache Tomcat`, `{"patterns": […]}`), and one `protocol_mark` record per signal with `protocol: true` (keys such as `IMAP`), none for a signal without it. **Review Focus 5:** a directory without `catalogue/products` is an error naming that path.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Version: the fingerprint rule of Task 6 over the files read.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "pulsarprotect: read its product files, HTML patterns and protocol marks from a checkout"`

---

### Task 8: The merge: products, identity and keys

**Files:**
- Create: `internal/merge/types.go`, `identity.go`, `merge.go`
- Test: `internal/merge/identity_test.go`

**Interfaces:**
- Consumes: the decoders of Tasks 4 to 7, `names.Normalize`, `names.Slug`.
- Produces: the types of "Shared types"; `Merge` that for now fills `Result.Products` with `Key`, `IdentityKey`, `Name`, `NameFrom`, `Names`, `Sources`, `Services`, `Records` (the records that name the product or give it a service; Task 9 adds the rest) and the report lines of this task. `Report` (in `types.go`):

```go
type Report struct {
	Counts               map[string]int // products, vendors, services, detections, not_evaluated
	JoinedByNormalisedName []Join       // Join{Name string; Names []DeclaredName}
	CollisionNames       [][]string     // names one source has with the same normalised form
	NumberedKeys         []KeyNote      // KeyNote{Key, Name string}
	ServiceNamed         []ServiceNote  // ServiceNote{ServiceKey, Name, SameNameAs string}
	IdentityChanged      []KeyNote
	Retired, New         []KeyNote
	Returned             []KeyNote      // retired rows that came back
	DuplicateServiceKeys []ServiceDuplicate // ServiceDuplicate{ServiceKey, Kept string; Dropped []string}: a service key two providers list
	// the lists of Tasks 9 and 10 are added there
}
```

**The algorithm** (the tests below pin it):

1. Declared names: every Wappalyzer `technology` key; every companycollect `technology` key; the `technology` of every registry service that has one; the `technology` of every companycollect `dns_signal`; the `name` of every PulsarProtect `product`; the key of every PulsarProtect `html_pattern`. Each with its source.
2. Group the distinct exact names by `Normalize`. A group in which one source has two or more of the names is a collision: each name is its own candidate with identity `exact:<name>`. Any other group is one candidate with identity `norm:<normalised>`; its name is the spelling of the first source in `source.NameOrder`; a group with more than one spelling is reported in `JoinedByNormalisedName`.
3. Every registry service without a `technology` is a candidate with identity `service:<service_key>`, name = its display name, `NameFrom = "service"`. It is reported in `ServiceNamed`, with `SameNameAs` set to the key of a product that has the same exact name, if any.
4. A service with a `technology` goes into `Services` of the candidate that has that exact name.
5. The row of a candidate that is not service-named: (a) the known rows with identity kind `norm:` or `exact:` that carried one of the candidate's names (`KnownProduct.Names`); of several, a living row before a retired one, then the one whose `Name` is the candidate's name, else the lowest key; when two candidates claim one row, the candidate whose name is the row's `Name` gets it, else the first in name order; (b) else the known row with the candidate's identity key: the living one, or when only retired rows have it (several can, since only living rows are unique on it) the one with the lowest key; (c) else a new row. A service-named candidate takes only the known row with its identity key, else a new row. A row whose identity key changes is reported in `IdentityChanged`.
6. New rows get their key in name order (byte order): `Slug(name)`, for a service-named one `Slug(service_key)`; when a known key (living or retired) or a key given in this merge has it, `-2`, `-3`, … Each numbered key is reported.
7. Known rows that no candidate took are not in `Products`; the ones that were living are reported in `Retired`.

- [ ] **Step 1: Write the failing tests** (helpers `wap(names…)`, `cc(names…)`, `reg(provider, service, technology, display)`, `pp(key, name)` build records; `keys(result)` gives `name → key`):

```go
func TestExactNamesAreOneProduct(t *testing.T) {
	r := merge1(t, recs(wap("Nginx"), cc("Nginx"), reg("f5", "f5.nginx", "Nginx", "NGINX hosting")), merge.Known{})
	p := only(t, r.Products)
	if p.Key != "nginx" || p.IdentityKey != "norm:nginx" || p.NameFrom != "product" || len(p.Services) != 1 ||
		!slices.Equal(p.Sources, []string{"companycollect", "registry", "wappalyzer"}) { t.Fatalf("%+v", p) }
}
func TestNormalisedJoinAcrossSources(t *testing.T) {
	r := merge1(t, recs(wap("Sendgrid"), reg("twilio", "twilio.sendgrid", "SendGrid", "SendGrid")), merge.Known{})
	p := only(t, r.Products)
	if p.Name != "Sendgrid" || p.Key != "sendgrid" || len(r.Report.JoinedByNormalisedName) != 1 { t.Fatalf("%+v %+v", p, r.Report) }
}
func TestACollisionInsideOneSourceStaysTwoProducts(t *testing.T) {
	r := merge1(t, recs(wap("FastSpring", "Fastspring"), cc("fastspring")), merge.Known{})
	got := keys(r)
	if len(r.Products) != 3 || got["FastSpring"] != "fastspring" || got["Fastspring"] != "fastspring-2" || got["fastspring"] != "fastspring-3" ||
		identity(r, "FastSpring") != "exact:FastSpring" { t.Fatalf("%v", got) }
}
func TestAServiceWithoutATechnologyNeverJoinsByItsDisplayName(t *testing.T) {
	in := recs(wap("Titan"), reg("titan", "titan.sending", "", "Titan"))
	first := merge1(t, in, merge.Known{})
	if len(first.Products) != 2 || keys(first)["Titan"] != "titan" || keyOfService(first, "titan.sending") != "titan-sending" ||
		first.Report.ServiceNamed[0].SameNameAs != "titan" { t.Fatalf("%+v", first.Products) }
	second := merge1(t, in, known(first)) // the second merge: two rows carried the name "Titan"
	if keys(second)["Titan"] != "titan" || keyOfService(second, "titan.sending") != "titan-sending" || len(second.Report.IdentityChanged) != 0 {
		t.Fatalf("%+v", second.Products)
	}
	// and when the product arrives later
	alone := merge1(t, recs(reg("titan", "titan.sending", "", "Titan")), merge.Known{})
	later := merge1(t, in, known(alone))
	if keyOfService(later, "titan.sending") != "titan-sending" || keys(later)["Titan"] != "titan" { t.Fatalf("%+v", later.Products) }
}
```

  And one test each, with these outcomes:

| Case | Expected |
|---|---|
| a second merge of the same records | every key and identity as in the first, `New` and `Retired` empty |
| the winning spelling flips (`Sendgrid` leaves Wappalyzer, `SendGrid` arrives there) | the same row and key `sendgrid` |
| a collision appears: known row `sendgrid` (`norm:sendgrid`, carried `SendGrid`); now Wappalyzer has `SendGrid` and `Sendgrid` | `SendGrid` keeps key `sendgrid` with identity `exact:SendGrid`; `Sendgrid` is new with `sendgrid-2`; one `IdentityChanged` |
| a collision goes: known rows `fastspring` (carried `FastSpring`) and `fastspring-2` (carried `Fastspring`); `Fastspring` leaves | `FastSpring` keeps `fastspring` with identity `norm:fastspring`; `fastspring-2` is in `Retired` |
| the same exact name in two sources, one drops it | the same row |
| a name leaves and returns two merges later | its old key, not a new one |
| a new name whose slug a retired product has | the next number |
| two retired rows hold the same identity key and the name returns | the row that carried the name; when neither did, the lowest key |
| a service gets a `technology` | its service-named row retires; the service is under the product of that name |
| a DNS signal's technology nobody else names | a product with source `companycollect` |
| an HTML pattern for a name nobody else names | a product with source `pulsarprotect` |
| a PulsarProtect file with `upstream_fallback` named `Apache HTTP Server` | joins the Wappalyzer product of that name |

- [ ] **Step 2: Run.** `go test ./internal/merge/` — Expected: FAIL, undefined.
- [ ] **Step 3: Implement** `identity.go` and the frame of `Merge` (decode the records, build the candidates, assign rows and keys, sort `Products` by key).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "merge: which records are one product, its identity and its permanent key"`

---

### Task 9: The merge: vendors, a product's vendor and its fields

**Files:**
- Create: `internal/merge/vendors.go`, `fields.go`
- Modify: `internal/merge/merge.go`, `types.go` (add to `Report`: `VendorsJoinedByName []Join`, `VendorDisagreements []Disagreement`, `FieldDisagreements []Disagreement`, `TechnologyOnTwoProviders []string`, `VendorLinesWithoutProduct []string`, `RegistryOnlyTechnologies []string`, `ProtocolMarksWithoutProduct []string`; `Disagreement{Key, Field string; Values []FieldValue}`)
- Test: `internal/merge/vendors_test.go`, `fields_test.go`

**Interfaces:**
- Produces: `Result.Vendors`, `Result.Categories`, and on each product `VendorKey`, the fields, `Categories`, `Aliases`, `Relations`, `Protocol`, `Fields`.

Rules (spec section 4):
- Every registry provider is a vendor with its slug as key (`ProviderKeys`, `Aliases` from the document). A companycollect vendor is the same vendor when its key equals a provider's slug; else when `Normalize` of its name equals a provider's display name or alias (reported in `VendorsJoinedByName`); else its own vendor with its own key. A vendor's fields: companycollect first, then the registry.
- A product's vendor, the first that applies: the provider whose service names it (two providers: no vendor from this rule, reported in `TechnologyOnTwoProviders`); companycollect's `technology_vendor` line; the `vendor` of companycollect's technology; the CPE vendor when exactly one vendor has it in `CPEVendors`. Two rules naming different vendors: the first wins, reported in `VendorDisagreements`. A `technology_vendor` line for a name no product has: `VendorLinesWithoutProduct`.
- A product's fields `description`, `website`, `saas`, `oss`, `pricing`, `cpe` (as `vendor:product`), `icon`, `categories`: the first source in `source.FieldOrder` that sets it. Every source's value goes into `Fields`, the winner with `Wins`. More than one distinct value for a field: `FieldDisagreements`. A `*bool` that a source does not set is not a value.
- `Protocol` is true when a `protocol_mark` record has the product's name; a mark without a product is in `ProtocolMarksWithoutProduct`.
- Aliases: a PulsarProtect file's `aliases`, and the other spellings of a product joined by normalised name. (`companycollect`'s `technology_alias` records are currently empty in the checkout and stay raw until entries exist there.)
- Contributing raw records (`Product.Records`): every `source_records` `(source, kind, key)` that named the product, gave it a service, a `technology_vendor` line, a `protocol_mark`, a `dns_signal`, a PulsarProtect `product` file, or an `html_pattern`.
- Relations: Wappalyzer's, as parsed in Task 4, deduplicated by `(kind, target)`.
- Categories: Wappalyzer's `category` records (with the names of their groups) and companycollect's.
- `RegistryOnlyTechnologies`: the names only the registry declares.

- [ ] **Step 1: Write the failing tests**, one per rule. The exact expectations:

| Test | Records | Expected |
|---|---|---|
| vendor by key | provider `microsoft`; cc vendor `microsoft` with a description | one vendor `microsoft`, the description from companycollect, sources both |
| vendor by name | provider `aws` named `Amazon Web Services`; cc vendor `amazon` named `amazon web services` | one vendor with key `aws`, one `VendorsJoinedByName` |
| vendor of its own | cc vendor `acme` | vendor `acme`, source `companycollect` |
| product vendor: registry first | service of `microsoft` names `Microsoft Intune`; a `technology_vendor` line says `other` | vendor `microsoft`, one `VendorDisagreements` |
| product vendor: the line, then the inline vendor, then CPE | three products, each with only that rule | the vendor of each rule |
| CPE vendor two vendors list | two vendors with `cpe_vendors: ["apache"]` | no vendor |
| a technology on two providers | services of `a` and `b` name `Shared` | no vendor from the registry, one `TechnologyOnTwoProviders` |
| field order | PulsarProtect file sets `description`; cc sets `description` and `website`; Wappalyzer sets all | description from `pulsarprotect`, website from `companycollect`, the rest from `wappalyzer`; `Fields` has three description values, one with `Wins` |
| an unset boolean | PulsarProtect fallback file without `saas`; Wappalyzer `saas: true` | `SaaS` true, no value from `pulsarprotect` |
| protocol | mark `IMAP`, signal technology `IMAP` | `Protocol` true |
| a line without a product | `technology_vendor` `Nobody` | `VendorLinesWithoutProduct == ["Nobody"]` |

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/merge/`. Expected: PASS, Task 8's tests too.
- [ ] **Step 5: Commit.** `git commit -am "merge: vendors, a product's vendor, its fields and where each value comes from"`

---

### Task 10: The merge: detections

**Files:**
- Create: `internal/merge/detections.go`
- Modify: `internal/merge/merge.go`, `types.go` (add to `Report`: `RulesNotUnderstood []string`; counts `detections`, `not_evaluated`)
- Test: `internal/merge/detections_test.go`

**Interfaces:**
- Produces: `Result.Detections`, sorted by product key, method, subject, pattern; `Detection.Fingerprint()`.

Mapping:

| Source | Row |
|---|---|
| Wappalyzer rule | `Method` = the fork's kind; `Subject`, `Pattern`, `VersionCapture`, `Confidence`, `Raw` from Task 4; `Evaluated = wappalyzer.Evaluated[method]` |
| registry `dns_rules` | `dns_record`; subject `<record_type>/<match_field>`; `MatcherType`; constraints `{"case_sensitive": true}` when set; attributes `priority`, `note`, `source_url`, `source` |
| registry `http_rules` | `http`; subject `<http_part>` or `<http_part>:<header_name>`; `MatcherType`; constraints `path_scope`, `case_sensitive` when set; attributes `priority`, `note` |
| registry `ptr_rules`, `envfrom_rules` | `ptr`, `envelope_from`; `MatcherType`, `Pattern` |
| registry `asns` | `asn`; pattern `AS<number>` |
| registry `certificate_identities` | `certificate`; subject `<identity_type>`; pattern the value |
| registry `banner_rules` | `mail_banner`; subject the protocol; attributes `priority` |
| registry `probe_rules` | `probe`; subject the label; constraints `kind`, `record_type` (when set); attributes `purpose` |
| companycollect `dns_signal` | `dns_label`; one row per label; subject the record types joined by `,`; pattern the label; constraints `targets`, `target_hosts` when set; attributes `service_type` |
| companycollect technology's legacy `dns` | `dns`; subject the record type; `Evaluated = false` |
| PulsarProtect `banner_patterns` | `mail_banner`; subject `smtp` |
| PulsarProtect `html_pattern` | `html`; tags split as Wappalyzer's |

Every registry row has `ServiceKey` and is `Evaluated`; only rules whose `status` is not `removed`. `Confidence` of a registry or signal rule is its number; of a Wappalyzer rule the tag as a fraction of 100. Rows with the same fingerprint are one row. `Counts["detections"]` counts the evaluated rows, `Counts["not_evaluated"]` the others.

- [ ] **Step 1: Write the failing tests.**

```go
func TestRulesOnDifferentServicesAndMatcherTypesStayApart(t *testing.T) {
	r := merge1(t, recs(regDoc("acme", svc("acme.mail", "Acme", dnsRule("MX", "target", "suffix", "acme.net")),
		svc("acme.dns", "Acme", dnsRule("NS", "target", "suffix", "acme.net"), dnsRule("NS", "target", "exact", "acme.net"),
			removed(dnsRule("NS", "target", "suffix", "old.acme.net"))))), merge.Known{})
	if len(r.Detections) != 3 { t.Fatalf("%d rows: %+v", len(r.Detections), r.Detections) }
	seen := map[string]bool{}
	for _, d := range r.Detections {
		if d.Method != "dns_record" || d.ServiceKey == "" || !d.Evaluated || seen[d.Fingerprint()] { t.Fatalf("%+v", d) }
		seen[d.Fingerprint()] = true
	}
}
func TestRulesNoScannerEvaluatesAreMarkedAndNotCounted(t *testing.T) {
	r := merge1(t, recs(wapDoc("Thing", `{"dns":{"TXT":["thing-verify"]},"headers":{"X-Thing":""}}`),
		ccDoc("Legacy", `{"cats":[900],"description":"d","website":"https://l.example","dns":{"TXT":["^legacy="]}}`)), merge.Known{})
	if r.Report.Counts["detections"] != 1 || r.Report.Counts["not_evaluated"] != 2 { t.Fatalf("%v", r.Report.Counts) }
}
```

  And: an exact repeat inside one technology is one row; two `dns_label` signals with the same label and different `targets` are two rows; two `probe_rules` on the same label with different `kind` or `record_type` are two rows; a signal with three labels gives three rows; a PulsarProtect greeting pattern is on its file's product with subject `smtp`; an HTML pattern with `\;version:\1` has the version capture split off; a rule Task 4 did not understand is in `RulesNotUnderstood` as `<technology>: <kind>`; the fingerprint of a row is the same in a second merge.

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./internal/merge/`. Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "merge: one detection row per rule of every source, with what no scanner evaluates marked"`

---

### Task 11: Writing the merge, and the import commands

**Files:**
- Create: `internal/db/migrations/0002_catalogue.up.sql`, `internal/db/queries/merged.sql`, `internal/store/merged.go`, `cmd/pulsarcatalog/imports.go`
- Test: `internal/store/merged_test.go`, `cmd/pulsarcatalog/imports_test.go`

**Interfaces:**
- Consumes: `merge.Merge`, `(*Store) Records`, the four readers.
- Produces: `(*Store) Known(ctx) (merge.Known, error)`; `(*Store) Merge(ctx, importID int64, now time.Time) (merge.Report, error)` (`importID` 0 writes its own `imports` row with source `merge`); commands `import wappalyzer [-ref COMMIT]`, `import registry (-bucket | -file FILE)`, `import companycollect -dir DIR`, `import pulsarprotect -dir DIR`, `merge`.

`0002_catalogue.up.sql` (the builder adds indexes for the lists of Tasks 13 and 14):

```sql
CREATE TABLE vendors (
    key TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '', icon TEXT NOT NULL DEFAULT '', cpe_vendors TEXT[] NOT NULL DEFAULT '{}',
    provider_keys TEXT[] NOT NULL DEFAULT '{}', aliases TEXT[] NOT NULL DEFAULT '{}', sources TEXT[] NOT NULL DEFAULT '{}',
    retired_at TIMESTAMPTZ(3)
);
CREATE TABLE products (
    key TEXT PRIMARY KEY, identity_key TEXT NOT NULL, vendor_key TEXT REFERENCES vendors (key),
    name TEXT NOT NULL, name_from TEXT NOT NULL CHECK (name_from IN ('product', 'service')),
    description TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', icon TEXT NOT NULL DEFAULT '',
    saas BOOLEAN, oss BOOLEAN, protocol BOOLEAN NOT NULL DEFAULT false, pricing TEXT[] NOT NULL DEFAULT '{}',
    cpe_vendor TEXT NOT NULL DEFAULT '', cpe_product TEXT NOT NULL DEFAULT '',
    sources TEXT[] NOT NULL DEFAULT '{}', methods JSONB NOT NULL DEFAULT '{}', detection_count INT NOT NULL DEFAULT 0,
    service_count INT NOT NULL DEFAULT 0, disagreement_count INT NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ(3) NOT NULL, retired_at TIMESTAMPTZ(3)
);
CREATE UNIQUE INDEX products_living_identity_key ON products (identity_key) WHERE retired_at IS NULL;
CREATE TABLE product_names    (product_key TEXT NOT NULL REFERENCES products (key), name TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (product_key, name, source));
CREATE TABLE product_aliases  (product_key TEXT NOT NULL REFERENCES products (key), alias TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (product_key, alias, source));
CREATE TABLE product_source_records (
    product_key TEXT NOT NULL REFERENCES products (key), source TEXT NOT NULL, record_kind TEXT NOT NULL, record_key TEXT NOT NULL,
    PRIMARY KEY (product_key, source, record_kind, record_key)
);
CREATE TABLE product_services (
    key TEXT PRIMARY KEY, product_key TEXT NOT NULL REFERENCES products (key), display_name TEXT NOT NULL,
    service_types TEXT[] NOT NULL, traits TEXT[] NOT NULL, legacy_keys TEXT[] NOT NULL, guidance JSONB NOT NULL,
    range_count INT NOT NULL, range_feeds TEXT[] NOT NULL
);
CREATE TABLE categories (id INT PRIMARY KEY, name TEXT NOT NULL, group_names TEXT[] NOT NULL, priority INT NOT NULL, source TEXT NOT NULL);
CREATE TABLE product_categories (product_key TEXT NOT NULL REFERENCES products (key), category_id INT NOT NULL, PRIMARY KEY (product_key, category_id));
CREATE TABLE product_relations (product_key TEXT NOT NULL REFERENCES products (key), kind TEXT NOT NULL, target TEXT NOT NULL,
    confidence INT, version TEXT NOT NULL DEFAULT '', PRIMARY KEY (product_key, kind, target));
CREATE TABLE field_values (owner_kind TEXT NOT NULL CHECK (owner_kind IN ('product', 'vendor')), owner_key TEXT NOT NULL,
    field TEXT NOT NULL, source TEXT NOT NULL, value TEXT NOT NULL, wins BOOLEAN NOT NULL, PRIMARY KEY (owner_kind, owner_key, field, source));
CREATE TABLE detections (
    fingerprint TEXT PRIMARY KEY, product_key TEXT NOT NULL REFERENCES products (key), service_key TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL, method TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', matcher_type TEXT NOT NULL DEFAULT '',
    pattern TEXT NOT NULL, constraints JSONB NOT NULL DEFAULT '{}', attributes JSONB NOT NULL DEFAULT '{}',
    confidence DOUBLE PRECISION, version_capture TEXT NOT NULL DEFAULT '', raw TEXT NOT NULL DEFAULT '',
    evaluated BOOLEAN NOT NULL, record_kind TEXT NOT NULL, record_key TEXT NOT NULL
);
```

How `Merge` writes, in one transaction under the lock of Task 3: first, known products and vendors not in the result get `retired_at` when it is NULL (keeping their `product_names` so returning names reclaim their key, and freeing their `identity_key` under the partial unique index); next, vendors and products in the result are upserted by key with `retired_at` cleared (a new one gets `first_seen`), and `product_names` is replaced for the living products; the other child tables (`product_services`, `product_aliases`, `product_categories`, `product_relations`, `product_source_records`, `field_values`, `categories`) are replaced wholesale so a service moving off a newly retired service-named row never collides on `product_services.key` and retired rows leave no stale links; detections are upserted by fingerprint and the ones not in the result deleted; the report and the counts are written into the `imports` row and its status becomes `merged`. When `merge.Merge` or the write fails, nothing of the merge is written and the `imports` row gets `merge_failed` with the error.

- [ ] **Step 1: Write the failing store tests** in `merged_test.go`:

```go
func TestMergeKeepsKeysAndRetires(t *testing.T) {
	st := newStore(t); ctx := t.Context()
	importAll(t, st, wap("Nginx", "Gone"))
	if _, err := st.Merge(ctx, 0, at); err != nil { t.Fatal(err) }
	importAll(t, st, wap("Nginx", "Arrives"))
	rep, err := st.Merge(ctx, 0, at.Add(time.Hour))
	if err != nil || len(rep.Retired) != 1 || rep.Retired[0].Key != "gone" { t.Fatalf("%+v %v", rep, err) }
	if retired(t, st, "gone").IsZero() || !retired(t, st, "nginx").IsZero() || names(t, st, "gone")[0] != "Gone" { t.Fatal("gone is not retired with its name kept") }
	importAll(t, st, wap("Nginx", "Arrives", "Gone"))
	if _, err := st.Merge(ctx, 0, at.Add(2*time.Hour)); err != nil { t.Fatal(err) }
	if !retired(t, st, "gone").IsZero() || count(t, st, `SELECT count(*) FROM products`) != 3 { t.Fatal("a name that returned did not get its row back") }
}
```

  And: a service-named product (`titan-sending`) that later gets a `technology` retires while its service moves cleanly to the living product (`titan`) with no `product_services` key collision; a collision that retires both names and later brings one back rewrites `identity_key` cleanly without violating the unique index; a merge writes the denormalised columns (`methods` counts only evaluated rows; `disagreement_count` is the number of fields with more than one distinct value); a detection keeps its row (same fingerprint) across two merges and one that left the source is gone; a merge that fails (a test hook makes the write of `detections` fail) leaves every joined table as it was and the `imports` row `merge_failed`. **Review Focus 3:** two goroutines, one `Import` and one `Merge`, started together: both end without error and the joined tables equal those of running them one after the other (the merge saw either all or none of the import).

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the migration, the queries, `Known` and `Merge`.
- [ ] **Step 4: Run** `go test -count=1 ./internal/store/`. Expected: PASS.

- [ ] **Step 5: Write the failing command tests** in `imports_test.go`: `import companycollect -dir <testdata.Path("companycollect")>` prints one line `imported companycollect <version>: +N ~0 -0 =0` and one line `merged: N products, N vendors, N services, N detections (N not evaluated)`, returns 0, and the database has the records and the products; `import registry -file …/snapshot.json.gz`, `import pulsarprotect -dir …`; `import wappalyzer -ref <40 hex>` against an `httptest` server that serves a tarball of `testdata/fork-mini` (the base URLs come from hidden flags `-codeload` and `-api`); `import registry` without `-bucket` or `-file`, or with both, returns 2 with a usage line; `import registry -bucket` without the `PC_REGISTRY_S3_*` settings returns 1 with `registry bucket: not configured (PC_REGISTRY_S3_*)` and names no value; a failing import prints the error, returns 1 and changes nothing; `merge` alone prints the `merged:` line.
- [ ] **Step 6: Run.** Expected: FAIL.
- [ ] **Step 7: Implement** `imports.go`: run `db.Migrate` first (so CLI commands work even before `serve` has ever started), then read, `Store.Import`, `Store.Merge`; the report's lists are printed as counts with the first 5 items of each, the whole report is in the database.
- [ ] **Step 8: Run** `go test -count=1 ./...`. Expected: PASS.
- [ ] **Step 9: Commit.** `git commit -am "the merge is written in one transaction with keys remembered; the import and merge commands"`

---

### Task 12: Sign-in

**Files:**
- Create: `internal/httpx/json.go`, `password.go`, `token.go`, `limit.go`, `internal/store/users.go`, `internal/db/queries/users.sql`, `internal/api/server.go`, `internal/api/auth.go`, `cmd/pulsarcatalog/users.go`, `cmd/pulsarcatalog/serve.go`
- Test: `internal/api/auth_test.go`, `cmd/pulsarcatalog/users_test.go`

**Interfaces:**
- Produces: `api.New(st *store.Store, clock func() time.Time) *Server`; `(*Server) Handler() http.Handler`; `(*Server) authed(h http.HandlerFunc) http.Handler` (every later handler is wrapped in it); routes `POST /api/login` (`{"username","password"}` → 200 `{"username"}` and the cookie `pc_session`), `POST /api/logout`, `GET /api/me`; the error body `{"error": "...", "code": "..."}` with codes `unauthorized`, `bad_request`, `not_found`, `rate_limited`; `(*Store) AddUser(ctx, name, hash, now)`, `SetPassword`, `UserByName`, `CreateSession`, `SessionUser`, `DeleteSession`; commands `user-add NAME`, `user-password NAME`, `serve`.

- [ ] **Step 1: Write the failing tests** in `auth_test.go`: a right password gives 200 and a cookie that is `HttpOnly`, `SameSite=Lax`, path `/`, lasting 12 hours; a wrong password and an unknown user both give 401 `unauthorized` with the same body; `GET /api/me` without a cookie is 401, with it 200 `{"username":"owner"}`; a session past `expires_at` is 401; after `POST /api/logout` the cookie no longer works; the database holds the token's SHA-256, not the token; after the limit of failed sign-ins from one address the next is 429 `rate_limited`, and a right password from another address still works; a `POST` whose `Origin` header names another host is 403.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Copy `HashPassword`, `CheckPassword` (argon2id), `TokenHash`, `WriteJSON`, `WriteErr` from `pulsarprotectmail/internal/httpx`, and the sign-in flow and its limiter from `pulsarprotectmail/internal/adminapi/auth.go` (the limit's numbers are that file's; say so in a comment). An unknown user is checked against a dummy hash so both failures take the same time.
- [ ] **Step 4: The user commands, test first** in `users_test.go`: both commands run `db.Migrate` first so a fresh database works before `serve` has started; `user-add owner` with the password on standard input twice (`secret-one\nsecret-one\n`) creates the user and prints `user owner created`; two different inputs return 1 with `the passwords differ` and create nothing; a name that exists returns 1 with `user owner exists`; `user-password owner` replaces the hash and deletes the user's sessions; a password is never printed. On a terminal the password is read without echo (`golang.org/x/term`).
- [ ] **Step 5: `serve`.** Runs the migrations, serves `Handler()` on `PC_LISTEN`, stops on SIGINT and SIGTERM. Test: started on `127.0.0.1:0` it answers `GET /api/me` with 401.
- [ ] **Step 6: Run** `go test -count=1 ./...`. Expected: PASS.
- [ ] **Step 7: Commit.** `git commit -am "sign-in: local users made from the command line, sessions, the server"`

---

### Task 13: The API of the entries

**Files:**
- Create: `internal/db/queries/lists.sql`, `internal/store/lists.go`, `internal/api/entries.go`
- Test: `internal/store/lists_test.go`, `internal/api/entries_test.go`

**Interfaces:**
- Produces:
  - `store.PageSize = 50`; `store.Page(page int64) int64` (1 when `page < 1 || page-1 > math.MaxInt32/PageSize`).
  - `(*Store) Entries(ctx, f EntryFilter, page int64) ([]EntryRow, bool, error)`; `EntryFilter{Search, Source, Method, Vendor string; Category int; HasService, NoVendor, NoDetection, Disagree, Protocol, Retired bool; Sort string}`; `Sort` is `name` (also ""), `vendor` or `detections`; `ErrBadFilter` for an unknown source, method or sort.
  - `(*Store) Entry(ctx, key string) (EntryDetail, error)`.
  - `(*Store) EntryFilters(ctx) (Filters, error)`: the sources, the methods with a detection, the categories in use.
  - `GET /api/entries?q=&source=&method=&category=&vendor=&has_service=1&no_vendor=1&no_detection=1&disagree=1&protocol=1&retired=1&sort=&page=` → `{"items": […], "page": 1, "page_size": 50, "has_more": false, "total": N, "filters": {…}}`.
  - `GET /api/entries/{key}` → the entry: its fields; `vendor` (`key`, `name`) or null; `names`; `aliases`; `categories`; `fields` (every source's value, `wins`); `services`; `detections` grouped by method, the evaluated and the not evaluated apart; `relations`; `records` (the raw source records that name it: source, kind, key, document).

An item of the list: `key`, `name`, `name_from`, `vendor` (`key`, `name`) or null, `categories` (names), `saas`, `oss`, `protocol`, `sources`, `methods` (method → count), `detection_count`, `service_count`, `disagreement_count`, `retired`.

- [ ] **Step 1: Write the failing store tests** on a fixture merged from the four `testdata` trees (a helper `catalogue(t)` imports and merges them once per test):

```go
func TestEntriesSearchIsLiteralAndPagesAreSafe(t *testing.T) { // Review Focus 4
	st := catalogue(t); ctx := t.Context()
	for _, q := range []string{"%", "_", "100%_real"} {
		rows, _, err := st.Entries(ctx, store.EntryFilter{Search: q}, 1)
		if err != nil || len(rows) != 0 { t.Errorf("search %q: %d rows (%v)", q, len(rows), err) }
	}
	for _, page := range []int64{0, -1, math.MaxInt64} {
		if got := store.Page(page); got != 1 { t.Errorf("Page(%d) = %d", page, got) }
	}
}
```

  One assertion per filter and sort, each on rows the fixture is built to have: search by a part of the name, the key, an alias, the vendor's name, in any case; `Source: "registry"`; `Method: "dns_record"`; `Category`; `Vendor`; `HasService`; `NoVendor`; `NoDetection`; `Disagree`; `Protocol`; `Retired` (the default view has no retired entry, the filter shows only them); sort by name, by vendor (entries without one last), by detections (most first, then name); 51 entries give a first page of 50 with `has_more` and a second of 1. `Entry` of the product with two services has both, its detections of each, and the raw records of every source that names it; `Entry` of a missing key is `ErrNotFound`.

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the queries with `strpos(lower(x), lower(@search))` for the search, the filters as SQL conditions, `LIMIT 51 OFFSET`, and `Entry`'s raw `records` by joining `product_source_records` to `source_records` (so `pulsarprotect` product files, `companycollect` DNS signals and `registry` provider documents are all returned).
- [ ] **Step 4: Write the failing API tests** in `entries_test.go`: without a session 401; the list's JSON has the fields above and `page_size` 50; `sort=nope` and `source=nope` are 400 `bad_request`; `page=abc` is page 1; `GET /api/entries/nope` is 404 `not_found`; no answer has a field named `password_hash`, `token_hash` or `import_id`.
- [ ] **Step 5: Implement** the handlers.
- [ ] **Step 6: Run** `go test -count=1 ./...`. Expected: PASS.
- [ ] **Step 7: Commit.** `git commit -am "the API of the entries: the list with its filters and an entry with its sources and rules"`

---

### Task 14: The API of vendors, detections and imports

**Files:**
- Modify: `internal/db/queries/lists.sql`, `internal/store/lists.go`
- Create: `internal/api/vendors.go`, `detections.go`, `imports.go`
- Test: `internal/store/lists_test.go` (more tests), `internal/api/lists_test.go`

**Interfaces:**
- Produces:
  - `GET /api/vendors?q=&source=&retired=1&sort=name|products&page=` → items `key`, `name`, `website`, `country`, `sources`, `product_count`, `retired`.
  - `GET /api/vendors/{key}` → the vendor's fields with every source's value, `provider_keys`, `cpe_vendors`, `aliases`, and its products (key, name, detection_count).
  - `GET /api/detections?q=&method=&source=&evaluated=0|1&page=` → items `product` (`key`, `name`), `service_key`, `source`, `method`, `subject`, `matcher_type`, `pattern`, `confidence`, `version_capture`, `evaluated`; `q` searches subject and pattern literally; default sort method, subject, pattern, product.
  - `GET /api/imports?page=` → per source its newest import (`sources`), and the history (`items`): `id`, `source`, `version`, `status`, `started_at`, `finished_at`, `imported_by`, `counts`.
  - `GET /api/imports/{id}` → the row with `report` and `error`.

- [ ] **Step 1: Write the failing tests.** Store: the detections search for `x-powered-by` finds the header rule whatever the case; `evaluated=0` gives only rows no scanner evaluates and the default gives both; a vendor's `product_count` counts living products; the imports' `sources` has one row per source that was imported. API: each endpoint needs a session; unknown `method`, `source` or `sort` is 400; a missing vendor or import is 404; an import's `version` of the registry and no other field holds a bucket name, an endpoint or a key (the test imports with `-file` and asserts the JSON has none of the `PC_REGISTRY_S3_*` values set in the test's environment).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test -count=1 ./...`. Expected: PASS.
- [ ] **Step 5: Commit.** `git commit -am "the API of vendors, the search across all rules, and the imports with their reports"`

---

### Task 15: The admin: its frame, sign-in, the Entries list and an entry's page

**Files:**
- Create: `web/` (`package.json`, `svelte.config.js`, `vite.config.ts`, `tsconfig.json`, `src/app.html`, `src/app.css`, `src/lib/api.ts`, `src/lib/types.ts`, `src/lib/entries.ts`, `src/lib/components/ui/…`, `src/routes/+layout.ts`, `+layout.svelte`, `login/+page.svelte`, `+page.ts`, `+page.svelte`, `entries/[key]/+page.ts`, `+page.svelte`), `internal/webui/webui.go`, `internal/webui/dist/.keep`
- Modify: `internal/api/server.go` (serve the built admin for every path that is not `/api/`), `Makefile` (`web`, `web-dev`, the web steps of `check`)
- Test: `web/src/lib/entries.test.ts`, `web/src/lib/api.test.ts`, `internal/webui/webui_test.go`

**Interfaces:**
- Consumes: the API of Tasks 12 and 13.
- Produces: `web/src/lib/api.ts` with `api.entries(params: URLSearchParams)`, `api.entry(key)`, `api.login(username, password)`, `api.logout()`, `api.me()`, the class `ApiError {status, code, message}`; `web/src/lib/entries.ts` with `entriesHref(filters: EntryFilters, page: number): string`, `filtersFromURL(url: URL): EntryFilters`, `methodLabel(method: string): string`, `sourceLabel(source: string): string`, `ynLabel(v: boolean | null): string`.

- [ ] **Step 1: The frame.** SvelteKit 3 with `@sveltejs/adapter-static` (`fallback: 'index.html'`, pages not prerendered, `ssr = false`), output `../internal/webui/dist`; the versions of `pulsarprotectmail/admin/web/package.json` for svelte, kit, vite, tailwindcss, bits-ui, shadcn-svelte, vitest, typescript. Copy the theme (`app.css`) and the shadcn-svelte components the pages use (button, input, label, badge, card, table, select, alert, checkbox) from `pulsarprotectmail/web/ui/src/components/ui` into `web/src/lib/components/ui`; no dependency on `@pulsarprotect/ui`. `webui.go` embeds `dist` and serves `index.html` for a path that is no file, as `pulsarprotectmail/admin/internal/webui/webui.go` does. `make web-dev` runs vite with `/api` proxied to `127.0.0.1:9020`.

- [ ] **Step 2: Write the failing helper tests** `entries.test.ts`:

```ts
it('builds the address of a filtered list and reads it back', () => {
	const f = { q: 'x-powered', source: 'registry', method: 'dns_record', category: '', vendor: '', has_service: true,
		no_vendor: false, no_detection: false, disagree: false, protocol: false, retired: false, sort: 'detections' };
	const href = entriesHref(f, 2);
	expect(href).toBe('/?q=x-powered&source=registry&method=dns_record&has_service=1&sort=detections&page=2');
	expect(filtersFromURL(new URL('http://x' + href))).toEqual(f);
	expect(entriesHref({ ...f, q: '', source: '', method: '', has_service: false, sort: '' }, 1)).toBe('/');
});
it('labels methods and sources', () => {
	expect(methodLabel('scriptSrc')).toBe('Script address');
	expect(methodLabel('dns_record')).toBe('DNS record');
	expect(methodLabel('mail_banner')).toBe('Mail greeting');
	expect(methodLabel('something_new')).toBe('something_new');
	expect(sourceLabel('wappalyzer')).toBe('Wappalyzer');
	expect(sourceLabel('registry')).toBe('Provider registry');
	expect(ynLabel(null)).toBe('—');
});
```

  `api.test.ts`: a 401 answer becomes an `ApiError` with status 401 and code `unauthorized`; a network failure becomes code `network`.

- [ ] **Step 3: Run** `pnpm --dir web install && pnpm --dir web test`. Expected: FAIL, the modules do not exist.
- [ ] **Step 4: Implement** the helpers, the API client, and the pages:
  - **The layout:** the name of the service, the navigation (Entries, Vendors, Detections, Imports), the signed-in user and Sign out. `+layout.ts` calls `api.me()`; a 401 sends to `/login`.
  - **`/login`:** username, password, one button; a 401 shows "Wrong user name or password."; a 429 shows "Too many attempts. Try again later."
  - **`/` (Entries):** a search field; selects for source, detection method and category; checkboxes "Run by the vendor", "No vendor", "No detection", "Sources disagree", "Plain protocol", "Retired"; a sort select; the table (Vendor, Product with a "Protocol" or "Named by its service" mark, Categories, SaaS, Open source, Sources as badges, Detection methods as badges with counts, Services); Previous and Next. Every control changes the address (`entriesHref`); the list is loaded from the address in `+page.ts`. An empty result says "No entry matches." with a link that clears the filters.
  - **`/entries/[key]`:** the head (name, key, vendor as a link, marks); a table of the fields where each row shows the winning value and its source, and the other sources' values when they differ; Services (key, display name, types, traits, the guidance's help link, address ranges as a number with their feeds); Detections grouped by method, each rule with its subject, pattern in monospace, confidence, version capture, source, and its service; under them "Not evaluated by any scanner" with the same columns; Relations; "Source records", folded, one block per record with its JSON.
- [ ] **Step 5: Run** `pnpm --dir web test && pnpm --dir web check && pnpm --dir web build`. Expected: the tests pass, `svelte-check` has 0 errors, `internal/webui/dist/index.html` exists.
- [ ] **Step 6: `webui_test.go`:** `GET /` and `GET /entries/nginx` answer the built `index.html` with 200; `GET /api/nope` is a JSON 404, not the page. Run `go test ./internal/webui/ ./internal/api/`. Expected: PASS.
- [ ] **Step 7: Commit.** `git commit -am "the admin: sign-in, the one list of entries with its filters, and an entry's page"`

---

### Task 16: The other pages, the local stack, the runbook and the real run

**Files:**
- Create: `web/src/lib/lists.ts`, `web/src/routes/vendors/+page.ts`, `+page.svelte`, `vendors/[key]/…`, `detections/…`, `imports/…`, `imports/[id]/…`, `Dockerfile`
- Modify: `compose.dev.yml` (profile `stack`: the service on 9020 against the dev Postgres), `Makefile` (`build`, `up`, `down`, `logs`), `README.md`
- Test: `web/src/lib/lists.test.ts`

**Interfaces:**
- Consumes: the API of Task 14.
- Produces: `detectionsHref(f, page)`, `vendorsHref(f, page)`, `importStatusLabel(status)`, `reportSections(report): {title: string; lines: string[]}[]` in `lists.ts`.

- [ ] **Step 1: Write the failing helper tests** `lists.test.ts`: the two address builders round-trip like `entriesHref`; `importStatusLabel('merge_failed')` is `Merge failed`; `reportSections` of a report with one join by normalised name, one numbered key and empty other lists gives exactly two sections, titled "Joined by normalised name" and "Keys that got a number", and a report with nothing to say gives none.
- [ ] **Step 2: Run** `pnpm --dir web test`. Expected: FAIL.
- [ ] **Step 3: Implement** the helpers and the pages:
  - **Vendors** and a vendor's page (its fields with their sources, provider keys, CPE vendor ids, aliases, its products as links).
  - **Detections:** search in subject and pattern; selects for method and source; a select "Evaluated / Not evaluated / Both"; the table (Product as a link, Method, Subject, Pattern, Matcher, Confidence, Source, Service).
  - **Imports:** a card per source with its newest import (version, when, status, counts) and the command that imports it; the history table; an import's page with the counts and the report by `reportSections`. The page says the Wappalyzer rules shown are those of the imported commit.
- [ ] **Step 4: Run** `pnpm --dir web test && pnpm --dir web check && pnpm --dir web build`. Expected: all pass, 0 errors.
- [ ] **Step 5: The local stack.** `Dockerfile`: build the admin, then the Go binary with it embedded, then a small runtime image. `make up` builds and starts the service and the dev Postgres; `make down` stops them. `README.md`: what the service is, `make up`, how to make a user (`docker compose … exec app pulsarcatalog user-add NAME`), the four import commands with example paths, what the report says, and that `import registry -bucket` needs the `PC_REGISTRY_S3_*` settings in `.env`.
- [ ] **Step 6: The whole check.** `make check` — Expected: gofmt prints nothing, `go vet` and `staticcheck` are clean, `sqlc diff` is empty, every Go test passes, the web check has 0 errors and the web tests pass.
- [ ] **Step 7: The real run** (spec section 8, last point). With `make up` running and a user made:

```bash
pulsarcatalog import wappalyzer                                   # the fork's newest commit, from GitHub
pulsarcatalog import registry -file /Users/graovic/pulsarpoint/pulsarprotectmail/internal/provrecon/baseline/provider-recon-baseline.json.gz
pulsarcatalog import companycollect -dir /Users/graovic/pulsarpoint/ppoint/companycollect
pulsarcatalog import pulsarprotect -dir /Users/graovic/pulsarpoint/pulsarprotectmail
```

  Expected, against the spec's section 2 (the fork's newest commit may differ a little from the 7,715 technologies and 15,874 patterns measured in PulsarProtect's bundled copy; say the commit and the numbers found): 185 provider records with 274 services, 495 registry rules (422 DNS, 29 PTR, 22 envelope-from, 8 ASN, 6 greeting, 4 HTTP, 4 probe); 68 technologies, 6 categories, 183 vendors, 186 technology-to-vendor lines and 25 signals from companycollect; 15 products, 1 HTML-pattern technology and 12 protocol marks from PulsarProtect; 42 entries named by their service; the entry `Titan` and the entry `titan-sending` are two; `Microsoft Intune` has the vendor `microsoft` and the service `microsoft.intune`. Read the last import's report and write into the final message every list that is not empty, with its count. Run the four imports a second time: every import says `+0 ~0 -0` (the fork's, if its newest commit did not move) and the merge reports no new, retired or identity-changed entry.
- [ ] **Step 8: Look at it.** Sign in at `http://127.0.0.1:9020`, open Entries, search `intune`, open the entry, open Detections and search `x-powered-by`, open Imports and one report. Fix what does not read right; say what was looked at.
- [ ] **Step 9: Commit.** `git commit -am "the vendors, detections and imports pages; the local stack and the runbook"`

---

## Self-review notes

- **Spec coverage:** section 1 → Tasks 1, 15, 16; section 2 → Tasks 3 to 7, 11; section 3 → Tasks 3, 11; section 4 → Tasks 8, 9; section 5 → Task 10; section 6 → Tasks 13 to 16; section 7 → Task 12; section 8 → the tests of every task and Task 16 steps 6 to 8. "What must never happen": secrets → Tasks 5, 11, 14; one transaction → Tasks 3, 11; silent and wrong joins → Tasks 8, 9; keys → Tasks 8, 11; not evaluated → Task 10.
- **Not in this plan, by the spec:** address ranges and icon files, editing, matching, publishing, MCP, a deploy.
