# Nuclei templates in PulsarCatalog — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** PulsarCatalog imports Nuclei template sources from GitHub, shows every template with its exact content, lets an admin allow or disallow templates, and pushes the published set per source as an archive with a pointer to the storage targets that take templates.

**Architecture:** A pure package `internal/nuclei` parses templates, reads a repository archive as a stream, works out a template's state (`Decide`, the only place the rule lives) and packs archives. The store keeps sources, decisions and one revision counter in backed-up tables and templates, helper files and archives in `sec_` tables; the stored `state` and `reasons` of a template are `Decide`'s output, rewritten in the same transaction as every write that can change them. `internal/catalog` makes the archives and pushes them with the machinery the catalogue's push already has. The web gets a menu group "Nuclei".

**Tech Stack:** Go 1.26 (module `github.com/pulsarpoint/pulsarcatalog`), Postgres 18 through `database/sql` + pgx and sqlc (`internal/db/queries` → `internal/db/dbq`), `gopkg.in/yaml.v3`, `gocloud.dev/blob`, SvelteKit + Svelte 5 + TypeScript in `web/` (vitest for `src/lib`).

**Spec:** `docs/superpowers/specs/2026-12-14-nuclei-templates-design.md` (approved 2026-12-14). Its review, `…-design-review.md`, explains why several rules exist. Read the spec whole before any task.

## Global Constraints

- PulsarCatalog never runs a template, a helper file or Nuclei, and never writes an archive's content to disk.
- A stored or published file is byte for byte the source's. Nothing re-serialises a template.
- Nothing here is given to client or agent keys, and MCP gains no tool (`TestNoToolDecides` stays as it is). Every route is `s.authed(...)`.
- Nothing changes in the exploit tables, the level rule, the Vulnerabilities filter or its counts.
- States are the texts `published`, `held`, `disallowed`, `workflow`. `published` means "would be in the archive when the source's publishing is on". Reason codes are the texts of Task 5, stored as given there.
- Things a template runs, as stored: `http`, `dns`, `file`, `tcp`, `headless`, `ssl`, `websocket`, `whois`, `code`, `javascript`, `workflows`. The top-level key `requests` is stored as `http`, `network` as `tcp`. Other known top-level keys: `id`, `info`, `flow`, `variables`, `constants`, `self-contained`, `stop-at-first-match`, `signature`. Any other top-level key is unknown.
- A template id must match `^([a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$`. A CVE id is upper-cased and must match `^CVE-[0-9]{4}-[0-9]{4,}$`; any other value in `classification.cve-id` is ignored.
- Postgres refuses U+0000 in text and JSONB. Content is `BYTEA`. A template whose kept text fields or `info` hold U+0000 (as the character or as `\u0000`) is not kept and is named in the report; it must never fail an import.
- Tables that a person's work lives in are `nuclei_…` and are in the backup. Tables an import brings back are `sec_nuclei_…`, left out of dumps by the existing `--exclude-table-data=sec_*`.
- The migration is `0029_nuclei` (`.up.sql`, `.down.sql`). If `main` has taken 0029 by the time this merges, renumber; never edit a migration that is on `main`.
- SQL goes in `internal/db/queries/nuclei.sql`; run `make gen` after changing it; `make sqlc-check` must pass. Rows are written through `jsonb_to_recordset`; a `TEXT[]` column is read through `to_jsonb(...)`; a List and its Count carry the KEEP IN STEP comment.
- A limit is four times a figure measured on 2026-12-14 (the spec's table; the largest helper file is 2,056,013 bytes, `helpers/wordlists/wordpress-plugins.txt`). It is a variable whose comment names the measurement, so a test can lower it, and the error of a download over it names the limit.
- Outgoing requests send `User-Agent: pulsarcatalog`; a token goes to `https://api.github.com` only.
- Tests never use the network and never sleep (clock injected). Database tests use `dbtest.New(t)` (tests' Postgres, `make test-db`, port 55444); run Go tests with `-count=1 -p 2`. Never touch the `pulsarprotect-dev-*` containers, and never write to or migrate the development database `pc`.
- A page is `store.PageSize` (50) rows; lists are filtered, sorted and paged in SQL.
- Texts in the admin are plain English. Text from a template is shown as text, never as markup. A link out exists only for a value that starts `http://` or `https://`, and has `target="_blank" rel="noopener noreferrer"`.
- Work in a git worktree under `.worktrees/` (superpowers:using-git-worktrees). The spec, its review and this plan are untracked in the main checkout: move them into the worktree (do not leave copies behind) and commit them first. Commit after every task; end each commit message with `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`.
- Before the branch is called done: `make check` passes (read its output).

## Review Focus

1. **A source answers with something else**: a 200 with an HTML page, an empty archive, a gzip cut short, an archive with no template under the folder. Expected: the run fails naming the source; its templates, its saved commit and its archive stay. Tests: Task 3 (`TestAnArchiveCutShortIsRefused`, `TestAnArchiveWithNoTemplateIsRefused`), Task 4 (`TestAFailedReadLeavesTheSourceAsItWas`).
2. **A hostile archive**: a size field that lies, a member over the limit, more members than the limit, a link, a name with `..`, the same path twice, a YAML file with thousands of aliases. Expected: nothing reaches disk, a limit passed fails the run naming it, a link or a climbing path is skipped, the second file of a path is skipped and counted, a file that does not parse is reported and never fatal. Tests: Task 2 (`TestAnAliasBombIsAParseError`), Task 3 (`TestALyingSizeIsRefused`, `TestLinksAndClimbingPathsAreSkipped`, `TestTheSecondFileOfAPathIsSkipped`).
3. **Hostile text in a template**: a name with `<script>`, a reference `javascript:…`, a U+0000 in `info`, an id with a slash, content that is not UTF-8. Expected: text stays text; no link; the U+0000 and the bad id are reported, not stored; non-UTF-8 content is stored and the page says it cannot be shown as text. Tests: Task 2 (`TestNULInInfoIsRefused`, `TestABadIdIsRefused`), Task 8 (`referenceLink`), Task 7 (`TestContentThatIsNotUTF8`).
4. **Something goes away**: a template leaves the source while a decision exists; a helper file a published template names disappears; a tag leaves a hold list; a source is removed. Expected: states follow in the same transaction; the archive follows at the next make; a disallow outlives the template. Tests: Task 5 (`TestADisallowOutlivesItsTemplate`, `TestAMissingHelperHolds`), Task 10 (`TestTheArchiveFollowsAState`).
5. **Empty tables**: a fresh install, both seeded sources never imported, and the state after a restore. Expected: every page and route answers (no 500), no archive and no pointer is made for a source without data, no target is written to. Tests: Task 7 (`TestTheListOnAFreshInstall`), Task 10 (`TestNothingIsMadeWithoutData`), Task 12.
6. **Two things at once**: an import lands between a list and its confirmation; two admins decide; the tick and the button push one target. Expected: the stale action is refused whole; one push runs. Tests: Task 5 (`TestAStaleDecisionIsRefusedWhole`), Task 11 (`TestOnePushOfATargetAtATime`).

---

## File structure

| File | Responsibility |
| --- | --- |
| `internal/github/github.go` (new) | the GitHub remote: checks of repository, branch and token; the newest commit; an archive's body |
| `internal/nuclei/template.go` (new) | `Parse`: one file to a `Template` with its facts and the check's fingerprint |
| `internal/nuclei/read.go` (new) | `Read`: an archive stream to templates, helper files, licence files, the ignore list, a report |
| `internal/nuclei/decide.go` (new) | `Decide`: the state and reasons of a template; the reason codes |
| `internal/nuclei/pack.go` (new) | `Pack`: a set of files to a tar.gz with fixed bytes for fixed input |
| `internal/db/migrations/0029_nuclei.up.sql`, `.down.sql` | all tables and columns, the two seeded sources |
| `internal/db/queries/nuclei.sql` (new) | every statement of this feature |
| `internal/store/nuclei.go` (new) | sources, the import write, reads for lists and pages |
| `internal/store/nuclei_decisions.go` (new) | decisions, the stale check, the state rebuild, the revision |
| `internal/store/nuclei_sets.go` (new) | what an archive holds, the archive rows, the targets' template columns |
| `internal/catalog/nuclei.go` (new) | sources' service (token sealing, previews), make, push, cleanup |
| `internal/schedule/nuclei.go` (new) | the daily job, "Import now", due rules |
| `internal/api/nuclei.go` (new) | all routes |
| `web/src/lib/nuclei.ts` (+ `.test.ts`, new) | filters, links, labels, state lines, forms |
| `web/src/routes/nuclei/…` (new) | Templates, a template's page, Sources |
| `web/src/lib/components/NucleiCard.svelte` (new) | the CVE page's card |

Existing files changed: `internal/sources/wappalyzer/{download,github,fetch}.go` (use `internal/github`), `internal/publish/publish.go` (keys and pointer of `v1/nuclei/`), `internal/store/targets.go`, `internal/store/schedule.go` (lock numbers), `internal/schedule/restore.go`, `internal/catalog/catalog_test.go` (`hookBucket.Delete`), `cmd/pulsarcatalog/serve.go`, `internal/api/{server,targets,security}.go`, `internal/store/security_lists.go`, `web/src/lib/{api,types,nav,publishing}.ts`, `web/src/lib/nav.test.ts`, `web/src/routes/publishing/+page.svelte`, `web/src/routes/vulnerabilities/[id]/+page.svelte`, `deploy/README.md`, `README.md`.

Lock numbers taken here (`internal/store`): `lockNuclei = 7050241` (transaction lock for every write of this feature), `lockNucleiSources = 7050242` (session lock of one source's import: `lockNucleiSources<<32 | uint32(id)`), `lockNucleiPushes = 7050243` (session lock of one target's template push, same form), `lockNucleiMake = 7050244`.

---

### Task 1: The GitHub remote in a package of its own

**Files:**
- Create: `internal/github/github.go`, `internal/github/github_test.go`
- Modify: `internal/sources/wappalyzer/download.go`, `github.go`, `fetch.go` and their tests only where an error's prefix changes

**Interfaces:**
- Produces:

```go
package github

const API = "https://api.github.com"
const Codeload = "https://codeload.github.com"

type Remote struct{ Repository, Branch string /* unexported: token, api, codeload */ }
type Commit struct { SHA string; Date time.Time; Message string }

func NewRemote(repo, branch, token string) (Remote, error)            // the checks NewRemote of wappalyzer has today
func (r Remote) WithEndpoints(api, codeload string) (Remote, error)   // refused with a token unless both are the constants
func (r Remote) HasToken() bool
func (r Remote) Newest(ctx context.Context) (Commit, error)
func (r Remote) Archive(ctx context.Context, ref string) (*http.Response, error) // ref: 40 hex; status 200 or an error
func ValidRef(s string) bool                                           // ^[0-9a-f]{40}$
```

- `wappalyzer.Remote` keeps every exported name and behaviour it has; it holds a `github.Remote` and calls it.

- [ ] **Step 1:** Write `internal/github/github_test.go` by moving the cases that test these rules out of `wappalyzer`'s tests (repository and branch checks, token never sent to another host, token dropped on redirect, at most 4 redirects, a redirect with a token only to `https://codeload.github.com` with no userinfo, `Newest`'s answer capped at 1 MiB and its SHA checked, `Archive` refusing a ref that is not 40 hex). Add `TestTheUserAgentIsSent` (`User-Agent: pulsarcatalog`).
- [ ] **Step 2:** Run `go test -count=1 ./internal/github/`. Expected: FAIL, package has no code.
- [ ] **Step 3:** Move the code. Errors of the new package start `github:`.
- [ ] **Step 4:** Run `go test -count=1 -p 2 ./internal/github/ ./internal/sources/wappalyzer/ ./internal/schedule/ ./internal/catalog/ ./internal/api/`. Expected: PASS, with no test removed from `wappalyzer` except those moved.
- [ ] **Step 5:** Commit.

---

### Task 2: One template file, read

**Files:**
- Create: `internal/nuclei/template.go`, `internal/nuclei/template_test.go`, `internal/nuclei/testdata/` (small templates written for the tests: an `http` check, a `code` check with a signature line, a workflow, one with `requests:` and `network:`, one naming `helpers/payloads/a.txt`)

**Interfaces:**
- Produces:

```go
package nuclei

type Template struct {
    Path, ID, Name, Severity string
    Authors, Tags, CVEs      []string        // CVEs upper-cased, checked, distinct
    Verified                 bool            // info.metadata.verified
    Runs                     []string        // stored names, sorted, distinct
    UnknownKeys              []string        // sorted
    Workflow                 bool            // Runs has "workflows"
    SignatureLine            bool            // a line that starts "# digest: "
    SHA256                   string          // of the file
    Body                     string          // sha256 of the check without helpers (below)
    Helpers                  []string        // candidate helper paths it names, sorted, distinct
    Info                     json.RawMessage // the info block as JSON
    Content                  []byte
}

// Parse reads one file. helperFolders are the source's (each ends "/").
func Parse(path string, data []byte, helperFolders []string) (Template, error)
// IsTemplate says whether a parsed YAML document has top-level id and info.
var ErrNotATemplate = errors.New("not a template") // YAML that parses and lacks id or info
```

- `Body`: decode with `yaml.v3` into `any`; a map key that is not a string, more than one document, or a value JSON cannot hold is an error; delete the top-level `info`; `json.Marshal` (it sorts keys); sha256, hex.
- `Helpers`: every string value anywhere in the document outside `info` that starts with one of `helperFolders`.
- `tags` may be a comma-separated string or a list; `author` likewise.
- `severity` is lower-cased; a value outside `info`, `low`, `medium`, `high`, `critical`, `unknown` is stored as `unknown`; none is `""`.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
| --- | --- |
| `TestAnHTTPTemplate` | every field of the testdata `http` check, `Runs == ["http"]`, `UnknownKeys == nil` |
| `TestOldNamesAreStoredAsNew` | `requests:` and `network:` give `Runs == ["http","tcp"]` |
| `TestAnUnknownKey` | a top-level `quantum:` gives `UnknownKeys == ["quantum"]` and is not in `Runs` |
| `TestTheBodyIgnoresInfoCommentsAndTheSignature` | changing `info.classification.epss-score`, a comment, and the `# digest:` line leaves `Body` equal; `SHA256` differs |
| `TestTheBodyFollowsTheCheck` | changing one matcher word changes `Body` |
| `TestHelpersNamed` | `Helpers == ["helpers/payloads/a.txt"]`; a path under `info.reference` is not named |
| `TestTagsAndAuthorsAsTextOrList` | both forms give the same slices |
| `TestCVEIds` | `cve-id: cve-2024-3400` gives `["CVE-2024-3400"]`; `cve-id: ` and `CVE-24-1` give none; a list gives each once |
| `TestNotATemplate` | YAML without `id` returns `ErrNotATemplate` |
| `TestABadIdIsRefused` | `id: a/b` and `id: "a b"` are errors naming the id |
| `TestTwoDocumentsAreRefused` | a file with `---` and a second document is an error |
| `TestNULInInfoIsRefused` | `name: "a\u0000b"` is an error |
| `TestAnAliasBombIsAParseError` | a document of nested aliases returns an error (yaml.v3's own guard) and does not exhaust memory |
| `TestAWorkflow` | `Workflow == true`, `SignatureLine == false` |
| `TestAMalformedSignatureLineIsOnlyPresent` | `# digest: not-a-signature` gives `SignatureLine == true`; nothing in `Template` says "valid" or "verified" about a signature |

- [ ] **Step 2:** Run `go test -count=1 ./internal/nuclei/`. Expected: FAIL (undefined `Parse`).
- [ ] **Step 3:** Implement `Parse`.
- [ ] **Step 4:** Run it again. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 3: A repository archive, read as a stream

**Files:**
- Create: `internal/nuclei/read.go`, `internal/nuclei/read_test.go`

**Interfaces:**
- Consumes: `Parse`, `ErrNotATemplate` (Task 2); `security.NewCapReader` (`internal/security/capreader.go`).
- Produces:

```go
type File struct { Path, Kind, SHA256 string; Content []byte } // Kind: "helper" | "licence"

type Options struct {
    Folder        string   // "" or "a/b/" : only files under it are templates and helpers; paths are stored relative to it
    HelperFolders []string // relative to Folder, each ends "/"
}

type Sink interface {
    Templates([]Template) error // called with at most 500 at a time
    File(File) error
}

type Report struct {
    Templates, Helpers, OtherYAML, Skipped int
    Rejected    []Rejected // every file that could not be kept
    IgnoreTags  []string   // of <Folder>.nuclei-ignore, when present
    IgnoreFiles []string
}
type Rejected struct{ Path, Why string }

// Read walks a tar.gz as GitHub serves it (one top folder). It reads to the end of the gzip
// stream, so an archive cut short is an error.
func Read(body io.Reader, opt Options, sink Sink) (Report, error)

var (
    maxArchive  int64 = 4 * 15_321_226   // packed bytes
    maxUnpacked int64 = 4 * 150_290_065  // sum of the sizes of the members
    maxFiles          = 4 * 95_487
    maxTemplate int64 = 4 * 10_079_081
    maxHelper   int64 = 4 * 2_056_013
)
```

- A member is read only when it is a regular file. A link, a name with `..`, an absolute name and a second member of a path already seen are skipped and counted in `Skipped`.
- A `.yaml`/`.yml` file under `Folder` is given to `Parse`: a `Template` goes to the sink; `ErrNotATemplate` counts in `OtherYAML` when the file is outside the helper folders and makes it a helper file when inside; any other error is a `Rejected`. A file over `maxTemplate` is a `Rejected`, not a failure.
- Any other file under a helper folder is a helper `File` (over `maxHelper`: `Rejected`).
- A file at the repository's root (not under `Folder` when `Folder` is set) whose name, upper-cased and without extension, is `LICENSE`, `LICENCE`, `NOTICE` or `COPYING` is a licence `File`, stored under its own name.
- `.nuclei-ignore` under `Folder` is YAML with the lists `tags` and `files`; when it does not parse it is a `Rejected` and both lists are empty.
- `Report.Templates == 0` is the error `no template in the archive`.
- Size checks are overflow-safe (`h.Size < 0 || h.Size > maxUnpacked-total`), as in `internal/security/pocgithub`.

- [ ] **Step 1: Write the failing tests** (archives are packed in memory by a helper `pack(t, members ...member) []byte`, as `pocgithub_test.go` does)

| Test | Asserts |
| --- | --- |
| `TestTemplatesHelpersAndLicence` | an archive `root/http/a.yaml`, `root/helpers/payloads/a.txt`, `root/LICENSE.md`, `root/README.md`, `root/profiles/p.yml` (no id): 1 template `http/a.yaml`, 1 helper, 1 licence, `OtherYAML == 1`, README in nothing |
| `TestAFolder` | `Folder: "nuclei-templates/"`: `root/nuclei-templates/2003/x.yaml` is stored as `2003/x.yaml`; `root/src/y.yaml` is not read; `root/LICENSE` is the licence file |
| `TestATemplateInAHelperFolderIsATemplate` | `root/helpers/t.yaml` with id and info goes to `Templates`, not to `File` |
| `TestTheIgnoreListIsRead` | `tags: ["dos","fuzz"]`, `files: [http/a.yaml]` come back in the report |
| `TestRejectedFilesAreNamed` | a YAML that does not parse and one with a bad id: both in `Rejected` with a reason; the good template is still delivered |
| `TestLinksAndClimbingPathsAreSkipped` | a symlink, `root/../x.yaml`, `/abs.yaml`: `Skipped == 3`, the sink never sees them |
| `TestTheSecondFileOfAPathIsSkipped` | two members `root/http/a.yaml`: one template, `Skipped == 1` |
| `TestALyingSizeIsRefused` | a header with size `math.MaxInt64` is the unpacked-limit error, naming the limit |
| `TestEachLimit` | with each limit lowered in turn: archive, unpacked, files are errors naming the limit; template and helper are `Rejected` |
| `TestAnArchiveCutShortIsRefused` | the bytes of a good archive without its last 20: an error |
| `TestAnArchiveWithNoTemplateIsRefused` | the error `no template in the archive` |
| `TestTemplatesArriveInBatches` | 1,201 templates reach the sink in calls of 500, 500, 201 |

- [ ] **Step 2:** Run `go test -count=1 ./internal/nuclei/`. Expected: FAIL (undefined `Read`).
- [ ] **Step 3:** Implement `Read`.
- [ ] **Step 4:** Run it again. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 4: Tables, sources, and an import written

**Files:**
- Create: `internal/db/migrations/0029_nuclei.up.sql`, `0029_nuclei.down.sql`, `internal/db/queries/nuclei.sql`, `internal/store/nuclei.go`, `internal/store/nuclei_test.go`
- Modify: `internal/db/db_test.go` (the migration goes down and up)

**Tables** (types as in `0028`: `TIMESTAMPTZ(3)`, `TEXT NOT NULL DEFAULT ''`):

- `nuclei_sources`: `id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY`, `slug` (unique, `^[a-z0-9][a-z0-9-]{0,39}$`), `name` (unique), `repository`, `branch`, `folder`, `github_token BYTEA`, `auto_import BOOLEAN`, `publishing BOOLEAN`, `default_publish BOOLEAN` (all three default false), `runs_mode TEXT CHECK (runs_mode IN ('hold_listed','hold_unlisted'))`, `runs TEXT[]`, `hold_tags TEXT[]`, `hold_folders TEXT[]`, `helper_folders TEXT[] DEFAULT '{helpers/}'`, `licence_note`, `imported_commit` (the commit last applied; in the backup), `imported_at`, `stopped_commit`, `stopped_report JSONB` (an import that waits for a person), `updated_by`, `updated_at`.
- `nuclei_decisions`: `source_id` (references `nuclei_sources`, `ON DELETE CASCADE`), `template_id`, `decision CHECK (decision IN ('allow','disallow'))`, `fingerprint`, `reasons TEXT[]`, `decided_by`, `decided_at`; primary key `(source_id, template_id)`.
- `nuclei_state`: one row (`only BOOLEAN PRIMARY KEY DEFAULT true CHECK (only)`), `revision BIGINT NOT NULL DEFAULT 0`, `pending BOOLEAN NOT NULL DEFAULT false`.
- `sec_nuclei_reads`: `source_id` primary key (cascade), `commit`, `folder`, `helper_folders TEXT[]`, `ignore_tags TEXT[]`, `ignore_files TEXT[]`, `read_at`, `counts JSONB`. A row here means "this source's templates are in the database".
- `sec_nuclei_templates`: `source_id` (cascade), `path`, `template_id`, `name`, `severity`, `authors TEXT[]`, `tags TEXT[]`, `cve_ids TEXT[]`, `verified`, `runs TEXT[]`, `unknown_keys TEXT[]`, `workflow`, `signature_line`, `sha256`, `body`, `helpers TEXT[]`, `missing_helpers TEXT[]`, `fingerprint`, `bytes INTEGER`, `check_changed_at`, `changed_in_read BOOLEAN`, `state TEXT CHECK (state IN ('published','held','disallowed','workflow'))`, `reasons TEXT[]`; primary key `(source_id, path)`.
- `sec_nuclei_contents`: `source_id`, `path` (primary key, cascade from the source), `content BYTEA`, `info JSONB`. Apart from the facts, so the list never reads it.
- `sec_nuclei_files`: `source_id`, `path` (primary key), `kind CHECK (kind IN ('helper','licence'))`, `sha256`, `bytes`, `content BYTEA`.
- `sec_nuclei_archives`: `source_id` primary key (cascade), `sha256`, `bytes BIGINT`, `list_sha256`, `templates INTEGER`, `data BYTEA`, `made_at`.
- `publish_targets` gains `nuclei BOOLEAN NOT NULL DEFAULT false`, `nuclei_revision BIGINT NOT NULL DEFAULT 0`, `nuclei_pointer TEXT NOT NULL DEFAULT ''` (the pointer last written, as written), `nuclei_pushed_at`, `nuclei_error`, `nuclei_ahead BIGINT NOT NULL DEFAULT 0`, `nuclei_cleanup_failed INTEGER NOT NULL DEFAULT 0`.
- Seeds, in this order: slug `official`, name `Official`, `projectdiscovery/nuclei-templates`, `main`, folder `''`, `hold_listed` `{code,headless,javascript,file}`, `hold_tags {intrusive}`, `hold_folders {dast/}`; slug `wordpress`, name `WordPress (Wordfence)`, `topscoder/nuclei-wordfence-cve`, `main`, folder `nuclei-templates/`, `hold_unlisted` `{http}`, no tags, no folders. Indexes are chosen in Task 14 from measurements; this task adds only `sec_nuclei_templates (source_id, template_id)`.
- The down migration drops everything and deletes `schedule_runs` rows named `nuclei-source-%`.

**Interfaces:**
- Consumes: `nuclei.Template`, `nuclei.File`, `nuclei.Report`, `nuclei.Sink` (Tasks 2, 3).
- Produces (`internal/store/nuclei.go`):

```go
type NucleiSource struct {
    ID int32; Slug, Name, Repository, Branch, Folder string
    SealedToken []byte `json:"-"`
    AutoImport, Publishing, DefaultPublish bool
    RunsMode string; Runs, HoldTags, HoldFolders, HelperFolders []string
    LicenceNote, ImportedCommit string; ImportedAt time.Time
    StoppedCommit string; StoppedReport json.RawMessage
    UpdatedBy string; UpdatedAt time.Time
    HasData bool          // a sec_nuclei_reads row exists
    Read    NucleiRead    // zero when !HasData
}
type NucleiRead struct { Commit, Folder string; HelperFolders, IgnoreTags, IgnoreFiles []string; ReadAt time.Time; Counts json.RawMessage }

func (s *Store) NucleiSources(ctx context.Context) ([]NucleiSource, error)        // in id order
func (s *Store) NucleiSource(ctx context.Context, id int32) (NucleiSource, error) // ErrNotFound

type NucleiWrite struct {
    Source  NucleiSource
    Commit  string
    At      time.Time
    Confirm bool // a person confirmed this commit: losses do not stop it
}
type NucleiCounts struct { Templates, New, ChangedCheck, ChangedInfo, Gone, Rejected, RejectedKept, Helpers int }

// WriteNucleiRead replaces the source's templates, contents, files and read row with what
// read delivers, in one transaction under lockNuclei, or changes nothing.
func (s *Store) WriteNucleiRead(ctx context.Context, w NucleiWrite, read func(nuclei.Sink) (nuclei.Report, error)) (NucleiCounts, error)

var ErrNucleiStopped = errors.New("the import would lose templates and waits for a person")
```

- `WriteNucleiRead`, in order: take `pg_advisory_xact_lock(lockNuclei)`; remember the source's `(path → fingerprint, check_changed_at)`; delete its rows; let `read` write through a sink; then for every template set `missing_helpers` (a named path that is neither a stored helper file nor a prefix of one) and `fingerprint` = sha256 of `body`, then per named helper in path order `"\n" + path + " " + sha256` (for a folder: each file under it; for a missing one: `path + " missing"`); set `check_changed_at` to `At` where the fingerprint is new or differs, else keep the old; `changed_in_read` likewise; write the read row and `imported_commit`, `imported_at`; clear `stopped_*`; set `nuclei_state.pending`. `RejectedKept` counts `Report.Rejected` paths that were templates before. When `RejectedKept > 0` and `!Confirm`: roll back, then in a transaction of its own store `stopped_commit` and `stopped_report` (the counts and the first 200 rejected paths with reasons) and return `ErrNucleiStopped`. Task 5 adds the state rebuild before the commit.
- The lock is taken before the first row is touched (a decision that updates states while an import has deleted the rows would otherwise deadlock with it). A decision made while an import writes therefore waits for it. Task 14 measures that wait; when it is over 5 s the import is changed to read into staging tables and to take the lock only for the swap.

- [ ] **Step 1: Write the failing tests** (`internal/store/nuclei_test.go`; a helper `feed(templates, files, report)` returns a `read` function)

| Test | Asserts |
| --- | --- |
| `TestTheSeededSources` | two sources in the order `official`, `wordpress`, each with `AutoImport`, `Publishing`, `DefaultPublish` false and the lists above; `HasData == false` |
| `TestAnImportIsStored` | after one write: `HasData`, the read row's commit and ignore lists, `ImportedCommit`, 3 templates with their facts, content byte for byte, counts `{Templates:3, New:3}` |
| `TestFingerprintsFollowHelpers` | a template naming `helpers/a.txt`: its fingerprint changes when the next read brings other bytes for that file, and not when another helper changes; `check_changed_at` moves only then |
| `TestAMissingHelperIsRecorded` | a named path with no file: `missing_helpers == ["helpers/x.txt"]` |
| `TestASecondImportCounts` | second read with one new, one changed check, one changed only in info, one gone: `{New:1, ChangedCheck:1, ChangedInfo:1, Gone:1}`; `changed_in_read` true on the first two only |
| `TestAFailedReadLeavesTheSourceAsItWas` | `read` returns an error after delivering 2 batches: templates, read row and `ImportedCommit` are the earlier ones |
| `TestALostTemplateStopsTheImport` | a path that was a template is now in `Rejected`: `ErrNucleiStopped`, nothing replaced, `StoppedCommit` set, the report names the path |
| `TestAConfirmedImportIsApplied` | the same with `Confirm: true`: applied, `stopped_*` cleared, `RejectedKept == 1` |
| `TestARejectedNewFileDoesNotStop` | a rejected path that was never a template: applied |
| `TestTheNucleiMigrationGoesDownAndUp` (`db_test.go`) | `MigrateTo(28)` then `Migrate`: the two seeds are back |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/db/ ./internal/store/ -run 'Nuclei|Seeded|Import|Fingerprints|Helper|Lost|Confirmed|Rejected'`. Expected: FAIL.
- [ ] **Step 3:** Write the migration and the statements, run `make gen`, implement.
- [ ] **Step 4:** Run `make sqlc-check` and the tests. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 5: The state rule and decisions

**Files:**
- Create: `internal/nuclei/decide.go`, `internal/nuclei/decide_test.go`, `internal/store/nuclei_decisions.go`, `internal/store/nuclei_decisions_test.go`
- Modify: `internal/store/nuclei.go` (`WriteNucleiRead` rebuilds the states of every source before it commits), `internal/db/queries/nuclei.sql`

**Interfaces:**
- Produces (`internal/nuclei/decide.go`):

```go
const ( Published = "published"; Held = "held"; Disallowed = "disallowed"; WorkflowState = "workflow" )

type Rules struct {
    DefaultPublish bool
    RunsMode       string   // "hold_listed" | "hold_unlisted"
    Runs, HoldTags, HoldFolders []string
    IgnoreTags, IgnoreFiles     []string
}
type Decision struct { Kind, Fingerprint string; Reasons []string } // Kind: "" | "allow" | "disallow"
type Facts struct {
    Path string; Runs, Tags, UnknownKeys, MissingHelpers []string
    Workflow bool; Fingerprint string
    FilesWithID int    // files of this source with this template id
    EarlierSlug string // slug of the first earlier-added source that has this id, or ""
}
// Kinds returns the always-held reasons that apply, sorted.
func Kinds(r Rules, f Facts) []string
// Decide returns the state and its reasons, sorted; the spec's seven lines in order.
func Decide(r Rules, d Decision, f Facts) (state string, reasons []string)
```

- Reason codes: `runs:<name>`, `tag:<tag>`, `folder:<prefix>`, `ignore-tag:<tag>`, `ignore-file`, `unknown-key:<key>`, `id-shared`, `id-in:<slug>`, `helper-missing:<path>`; and from decisions `changed` ("changed since allowed"), `new-reason:<code>` (one per kind that the allow did not record), `other-file` (another file of the id was the one allowed), `new`.
- Lines 3 and 4: an allow holds when `d.Fingerprint == f.Fingerprint` and every code of `Kinds` is in `d.Reasons`. When the fingerprint differs: `id-shared` in `Kinds` gives `other-file`, otherwise `changed`. Kinds are listed beside either.
- Produces (`internal/store/nuclei_decisions.go`):

```go
var ErrNucleiStale = errors.New("what was decided on has changed; look again")

type NucleiSeen struct {
    Revision int64
    // one template:
    Fingerprint string; Reasons []string
    // a filtered list:
    Count int64; Reads map[int32]string // source id -> the commit its list showed
}
func (s *Store) NucleiRevision(ctx context.Context) (int64, error)
// DecideNucleiTemplate allows, disallows or resets ("reset") one file's template id.
func (s *Store) DecideNucleiTemplate(ctx context.Context, sourceID int32, path, action string, seen NucleiSeen, by string, now time.Time) error
// DecideNucleiTemplates does the same for every template the filter matches. A workflow is
// never allowed; an id shared by files with different checks is left out of an allow.
func (s *Store) DecideNucleiTemplates(ctx context.Context, f NucleiFilter, action string, seen NucleiSeen, by string, now time.Time) (done, leftOut int64, err error)
// SaveNucleiSource changes a source's settings (keepToken as SaveWappalyzerSettings has it).
func (s *Store) SaveNucleiSource(ctx context.Context, v NucleiSource, keepToken bool, seenRevision int64) error
func (s *Store) AddNucleiSource(ctx context.Context, v NucleiSource) (int32, error)
func (s *Store) RemoveNucleiSource(ctx context.Context, id int32) error
// PreviewNucleiRules says how many templates of the source would be published under v.
func (s *Store) PreviewNucleiRules(ctx context.Context, v NucleiSource) (now, then int64, err error)
```

- `NucleiFilter` is defined here and used by Task 7's list: `Source` (slug), `State`, `Reason`, `Severity`, `Runs`, `Tag`, `Folder`, `CVE`, `Query` (a prefix of the id, or of the name, case-insensitive), `Changed bool`, `Sort` (`id` | `changed`), `Dir`.
- Every function here takes `pg_advisory_xact_lock(lockNuclei)`, checks `seen` against what is stored (the revision always; for one template its fingerprint and its `Kinds`; for a list the matching count and each named source's read commit), returns `ErrNucleiStale` with nothing written when anything differs, writes, raises `nuclei_state.revision` by one, rebuilds the states it can have changed with `Decide`, and sets `pending`.
- A disallow is one row for `(source, template id)`. An allow records the file's fingerprint and its `Kinds`.
- The rebuild is one private function, `rebuildNucleiStates(ctx, q, sourceIDs []int32, templateIDs []string)` (nil ids: every template of the sources): it reads facts and decisions, calls `nuclei.Decide`, and writes `state` and `reasons` through `jsonb_to_recordset`. An import rebuilds every source (the `id-in:` reason looks across sources).

- [ ] **Step 1: Write the failing tests**

`internal/nuclei/decide_test.go`, table-driven, one row per line of the spec and per ordering:

| Test | Asserts |
| --- | --- |
| `TestTheSevenLines` | disallow → `disallowed`; workflow → `workflow` even with an allow; matching allow → `published` with a held kind present; kind → `held` with every code; default publish → `published`; else `held` `["new"]` |
| `TestAChangedAllowedTemplateIsAlwaysHeld` | the review's four cases (default publish or hold × the new check meets a kind or not): `held`, reasons contain `changed`, plus the kinds |
| `TestANewReasonSinceAllowed` | allow recorded `["runs:code"]`; the template now also has `tag:intrusive`: `held`, `["new-reason:tag:intrusive","runs:code","tag:intrusive"]` |
| `TestKinds` | each of the nine codes from its input; `hold_unlisted {http}` holds `runs:tcp` and not `runs:http`; `hold_folders {dast/}` holds `dast/x.yaml` and not `http/dast/x.yaml` |
| `TestASharedId` | `FilesWithID: 2`, no decision: `held` `["id-shared"]`; an allow of this file's fingerprint with `id-shared` recorded: `published`; of the other file's: `held`, reasons contain `other-file` |
| `TestADisallowBeatsEverything` | with default publish and an unknown key |

`internal/store/nuclei_decisions_test.go`:

| Test | Asserts |
| --- | --- |
| `TestStatesAfterAnImport` | the stored `state`/`reasons` of a fixture source equal `Decide`'s for each template |
| `TestAllowAndDisallowOne` | an allow publishes a held template and raises the revision by 1; a disallow moves it to `disallowed`; `reset` returns it to its rule state |
| `TestADisallowOutlivesItsTemplate` | disallow, import without the template, import with it again under another path: `disallowed` |
| `TestAnAllowLapsesOnAChangedCheck` | after an import with another body: `held`, `changed`; after an import that changes only `info`: still `published` |
| `TestAMissingHelperHolds` | an allowed template whose helper leaves the source: `held` with `helper-missing:…` and `changed` |
| `TestAStaleDecisionIsRefusedWhole` | (a) one template, an import replaced its check after `seen` was taken; (b) a filtered allow where an import swapped one template for another, same count; (c) another admin's disallow raised the revision. Each: `ErrNucleiStale`, no decision row written, the revision unchanged |
| `TestAFilteredAllow` | 5 matching, 1 a workflow, 2 sharing an id with different checks: `done == 2`, `leftOut == 3` |
| `TestSavingRulesRebuildsStates` | adding `oast` to `hold_tags` holds the templates tagged `oast`, and an earlier allow of one of them becomes `new-reason:tag:oast` |
| `TestPreview` | `now` and `then` for switching `default_publish` on, without writing |
| `TestRemovingASource` | its templates, decisions, files and archive row are gone; the later source's `id-in:` reason is gone too |
| `TestTheSameIdInTwoSources` | the later-added source's template is `held` `["id-in:official"]` |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/nuclei/ ./internal/store/`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them again and `make sqlc-check`. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 6: The daily job and "Import now"

**Files:**
- Create: `internal/schedule/nuclei.go`, `internal/schedule/nuclei_test.go`
- Modify: `internal/store/schedule.go` (`TryLockNucleiSource(ctx, id int32) (*SessionLock, bool, error)`), `internal/schedule/schedule.go` (`Config` gains `NucleiRemote func(store.NucleiSource) (github.Remote, error)`), `cmd/pulsarcatalog/serve.go` (the security goroutine also runs `sched.Nuclei`), `internal/catalog/nuclei.go` (new: `ResolveNucleiRemote`, which opens the sealed token with purpose `nuclei_sources.github_token`; `ErrTokenUnreadable` as for Wappalyzer)

**Interfaces:**
- Consumes: `github.Remote` (Task 1), `nuclei.Read` (Task 3), `WriteNucleiRead`, `ErrNucleiStopped` (Task 4).
- Produces:

```go
func nucleiRunName(id int32) string // "nuclei-source-<id>"
// Nuclei imports every source that is due. Off with PC_SECURITY_SCHEDULE=off.
func (s *Schedules) Nuclei(ctx context.Context)
type NucleiAsk struct { ConfirmCommit string; Newest bool }
// StartNuclei takes the source's lock and returns the work, as StartSecurity does.
func (s *Schedules) StartNuclei(ctx context.Context, id int32, ask NucleiAsk, by string) (func(), error)
var ErrNucleiBusy = errors.New("this source is being imported")
func (s *Schedules) NucleiRuns(ctx context.Context) (map[int32]Run, error)
```

- **Due** (`nucleiDue(src, prev, now)`): a source that waits (`ImportedCommit != ""` and `!HasData`) is due at once, whatever `AutoImport` says; a source with `AutoImport` is due 24 h after its last finished run; a failed or cut-off run of either is tried again after 1 h; nothing else is due.
- **Which commit:** a waiting source reads `ImportedCommit`; `ask.ConfirmCommit` reads that commit with `Confirm: true` (refused unless it equals `StoppedCommit`); everything else reads `Newest()`. `ask.Newest` on a waiting source reads the newest instead.
- **No change:** the run ends `no change (<7 hex>)` without a download only when the commit equals `Read.Commit`, `HasData`, and `Folder` and `HelperFolders` equal the read's.
- The body is `Remote.Archive(ctx, commit)`'s, read through `nuclei.Read` inside `WriteNucleiRead`. The result text: `14,755 templates: 12 new, 3 changed, 40 changed in info only, 2 gone; 1 file not kept`. `ErrNucleiStopped` ends the run as failed with `stopped: 3 templates could no longer be read; open the source to look`.

- [ ] **Step 1: Write the failing tests** (`httptest` GitHub as `wappalyzer`'s tests build it; injected clock)

| Test | Asserts |
| --- | --- |
| `TestNucleiDue` | the five cases above, table-driven |
| `TestAnAutomaticImport` | a source with `AutoImport`: the tick imports the newest commit; the run row has the result text; a second tick the same day does nothing |
| `TestNoChangeNeedsTheDataAndTheSettings` | same commit: no download; same commit after `sec_nuclei_reads` is emptied: downloaded; same commit after `folder` changed: downloaded |
| `TestAWaitingSourceReadsItsSavedCommit` | `ImportedCommit` set, no data, `AutoImport` false, branch moved on: the saved commit's archive is requested, not the head's |
| `TestASavedCommitThatIsGone` | GitHub answers 404 for it: the run fails naming the source, the source still waits; `StartNuclei` with `Newest` then imports the head |
| `TestAStoppedImportAndItsConfirmation` | an automatic import that loses a template fails with the `stopped:` text; `ConfirmCommit` of that commit applies it; of another commit is refused |
| `TestTwoImportsOfOneSource` | the second `StartNuclei` returns `ErrNucleiBusy` |
| `TestTheScheduleSwitchedOff` | `SecurityScheduleOff`: `Nuclei` does nothing; `StartNuclei` still works |
| `TestATokenGoesOnlyToGitHub` | a source with a token and a test endpoint is refused before any request |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/schedule/ -run Nuclei`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test -count=1 -p 2 ./internal/schedule/ ./cmd/...`. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 7: The API

**Files:**
- Create: `internal/api/nuclei.go`, `internal/api/nuclei_test.go`
- Modify: `internal/api/server.go` (routes), `internal/store/nuclei.go` (`NucleiTemplates`, `CountNucleiTemplates`, `NucleiStateCounts`, `NucleiTemplate`), `internal/catalog/nuclei.go` (`SaveNucleiSource`, `AddNucleiSource` sealing the token), `internal/db/queries/nuclei.sql`

**Routes** (all `s.authed`):

| Route | Answer |
| --- | --- |
| `GET /api/nuclei/templates` | `listFrame` of rows + `counts` (`{published, held, disallowed, workflow}` for the filter without its state), `revision`, `reads` (`{source id: commit}` of the sources in the answer), `sources` (`[{id, slug, name, publishing}]`). Query: `source`, `state`, `reason`, `severity`, `runs`, `tag`, `folder`, `cve`, `q`, `changed=1`, `sort`, `dir`, `page`. A bad value is 400 `bad_request` |
| `GET /api/nuclei/templates/{slug}/{path...}` | the template: its row, `info`, `content` (text) or `content_binary: true` when it is not UTF-8, `signature_line`, `helpers` (`[{path, present}]`), `decision` (`{kind, by, at}` or null), `kinds`, `also_in` (other files or sources with the id), `source_url` (`https://github.com/<repo>/blob/<commit>/<folder><path>`), `revision`. 404 when unknown |
| `POST /api/nuclei/templates/decide` | body `{slug, path, action, seen: {revision, fingerprint, reasons}}` → `{ok: true}`; `ErrNucleiStale` is 409 `conflict` "This template changed since you opened it. Look again."; an allow of a workflow is 400 |
| `POST /api/nuclei/templates/decide-all` | body `{filter: {…the list's query…}, action, seen: {revision, count, reads}}` → `{done, left_out}`; stale is 409 "The list changed since you opened it. Look again." |
| `GET /api/nuclei/sources` | each source: its settings (never the token; `token: "set" | "unreadable" | "none"`), `has_data`, `waiting` (`imported_commit` set and no data), `read`, `run` (`runView`), `stopped` (`{commit, report}` or null), `counts` per state, `machine_key`, `revision` |
| `POST /api/nuclei/sources`, `PUT /api/nuclei/sources/{id}` | the settings; `github_token` empty keeps the stored one, `remove_token` removes it; `seen_revision` on PUT; refused: a slug or name in use, a slug changed on PUT, a repository or branch `github.NewRemote` refuses, a folder or helper folder with `..`, a leading `/` or no trailing `/`, a `runs` value outside the stored names; stale is 409 |
| `POST /api/nuclei/sources/{id}/preview` | the same body → `{published_now, published_then}` |
| `DELETE /api/nuclei/sources/{id}` | `{ok: true}` |
| `POST /api/nuclei/sources/{id}/import` | body `{confirm_commit?, newest?}` → 202; busy is 409 |

- Row of the list: `{source_id, slug, path, id, name, severity, runs, tags, state, reasons, check_changed_at, changed_in_read, signature_line, verified}`.
- Produces:

```go
// internal/store
type NucleiRow struct { SourceID int32; Slug, Path, ID, Name, Severity string; Runs, Tags []string
    State string; Reasons []string; CheckChangedAt time.Time; ChangedInRead, SignatureLine, Verified bool } // json tags as the row above
type NucleiDetail struct { NucleiRow; Fingerprint string; Info json.RawMessage; Content []byte
    Helpers, MissingHelpers []string; Decision *NucleiDecision; Kinds []string; AlsoIn []NucleiAlso }
type NucleiDecision struct { Kind, By string; At time.Time }
type NucleiAlso struct { Slug, Path string }
func (s *Store) NucleiTemplates(ctx context.Context, f NucleiFilter, page int64) ([]NucleiRow, bool, error) // ErrBadFilter
func (s *Store) CountNucleiTemplates(ctx context.Context, f NucleiFilter) (int64, error)
func (s *Store) NucleiStateCounts(ctx context.Context, f NucleiFilter) (map[string]int64, error) // f without its State
func (s *Store) NucleiTemplate(ctx context.Context, slug, path string) (NucleiDetail, error)     // ErrNotFound

// internal/catalog
type NucleiSourceInput struct { /* the settings of nuclei_sources, plus */ GitHubToken string; RemoveToken bool; SeenRevision int64 }
func (s *Service) AddNucleiSource(ctx context.Context, in NucleiSourceInput, by string) (int32, error)
func (s *Service) SaveNucleiSource(ctx context.Context, id int32, in NucleiSourceInput, by string) error
type BadNucleiSourceError struct{ Reason string } // a refusal the API answers with 400
```
- The list never reads `sec_nuclei_contents`. One List and one Count statement with optional filters (KEEP IN STEP); Task 14 measures them on 110,000 rows and decides the indexes.

- [ ] **Step 1: Write the failing tests** (`api_test`, `newEnv`, a helper `withNuclei()` that writes a fixture source through the store and signs in)

| Test | Asserts |
| --- | --- |
| `TestTheListOnAFreshInstall` | 200, no items, zero counts, two sources |
| `TestTheTemplateList` | each filter narrows as named; `counts` ignore the state filter; `q=CVE-2024` matches by id prefix; page 2 of 51 rows has 1 |
| `TestABadFilter` | `state=maybe`, `severity=x`, `sort=y`: 400 |
| `TestATemplatePage` | content equals the stored bytes; `source_url` built from the read's commit; `helpers` say which are present; a path with `/` and with `%20` resolves |
| `TestContentThatIsNotUTF8` | `content_binary: true`, no `content` |
| `TestDecideOne` | allow, disallow, reset change the state the list then shows; the decision carries the signed-in user |
| `TestAStaleDecisionIs409` | `seen.revision` one behind: 409 `conflict`, nothing changed |
| `TestDecideAll` | the filtered allow's `done` and `left_out`; a wrong `seen.count`: 409 |
| `TestSources` | the seeded two; the token is never in an answer after it is set; `token: "set"`; the table holds it sealed (not the plain value); a token sealed with another key reads `token: "unreadable"` and that source's import fails without a request; without the machine's key a token cannot be saved (the text `catalog.ErrNoSecretKey` gives) |
| `TestASourceIsRefused` | each refusal above, 400 |
| `TestPreview` | the two numbers, and nothing written |
| `TestImportNow` | 202; a second while the first runs: 409 |
| `TestNucleiRoutesNeedAnAdmin` | every route: no cookie 401; a client key and an agent key 401; a write with `Origin: https://evil.test` 403 |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/api/ -run 'Nuclei|Template|Decide|Sources|Preview|ImportNow|Fresh|BadFilter|Refused|UTF8|Stale'`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test -count=1 -p 2 ./internal/api/ ./internal/mcp/` and `make sqlc-check`. Expected: PASS, `TestNoToolDecides` untouched.
- [ ] **Step 5:** Commit.

---

### Task 8: The web library

**Files:**
- Create: `web/src/lib/nuclei.ts`, `web/src/lib/nuclei.test.ts`
- Modify: `web/src/lib/types.ts`, `web/src/lib/api.ts`, `web/src/lib/nav.ts`, `web/src/lib/nav.test.ts`

**Interfaces:**
- Produces in `types.ts`: `NucleiRow`, `NucleiList`, `NucleiTemplate`, `NucleiSource`, `NucleiSources`, `NucleiSeen`, matching Task 7's JSON.
- Produces in `api.ts`: `nucleiTemplates(params)`, `nucleiTemplate(slug, path)`, `decideNuclei(body)`, `decideAllNuclei(body)`, `nucleiSources()`, `addNucleiSource(body)`, `saveNucleiSource(id, body)`, `previewNucleiSource(id, body)`, `removeNucleiSource(id)`, `importNucleiSource(id, body)`.
- Produces in `nuclei.ts` (pure functions):

```ts
export type NucleiFilters = { source: string; state: string; reason: string; severity: string; runs: string; tag: string; folder: string; cve: string; q: string; changed: boolean; sort: string; dir: string };
export function nucleiFiltersFromURL(url: URL): NucleiFilters;      // drops values the API refuses
export function nucleiParams(f: NucleiFilters, page: number): URLSearchParams;
export function nucleiHref(f: NucleiFilters, page: number): string; // /nuclei/templates?…
export function templateHref(slug: string, path: string): string;   // each path segment encoded
export function stateLabel(state: string, publishing: boolean): string;
export function reasonLabel(code: string): string;
export function signatureLabel(present: boolean): string;
export function referenceLink(url: string): string;                 // the url when http(s), else ''
export function seenOfList(list: NucleiList): NucleiSeen;
export function seenOfTemplate(t: NucleiTemplate): NucleiSeen;
export function sourceForm(s?: NucleiSource): SourceForm; export function sourceBody(f: SourceForm): object; export function sourceFormError(f: SourceForm): string;
export function importLine(s: NucleiSource): string; export function waitingLine(s: NucleiSource): string;
export function previewLine(now: number, then: number): string;
```

- Exact texts: `stateLabel('published', true)` "Published"; `('published', false)` "Would be published (source not publishing)"; `held` "Held"; `disallowed` "Disallowed"; `workflow` "Workflow, not published". `signatureLabel(true)` "Signature line present · not verified"; `(false)` "No signature line". `reasonLabel`: `runs:code` "runs code"; `tag:intrusive` "tag intrusive"; `folder:dast/` "in dast/"; `ignore-tag:dos` "on the source's ignore list (tag dos)"; `ignore-file` "on the source's ignore list"; `unknown-key:x` "has a key this version does not know (x)"; `id-shared` "its id is used by more than one file"; `id-in:official` "Official already has this id"; `helper-missing:p` "names a helper file that is not there (p)"; `changed` "changed since allowed"; `new-reason:tag:intrusive` "a new reason since allowed: tag intrusive"; `other-file` "another file with this id was allowed"; `new` "new". `previewLine(11950, 0)` "11,950 templates would stop being published."; `(0, 11950)` "11,950 templates would start being published."; equal numbers "Nothing changes in what is published."
- `nav.ts`: a group `Nuclei` after `Security` with `/nuclei/templates` "Templates" and `/nuclei/sources` "Sources"; `breadcrumbFor('/nuclei/templates/official/http/cves/2024/x.yaml')` is `[{label:'Templates', href:'/nuclei/templates'}, {label:'http/cves/2024/x.yaml'}]`.

- [ ] **Step 1:** Write `nuclei.test.ts` with one `it` per text above, round trips of `nucleiFiltersFromURL` ∘ `nucleiParams`, `templateHref('official', 'http/a b/x.yaml')` → `/nuclei/templates/official/http/a%20b/x.yaml`, `referenceLink('javascript:alert(1)')` → `''`, `sourceFormError` for an empty name, a slug with a capital, a folder without a trailing slash, and `sourceBody` never sending a token that was not typed. Update `nav.test.ts`: the groups are `['Catalogue','Curation','Security','Nuclei','Operations']` and the two hrefs come after `/end-of-life`.
- [ ] **Step 2:** Run `pnpm --dir web test`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `pnpm --dir web check && pnpm --dir web test`. Expected: 0 errors; all pass.
- [ ] **Step 5:** Commit.

---

### Task 9: The pages

**Files:**
- Create: `web/src/routes/nuclei/templates/+page.ts`, `+page.svelte`; `web/src/routes/nuclei/templates/[slug]/[...path]/+page.ts`, `+page.svelte`; `web/src/routes/nuclei/sources/+page.ts`, `+page.svelte`

**Interfaces:**
- Consumes: Task 8's library; `ConfirmDialog`, `Sheet`, `FilterSelect`, `SortHead`, `ui/table`, `ui/badge`, `ui/card` as the Vulnerabilities and Publishing pages use them.

- [ ] **Step 1: Templates.** Filters live in the URL (`goto(nucleiHref(…))`). Counts per state as cards that set the state filter. Columns: id (link), name, source, severity, runs, state with its reasons, changed. "Allow these" and "Disallow these" open a `ConfirmDialog` that states `list.total` and the filter in words, send `seenOfList(list)`, and on 409 show the answer's text and reload.
- [ ] **Step 2: A template's page.** Facts; the state with each reason (`reasonLabel`); Allow, Disallow, Back to the source's rules (sending `seenOfTemplate`); who decided and when; `signatureLabel`; helper files with "not there" where absent; `also_in`; the source link; references through `referenceLink`; the content in `<pre>` (or "This file is not text and cannot be shown." when `content_binary`).
- [ ] **Step 3: Sources.** A card per source: `importLine`, `waitingLine`, its counts, the switches as badges. The sheet has every setting with an explicit Save; before Save it calls preview and shows `previewLine`; the token field is a password field shown as "set". A stopped import shows its report (counts and the listed paths) with "Apply this import" (`confirm_commit`). A waiting source shows "Import the newest instead" (`newest`). "Import now"; Remove behind a `ConfirmDialog` that states how many published templates leave.
- [ ] **Step 4:** Run `pnpm --dir web check && pnpm --dir web test`. Expected: 0 errors; all pass. Then `make build`, start the service on a free port against a throwaway copy of the tests' database with one small fixture source imported, and open the three pages in a browser: every control answers, a template whose name is `<script>alert(1)</script>` shows as text. Stop the service.
- [ ] **Step 5:** Commit.

---

### Task 10: Archives and the pointer

**Files:**
- Create: `internal/nuclei/pack.go`, `internal/nuclei/pack_test.go`, `internal/store/nuclei_sets.go`, `internal/store/nuclei_sets_test.go`
- Modify: `internal/publish/publish.go` (+ test), `internal/catalog/nuclei.go` (+ `nuclei_test.go`), `internal/db/queries/nuclei.sql`

**Interfaces:**
- Produces:

```go
// internal/nuclei
type Entry struct { Path string; Content []byte }
const NoticeName = "PULSARCATALOG-NOTICE.txt"
// Pack writes a tar.gz: entries in path order, mode 0644, zero times, no owner names.
func Pack(entries []Entry) ([]byte, error)

// internal/publish
const NucleiLatestKey = "v1/nuclei/latest.json"
const NucleiArchivesPrefix = "v1/nuclei/archives/"
func NucleiArchiveKey(sha string) string // v1/nuclei/archives/<sha>.tar.gz
type NucleiPointer struct {
    Format            string               `json:"format"` // "pulsarcatalog-nuclei/v1"
    MadeAt            string               `json:"made_at"`
    DecisionsRevision int64                `json:"decisions_revision"`
    Sources           []NucleiPointerSource `json:"sources"`
}
type NucleiPointerSource struct {
    Slug, Name, Repository, Commit string // json: slug, name, repository, commit
    LicenceNote string `json:"licence_note"`
    Archive     string `json:"archive"`  // the key
    SHA256      string `json:"sha256"`
    Bytes       int64  `json:"bytes"`
    Templates   int    `json:"templates"`
}
func ReadNucleiPointer(ctx context.Context, b *blob.Bucket) (p NucleiPointer, raw string, ok bool, err error)
func WriteNucleiPointer(ctx context.Context, b *blob.Bucket, p NucleiPointer) (raw string, err error)
func PutNucleiArchive(ctx context.Context, b *blob.Bucket, sha string, data []byte) error // an object already there is fine
func ListNucleiArchives(ctx context.Context, b *blob.Bucket) ([]string, error)            // keys
func DeleteNucleiArchive(ctx context.Context, b *blob.Bucket, key string) error           // only keys under the prefix

// internal/store
type NucleiArchive struct { SourceID int32; SHA256, ListSHA256 string; Bytes int64; Templates int; MadeAt time.Time }
func (s *Store) NucleiSetFiles(ctx context.Context, sourceID int32, each func(path string, content []byte) error) (templates int, err error)
func (s *Store) NucleiArchives(ctx context.Context) ([]NucleiArchive, error)
func (s *Store) NucleiArchiveData(ctx context.Context, sourceID int32) ([]byte, bool, error)
func (s *Store) TakeNucleiPending(ctx context.Context) (bool, error)

// internal/catalog
// MakeNuclei makes or removes each source's archive; made says whether anything changed.
func (s *Service) MakeNuclei(ctx context.Context) (made bool, err error)
func (s *Service) MakeNucleiIfPending(ctx context.Context) (bool, error)
```

- **What an archive holds** (`NucleiSetFiles`, in path order): the templates with state `published`; the helper files those templates name (a named folder gives every file under it); the licence files; and `PULSARCATALOG-NOTICE.txt` with the source's licence note when the note is not empty. Nothing else.
- **`MakeNuclei`**, under the session lock `lockNucleiMake`: for each source that has data: when `publishing` is off or it has no `published` template, delete its archive row; otherwise compute `list_sha256` (sha256 over `path + " " + sha256 + "\n"` of every entry) and, when it differs from the stored row's, pack and store. A source without data is not touched: its archive row is already gone, and Task 11 carries its entry.
- A failure sets `pending` again.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
| --- | --- |
| `TestPackIsStable` (`pack_test.go`) | the same entries in another order give the same bytes; unpacking gives each path with its exact bytes |
| `TestThePointerRoundTrip` (`publish`) | write then read gives the same struct and `raw`; no pointer: `ok == false` |
| `TestDeleteStaysUnderThePrefix` | `DeleteNucleiArchive(b, "v1/latest.json")` is an error and deletes nothing |
| `TestWhatAnArchiveHolds` (`store`) | published templates, only the helper files they name, the licence file, the notice; not a held template, not an unnamed helper file, not a workflow; every byte equal to the import's, signature line included |
| `TestTheNoticeIsLeftOutWhenEmpty` | no notice entry with an empty licence note |
| `TestAnArchiveIsMadeOnce` (`catalog`) | two makes: one archive row, the same sha256, `made == false` the second time |
| `TestTheArchiveFollowsAState` | after a disallow and a make the archive lacks the template and has another sha256; adding an unrelated helper file by an import leaves the sha256 |
| `TestPublishingOffRemovesTheArchive` | and with every template disallowed |
| `TestNothingIsMadeWithoutData` | both seeded sources, never imported: no archive row, no error |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/nuclei/ ./internal/publish/ ./internal/store/ ./internal/catalog/ -run 'Pack|Pointer|Delete|Archive|Notice|Nothing'`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them again and `make sqlc-check`. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 11: The push

**Files:**
- Modify: `internal/catalog/nuclei.go`, `internal/catalog/nuclei_test.go`, `internal/catalog/catalog_test.go` (`hookBucket.Delete` deletes from the inner bucket and has a hook `delete func(key string) error`), `internal/store/targets.go` and `internal/store/nuclei_sets.go` (the targets' template columns), `cmd/pulsarcatalog/serve.go` (`publishTick` also runs `MakeNucleiIfPending` and `StartNucleiPushAll`), `internal/api/targets.go`, `internal/api/nuclei.go`, `internal/api/server.go`, `web/src/lib/{types,publishing,api}.ts` (+ tests), `web/src/routes/publishing/+page.svelte`, `deploy/README.md`

**Interfaces:**
- Consumes: Task 10; `Service.openTarget`, `SessionLock.Held`, the test `env` and `hooks` of `internal/catalog`.
- Produces:

```go
// outcomes reuse catalog.Outcome: Pushed, UpToDate, Ahead, Failed, Busy, Unreadable, Off
func (s *Service) PushNuclei(ctx context.Context, id int32) PushResult
func (s *Service) StartNucleiPush(id int32)
func (s *Service) StartNucleiPushAll()
// PublishNucleiAnyway raises the decisions' revision above the target's and clears its ahead mark.
func (s *Service) PublishNucleiAnyway(ctx context.Context, id int32, by string) error

// store
func (s *Store) TryLockNucleiPush(ctx context.Context, id int32) (*SessionLock, bool, error)
func (s *Store) NucleiTargetPushed(ctx context.Context, t PublishTarget, revision int64, pointer string, cleanupFailed int, at time.Time) (bool, error)
func (s *Store) NucleiTargetFailed(ctx context.Context, t PublishTarget, lastError string) (bool, error)
func (s *Store) NucleiTargetAhead(ctx context.Context, t PublishTarget, revision int64) (bool, error)
```

- **One push**, for a target with `enabled` and `nuclei`, under `TryLockNucleiPush` (not taken: `Busy`):
  1. `nuclei_ahead != 0`: `Ahead`, nothing read or written.
  2. Read the target's pointer. Its `decisions_revision` above the database's: record `nuclei_ahead`, outcome `Ahead`, nothing written or deleted.
  3. Build the pointer: sources in id order; a source with an archive row gives its entry; a source that waits (`ImportedCommit != ""`, no data) gives the entry the target's own pointer has for its slug, unchanged, when it has one and the source's `publishing` is on; every other source gives none. `made_at` is the old pointer's when everything else is equal.
  4. Upload the archives of the database's entries that the target lacks (`Exists`, then `PutNucleiArchive`).
  5. `lock.Held`; when lost: failed, nothing more.
  6. When the pointer differs from the target's: write it. Then, only in that case, list `v1/nuclei/archives/` and delete every key that neither the new pointer nor the one it replaced names; a failed delete is counted. `lock.Held` is checked again before the first delete.
  7. Record revision, pointer, time and the count; outcome `Pushed` when anything was written, else `UpToDate`.
- A target whose place changes (`UpdatePublishTarget`) has its template columns reset, as its icons are.
- `PublishNucleiAnyway` sets the revision to the target's `nuclei_ahead` + 1 under `lockNuclei`, clears the mark, sets `pending`.
- **API:** `targetView` gains `nuclei` (`{on, revision, pushed_at, error, ahead, cleanup_failed, pending, running}`; `pending` is true when the pointer of step 3 would differ from `nuclei_pointer`); the target's form gains `nuclei`; `GET /api/publish-targets` gains `nuclei_revision`. `POST /api/publish-targets/{id}/nuclei/push` and `POST /api/publish-targets/nuclei/push`: 202. `POST /api/publish-targets/{id}/nuclei/publish-anyway`: `{ok: true}`.
- **Web:** per target a "Nuclei templates" checkbox in the sheet and one line from `nucleiTargetLine(t, revision)` in `publishing.ts`: "Templates: off" / "Templates: revision 12, pushed <when>" / "Templates: revision 11 on the target, revision 12 waiting" / "Templates: the target holds newer decisions (revision 15) than this database (12). Nothing is written until you confirm." / the error; plus ", 2 old archives could not be deleted" when counted. Buttons "Publish templates now" and, on an ahead target, "Publish anyway" behind a `ConfirmDialog`.
- **`deploy/README.md`:** the paragraph at lines 107–116 gains: a target that takes templates also holds `v1/nuclei/latest.json` and `v1/nuclei/archives/`; its key needs delete under `v1/nuclei/archives/` only, and without it old archives stay and the page counts them; a reader needs GET of both; the reader's contract (load sources in the pointer's order, check each sha256, on a missing archive read the pointer again).

- [ ] **Step 1: Write the failing tests** (`internal/catalog/nuclei_test.go`, on `newEnv`)

| Test | Asserts |
| --- | --- |
| `TestAPushOfTemplates` | archive object then pointer in the bucket; the pointer names slug, commit, licence note, sha256, bytes, templates, `decisions_revision`; the archive's bytes are the database's |
| `TestATargetWithoutTheSwitchGetsNothing` | nothing under `v1/nuclei/` |
| `TestATargetSwitchedOnLaterGetsTheSameBytes` | |
| `TestThePointerComesAfterItsArchives` | the write hook records the order; a failing archive write leaves no pointer |
| `TestAFailingTargetHoldsBackNothing` | the other target is pushed; the catalogue's own push of the failing target's sibling is unaffected; the error is recorded without endpoint, bucket or key |
| `TestOnePushOfATargetAtATime` | a second `PushNuclei` while the first blocks in a hook is `Busy` |
| `TestALostLockWritesNoPointerAndDeletesNothing` | with the session ended in a hook |
| `TestCleanup` | after a second set: the first archive is still there (the replaced pointer's); after a third: the first is gone, the second and third remain |
| `TestAPushThatChangesNothingDeletesNothing` | with a stray old archive present |
| `TestAFailedDeleteIsCounted` | outcome `Pushed`, `nuclei_cleanup_failed == 1`, no error |
| `TestANameChangeGivesANewPointerAndTheSameArchive` | |
| `TestATargetAhead` | back up the revision (store it), disallow A, push, set the database's revision back and allow A again: the push is `Ahead`, the bucket unchanged; a second push is `Ahead` without reading; after `PublishNucleiAnyway` the push goes out with a revision above the target's |
| `TestAWaitingSourceKeepsItsEntry` | source 1 waits, source 2 is healthy: a disallow in source 2 reaches the target, source 1's entry and archive stay; switching source 1's publishing off removes its entry; a target with no pointer gets none for it |
| `TestPublishingOffWithdraws` | the entry is gone at the next push and its archive after the one after |

API and web: `TestTheTargetsAnswerHasTemplates`, `TestDeliveryIsShownPerTarget` (two targets, one whose bucket fails: after a disallow and a tick the first has the new revision and `pending: false`, the second the older revision, `pending: true` and its error), `TestNucleiPushRoutes` (202, 409 for a target that is off, 401/403 as the other routes); `publishing.test.ts` one `it` per line text above.

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/catalog/ ./internal/api/ -run 'Nuclei|Templates|Target|Push|Cleanup|Pointer|Lock|Waiting|Withdraw|Delete|Name'` and `pnpm --dir web test`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test -count=1 -p 2 ./internal/catalog/ ./internal/api/ ./internal/store/ ./cmd/...`, `pnpm --dir web check && pnpm --dir web test`. Expected: PASS; every earlier test of `internal/catalog` passes unchanged.
- [ ] **Step 5:** Commit.

---

### Task 12: Restore

**Files:**
- Modify: `internal/schedule/restore.go` (`record()`), `internal/schedule/restore_test.go`, `internal/store/nuclei.go` (`DeleteNucleiRuns(ctx) error`: `DELETE FROM schedule_runs WHERE name LIKE 'nuclei-source-%'`)

**Interfaces:**
- Consumes: the waiting rule of Task 6 (a source with `ImportedCommit` and no data is due at once and reads that commit), the ahead rule of Task 11.

- `record()` calls `ws.DeleteNucleiRuns` beside the loop over `security.Feeds`, so no restored run row delays the re-read. Nothing else is needed: the dump leaves the `sec_nuclei_` rows out, so every imported source comes back waiting, with its commit, settings, decisions and the revision.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
| --- | --- |
| `TestARestoreMakesEverySourceWait` (`restore_test.go`) | after a backup and restore with one imported source (automatic import off): `HasData == false`, `ImportedCommit` kept, decisions kept, no `nuclei-source-` run row |
| `TestAfterARestoreTheSameDecisionsGiveTheSameList` | the tick re-reads the saved commit although the branch moved on; states equal those before the backup; the archive's `list_sha256` equals the earlier one |
| `TestARestoreDoesNotUndoADisallow` | backup with A allowed, disallow A, push, restore, re-read, tick: the target is `Ahead`, its pointer and archive are the ones with A disallowed |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/schedule/ -run Restore`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `go test -count=1 -p 2 ./internal/schedule/`. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 13: A CVE's templates

**Files:**
- Create: `web/src/lib/components/NucleiCard.svelte`
- Modify: `internal/db/queries/nuclei.sql`, `internal/store/nuclei.go` (`CVENucleiTemplates(ctx, cve string, page int64) ([]NucleiRow, bool, int64, error)`), `internal/api/security.go` (the CVE answer gains `nuclei`, a `subList` paged by `npage`), `internal/api/security_test.go`, `web/src/lib/{types,security}.ts` (+ tests: `cveHref` gains `npage`), `web/src/routes/vulnerabilities/[id]/+page.ts`, `+page.svelte`

- The card "Nuclei templates" lists, per template: source, id (link to its page), name, its state through `stateLabel`, and badges for `verified`, and the tags `passive`, `intrusive`, `kev`, `vkev` when it has them. Its first line: "Checks that exist for this CVE. A template may only read a version; it says nothing about whether an exploit is public." With none: the card is not shown.
- The statement needs an index for `cve_ids` (a GIN index on `sec_nuclei_templates (cve_ids)`); its plan is pinned in the store's generic-plan test.

- [ ] **Step 1: Write the failing tests**

| Test | Asserts |
| --- | --- |
| `TestACVEsTemplates` (store) | templates of two sources naming the CVE, in source then id order; a template naming two CVEs appears under both; paged |
| `TestTemplatesDoNotMoveTheLevel` (api) | a CVE with a version-only check without `passive`, a private source's check and a WordPress check: all three in `nuclei.items`; `exploit_level`, `exploit_sources`, the list's `exploit=2` filter and `summary.with_exploit` are what they were before the import |
| `TestACVEWithoutTemplates` (api) | `nuclei` is `{items: [], page: 1, has_more: false, total: 0}` |
| web | `cveHref` with `npage`; the page's load reads `npage` |

- [ ] **Step 2:** Run `go test -count=1 -p 2 ./internal/store/ ./internal/api/ -run 'CVE|Templates'` and `pnpm --dir web test`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run them again, `make sqlc-check`, `pnpm --dir web check`. Expected: PASS.
- [ ] **Step 5:** Commit.

---

### Task 14: Both real sources, measured, and seen in a browser

**Files:**
- Modify: `internal/db/migrations/0029_nuclei.up.sql` (indexes), `internal/db/queries/nuclei.sql` (measured comments; driving statements if needed), `internal/store/nuclei_test.go` (`TestTemplatesUseIndexesInAGenericPlan`), `internal/nuclei/read.go` (the limits' comments), `deploy/README.md`, `README.md`, the spec (measured figures)

This task uses a copy database on the development Postgres (container `pulsarcatalog-dev-postgres-1`, port 55443), as the exploit evidence plan did: create `pc_nuclei` from a dump of `pc` (read `pc` only; never write to it), run the built binary against it on a free port, and drop `pc_nuclei` at the end. The tests' Postgres is a 512 MB tmpfs and cannot hold it.

- [ ] **Step 1:** Import both seeded sources through "Import now". Record: time and peak memory of each import (the process's resident size), templates kept, files not kept with their reasons (each looked at: a reader's fault is fixed with a test), helper paths named and how many are missing, the table sizes (`sec_nuclei_templates`, `sec_nuclei_contents`, `sec_nuclei_files`), the time of the state rebuild.
- [ ] **Step 2:** Measure the list: each filter alone and the common pairs, first page and a deep page, under `plan_cache_mode = force_generic_plan` and by default. A page must answer in under 300 ms. Add the indexes the plans ask for; when one statement cannot serve a filter in a generic plan, give that filter a driving statement as `security.sql` does. Write the figures as comments beside the statements and pin the plans in `TestTemplatesUseIndexesInAGenericPlan` (a fixture of 20,000 templates by `generate_series`).
- [ ] **Step 3:** Measure a decision on one template of the WordPress source, a filtered allow of 10,000, and a rules change with its preview. Each must answer in under 2 s; when the rebuild of a whole source is what costs, narrow it to the template ids touched.
- [ ] **Step 4:** Switch publishing on for the official source with its default set to publish, add a target that is a local folder bucket or a throwaway MinIO, switch templates on for it, push. Record the archive's size and the push's time. Unpack the archive into a scratch folder and compare every file's sha256 with the source's; count the files (the published templates, the helper files they name, the licence file, the notice). Disallow one template and time how long until the target's pointer names an archive without it.
- [ ] **Step 5:** In a browser: the Templates list with three filters, a template's page (the official `wordpress-plugin-detect`, 10 MB, must open), a filtered allow with its confirmation, a stale confirmation (import in another tab between list and confirm), the Sources page with a stopped import (made with a fixture source) and its "Apply this import", the Publishing page's lines, a CVE's card (CVE-2024-3400). Keep screenshots in the scratchpad.
- [ ] **Step 6:** Write the measured figures into the code's comments, the spec's table and `deploy/README.md` (what an upgrade costs: disk, the first import's time and memory, the delete right). Set each limit's comment to its measurement. `README.md` gains the Nuclei section's one paragraph.
- [ ] **Step 7:** Run `make check`. Expected: `check: all passed`. Drop `pc_nuclei`, stop the service.
- [ ] **Step 8:** Commit.
