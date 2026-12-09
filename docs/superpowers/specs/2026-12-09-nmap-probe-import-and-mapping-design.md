# Nmap Probe Import and Raw-to-Product Mapping Design

**Date:** 2026-12-09
**Status:** Revised (addresses review findings)
**Companion specs:**
- `docs/superpowers/specs/2026-12-09-nmap-software-design.md`
- `docs/superpowers/specs/2026-12-09-shared-cpe-parsing-design.md`
- `docs/superpowers/specs/2026-12-09-network-services-design.md`

## Goal

Import Nmap's upstream `nmap-service-probes` database into PulsarCatalog as a **raw signature source** (`source = "nmap"`) so admins and MCP research agents can systematically map raw Nmap CPEs and product strings to canonical PulsarCatalog `products` — without blindly minting thousands of permanent, duplicate, or hollow `products` rows.

Once mapped, every approved claim flows through the existing `definitions/products/<key>.json` → `product_cpes` / `product_nmap_aliases` → gated snapshot (`PC_PUBLISH_PRODUCT_CPES`) pipeline already merged on `main`.

## Why Separate Raw Nmap Probes from Central `products`

Measured against Nmap 7.98's `nmap-service-probes` (187 `Probe` directives, 12,154 `match` / `softmatch` lines):

| Category | Count | Why raw != central `product` |
| --- | ---: | --- |
| Unique `cpe:/a:` pairs | 1,112 | Contains Nmap vendor renames and typos (`alt-n:mdaemon` + `altn:mdaemon`, `ecad:axigen_mail_server` + `gecad:axigen_mail_server`, `embedthis:appweb` + `mbedthis:appweb`, `igor_sysoev:nginx` + `f5:nginx`). |
| Unique `p/.../` names without `cpe:/a:` | 6,095 | Mixes real high-value products (`cPanel httpd`, `Gene6 ftpd`, `Ubiquiti Discovery Service`) with generic banners (`Embedded HTTP Server`, `Huawei router http admin`) and capture templates (`$1`). |
| Match lines with 2+ distinct `cpe:/a:` | 133 | Bundle daemon + runtime/panel (`Dovecot DirectAdmin imapd` → `directadmin` + `dovecot`; `thttpd` → `acme:thttpd` + `php:php`). |
| `p/.../` names with `$` interpolation | 623 | Runtime capture templates (`$1`, `$P(1)`, `$SUBST(...)`) that cannot be stored as static aliases. |
| `p|...|` non-slash delimiters | 186 | Nmap allows arbitrary regex/field delimiters beyond `/`. |

If PulsarCatalog created one `products` row per raw Nmap line:
- Typos and vendor renames would lock in permanent duplicate product keys (requiring retirement + `replaced_by` cleanup).
- Multi-CPE lines and cross-line collisions would attach wrong aliases to unrelated products (e.g. `thttpd` onto `PHP`).
- Thousands of generic banners and niche devices would dilute `products` and inflate every published snapshot.

By ingesting `nmap-service-probes` into its own **raw source and mapping queue**, PulsarCatalog gets complete visibility over Nmap's entire fingerprint corpus while keeping `products` clean, curated, and single-identity.

## Architecture Overview

```
nmap-service-probes (GitHub pinned commit / local file)
        │
        ▼
internal/sources/nmap  (fail-closed full-corpus parser per Nmap vscan-fileformat)
        │
        ▼
source_records (source = 'nmap', kinds: 'cpe', 'product_name')
        │   (preserves per-line evidence profiles including dynamic CPEs & no-CPE lines)
        │   (NEVER creates products rows in merge.buildProducts)
        ▼
Merge evaluates raw nmap records against:
  - approved tables (product_cpes, product_nmap_aliases) & living products
  - contested claims (DuplicateProductCPEs, DuplicateNmapAliases)
  - single aggregate local record: definitions/nmap_ignores.json
        │
        ▼
nmap_entries (materialized table with SEPARATE columns for):
  1. Approved ownership   (approved_product_key, approved_via)
  2. Inferred resolution  (resolution, inferred_product_key, resolution_detail)
  3. Ignore state         (ignored, ignore_reason, ignore_note)
        │
        ├──► Admin UI (/nmap-mappings) + optional join with real scan hits
        │      - Map to existing product  ──► effective-claim check + write local product + mergeInTx verify
        │      - Create curated product   ──► effective-claim check + write local product + mergeInTx verify
        │      - Ignore / Unignore        ──► updates single aggregate local nmap_ignores + edit mark
        │
        └──► MCP tools (list_nmap_entries, get_nmap_entry)
               └──► Agent uses search_entries + get_entry + propose_definition
                    └──► Human reviews & accepts in /proposals (same effective-claim + mergeInTx verify)
```

**Single source of truth invariant:** There is **no separate mutable `nmap_mappings` table** that can drift from `definitions/products/*.json`. Mapping a raw Nmap entry edits (or proposes an edit to) the target product's `local` definition (`cpe_vendor`/`cpe_product`/`cpe_aliases`/`nmap_aliases`), so every mapping automatically inherits git export (`export-local`), `guard-prod`, edit marks, conflict checks, merge provenance, and snapshot publishing.

## 1. Upstream Source and Fail-Closed Parser (`internal/sources/nmap`)

### Source identity and fetching
- Add `source.Nmap = "nmap"` to `internal/source/source.go` (not added to `FieldOrder` or `NameOrder` because Nmap never supplies product metadata fields or creates products).
- **Upstream fetch:** Download `nmap-service-probes` from a pinned 40-char commit SHA of `nmap/nmap` (`https://raw.githubusercontent.com/nmap/nmap/<sha>/nmap-service-probes`), plus a commit lookup helper mirroring `internal/sources/wappalyzer/fetch.go`.
- **Transport completeness (fail-closed):**
  - Require HTTP `200 OK`.
  - Enforce a strict response body cap (16 MiB; Nmap 7.98 is ~2.8 MiB): read up to `maxBytes + 1` and **fail** if exceeded (never truncate).
  - If `Content-Length` is provided, verify exact byte count matches; fail on any short read or I/O error.
- **CLI & UI triggers:**
  - `pulsarcatalog import nmap [-ref <40-hex-sha> | -file <path>]`
  - **Import Nmap** button on `/imports` (imports raw records and triggers a merge).
- `batch.Version` is the 40-char commit SHA (for GitHub fetch) or `"sha256:<hex>"` of the file bytes (for `-file`).

### Strict full-corpus grammar validation (no partial replacement imports)

Because `store.Import` replaces all `source = 'nmap'` records on success, a partially parsed or truncated file must **never** produce a nonempty batch that wipes valid queue entries. The parser validates the **entire** pinned file against [Nmap's service-probes file format](https://nmap.org/book/vscan-fileformat.html) before returning a `source.Batch`:

1. **Directive-level grammar:** Every non-blank, non-`#`-comment line must start with one of the 10 documented directives:
   - `Exclude`, `Probe`, `match`, `softmatch`, `ports`, `sslports`, `totalwaitms`, `tcpwrappedms`, `rarity`, `fallback`.
   - Any unrecognized directive **fails the entire import** with line number and directive token.
2. **`Probe` grammar:** Must match `Probe (TCP|UDP) <name> q<delim>...<delim>` with a terminated closing `<delim>` (respecting `\` escapes) and only recognized optional tail tokens (`no-payload`, `source=<port>`). Unterminated `q` strings or unknown tail tokens fail the import.
3. **`match` / `softmatch` grammar:**
   ```
   (soft)?match <service> m<delim><pattern><delim>[is]* <versioninfo...>
   ```
   - Must have a non-empty service token and a properly terminated `m<delim>...<delim>` pattern (handling `\` escapes) followed only by optional `[is]*` flags.
   - The **entire** `<versioninfo...>` tail until end-of-line must parse cleanly as whitespace-separated `<tag><delim><value><delim>` fields where `<tag>` is one of `p`, `v`, `i`, `h`, `o`, `d`, `cpe:` (with optional trailing `a` flag on `cpe:`).
   - Any unterminated field delimiter or unparsed trailing token **fails the entire import** (never silently breaks out of the loop).
4. **CPE token validation:**
   - Every `cpe:` token must start with `a:`, `o:`, or `h:`; any other prefix fails the import.
   - For `a:` tokens:
     - Split unescaped colon components. Must have at least `a:<vendor>:<product>`.
     - If `vendor` or `product` contains `$` (dynamic vendor/product template, e.g. `a:prometheus:$1:$2`, `a:dell:kace_$1_...`), record it explicitly on the match line as a **dynamic application CPE** (`has_dynamic_app_cpe = true`, raw template kept in line evidence) — **never silently discard it**.
     - Otherwise, strip any version and trailing attributes (`version`, `update`, `edition`, `language`, etc. — 1,787 lines in Nmap 7.98 carry `$1` in version, e.g. `cpe:/a:openbsd:openssh:$1`) and parse `"cpe:/a:" + vendor + ":" + product` through `github.com/pulsarpoint/pulsarcatalog/cpe.Parse` → `ApplicationKey()`. If a static `a:` token fails `cpe.Parse`, **fail the entire import** so upstream syntax changes are never silently dropped.
   - `o:` and `h:` tokens are recorded as `has_os_or_hw_cpe = true` on the line evidence (not as product CPE claims).
5. **Corpus completeness checks:**
   - Reject files with 0 `Probe` directives, 0 `match` directives, or 0 parsed application CPEs.
   - On any validation failure, `Import` records a `failed` import row and **does not** modify `source_records`, `source_input_heads`, or `nmap_entries`.

*(Verified against Nmap 7.98's full 12,154 match/softmatch lines and 187 probes: 0 unknown directives, 0 bad Probe lines, 0 bad match/versioninfo tails, 0 unparseable static `a:` CPEs.)*

### Per-line evidence preservation in raw `source_records`

Aggregation groups identical match-line evidence shapes into compact, **lossless** line-evidence profiles so cross-line ambiguity, partial-CPE coverage, and dynamic CPEs are never hidden:

```json
// Shared per-line evidence profile shape (grouped by distinct tuple)
{
  "directive": "match",
  "service": "imap",
  "product_name": "Dovecot DirectAdmin imapd",
  "static_app_cpes": [
    "cpe:2.3:a:directadmin:directadmin:*:*:*:*:*:*:*:*",
    "cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"
  ],
  "dynamic_app_cpes": [],
  "has_os_or_hw_cpe": false,
  "line_count": 2
}
```

Two deterministic record kinds are stored in `source_records` (`source = "nmap"`):

1. **`KindCPE = "cpe"`** — Key: canonical `ApplicationKey.FormattedString()`:
   - `cpe`, `cpe_vendor`, `cpe_product`
   - `match_count`, `softmatch_count`
   - `services`: sorted unique Nmap service tokens
   - `evidence_lines`: sorted distinct per-line evidence profiles that carried this static CPE (preserving whether each line had 1 CPE or 2+ co-occurring CPEs, whether it carried a dynamic CPE alongside it, and which `p` string appeared on that exact line)
   - Derived summary fields for fast display/filtering: `single_cpe_product_names` (only concrete `p` names seen on lines where this CPE was the **sole** application CPE and `dynamic_app_cpes` was empty), `co_occurring_cpes` (other static CPEs seen on any shared line), `lines_with_dynamic_app_cpe`.

2. **`KindProductName = "product_name"`** — Key: `names.Normalize(raw)` (for concrete `p` values containing no `$` and non-empty normalized form):
   - `name` (most frequent original spelling; ties broken lexicographically), `normalized`
   - `match_count`, `softmatch_count`
   - `services`: sorted unique Nmap service tokens
   - `evidence_lines`: sorted distinct per-line evidence profiles for every `match`/`softmatch` line carrying this normalized `p` name!
   - Derived ambiguity counters computed directly from `evidence_lines`:
     - `distinct_cpe_sets`: sorted unique `static_app_cpes` sets seen across lines (e.g. `[["A"]]` vs `[["A"], ["B"]]` vs `[["A", "B"]]`)
     - `lines_with_no_app_cpe`: lines for this `p` that had zero static and zero dynamic `cpe:/a:`
     - `lines_with_dynamic_app_cpe`: lines for this `p` that carried a dynamic `cpe:/a:` (e.g. `a:prometheus:$1:$2`)
     - `lines_with_multi_app_cpe`: lines for this `p` that carried 2+ distinct static `cpe:/a:` keys

## 2. Git-Safe Ignore List (`definitions/nmap_ignores.json`)

Because `ApplyLocal` preserves omitted per-key records by design (so a partial checkout does not delete other records), storing ignores as individual per-item `source_records` would cause **unignores** to vanish on Git deployment.

Instead, `definitions/nmap_ignores.json` is stored as **one single aggregate `local` record**:

- **File:** `definitions/nmap_ignores.json` (committed to Git in `definitions/`, initialized to `[]`).
- **Record identity:** `(source = 'local', kind = 'nmap_ignore', key = 'nmap_ignores')`.
- **Document:** canonical sorted JSON array of ignore entries (an explicit `[]` when empty):
  ```json
  [
    {
      "kind": "product_name",
      "key": "embedded http server",
      "reason": "generic_banner",
      "note": "Generic placeholder used across unrelated embedded HTTP servers."
    }
  ]
  ```
- **Allowed `reason` values:** `"generic_banner"`, `"non_software"`, `"noise"`, `"bundled_component"`.
- **Validation in `local.Read`:**
  - If `nmap_ignores.json` is present in `fsys`, decode as JSON array (explicit `[]` is valid and produces the single `nmap_ignores` record with document `[]`).
  - Each item validates: `kind` ∈ `{"cpe", "product_name"}`, `key` passes `cpe.ParseProductClaim` (for `"cpe"`) or equals non-empty `names.Normalize(key)` (for `"product_name"`), `reason` is in the allowed set, and `(kind, key)` is unique.
  - If `nmap_ignores.json` is absent in a minimal test fixture `fsys`, `local.Read` emits no `nmap_ignore` record (preserving backward compatibility with existing fixture tests).

### How unignore survives Git deploys and older checkouts

1. **Clearing ignores from Git:** When `definitions/nmap_ignores.json` contains `[]` (or omits a previously ignored item) and is deployed via `ApplyLocal`, the single record `(kind = 'nmap_ignore', key = 'nmap_ignores')` is **updated** to `[]` (or the reduced array), immediately clearing the deployed ignore list.
2. **Protecting live UI unignores from older checkouts:**
   - Every Admin UI ignore **or** unignore updates `(source = 'local', kind = 'nmap_ignore', key = 'nmap_ignores')` (even when the new array is `[]`) **and** writes a fresh random `edit_mark` to `local_marks(kind = 'nmap_ignore', key = 'nmap_ignores')`.
   - `local_marks` CHECK constraint is extended to `CHECK (kind IN ('product', 'network_service', 'nmap_ignore'))`.
   - `pulled.json` structured format adds `"nmap_ignores": {"nmap_ignores": ["<mark>", ...]}` (backward-compatible with existing `pulled.json` files).
   - If an **older** Git checkout (which still contains the deleted ignore and lacks the new `edit_mark` in `pulled.json`) is deployed, `ApplyLocal` sees the unpulled mark on `('nmap_ignore', 'nmap_ignores')` and leaves the live record untouched (`LeftAlone: ["nmap_ignore:nmap_ignores"]`).
   - `ExportLocal` / `WriteFolder` always exports `definitions/nmap_ignores.json` (including `[]` when empty) and merges the `nmap_ignore` mark into `pulled.json`, while `make guard-prod` flags any unpulled ignore or unignore edit before deploy.

## 3. Merge Evaluation: Separate Ownership, Inference, and Ignore States

### Merge contract
- `merge.Merge` receives `source.Nmap` records and the single `local` `nmap_ignores` record in `records`.
- **`source.Nmap` NEVER enters `buildProducts`**, never creates or retires `products`, never alters `product_fields` or `product_aliases`, and never writes `product_cpes` or `product_nmap_aliases`.
- After `products`, `product_cpes`, `product_nmap_aliases`, `DuplicateProductCPEs`, and `DuplicateNmapAliases` are finalized, `merge.evaluateNmapEntries` computes one `merge.NmapEntry` per raw `source.Nmap` record with **three strictly orthogonal dimensions**:

#### Dimension 1 — Approved ownership (what publishes in the snapshot)
- **`approved_product_key`** (`""` or living `products.key`) and **`approved_via`** (`""` | `"cpe"` | `"nmap_alias"`):
  - For `kind = 'cpe'`: populated **only** if `(cpe_vendor, cpe_product)` exists in non-contested `product_cpes` (`approved_via = "cpe"`).
  - For `kind = 'product_name'`: populated **only** if `normalized` exists in non-contested `product_nmap_aliases` (`approved_via = "nmap_alias"`).
  - Contested claims omitted from `product_cpes` / `product_nmap_aliases` have `approved_product_key = ""`.

#### Dimension 2 — Inferred / diagnostic resolution (from per-line evidence + catalogue)
Computed independently of `ignored`, using the full per-line `evidence_lines`:

| `resolution` | Exact rule |
| --- | --- |
| **`approved`** | `approved_product_key != ""` (approved ownership exists and is non-contested). |
| **`contested`** | For `cpe`: in `DuplicateProductCPEs`. For `product_name`: in `DuplicateNmapAliases`. `resolution_detail` lists all contesting product keys. |
| **`ambiguous_evidence`** | Not approved and not contested, and per-line evidence for this `product_name` is **not** conclusive for a single product: `lines_with_dynamic_app_cpe > 0`, **or** `lines_with_multi_app_cpe > 0`, **or** `len(distinct_cpe_sets) > 1` (e.g. line 1 points to product A and line 2 points to product B, or line 1 has CPE A and line 2 has no CPE and `lines_with_no_app_cpe > 0`), **or** a single line's CPE is itself contested. `resolution_detail` explains the exact line-level split (e.g. `"2 lines carry CPE A, 1 line carries CPE B"` or `"1 line carries dynamic CPE a:prometheus:$1:$2"`). |
| **`disagreement`** | Not approved/contested/ambiguous, and the single unanimous static CPE on every line resolves to living product A while `normalized` matches a **different** living product B via `products.name` / `product_aliases`. `resolution_detail` names both A and B. |
| **`inferred_cpe`** | For `product_name` only (not yet in `product_nmap_aliases`): **every** match line has the exact same single static `cpe:/a:` (`lines_with_no_app_cpe == 0`, `lines_with_dynamic_app_cpe == 0`, `lines_with_multi_app_cpe == 0`, `len(distinct_cpe_sets) == 1`), that CPE is approved on living product A in `product_cpes`, and `normalized` does not disagree with A. Sets `inferred_product_key = A`. |
| **`inferred_name`** | Not yet approved, zero conflicting/dynamic CPE evidence (`lines_with_dynamic_app_cpe == 0`, `lines_with_multi_app_cpe == 0`, and for `product_name` either `len(distinct_cpe_sets) == 0` or the unanimous CPE is not yet mapped), and `normalized` (or `cpe_product` for `kind = 'cpe'`) matches a unique living product A via `products.name` / `product_aliases` (or `products.key`). Sets `inferred_product_key = A` as a non-binding suggestion. |
| **`unmatched`** | None of the above (`inferred_product_key = ""`). |

Notice the crucial distinction:
- A `product_name` with `resolution = "inferred_cpe"` is **NOT** marked `approved` unless it is in `product_nmap_aliases` — the UI and MCP clearly show **"Unapproved (inferred via CPE → OpenSSH)"** versus **"Approved (nmap_alias → OpenSSH)"**!
- A `product_name` whose lines carry `[A]` on one line and `[B]` or a dynamic CPE on another line is **never** shown as `inferred_cpe` — it is always flagged `ambiguous_evidence` with the exact per-line breakdown!

#### Dimension 3 — Ignore state (orthogonal)
- **`ignored`** (`boolean`), **`ignore_reason`**, **`ignore_note`**: populated directly from `definitions/nmap_ignores.json` regardless of `approved_product_key` or `resolution`.
- If an entry has both `ignored = true` and `approved_product_key != ""`, `merge.Report` lists it under `NmapIgnoredButMapped` so stale ignores are visible and easy to clean up.

### Database schema (`0020_nmap_entries.up.sql`)

```sql
ALTER TABLE local_marks
    DROP CONSTRAINT local_marks_kind_check,
    ADD CONSTRAINT local_marks_kind_check
        CHECK (kind IN ('product', 'network_service', 'nmap_ignore'));

CREATE TABLE nmap_entries (
    kind                    text        NOT NULL CHECK (kind IN ('cpe', 'product_name')),
    key                     text        NOT NULL,
    display_name            text        NOT NULL,
    cpe_vendor              text        NOT NULL DEFAULT '',
    cpe_product             text        NOT NULL DEFAULT '',
    match_count             integer     NOT NULL,
    softmatch_count         integer     NOT NULL,
    services                jsonb       NOT NULL DEFAULT '[]'::jsonb,
    evidence_lines          jsonb       NOT NULL DEFAULT '[]'::jsonb,
    single_cpe_names        jsonb       NOT NULL DEFAULT '[]'::jsonb,
    co_occurring_cpes       jsonb       NOT NULL DEFAULT '[]'::jsonb,
    lines_with_no_app_cpe   integer     NOT NULL DEFAULT 0,
    lines_with_dynamic_cpe  integer     NOT NULL DEFAULT 0,
    lines_with_multi_cpe    integer     NOT NULL DEFAULT 0,

    -- 1. Approved ownership (strictly reflects product_cpes / product_nmap_aliases)
    approved_product_key    text        REFERENCES products(key),
    approved_via            text        NOT NULL DEFAULT '' CHECK (approved_via IN ('', 'cpe', 'nmap_alias')),

    -- 2. Inferred / diagnostic resolution
    resolution              text        NOT NULL CHECK (resolution IN (
        'approved', 'inferred_cpe', 'inferred_name', 'contested',
        'ambiguous_evidence', 'disagreement', 'unmatched'
    )),
    inferred_product_key    text        REFERENCES products(key),
    resolution_detail       text        NOT NULL DEFAULT '',

    -- 3. Orthogonal ignore state
    ignored                 boolean     NOT NULL DEFAULT false,
    ignore_reason           text        NOT NULL DEFAULT '',
    ignore_note             text        NOT NULL DEFAULT '',

    PRIMARY KEY (kind, key)
);

CREATE INDEX nmap_entries_queue_idx
    ON nmap_entries (ignored, resolution, kind, match_count DESC, key);
```

- Rebuilt atomically inside `store.writeResult` during every `Merge`.
- `source_input_heads` and `catalogue_source_heads` (migration `0018`) automatically track `source = 'nmap'`.

## 4. Transactional Effective-Claim Validation Before Approving a Mapping

Because `merge` **omits** contested CPEs and Nmap aliases from `product_cpes` and `product_nmap_aliases`, querying only those approved tables returns zero rows when a claim is already contested by products A and B — which would otherwise let a third product C claim it too!

To prevent this across **all** mutation paths (`MapNmapEntryToProduct`, `CreateProductFromNmapEntry`, and `AcceptProposal` for `ProposalDefinition`):

1. **Single transaction under `lockCatalogue`:**
   - Lock `pg_advisory_xact_lock(lockCatalogue)`.
   - Validate the candidate `local.Product` document via `local.CheckProduct`.
2. **Pre-check effective claims (approved AND contested):**
   - Check every CPE key (`local.ProductCPEKeys(candidate)`) and normalized `nmap_aliases` entry in `candidate` against:
     - Approved tables (`product_cpes`, `product_nmap_aliases`), **AND**
     - Contested claims across living products (by checking `merge.Result` directly in Step 3 below, plus a fast pre-check against `nmap_entries` / effective `local` + `wappalyzer` claims).
3. **Write candidate `local` record and run `mergeInTx` in the SAME transaction:**
   - Persist the candidate `local` product record, stamp `local_marks`, and run the full `mergeInTx` inside the same database transaction (before `COMMIT`).
   - Verify against the resulting `merge.Result` before committing:
     - Every CPE key declared by `candidate` MUST appear in `targetProduct.CPEs` in `merge.Result` and MUST **not** appear in `merge.Result.Report.DuplicateProductCPEs`.
     - Every normalized `nmap_alias` declared by `candidate` MUST appear in `targetProduct.NmapAliases` in `merge.Result` and MUST **not** appear in `merge.Result.Report.DuplicateNmapAliases`.
   - If **any** verification fails (whether conflicting with an approved owner OR joining an existing 2-way contest between A and B!), **roll back the entire transaction** and return `409 Conflict` / `ErrProposalCannotApply` naming all conflicting living product keys from the merge report!
4. **Clear ignore atomically (optional on explicit map):**
   - When an admin explicitly maps an entry that currently has `ignored = true`, remove `(kind, key)` from the single aggregate `local` `nmap_ignores` record and stamp `local_marks('nmap_ignore', 'nmap_ignores')` inside the same transaction before `mergeInTx`.

This guarantees that **no** admin mapping or accepted proposal can ever introduce or widen a CPE or Nmap-alias collision — even when the claim was already contested and therefore absent from `product_cpes` / `product_nmap_aliases`.

*(Note: we should also apply this same post-`mergeInTx` verification to `AcceptProposal` in `internal/store/proposals.go` so agent proposals and admin mappings share the exact same invariant.)*

## 5. Curation UI and MCP Workflow

### Admin UI (`/nmap-mappings`)
- Sidebar entry with live badge showing count of `resolution IN ('contested', 'disagreement')` when non-zero.
- **Summary cards:** Separate counts for:
  - Approved (`approved_product_key != NULL`)
  - Inferred only (`resolution IN ('inferred_cpe', 'inferred_name')` and `!ignored`)
  - Needs review (`resolution IN ('contested', 'ambiguous_evidence', 'disagreement')` and `!ignored`)
  - Unmatched (`resolution = 'unmatched'` and `!ignored`)
  - Ignored (`ignored = true`, with sub-count if any are also approved)
- **Filter bar:**
  - `Kind`: `All` | `CPE` | `Product name`
  - `Resolution`: `All` | `Unmatched` | `Needs review` (`contested`/`ambiguous_evidence`/`disagreement`) | `Inferred` | `Approved`
  - `Ignored`: `Active only (not ignored)` (default) | `Ignored only` | `All`
  - `Service`: dropdown populated from distinct services
  - `Search`: substring on `key`, `display_name`, `cpe_vendor`, `cpe_product`, `evidence_lines`
  - `Sort`: `Matches (desc)` | `Scan hits (desc)` | `Name`
- **Row presentation (three distinct badges/columns, never collapsed):**
  1. **Approved:** product link badge (`via CPE` or `via Nmap alias`) or `—`
  2. **Evidence / Resolution:** badge (`Inferred CPE → X`, `Ambiguous evidence`, `Contested: A, B`, `Disagreement: A vs B`, `Unmatched`) + expandable **Match lines** drawer showing each distinct `evidence_lines` profile (directive, service, static CPEs, dynamic CPEs, line count).
  3. **Ignored:** badge with `ignore_reason` when `ignored = true`.
- **Row actions:**
  1. **Map to product…** — searches living products (pre-filling `inferred_product_key` when present), previews exact `cpe_aliases` / `nmap_aliases` additions, shows per-line ambiguity warnings when `lines_with_multi_cpe > 0`, `lines_with_dynamic_cpe > 0`, or multiple distinct CPE sets exist, and submits to `POST /api/v1/admin/nmap-entries/map`.
  2. **Create product…** — prefilled form creating a new `local` product with `cpe_vendor`/`cpe_product` and optional `nmap_aliases`.
  3. **Ignore / Unignore** — updates the single aggregate `nmap_ignores` local record + `local_marks` with reason and optional note.

### MCP tools (AI-assisted curation with human approval)
- `list_nmap_entries(kind, resolution, ignored, service, q, sort, page)` — returns paginated rows with separate `approved`, `resolution`/`inferred`, `ignored`, and ambiguity counters.
- `get_nmap_entry(kind, key)` — returns the full per-line `evidence_lines`, candidate existing entries, and current ignore/conflict state.
- Agents use existing `search_entries` + `get_entry` + `propose_definition` to propose mappings or new curated products; human review in `/proposals` accepts them through the same transactional effective-claim + `mergeInTx` check.

## 6. Snapshot and Compatibility Guarantees

- **Zero snapshot schema changes:** `nmap_entries` and `nmap_ignores` are internal curation state in PulsarCatalog and are **never** published in `pulsarcatalog/v1` snapshots.
- **Only approved links publish:** Mapped CPEs and Nmap aliases publish strictly via `products[].cpes` and `products[].nmap_aliases` under the existing `PC_PUBLISH_PRODUCT_CPES` gate.
- **Optional real-scan telemetry join:** When `POST /api/v1/nmap-unknown-products` (from `2026-12-09-nmap-software-design.md`) is live, `/nmap-mappings` LEFT JOINs real `endpoint_count` onto `nmap_entries` so admins can sort by live customer impact first.

## 7. Phased Implementation Plan

1. **Phase 1 — Strict Parser, Source, Single-Record Ignores, and Schema:**
   - Add `source.Nmap` and `internal/sources/nmap` (full-corpus fail-closed parser + GitHub fetcher + `-file` reader) + `pulsarcatalog import nmap` CLI.
   - Add single-record `KindNmapIgnore` (`definitions/nmap_ignores.json`, committed as `[]`) + `pulled.json` `nmap_ignores` marks + `ExportLocal`/`WriteFolder`/`Guard`/`ApplyLocal` support.
   - Add migration `0020_nmap_entries` and sqlc queries.
2. **Phase 2 — Merge Evaluation, Transactional Mapping Validation, API, and MCP:**
   - Add `merge.evaluateNmapEntries` (preserving per-line evidence and separating approved ownership, inferred resolution, and ignore state) + `NmapIgnoredButMapped` report section.
   - Upgrade `AcceptProposal` and implement `MapNmapEntryToProduct`, `CreateProductFromNmapEntry`, `SetNmapIgnore`, `DeleteNmapIgnore` with same-transaction effective-claim + `mergeInTx` verification.
   - Wire admin HTTP endpoints and MCP read tools (`list_nmap_entries`, `get_nmap_entry`).
3. **Phase 3 — Admin UI and Telemetry Join:**
   - Add `Nmap` import card/trigger to `/imports` and build `/nmap-mappings` with separate approved/resolution/ignore columns and expandable per-line evidence drawer.
   - (Follow-up) Join `POST /api/v1/nmap-unknown-products` `endpoint_count` onto `/nmap-mappings`.

## 8. Tests That Must Exist

- **Fail-closed parser (`internal/sources/nmap`):**
  - Parses all 10 Nmap directives (`Probe` with `no-payload` and `source=<port>`, `match`/`softmatch` with `/` and `|` delimiters, all 7 versioninfo tags `p`/`v`/`i`/`h`/`o`/`d`/`cpe:` with trailing `a` flag).
  - Strips `$1` version placeholders (`cpe:/a:openbsd:openssh:$1` → `openbsd:openssh`) while **preserving** dynamic vendor/product CPEs (`a:prometheus:$1:$2`) in per-line evidence (`lines_with_dynamic_app_cpe > 0`).
  - **Rejects incomplete/corrupt files** without returning a partial batch: truncated mid-line, unterminated `m/.../` or `p/.../` delimiter, unknown directive, trailing garbage in versioninfo, malformed static `cpe:/a:`, HTTP `Content-Length` mismatch, size-cap overflow, or zero-probe file.
  - Verifies a failed replacement import leaves existing `source = 'nmap'` records, `source_input_heads`, and `nmap_entries` completely intact.
- **Per-line evidence & separated states (`internal/merge`):**
  - Cross-line split (`line 1: p/Foo/ cpe:/a:v1:a/`, `line 2: p/Foo/ cpe:/a:v2:b/`) → `resolution = "ambiguous_evidence"` (never `inferred_cpe`).
  - Mixed static + dynamic CPE (`line 1: p/Foo/ cpe:/a:v1:a/`, `line 2: p/Foo/ cpe:/a:prometheus:$1:$2`) → `resolution = "ambiguous_evidence"` (dynamic CPE never dropped silently to make evidence look conclusive).
  - Unanimous single-CPE product name not yet in `product_nmap_aliases` → `approved_product_key = ""`, `resolution = "inferred_cpe"`, `inferred_product_key = A`.
  - Ignored entry that is also approved or contested preserves **all three** dimensions (`ignored = true`, `approved_product_key` / `resolution` intact) and surfaces in `NmapIgnoredButMapped`.
- **Transactional effective-claim check (`internal/store`):**
  - Products A and B already contest a CPE (so `product_cpes` has **0 rows** for it); product C attempting to map it via `MapNmapEntryToProduct` or `AcceptProposal` fails cleanly (`409` / `ErrProposalCannotApply`) and rolls back the transaction without modifying `local` or `merged` tables.
  - Same 3-way test for an already-contested `nmap_alias`.
  - Mapping an unambiguous entry succeeds, preserves all existing product fields/patterns, updates `product_cpes` / `product_nmap_aliases`, clears any prior ignore, and flips `approved_product_key` + `resolution = "approved"` in one transaction.
- **Git-safe unignore lifecycle (`internal/sources/local`, `internal/store`):**
  - Ignoring an entry in the live UI writes `nmap_ignores` + `local_marks('nmap_ignore', 'nmap_ignores')`.
  - Unignoring the last entry writes explicit `[]` + a **new** `edit_mark` on `('nmap_ignore', 'nmap_ignores')`.
  - Deploying an **older** Git checkout (still containing that ignore, without the new mark in `pulled.json`) leaves the live `[]` intact (`LeftAlone: ["nmap_ignore:nmap_ignores"]`).
  - `ExportLocal` → `WriteFolder` writes `definitions/nmap_ignores.json` as `[]` with the new mark in `pulled.json`; `Guard` reports clean; deploying that checkout applies cleanly; deploying a checkout with explicit `[]` clears previously deployed ignores in a fresh DB.
- **MCP (`internal/mcp`):**
  - `list_nmap_entries` and `get_nmap_entry` expose separate approved, resolution, per-line evidence, and ignore fields, and pair with `propose_definition` → `Accept` (which enforces the same effective-claim + `mergeInTx` check).
