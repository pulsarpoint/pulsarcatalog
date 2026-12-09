# Nmap Probe Import and Raw-to-Product Mapping Design

**Date:** 2026-12-09
**Status:** Proposed
**Companion specs:**
- `docs/superpowers/specs/2026-12-09-nmap-software-design.md`
- `docs/superpowers/specs/2026-12-09-shared-cpe-parsing-design.md`
- `docs/superpowers/specs/2026-12-09-network-services-design.md`

## Goal

Import Nmap's upstream `nmap-service-probes` database into PulsarCatalog as a **raw signature source** (`source = "nmap"`) so admins and MCP research agents can systematically map raw Nmap CPEs and product strings to canonical PulsarCatalog `products` — without blindly minting thousands of permanent, duplicate, or hollow `products` rows.

Once mapped, every mapping flows through the existing `definitions/products/<key>.json` → `product_cpes` / `product_nmap_aliases` → gated snapshot (`PC_PUBLISH_PRODUCT_CPES`) pipeline already merged on `main`.

## Why Separate Raw Nmap Probes from Central `products`

Measured against Nmap 7.98's `nmap-service-probes` (12,154 `match` / `softmatch` lines):

| Category | Count | Why raw != central `product` |
| --- | ---: | --- |
| Unique `cpe:/a:` pairs | 1,112 | Contains Nmap vendor renames and typos (`alt-n:mdaemon` + `altn:mdaemon`, `ecad:axigen_mail_server` + `gecad:axigen_mail_server`, `embedthis:appweb` + `mbedthis:appweb`, `igor_sysoev:nginx` + `f5:nginx`). |
| Unique `p/.../` names without `cpe:/a:` | 6,095 | Mixes real high-value products (`cPanel httpd`, `Gene6 ftpd`, `Ubiquiti Discovery Service`) with generic banners (`Embedded HTTP Server`, `Huawei router http admin`) and capture templates (`$1`). |
| Match lines with 2+ distinct `cpe:/a:` | 133 | Bundle daemon + runtime/panel (`Dovecot DirectAdmin imapd` → `directadmin` + `dovecot`; `thttpd` → `acme:thttpd` + `php:php`). |
| `p/.../` names with `$` interpolation | 623 | Runtime capture templates (`$1`, `$P(1)`, `$SUBST(...)`) that cannot be stored as static aliases. |
| `p|...|` non-slash delimiters | 186 | Nmap allows arbitrary regex/field delimiters beyond `/`. |

If PulsarCatalog created one `products` row per raw Nmap line:
- Typos and vendor renames would lock in permanent duplicate product keys (requiring retirement + `replaced_by` cleanup).
- Multi-CPE lines would attach wrong aliases to unrelated products (e.g. `thttpd` onto `PHP`).
- Thousands of generic banners and niche devices would dilute `products` and inflate every published snapshot.

By ingesting `nmap-service-probes` into its own **raw source and mapping queue**, PulsarCatalog gets complete visibility over Nmap's entire fingerprint corpus while keeping `products` clean, curated, and single-identity.

## Architecture Overview

```
nmap-service-probes (GitHub commit / local file)
        │
        ▼
internal/sources/nmap  (strict parser using github.com/pulsarpoint/pulsarcatalog/cpe)
        │
        ▼
source_records (source = 'nmap', kinds: 'cpe', 'product_name')
        │
        │  (NEVER creates products rows in merge.buildProducts)
        ▼
Merge evaluates raw nmap records against:
  - product_cpes & product_nmap_aliases & products (living)
  - DuplicateProductCPEs / DuplicateNmapAliases
  - local nmap_ignores (definitions/nmap_ignores.json)
        │
        ▼
nmap_entries (materialized status table: mapped | unmapped | conflict | ignored)
        │
        ├──► Admin UI (/nmap-mappings) + optional join with real scan hits
        │      - Map to existing product  ──► updates local product (cpe_aliases / nmap_aliases)
        │      - Create curated product   ──► creates local product
        │      - Ignore / Unignore        ──► updates local nmap_ignores
        │
        └──► MCP tools (list_nmap_entries, get_nmap_entry)
               └──► Agent uses search_entries + get_entry + propose_definition
                    └──► Human reviews & accepts in /proposals
```

**Single source of truth invariant:** There is **no separate mutable `nmap_mappings` table** that can drift from `definitions/products/*.json`. Mapping a raw Nmap entry edits (or proposes an edit to) the target product's `local` definition (`cpe_vendor`/`cpe_product`/`cpe_aliases`/`nmap_aliases`), so every mapping automatically inherits git export (`export-local`), `guard-prod`, edit marks, conflict checks, merge provenance, and snapshot publishing.

## 1. Upstream Source and Parser (`internal/sources/nmap`)

### Source identity and fetching
- Add `source.Nmap = "nmap"` to `internal/source/source.go` (not added to `FieldOrder` or `NameOrder` because Nmap never supplies product metadata fields or creates products).
- **Upstream fetch:** Download `nmap-service-probes` from a pinned 40-char commit SHA of `nmap/nmap` (`https://raw.githubusercontent.com/nmap/nmap/<sha>/nmap-service-probes`), with a strict response body cap (16 MiB; Nmap 7.98's file is ~2.8 MiB) and a commit lookup helper mirroring `internal/sources/wappalyzer/fetch.go`.
- **CLI & UI triggers:**
  - `pulsarcatalog import nmap [-ref <40-hex-sha> | -file <path>]`
  - **Import Nmap** button on `/imports` (same pattern as Wappalyzer; imports raw records and triggers a merge).
- `batch.Version` is the 40-char commit SHA (for GitHub fetch) or `"sha256:<hex>"` of the file bytes (for `-file`).

### Exact `nmap-service-probes` parser rules
Only `match` and `softmatch` directives are parsed. Each line has the syntax:

```
(soft)?match <service> m<delim><pattern><delim>[is]* <versioninfo...>
```

1. **Regex skipping:** Scan from `m<delim>` to the unescaped closing `<delim>`, handling `\` escapes cleanly, then skip regex flags (`i`, `s`).
2. **Versioninfo fields:** Parse repeating `<tag><delim><value><delim>` tokens where `<tag>` is one of `p`, `v`, `i`, `h`, `o`, `cpe:`:
   - Respect arbitrary delimiters (`/` and `|`, plus any other ASCII punctuation delimiter Nmap allows).
   - For `cpe:`, consume an optional trailing `a` flag (`cpe:/.../a` marks Nmap auto-generated CPEs).
   - Do not execute regexes; never store raw host/probe regexes as PulsarProtect rules.
3. **Handling `cpe:` tokens:**
   - Only application CPEs (`a:...`) produce product CPE candidates; `o:...` and `h:...` are counted in import stats and skipped.
   - Inspect the split colon fields of `cpe:/<val>` (recognizing escaped colons):
     - If `vendor` or `product` is empty or contains `$` (e.g. `a:prometheus:$1:$2`, `a:dell:kace_$1_...`), count as `skipped_dynamic_cpes` and skip.
     - Otherwise, strip any trailing `version` and subsequent components that contain `$` (1,787 lines in Nmap 7.98 have `$1` in version, e.g. `cpe:/a:openbsd:openssh:$1`) and pass `"cpe:/a:" + vendor + ":" + product` into `github.com/pulsarpoint/pulsarcatalog/cpe.Parse` → `ApplicationKey()`.
     - Any malformed CPE is counted in `skipped_malformed_cpes` and never fails the whole import.
4. **Handling `p` (product name) tokens:**
   - Trim whitespace.
   - If empty or contains `$` (623 lines in Nmap 7.98), count as `skipped_dynamic_names` and skip.
   - Compute `norm := names.Normalize(raw)`; if empty, skip.

### Raw record shapes stored in `source_records`

Aggregation produces two sorted, deterministic record kinds under `source = "nmap"`:

1. **`KindCPE = "cpe"`** — Key: canonical `ApplicationKey.FormattedString()` (`cpe:2.3:a:<vendor>:<product>:*:*:*:*:*:*:*:*`):
   ```json
   {
     "cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
     "cpe_vendor": "openbsd",
     "cpe_product": "openssh",
     "match_count": 43,
     "softmatch_count": 2,
     "services": ["ssh"],
     "product_names": ["OpenSSH", "OpenSSH for Windows"],
     "single_cpe_product_names": ["OpenSSH", "OpenSSH for Windows"],
     "co_occurring_cpes": []
   }
   ```
2. **`KindProductName = "product_name"`** — Key: `names.Normalize(raw)` (e.g. `"dovecot directadmin imapd"`):
   ```json
   {
     "name": "Dovecot DirectAdmin imapd",
     "normalized": "dovecot directadmin imapd",
     "match_count": 2,
     "softmatch_count": 0,
     "services": ["imap"],
     "cpes": [
       "cpe:2.3:a:directadmin:directadmin:*:*:*:*:*:*:*:*",
       "cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"
     ],
     "has_multi_cpe_line": true
   }
   ```

When multiple spellings share the same `normalized` key, `name` picks the highest-frequency spelling (ties broken lexicographically for deterministic batches).

## 2. Ignoring Noise (`definitions/nmap_ignores.json`)

Generic or non-software probe names (`Embedded HTTP Server`, `Modbus TCP`, `Microsoft Windows daytime`, game servers, etc.) should be explicitly suppressible without polluting `products`.

- Add optional file `definitions/nmap_ignores.json` read by `internal/sources/local` as `KindNmapIgnore = "nmap_ignore"`, keyed by `"<kind>:<key>"` (e.g. `"product_name:embedded http server"` or `"cpe:2.3:a:crossfire:crossfire:*:*:*:*:*:*:*:*"`):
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
- Allowed `reason` values: `"generic_banner"`, `"non_software"`, `"noise"`, `"bundled_component"`.
- Validation in `local.Read`:
  - `kind` must be `"cpe"` or `"product_name"`.
  - For `"cpe"`, `key` must pass `cpe.ParseProductClaim`.
  - For `"product_name"`, `key` must equal `names.Normalize(key)` and be non-empty.
  - Duplicate `(kind, key)` entries are refused.
- Admin UI ignore/unignore edits write to `source_records` (`source = 'local'`, `kind = 'nmap_ignore'`) and stamp `local_marks` with `kind = 'nmap_ignore'`, exported cleanly by `ExportLocal` / `local.WriteFolder` and protected by `guard-prod`.
- `definitions/nmap_ignores.json` is optional (missing file = empty list) so existing test fixtures remain valid without changes.

## 3. Merge Evaluation and Materialized Storage (`0020_nmap_entries`)

### Merge contract
- `merge.Merge` receives `source.Nmap` records (and `local` `KindNmapIgnore` records) in `records`.
- **`source.Nmap` NEVER enters `buildProducts`**, never creates or retires `products`, never adds `product_fields` or `product_aliases`, and never changes `product_cpes` or `product_nmap_aliases`.
- After `products`, `product_cpes`, `product_nmap_aliases`, `DuplicateProductCPEs`, and `DuplicateNmapAliases` are finalized, `merge.evaluateNmapEntries` computes one `merge.NmapEntry` per raw `source.Nmap` record:

| Status | When it applies |
| --- | --- |
| **`ignored`** | `(kind, key)` is present in `local` `nmap_ignores` (checked after `mapped`? **No:** if an admin maps an entry that was previously ignored, mapping clears the ignore; if both somehow exist in git files, `mapped` wins and `merge.Report` notes `NmapIgnoredButMapped` so dead ignores are cleaned up). |
| **`conflict`** | **CPE:** the CPE is in `DuplicateProductCPEs` (2+ living products claim it).<br>**Product name:** `normalized` is in `DuplicateNmapAliases`; **or** has no explicit `product_nmap_aliases` entry and either (a) its `cpes` resolve to 2+ distinct living products, or (b) its single resolved CPE product disagrees with a living `product.name`/`product_aliases` match. |
| **`mapped`** | **CPE:** exists in `product_cpes` → `mapped_product_key`, `mapped_by = 'cpe'`.<br>**Product name:** exists in `product_nmap_aliases` (`mapped_by = 'nmap_alias'`), **or** `!has_multi_cpe_line` and `len(cpes) == 1` and that CPE exists in `product_cpes` with no name disagreement (`mapped_by = 'cpe'`), **or** `len(cpes) == 0` and `normalized` matches exactly one living product's `name` or `product_aliases` (`mapped_by = 'product_name'`). |
| **`unmapped`** | None of the above. Compute a non-binding `suggested_product_key` + `suggestion_reason` (e.g., exact `cpe_product` match against a living product key/name, or unique normalized name match when a CPE is unmapped) to help curation without auto-mapping. |

### Database schema (`0020_nmap_entries.up.sql`)

```sql
CREATE TABLE nmap_entries (
    kind                    text        NOT NULL CHECK (kind IN ('cpe', 'product_name')),
    key                     text        NOT NULL,
    display_name            text        NOT NULL,
    cpe_vendor              text        NOT NULL DEFAULT '',
    cpe_product             text        NOT NULL DEFAULT '',
    match_count             integer     NOT NULL,
    softmatch_count         integer     NOT NULL,
    services                jsonb       NOT NULL DEFAULT '[]'::jsonb,
    related_names           jsonb       NOT NULL DEFAULT '[]'::jsonb,
    related_cpes            jsonb       NOT NULL DEFAULT '[]'::jsonb,
    has_multi_cpe_line      boolean     NOT NULL DEFAULT false,
    status                  text        NOT NULL CHECK (status IN ('mapped', 'unmapped', 'conflict', 'ignored')),
    mapped_product_key      text        REFERENCES products(key),
    mapped_by               text        NOT NULL DEFAULT '',
    conflict_detail         text        NOT NULL DEFAULT '',
    suggested_product_key   text        REFERENCES products(key),
    suggestion_reason       text        NOT NULL DEFAULT '',
    ignore_reason           text        NOT NULL DEFAULT '',
    ignore_note             text        NOT NULL DEFAULT '',
    PRIMARY KEY (kind, key)
);

CREATE INDEX nmap_entries_status_idx
    ON nmap_entries (status, kind, match_count DESC, key);
```

- Replaced atomically inside `store.writeResult` during every `Merge` (same transaction as `product_cpes` and `product_nmap_aliases`).
- `source_input_heads` and `catalogue_source_heads` (from migration `0018`) automatically track `source = 'nmap'` with zero extra schema changes.
- `local_marks` (from migration `0017`, keyed by `(kind, key)`) supports `kind = 'nmap_ignore'` with a simple CHECK constraint extension (`CHECK (kind IN ('product', 'network_service', 'nmap_ignore'))`).

### Optional real-scan telemetry join
When `POST /api/v1/nmap-unknown-products` (from `2026-12-09-nmap-software-design.md`) is deployed, `nmap_entries` list queries LEFT JOIN aggregated `endpoint_count` from `nmap_unknown_products` by canonical CPE or normalized product name, so admins can sort by **real scan hits first**, then `match_count`.

## 4. Curation Actions (Admin UI + MCP)

### Admin UI (`/nmap-mappings`)
- Added to the sidebar navigation (with a live badge for `conflict` count if > 0).
- **Summary strip:** Total CPEs / Mapped / Unmapped / Conflicts / Ignored, and Total Product Names / Mapped / Unmapped / Conflicts / Ignored.
- **Filter bar:**
  - `Kind`: `All` | `CPE` | `Product name`
  - `Status`: `Unmapped` (default) | `Conflict` | `Mapped` | `Ignored` | `All`
  - `Service`: dropdown populated from distinct services (`http`, `ssh`, `smtp`, `ftp`, `mysql`, ...)
  - `Has CPE`: `Any` | `With CPE` | `No CPE` (for `product_name` view)
  - `Search`: substring on `key`, `display_name`, `cpe_vendor`, `cpe_product`, `related_names`
  - `Sort`: `Matches (desc)` | `Scan hits (desc)` | `Name`
- **Row actions:**
  1. **Map to product…**
     - Opens a picker searching living `products` (pre-populating `suggested_product_key` if present).
     - Shows an explicit preview of what will be added to the target product's `local` definition:
       - For `kind = 'cpe'`: sets `cpe_vendor`/`cpe_product` (if empty) or appends canonical string to `cpe_aliases`, plus optional checkboxes for any unambiguous `single_cpe_product_names` to also add to `nmap_aliases`.
       - For `kind = 'product_name'`: appends `display_name` to `nmap_aliases`; if the entry has a single unambiguous CPE not yet owned, offers an opt-in checkbox to add that CPE too.
       - If `has_multi_cpe_line` is true, displays an explicit warning banner explaining the co-occurring CPEs so the admin attaches the alias only to the primary product.
     - Calls `POST /api/v1/admin/nmap-entries/map`, which acquires the catalogue lock, validates via `local.CheckProduct` + `LivingProductCPEOwner` / `LivingProductNmapAliasOwner`, removes any stale `nmap_ignore` for that `(kind, key)`, writes the updated `local` product record + `local_marks`, runs `Merge`, and marks publish pending.
     - Refuses if the CPE or Nmap alias is already owned by another living product (`409 Conflict` naming the owner).
  2. **Create product…**
     - Opens a prefilled form (`name`, `description`, `website`, `categories`, `cpe_vendor`/`cpe_product`, `nmap_aliases`, optional `oss`/`saas`) that creates a new `local` product definition, merges, and immediately transitions the raw Nmap entry (and any matching CPE/name pair) to `mapped`.
  3. **Ignore / Unignore**
     - Picks `reason` (`generic_banner`, `non_software`, `noise`, `bundled_component`) + optional short `note`, updates `local` `nmap_ignore`, and re-merges.

### MCP tools (AI-assisted batch mapping with human approval)
Expose two read-only MCP tools alongside existing `search_entries`, `get_entry`, and `propose_definition`:
- `list_nmap_entries(kind, status, service, has_cpe, q, sort, page)` — returns paginated raw Nmap entries with match counts, services, related names/CPEs, conflict details, and suggested product keys.
- `get_nmap_entry(kind, key)` — returns the full raw Nmap record plus candidate existing entries (by `cpe_product` or normalized name) and current ignore/conflict state.

An MCP research agent can work through unmapped Nmap entries in batches (e.g., top 50 by `match_count` or `service=http`), verify vendor/website/ownership, and submit standard `propose_definition` proposals (updating an existing product's `cpe_aliases`/`nmap_aliases` or proposing a new curated product). Every proposal still goes through human review in `/proposals`, with the exact same stale-check and CPE/alias collision guards already implemented.

## 5. Snapshot and Compatibility Guarantees

- **Zero snapshot schema changes:** `nmap_entries` and `nmap_ignores` are internal curation tables in PulsarCatalog and are **never** published into `pulsarcatalog/v1` snapshots.
- **Only curated/mapped links publish:** Mapped CPEs and Nmap aliases publish strictly via `products[].cpes` and `products[].nmap_aliases` under the existing `PC_PUBLISH_PRODUCT_CPES` gate.
- **Existing tests and fixtures unaffected:** When no `nmap` import has been loaded yet, `nmap_entries` is empty and all existing merge/publish outputs remain byte-for-byte identical.

## 6. Phased Implementation Plan

1. **Phase 1 — Parser, Source, and Schema:**
   - Add `source.Nmap`, `internal/sources/nmap` (parser + GitHub fetcher + `-file` reader), and `pulsarcatalog import nmap` CLI.
   - Add `KindNmapIgnore` (`definitions/nmap_ignores.json`) to `internal/sources/local` (read, validate, `WriteFolder`, `Guard`, `local_marks`).
   - Add migration `0020_nmap_entries` (`nmap_entries` table + `local_marks` CHECK update) and sqlc queries.
2. **Phase 2 — Merge Evaluation, Store Actions, API, and MCP:**
   - Add `merge.evaluateNmapEntries` + `NmapIgnoredButMapped` report section.
   - Add `store.ListNmapEntries`, `store.GetNmapEntry`, `store.NmapSummary`, `store.MapNmapEntryToProduct`, `store.CreateProductFromNmapEntry`, `store.SetNmapIgnore` / `DeleteNmapIgnore`.
   - Wire HTTP admin routes (`/api/v1/admin/nmap-entries`, `/map`, `/create-product`, `/ignore`, `/import/nmap`) and MCP tools (`list_nmap_entries`, `get_nmap_entry`).
3. **Phase 3 — Admin UI and Telemetry Join:**
   - Add `Nmap` source card and trigger to `/imports`.
   - Build `/nmap-mappings` page with KPI cards, filters, mapping modal with diff preview, create-product modal, and ignore action.
   - (Follow-up) Add `POST /api/v1/nmap-unknown-products` ingestion and join real `endpoint_count` onto `/nmap-mappings`.

## 7. Tests That Must Exist

- **Parser (`internal/sources/nmap`):**
  - Parses `match` and `softmatch` lines with `/` and `|` delimiters (`p|...|`), escaped delimiters inside regexes, and `cpe:/.../a` trailing flag.
  - Preserves static `(vendor, product)` from `cpe:/a:openbsd:openssh:$1` (1,787 real cases) while skipping dynamic vendor/product templates (`a:prometheus:$1:$2`, `a:dell:kace_$1_...`).
  - Skips `$`-templated `p/.../` names (e.g. `$1`, `$P(1)`) while still extracting static `cpe:/a:` from the same line.
  - Correctly records `co_occurring_cpes` and `has_multi_cpe_line` for multi-CPE lines (`Dovecot DirectAdmin imapd`, `thttpd` + `php`, `MDaemon smtpd`).
  - Smoke-parses a fixture excerpt covering real Nmap 7.98 edge cases with zero panics and deterministic output.
- **Local ignores (`internal/sources/local`):**
  - Validates `definitions/nmap_ignores.json` (`kind`, canonical CPE check, normalized product name check, duplicate refusal).
  - Round-trips `nmap_ignores` and `nmap_ignore` marks through `ExportLocal` → `WriteFolder` → `Guard` → `Read`.
- **Merge & Store (`internal/merge`, `internal/store`):**
  - Importing `source.Nmap` never creates `products`, never alters `product_fields` or `product_aliases`, and never changes published snapshot bytes when nothing is mapped.
  - Accurately classifies `mapped` (via `cpe`, `nmap_alias`, and unambiguous `product_name`), `conflict` (duplicate CPE, duplicate alias, multi-CPE split across two products, CPE-vs-name disagreement), `ignored`, and `unmapped` (with `suggested_product_key`).
  - `MapNmapEntryToProduct` updates the target `local` product preserving all existing fields/patterns, clears any prior ignore, re-merges, flips status to `mapped`, and refuses (`409`) if the CPE or Nmap alias belongs to another living product.
  - `SetNmapIgnore` / `DeleteNmapIgnore` round-trips through `ExportLocal` and flips status between `unmapped` and `ignored`.
- **MCP (`internal/mcp`):**
  - `list_nmap_entries` and `get_nmap_entry` filter/paginate cleanly and pair with `propose_definition` → `Accept` so an agent-proposed mapping transitions the Nmap entry to `mapped`.
