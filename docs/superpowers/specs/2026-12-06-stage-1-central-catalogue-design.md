# Central catalogue, stage 1: the store, the imports and the one list

Date: 2026-12-06. Status: design, waits for the owner's approval.
Working name of the service: **PulsarCatalog** (folder `pulsarcatalog`, beside
`pulsarprotectmail`). The name is a proposal and changes nothing in the design.

## Why

What a scan can identify is described in several places today, and they do not agree:

- companycollect's technology catalogue (ClickHouse): about 7,700 technologies from Wappalyzer,
  68 of our own, 183 vendors. No detection rules.
- companycollect's provider definitions (provider-recon): providers, their services and the
  rules that detect them. A service names a technology by text only.
- The Wappalyzer rules themselves: only inside the scanner extensions of both products. Nobody
  can search them.
- PulsarProtect's own copies: its sync of the Wappalyzer fork, its `catalogue/` folder, and a
  hand-copied DNS signal file that already differs from companycollect's.

The result shows in PulsarProtect: a DNS record of Microsoft Intune is stored as a provider
*and* as unknown software, because the two lists do not know each other.

The owner's decision (2026-12-06): one central system is the source of truth for
**vendor → product → how it is detected**. Provider service and software are one list. Both
products take that system's database and use it in two layers:

1. Detect and store what was seen, with the mechanisms they have (Wappalyzer, DNS parsing,
   headers, later nmap or custom HTML parsing).
2. Map each stored finding to an entry of the central list, and add attributes from rules over
   the evidence. Example: the page says Grafana and the host's CNAME points at Grafana Cloud,
   so it is Grafana by Grafana Labs, run by the vendor; without that CNAME it is self-hosted.

Stage 1 builds the central system far enough to **see everything in one place**: open one
list, search it, see where each entry's definition comes from, and see every rule that detects
it.

## The stages (agreed order)

1. **This document.** The service, its store, the imports from what exists, the one list.
2. PulsarProtect reads the published database and does layer 2. Its own Wappalyzer sync and
   catalogue folder go away; its registry sync stays for address ranges only until stage 3.
3. Editing, validation and MCP proposals move to the central admin, and PulsarCatalog absorbs
   `provider-recon` in full: curated provider definitions, daily official IP-range and BGP
   collectors with their `[first_seen, last_seen]` grace-period lifecycle and `restore`, and
   publishing (with split rules and IP-range versions, plus `export-baseline` and
   `export-email-analyzer`). The old editing places (`corpscout.provider_definitions`,
   backoffice `/admin/provider-definitions`, PulsarProtect's catalogue editor) close.

   **Two outputs, the old one only for a time.**

   - **The full format** is PulsarCatalog's own: everything it holds (vendors, products,
     services, all rules, the combined rules, the address ranges under their own version). It
     is the one format both products end on. PulsarProtect reads it from stage 2 and takes
     the address ranges from it in this stage, which ends its registry sync.
   - **The old format, kept alive for companycollect.** PulsarCatalog also writes the provider
     data into the same bucket, in the same `provider-recon/v1` layout provider-recon writes
     today, so `dns-detect`, the DNS scanners (`cc-dns-scan`, `cc-dns-axfr`) and the Dagster
     loaders need no change when provider-recon stops. Two rules for the switch: the bucket
     has one writer at any time (provider-recon stops publishing when PulsarCatalog starts),
     and what PulsarCatalog would write is compared with provider-recon's last output before
     the switch. This output carries only what the old format can; it is not extended.
4. companycollect's readers move to the full format and its scanners do layer 2. When the last
   reader has moved, the old-format output is removed, and with it the rest of
   `provider-recon`. `dns-detect` remains in `companycollect` as its stateless local DNS
   resolver.
5. Versions and security information.

Each stage gets its own design.

## Words used here

- **Entry / product**: one thing a scan can identify: "Grafana", "Microsoft Intune", "Postfix".
  One row of the list.
- **Vendor**: who makes or runs it: "Grafana Labs", "Microsoft". A provider of the registry is a
  vendor.
- **Service**: an offering of a product that the vendor runs, as the registry defines it:
  "Microsoft 365" has the services mail, sending, DNS and domain verification. A rule that
  belongs to a service says "this product is in use, run by the vendor".
- **Detection**: one rule that identifies a product: a header pattern, a DNS record pattern, a
  script address, a mail greeting.
- **Source**: where a definition was read from. Stage 1 has four.
- "Inventory" is not used for this list. In PulsarProtect that word means what was found at a
  customer's domain.

## Goals

- One Postgres database that holds every vendor, product, service and detection rule the four
  sources have, joined into vendor → product → detections.
- One list in an admin interface: search, filter, sort and page on the server.
- For every entry: which source gave each field, and every detection rule with its real
  pattern and its source.
- A search across the rules themselves ("which entries does the header `x-powered-by`
  detect?").
- Imports that can be repeated at any time and say exactly what they joined and what they
  could not.

## Not goals of stage 1

- No editing of entries, vendors or rules. The four sources stay the places where things are
  changed; an import brings the change in.
- No matching. The service evaluates no rule against any evidence.
- Nothing is published to PulsarProtect or companycollect, and neither is changed.
- No MCP, no agent keys.
- No versions, end-of-life or security data.
- No new rule types. The combined rules of the Grafana example are stage 2 and 3. Stage 1 only
  keeps what a rule's match tells today.

## What must never happen

- A key, token, bucket name or endpoint, or database address in a log, an error text, an API
  answer or the import report.
- An import that leaves a source half replaced. One import is one transaction.
- A silent join. Every join that is not by the exact same name, and every disagreement between
  sources, is written into the import's report.
- A product or vendor key that changes between imports, or is given to another. Keys are
  permanent.
- A wrong join. Two things are one product only on a name a source wrote as the product's
  name. A label that happens to read the same (a service's display name) joins nothing.
- A rule counted as "how we detect" that no scanner evaluates (section 5, "Not evaluated").

## Approaches considered

For the store:

1. **Keep each source's records as they came, and compute the joined tables from them**
   (chosen). An import stores the raw records of its source; a merge step, a pure function,
   writes vendors, products, services and detections. Each source can be imported alone, the
   merge can run again without fetching anything, a product's page can show the raw record a
   value came from, and stage 3 adds "edited here" as one more source that wins.
2. Join while importing, keep no raw records. Less to store, but every merge needs all four
   sources reachable at once, and "where does this value come from" has no answer once another
   source overwrote it.
3. One JSON document per product. Simple to write, but the list's filters ("has a DNS rule",
   "sources disagree") and the search across rules would run over JSON instead of rows.

Decided earlier in the conversation, by the owner: a new separate service that eventually
replaces and retires `provider-recon` (taking over its curated definitions, daily IP-range/BGP
collectors, lifecycle and publishing, while `dns-detect` stays in `companycollect` as a local
resolver); each product matches locally from the database it gets, the service is not asked
during a scan.

## Design

### 1. The service

A new repository in `/Users/graovic/pulsarpoint/pulsarcatalog`, with PulsarProtect's stack:

- Go (the version PulsarProtect uses, 1.26), one binary `pulsarcatalog` that serves the API and
  the built admin interface, and has the commands below.
- Postgres 18, its own database. Migrations are built into the binary and run at start. Queries
  through sqlc. Postgres tables are the only state.
- Admin interface: SvelteKit 3 with Svelte 5, static build served by the binary, Tailwind 4,
  shadcn-svelte components, vitest. It is its own app; it does not depend on PulsarProtect's
  `web/ui` package.
- `make up` starts the service and its Postgres locally with Docker Compose. `make check` runs
  the checks and tests. Tests use a Postgres of this repository, never PulsarProtect's.
- Code that already exists in PulsarProtect for these tasks is **copied** into the new
  repository, not imported as a dependency: downloading and unpacking the Wappalyzer fork and
  reading its categories and a technology's descriptive fields (`internal/software/bundle`:
  `Fetch`, `Read`, `Slug`), the registry's document model (`internal/provrecon/model`), the
  name rule (`software.Normalize`), password hashing (`internal/httpx/password.go`). Stage 2
  removes from PulsarProtect what it no longer needs.
- New code, because PulsarProtect has none: reading a Wappalyzer technology's detection
  rules, pricing and relations (`bundle.Read` skips them), and reading the registry's bucket
  (PulsarProtect's `s3sync` is tied to its own stores; only the layout it reads is reused:
  `changes/index.json`, then `providers/<slug>/latest.json`).

Stage 1 runs locally. A deploy to a server is designed with stage 2, when PulsarProtect has to
reach it.

### 2. The four sources

| Source | What is read | Size measured 2026-12-06 | Version recorded |
|---|---|---|---|
| `wappalyzer` | `github.com/enthec/webappanalyzer` at one commit: `src/technologies/*.json`, `src/categories.json`, `src/groups.json` | 7,715 technologies with 15,874 patterns, 4 of them exact repeats inside one technology (PulsarProtect's bundled copy) | the full 40-hex commit SHA (kept for GPL-3.0 attribution in stage 2) |
| `registry` | provider-recon's published documents (`provider-recon/v1`), one per provider | 185 providers, 274 services; 422 DNS rules, 29 PTR rules, 22 envelope-from rules, 8 ASNs, 6 greeting rules, 4 HTTP rules, 4 probe rules (the built-in snapshot, which carries no address ranges) | the snapshot's run id and time |
| `companycollect` | from a checkout: `…/technology_catalog/custom/technologies.json`, `categories.json`, `vendors.json`, `technology_vendors.json`, `technology_aliases.json`, and `…/provider_recon/detect/signals/dns_signals.yaml` | 68 technologies, 6 categories, 183 vendors, 186 technology-to-vendor lines, 25 DNS signals | a fingerprint of the files read |
| `pulsarprotect` | from a checkout: `catalogue/products/*.json`, `browser/extension/local-html-patterns.json`, and the `protocol: true` marks from `internal/provrecon/signals/dns_signals.yaml` | 15 products (11 mail servers with greeting patterns, 4 with header aliases); HTML patterns for 1 technology (Apache Tomcat, a Wappalyzer name); 12 plain-protocol marks | a fingerprint of the files read |

Commands, each one import in one transaction, followed by the merge:

- `pulsarcatalog import wappalyzer [-ref COMMIT]`: downloads the fork at the commit (default:
  the newest of its main branch). Public, no token.
- `pulsarcatalog import registry (-bucket | -file FILE)`: `-bucket` reads
  `providers/<slug>/latest.json` with the keys from the environment; `-file` reads a snapshot
  file in the format of PulsarProtect's
  `internal/provrecon/baseline/provider-recon-baseline.json.gz`, for work without keys.
- `pulsarcatalog import companycollect -dir CHECKOUT`
- `pulsarcatalog import pulsarprotect -dir CHECKOUT`
- `pulsarcatalog merge`: runs the merge alone.

What an import does not bring:

- **Address ranges.** The registry's documents hold tens of thousands, refreshed daily with a
  `[first_seen, last_seen]` timeline and grace-period removal lifecycle that `dns-detect` uses
  for historical IP resolution. Stage 1 stores per service how many ranges it has and from
  which feed, not the ranges themselves. When `provider-recon`'s collectors move into
  PulsarCatalog (stage 3), ranges get dedicated lifecycle/timeline tables (not raw overwrite)
  and are published under their own version (`ip_version` separate from `rules_version`) so
  consumers that do not need historical BGP/feed ranges are not forced to reload them daily.
- **Icon files.** The icon's file name and its source are stored; the files are stage 2.
- **Technology proposals approved in companycollect's backoffice.** They exist only in
  ClickHouse and nothing has submitted one since the crawler was removed.
- **PulsarProtect's copy of the DNS signal rules.** companycollect's file is the origin and is
  the one imported for the rules themselves. PulsarProtect's copy differs only by adding
  `protocol: true` on 12 plain protocols (IMAP, POP3, DMARC, MTA-STS, XMPP, …); stage 1
  imports only those `protocol` marks so the distinction between software products and plain
  protocols is not lost when stage 2 removes PulsarProtect's copy.
- **PulsarProtect's `layer` field** in `catalogue/products/*.json` (e.g. `mail_server`).
  Inventory layers are a PulsarProtect presentation/domain concept and stay in PulsarProtect's
  layer 2 mapping rather than in the central catalogue.

### 3. The store

Raw, one table: `source_records (source, kind, key, document JSONB, content_hash, import_id)`.
An import replaces all records of its source: new ones are added, changed ones replaced,
records the source no longer has are deleted.

`imports (id, source, version, started_at, finished_at, imported_by, status, counts, report)`.

Joined tables, written only by the merge, in one transaction:

- `vendors`: key, name, description, website, country, icon name, CPE vendor ids,
  `provider_keys` (registrable host domains used for fallback attribution), aliases,
  retired_at.
- `products`: key, `identity_key` (stable merge identity, below), vendor (may be none), name,
  description, website, icon name, SaaS (nullable), open source (nullable), `protocol`
  (whether the entry is a plain protocol/standard rather than a software product), pricing,
  CPE, where the name came from, retired_at. Nullable booleans ensure sparse overrides (such
  as PulsarProtect's `upstream_fallback: true` files) never overwrite an upstream value with
  `false`.
- `product_services`: the registry's service: key (`microsoft.intune`), display name, service
  types, traits (including `mail_forwarder`), `legacy_keys`, structured `guidance`
  (`help_url`, `host_hint`, `fix_text`, `spf_include`), how many address ranges and from which
  feed.
- `categories`, `product_categories`: Wappalyzer's categories and groups, and companycollect's
  own (ids 900 and up).
- `product_aliases`: other names a detector may write for the product, with the source.
- `product_relations`: Wappalyzer's `implies`, `requires`, `requiresCategory`, `excludes`,
  with inline confidence/version tags (`\;confidence:50`) parsed off relation targets just as
  on detection patterns.
- `detections`: one row per rule (section 5).
- `product_field_values`: for each product field, every value a source gives and which one
  wins. The same for vendors.

A product or vendor that no source has any more is not deleted: it gets `retired_at` and
leaves the list's default view. Its key is never given to another.

**Keys are state.** A key is given once, when a product or vendor is first seen, and the
`products` and `vendors` tables remember it alongside a deterministic `identity_key`:

- `norm:<normalized_name>` for normal and cross-source joined products (so a later import that
  changes the winning display spelling, e.g. `Sendgrid` → `SendGrid`, still resolves to the
  same row and keeps its key);
- `exact:<name>` for names inside a within-source normalised collision (such as Wappalyzer's
  8 pairs like `FastSpring` / `Fastspring`). The source is not part of it: the same exact name
  in two sources is one product, and it stays that product when one source drops the name;
- `service:<service_key>` for registry services without a `technology`.

So the merge reads two things: the raw records, and the previously assigned keys looked up by
`identity_key`.

**A product whose kind of identity changes keeps its row.** A collision can appear (a source
adds `Sendgrid` beside its `SendGrid`) or go (one of `FastSpring` / `Fastspring` leaves the
source). Without a rule the product would retire and come back under a new key. So before a
name gets a new row, the merge looks for the row it belongs to:

1. a living or retired row that carried exactly this name at the last merge **as a declared
   product name** (its identity is `norm:` or `exact:`): the name stays with that row, and the
   row's `identity_key` is rewritten to the kind that now applies. When several rows carried
   it, a living row comes before a retired one (a product that is in the list never moves to
   an old key), then the row whose name it is, then the lowest key;
2. else the row with the `identity_key` the name now has;
3. else a new row.

A row named by its service (`service:<service_key>`) is outside this rule in both directions.
It is found only by its service key, never by its display name, and a product name never
takes it: "Titan" from Wappalyzer and the service `titan.sending`, shown as "Titan", stay two
rows in every merge.

When a collision appears, the row goes to the name it carried, and the other name is the new
product. When a collision goes, the name that is left keeps the row it had. The report lists
every row whose identity kind changed.

### 4. The merge

A pure function of the raw records and the keys given before. The same input gives the same
result.

**What names a product.** Only a name a source wrote as a product's name:

- a Wappalyzer technology's name;
- the name of one of companycollect's own technologies;
- the `technology` of a registry service (the registry declares it a technology name);
- the `technology` of a DNS signal;
- the name of a PulsarProtect product file (a file with `upstream_fallback` names the fork's
  product);
- the technology name an HTML pattern of PulsarProtect is filed under.

A line of `technology_vendors.json` names no product: it gives a vendor to a product that
some source above names, and a line for a name nobody has is listed in the report.

**Which records are one product.** Records with exactly the same name are one product.

Then names are compared in their normalised form (case, spacing, Unicode form: `Normalize`).
Names that share a normalised form are one product when each comes from a different source,
so no source has two of them. The report lists each such join (today one: "SendGrid" and
"Sendgrid"). The product carries the spelling of the first source in the order `pulsarprotect`,
`companycollect`, `wappalyzer`, `registry`; the other spellings become aliases.

When one source itself has two names with the same normalised form (Wappalyzer has 8 such
pairs, "FastSpring" and "Fastspring" among them), each is a product of its own and no name of
another source is joined to either by normalised form. The report lists them.

Anything else stays apart.

**A registry service without a `technology`** (42 of 274, such as "Gmail (personal mailbox)")
is a product of its own, named by the service's display name and marked "named by its
service". It is **never joined by that display name**: a label is not a declared product name.
Today 10 of those display names equal a Wappalyzer name and 4 equal a sibling service's
technology; at least one of them is another product ("Titan", the mail service, against
Wappalyzer's "Titan"). The report lists every such service, and says which have a name another
product has, so the registry can be given the right `technology`.

**The key** of a new product is `Slug(name)`, PulsarProtect's rule for a new catalogue
product; for a product named by its service it is the slug of the service's key
(`titan-sending`). When the slug is taken, by a living or a retired product, the new one gets
the next free `-2`, `-3`; among names that arrive in the same merge, in name order. The report
lists every such key. A key is remembered and never changes.

**A product the fork renames** is, for stage 1, a product that retires and a new product with a
new key; the report shows both. Knowing a rename needs a person's word (PulsarProtect asks for
one today) and comes with the stage that can ask. PulsarProtect keeps a product's key through
a rename and numbers collisions by its own history, so its keys are not always `Slug` of
today's name: stage 2 cannot join PulsarProtect's stored products by key alone and designs
that join itself.

**Vendors.** Every registry provider is a vendor with the provider's slug as key. A vendor of
companycollect's `vendors.json` is the same vendor when its key equals a provider's slug, or
when its normalised name equals the provider's name or one of the provider's aliases (reported
as joined by name); otherwise it is a vendor of its own.

**A product's vendor**, the first that applies:

1. the registry: the provider whose service names the product (no name is on services of two
   providers today; if that happens, it is reported and the product gets no vendor from here);
2. companycollect's technology-to-vendor line;
3. the `vendor` written in companycollect's own technology;
4. the vendor part of the product's CPE, when exactly one vendor lists it in its CPE vendor ids.

When two of these name different vendors, the first wins and the report lists it.

**A product's fields** (description, website, SaaS, open source, pricing, CPE, icon,
categories): the value of the first source that sets it, in the order `pulsarprotect`,
`companycollect`, `wappalyzer`. `protocol` is set only by PulsarProtect's marks: a product
whose name is the `technology` of a marked signal is a plain protocol. Every source's value is kept in `product_field_values`; a
disagreement is visible on the product's page and counted in the report. The registry sets no
product field but the name; it gives the vendor, the services and rules.

**A vendor's fields**: companycollect's `vendors.json` first, then the registry's provider.

**The report** of a merge, kept with the import: how many products, vendors, services,
detections; products joined by normalised name; slug collisions; services named by their
service; vendors joined by name; vendor disagreements; field disagreements; registry
technologies that no other source knows; products retired.

### 5. Detections

One row per rule: product, service (when the rule belongs to a registry service), method,
subject, matcher type (for registry rules such as `exact`/`suffix`/`regex`), pattern,
structured rule attributes (e.g. `priority` on `mail_banner` rules; `targets`, `target_hosts`
and `service_type` on `dns_label` signals; `kind`, `record_type` and `purpose` on registry
`probe` rules), confidence, version capture, the rule as the source wrote it, the source and
its record.

| Source | Methods | Notes |
|---|---|---|
| `wappalyzer` | `cookies`, `dom`, `js`, `headers`, `html`, `text`, `css`, `url`, `xhr`, `meta`, `scriptSrc`, `scripts`; not evaluated: `dns`, `robots`, `certIssuer`, `probe` | Subject is the header, cookie, meta or JS property name, the DNS record type, or the DOM selector. Wappalyzer's tags are split off the pattern: `\;confidence:50` becomes the confidence, `\;version:\1` the version capture. The original text is kept. |
| `registry` | `dns_record`, `http`, `ptr`, `asn`, `certificate`, `envelope_from`, `mail_banner`, `probe` | Only rules that are not removed. Record type, match field and matcher type are kept as the registry has them. Each belongs to its service. |
| `companycollect` | `dns_label`; `dns` (not evaluated) | The 25 DNS name signals: record types, labels, the targets they need, confidence. A signal's technology that no other source names becomes a product. |
| `pulsarprotect` | `mail_banner`, `html` | The greeting patterns of the product files and the local HTML patterns, each on the product its file or its technology name says. A file's aliases go to `product_aliases`. |

A rule that belongs to a service means "this product is in use, run by the vendor". A rule
without a service means only "this product is here". That is all stage 1 records about what a
match tells. The combined rules of stage 2 and 3 will attach in the same place.

The subject of a registry rule is what it is matched against, as the registry names it: for a
DNS rule the record type and the match field (`TXT/value`, `TXT/name`, `NS/target`), for a
greeting rule the protocol, for a probe rule its label.

A detection has a fingerprint `(product key, service key, source, method, subject,
matcher_type, pattern, constraints)` (with empty `service_key`, `matcher_type`, or
`constraints` where unused), so the same rule keeps its row across imports while rules on
different services, different registry matcher types (`exact` vs `suffix`), or different
`dns_label` target filters never collide. A source that writes the exact same rule twice in
one technology gives one row (4 such repeats in Wappalyzer today). The first count of
15,874 patterns missed 2 DOM rules written as an empty object ("the selector exists"), so the
real import of 2026-12-06 stored 15,872 rows: 15,668 evaluated and 204 not evaluated.

**Not evaluated.** Some rules are in the sources and no scanner evaluates them today:

- Wappalyzer's `dns`, `probe`, `certIssuer` and `robots` rules (204 patterns). The scanner
  extensions of both products read them and evaluate only what a page gives: scripts, DOM, JS,
  headers, cookies, meta, HTML, text, CSS, URL and XHR.
- The legacy `dns` blocks of 34 of companycollect's own technologies, in the same format. DNS
  detection by them was retired on 2026-09-29; dns-detect replaced it.

They are stored as rows with the mark "not evaluated", shown apart on the entry's page, left
out of an entry's detection methods and counts, and reachable in the Detections list by a
filter. Which methods are evaluated is a fixed list in the program, written from the scanners'
code as of this date.

The Wappalyzer rules shown are those of the imported commit. The scanners carry their own
copies (PulsarProtect's browser service at its bundled commit, companycollect's webtech with
Wappalyzer 6.12.6). The Imports page says which commit is shown; bringing the scanners to the
central rules is a later stage.

### 6. The admin interface

All lists filter, search, sort and page in SQL; 50 rows a page.

- **Entries** (the start page). One row per product: vendor, product, categories, SaaS and
  open-source marks, the sources that know it, its detection methods with counts, how many
  services it has.
  - Search: product name, key, alias, vendor name.
  - Filters: source; detection method; category; "has a service run by the vendor"; "has no
    vendor"; "has no detection"; "sources disagree"; plain protocol; retired.
  - A plain protocol (IMAP, DMARC and the other 10) is in the list with a "Protocol" mark, so
    it is not read as a software product.
  - Sort: name, vendor, number of detections.
- **Entry page.** The fields, each with the source it came from and the other sources' values
  when they differ. The vendor. The services with their types and guidance. The detections
  grouped by method, each with its real pattern, source and confidence, and whether it belongs
  to a service. Relations to other products. The raw source records, folded.
- **Vendors** and a vendor's page with its products.
- **Detections.** One row per rule across all entries. Search in subject and pattern; filter by
  method, source and "not evaluated". This answers "what does this header detect".
- **Imports.** Per source the last import, its version and counts; the history; each import's
  report. The commands are run in a terminal in stage 1; the page shows the result.

### 7. Sign-in

Local users in this service's Postgres, managed by the owner:

- `users (username, password_hash)` with argon2id, as PulsarProtect hashes its admin password.
- `pulsarcatalog user-add NAME` and `pulsarcatalog user-password NAME` read the password from
  the terminal. No sign-up page, no roles, no password mail.
- A session is a random token in an HttpOnly, SameSite cookie; the database holds its hash. It
  lasts 12 hours, PulsarProtect's admin value.
- Every API path but the sign-in needs a session. Failed sign-ins are limited per address.

### 8. Tests

- The merge: table tests over small sets of raw records, one per rule of section 4 (exact
  join, join by normalised name, a normalised name two products share, slug collision, a
  service without a technology whose display name another product has, each vendor rule and
  their order, each field's order, a product that leaves its sources). Two paths have almost no
  real case today and are tested with made-up records: a vendor joined to a provider by name
  (all 168 real joins are by key) and the join by normalised name (one real case).
- Each importer against files in the repository: a small copy of the fork made for this
  service, with at least one rule of every kind and every tag (PulsarProtect's
  `testdata/mini` has only a few header rules), the registry snapshot file, small folders in
  the shape of the two checkouts.
- A product name that equals the display name of a service-named row, in the first merge and
  when it arrives in a later one: two rows, each keeps its key.
- Identity kinds: a collision that appears leaves the existing row with the name it carried
  and makes one new product; a collision that goes leaves the remaining name on its row; the
  same exact name in two sources stays one product when one source drops it.
- Keys: a second merge keeps every key; a later import that flips the winning display spelling
  (`Sendgrid` → `SendGrid`) keeps the same key via `identity_key`; a within-source normalised
  collision (`FastSpring` / `Fastspring`) stays two distinct keys; a new name whose slug a
  living or a retired product has gets the next number; a name that returns gets its old key
  back.
- Detection fingerprints: rules with the same pattern on different services, different
  `matcher_type` (`exact` vs `suffix`), or different `dns_label` target filters stay distinct
  rows; exact duplicates inside one technology collapse to one row.
- Wappalyzer relation tags: `implies` and `requires` entries with `\;confidence:...` tags are
  parsed cleanly and linked to the target product.
- An import that fails midway leaves the source's records as they were.
- The lists: every filter, the search, every sort, paging.
- Sign-in: a wrong password, an expired session, a path without a session.
- One run on the real sources, by hand, before the stage is called done: the counts of
  section 2 are compared with what the import stored, and the report is read.

## Decided by the owner (2026-12-06)

- One central source of truth for vendor → product → how it is detected; provider service and
  software are one list.
- Two layers in both products: detect and store, then map to the central list and add
  attributes by rules.
- The products get the central database and match locally.
- A new, separate service at the folder level of `pulsarprotectmail`, with its own Postgres and
  its own admin interface; Go, Svelte, Postgres; local users.
- PulsarCatalog absorbs `provider-recon` in full (curated provider definitions, validation and
  changeset merge, daily official IP-range and BGP collectors with `[first_seen, last_seen]`
  grace-period lifecycle, and publishing), after which `provider-recon`, ClickHouse
  `corpscout.provider_definitions` and backoffice `/admin/provider-definitions` are removed.
  `dns-detect` remains in `companycollect` as its stateless local resolver reading
  PulsarCatalog's published snapshot.
- The order of the five stages.

## My calls (correct any of them)

- The working name PulsarCatalog. (`software-catalog` at that folder level is the retired
  GitHub repository of PulsarProtect's old import; I did not reuse its name.)
- PulsarProtect's own definitions are a fourth source, so the list also has the mail servers'
  greeting rules and the `protocol: true` marks from its copy of `dns_signals.yaml` (while
  `companycollect` stays the origin of the signal rules themselves, and PulsarProtect's
  `layer` stays in PulsarProtect's layer 2).
- Raw records are kept and the joined tables are computed from them.
- The order of sources for a product's fields: `pulsarprotect`, `companycollect`, `wappalyzer`.
- A registry service is kept as a "service" under its product, not flattened into the product.
- Address ranges and icon files are not imported in stage 1; address ranges move into
  dedicated timeline/lifecycle tables with split `ip_version` publishing when `provider-recon`'s
  collectors are absorbed in stage 3.
- Rules no scanner evaluates (Wappalyzer's DNS, probe, certificate-issuer and robots rules,
  and the legacy `dns` blocks) are stored and shown as "not evaluated", not counted as
  detections. The 193 Wappalyzer DNS patterns among them are unused knowledge that DNS
  detection could take up later.
- A registry service without a product name never joins another product by its display name.
- Keys are remembered in the tables; a rename upstream is a retired product and a new one
  until a stage can ask a person.
- The imports are commands, not buttons.
- Stage 1 runs locally; the deploy is designed with stage 2.

## Left to the builder

- The exact columns, indexes and query shapes; whether the search uses `pg_trgm`.
- The local ports (9020 for the service, 55443 and 55444 for its Postgres were free on
  2026-12-06).
- The layout of the pages within the lists and fields named in section 6.
- How the fingerprint of a checkout's files is computed.
- The limit of failed sign-ins (PulsarProtect's admin has one to copy).
