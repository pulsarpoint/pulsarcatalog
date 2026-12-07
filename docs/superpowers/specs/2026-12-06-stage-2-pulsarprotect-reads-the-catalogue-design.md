# Central catalogue, stage 2: PulsarProtect reads the published catalogue

Date: 2026-12-06. Status: design, waits for the owner's approval.
Builds on `2026-12-06-stage-1-central-catalogue-design.md` (stage 1, merged into local `main`
6869b22). Words defined there (entry/product, vendor, service, detection, source) mean the same
here.

## Why

Stage 1 put everything the sources know into one list, but nothing uses it: PulsarProtect still
matches against its own copies (its sync of the Wappalyzer fork, its `catalogue/` folder, its
copy of the DNS signal file, the browser's baked rules). A product named by a registry service
("Microsoft Intune") is still stored as unknown software, and a name a person fixes in one place
is still wrong in the others.

Stage 2 makes PulsarCatalog the only place PulsarProtect learns products and rules from, and
adds layer 2: every stored finding is mapped to a central entry, and mapped again whenever a new
catalogue version comes out. The owner's reason for that (2026-12-06): "since we can add new
aliases or mapping and on new sync with pulsarcatalog we automatically get new matches without
needing to scan". With it the loop closes:

1. PulsarProtect stores what it found, also what maps to nothing.
2. The names that map to nothing go to PulsarCatalog.
3. An agent researches each one through MCP: often a product we already have under another
   spelling (it proposes an alias), sometimes a new product (it proposes an entry).
4. A person accepts or rejects the proposal in PulsarCatalog's admin.
5. The next published version carries it; PulsarProtect loads it and every domain with that
   name is mapped at once, without a new scan.

## The stages, as changed by this design

The agreed order (stage 1 design) had editing and proposals in stage 3. The owner moved the
software proposals forward (2026-12-06, "A"): they move into PulsarCatalog in this stage,
because from stage 2 PulsarProtect's product table is replaced by every catalogue load, so an
accept written there would be wiped out. So:

1. Done: the store, the imports, the one list.
2. **This document.** PulsarCatalog runs on a server, publishes versions, holds its own
   definitions, the unknown-name queue and the software proposals (admin + MCP). PulsarProtect
   loads the published versions, detects with their rules, maps its findings (layer 2) and
   sends what it cannot map. Its Wappalyzer sync, `catalogue/` folder, proposals, DNS signal
   copy and the browser's baked rules go away. Its registry sync stays, for address ranges
   only.
3. PulsarCatalog absorbs `provider-recon` in full (unchanged from the stage 1 design: curated
   provider definitions and their editing, the IP-range and BGP collectors, the old-format
   output for companycollect). PulsarProtect's registry sync ends.
4. companycollect's readers and scanners (unchanged).
5. Versions and security information (unchanged).

## Words used here

- **Finding**: one thing PulsarProtect saw at a customer's domain or service: a `Server`
  header token, a mail greeting, a technology the browser reported, a DNS record that matched a
  rule. In the code it is an inventory claim (`inventory_claims`).
- **Layer 1**: detecting and storing a finding exactly as seen.
- **Layer 2**: mapping a stored finding to a central entry, and adding what rules over several
  findings tell ("run by the vendor").
- **Catalogue version** (or version): one published state of PulsarCatalog, numbered 1, 2, 3, …
- **Snapshot**: the file that carries one version.
- **Own definitions**: what is defined in PulsarCatalog itself rather than imported: today's 15
  product files of PulsarProtect's `catalogue/` folder, its local HTML pattern, its 12 plain
  protocol marks, and every accepted proposal.
- **Unknown name**: a finding's name that maps to no entry.

## Goals

- PulsarCatalog runs on the companycollect server beside `provider-recon`, imports on its own
  (except the Wappalyzer fork), and publishes a new version whenever a merge changed something.
- PulsarProtect detects with the rules of the version it has loaded, stores every finding as
  seen, and maps all stored findings again on every new version.
- A person's choice for an item is never overwritten by the mapping.
- One fixed combined rule: a product and one of its own services on the same host give one
  finding "run by the vendor".
- The browser scan uses the page rules of the loaded version; no baked copy.
- Unknown names reach PulsarCatalog without any customer's domain in them; agents propose,
  a person accepts, the next version carries it.
- PulsarProtect's existing findings and choices move to central keys once, with a dry run that
  lists everything that does not move cleanly.

## Not goals of stage 2

- No editing of imported entries in PulsarCatalog beyond what an accepted proposal or a
  replacement link (section 5) does. Provider definitions are still edited in `provider-recon`'s
  back office.
- No address ranges in the snapshot; no change to `provider-recon` or companycollect.
- No combined rules other than the one fixed "run by the vendor" rule, and no "self-hosted"
  claim when none of the product's own services matches.
- No versions, end-of-life or CVE data (`eol_slug` is dropped, not moved).
- No change to how a scan finds things (which headers are read, which pages are visited);
  only where the rules and names come from.

## What must never happen

- A key, token, bucket name or endpoint, or database address in a log, an error text, an API
  answer, the snapshot or a report.
- A customer's domain, hostname or address sent to PulsarCatalog.
- A person's choice for an item changed by a catalogue load.
- A catalogue load that leaves PulsarProtect half on the old version and half on the new one:
  loading is one transaction, and the mapping of a version runs only after its load committed.
- A remapping that sends e-mail, opens issues or writes domain history: a catalogue change is
  not a change at the customer's domain.
- A deploy of PulsarCatalog that undoes an accepted proposal.
- PulsarProtect falling back to its old product ids or its old catalogue after the switch.

## Approaches considered

Decided in the conversation, one question at a time:

**How a vendor-run offering is told apart (the Grafana example).** (a) A separate entry
"Grafana Cloud" with all of Grafana's rules plus the CNAME. (b) The offering is a service under
its product, and one fixed rule says: the product and one of its own services on the same host is
"run by the vendor" (chosen). (a) copies every rule into a second entry and has to be repeated
for every SaaS product; (b) reuses the registry's services, which already exist for this.

**How PulsarProtect gets the catalogue.** (a) A versioned snapshot in a bucket (chosen, "A
look best"). (b) PulsarProtect asks PulsarCatalog's API. (c) A database replica. (a) keeps
PulsarCatalog out of every scan's path and works the way the registry sync already does; (b)
makes PulsarCatalog's uptime PulsarProtect's; (c) couples their schemas.

**Where PulsarCatalog runs.** On the companycollect server beside `provider-recon`, admin on
the tailnet only, publishing to the same RustFS (chosen, "1"), because stage 3 absorbs
`provider-recon` there.

**When it publishes.** Automatically after every merge that changed something (chosen,
"Automatically").

**Where software proposals live.** (A) Move into PulsarCatalog now (chosen). (B) Stay in
PulsarProtect until stage 3, an accept travelling through `catalog-pull-prod`, a commit and a
push. B would need a person to pull, commit and push each accepted alias before it reaches any
domain, and stage 3 would move the same thing again.

**Where the browser scan gets its page rules.** (A) From the published version (chosen). (B)
Keep the baked copy of the fork and map its names. B keeps two copies that drift: a rule fixed
in PulsarCatalog would never reach a browser scan without `make browser-data` and a rebuild.

## Design

### 1. PulsarCatalog on the server

- Runs with Docker Compose on the companycollect server, with its own Postgres there. The admin
  and the API listen only on the tailnet; TLS comes from Tailscale. Nothing is public.
- Server timeouts are set from measured request times (the largest import and the largest list
  page), measured on the server before the first deploy, not guessed.
- **Backups.** From stage 2 PulsarCatalog holds state that exists nowhere else: the keys it gave
  (stage 1: the products table cannot be rebuilt from the raw records), accepted proposals not
  yet pulled into git, the unknown-name queue and the decided proposals. Its database is dumped
  daily into its own bucket; the restore is tried once before the stage is called done.
- **Client and agent keys.** `pulsarcatalog key-add NAME -role client|agent` prints a key once;
  the database holds its hash. A `client` key may send unknown names (PulsarProtect); an `agent`
  key may use MCP. `key-remove NAME` ends one. Users of the admin stay as in stage 1.
- **The sources and when they are imported:**

| Source | When | How |
|---|---|---|
| `wappalyzer` | when a person starts it: a button on the Imports page, or the command | as in stage 1; the newest commit of the fork's main branch, or `-ref` |
| `registry` | when `provider-recon` published a new run | checks the bucket's `changes/index.json` every 5 minutes, as companycollect's DNS scanners do; imports from the bucket |
| `companycollect` | once a day | a read-only git checkout on the server, updated (`git pull --ff-only`) before the import; no import when the files' fingerprint is unchanged |
| `local` (own definitions, section 2) | at start, and on every accept | from the folder in the image, then from the accepted proposals |

  The `pulsarprotect` source of stage 1 ends: what it read becomes the `local` source. Its
  records are moved, so no product changes key (a product's identity is its name, not its
  source).
- Every import is followed by the merge, as in stage 1. When the merge changed the joined
  tables, a new version is published (section 3).

### 2. Own definitions (`local`)

The 15 files of PulsarProtect's `catalogue/products/`, the Apache Tomcat HTML pattern of
`browser/extension/local-html-patterns.json` and the 12 `protocol: true` marks of PulsarProtect's
`internal/provrecon/signals/dns_signals.yaml` move into this repository, in a folder
`definitions/`, in the format of today's product files extended with HTML patterns and the
protocol mark. Git history of the definitions is kept by the same mechanism PulsarProtect uses
today, moved here:

- At start the service applies the folder (the one built into its image) as the `local` source,
  **per definition, never by replacing the source**: stage 1's `Store.Import` replaces all
  records of a source, and used here a restart between an accept and its `pull` would wipe the
  accept. The rule is PulsarProtect's (`internal/app/softwaredefs.go`): the folder is applied
  only when its fingerprint differs from the last applied one; it wins for the definitions it
  names, except one edited in the database (an accept) that the folder has not pulled, which is
  left as it is and named in the log; a definition the folder does not name is left alone. The
  apply is one transaction; a folder at fault is not applied, logged, and does not stop the
  start.
- An accepted proposal writes the definition into the database's `local` records with a new
  edit mark, merges, and publishes. It does not wait for git.
- `pulsarcatalog pull` (run from a checkout, against the server) writes the server's `local`
  definitions into `definitions/`, for a commit.
- The deploy runs a guard first: it stops when the server has `local` definitions the folder
  being deployed does not have (an accept not yet pulled). The rule and its edit mark are
  copied from PulsarProtect's `catalog-guard` and `catalog-apply`.

In the merge, `local` takes the place `pulsarprotect` had: first in the order of fields.

**Patterns PulsarProtect runs in Go are checked with Go.** The own definitions' header,
generator and greeting patterns (today's `server_regex`, `powered_by_regex`, `generator_regex`
and `banner_regex`, e.g. Exim's `banner_patterns` with `(?P<version>…)`) are evaluated by
PulsarProtect's Go detectors, so they are kept as their own kinds, apart from Wappalyzer's
JavaScript patterns, and compiled with Go's `regexp` (RE2):

- when the folder is applied: a definition with a pattern that does not compile fails the
  apply (the folder is at fault, as above);
- when a proposal is made and again when it is accepted: refused with the compiler's error, so
  an agent never gets a JavaScript-only pattern (a lookahead, a backreference) in;
- when a snapshot is written: every rule PulsarProtect evaluates in Go (these four kinds, and
  the registry's rules with a regular-expression matcher) is compiled; one that fails is left
  out of the snapshot and listed in the merge report, so a bad rule from a source we do not edit
  here can never stop PulsarProtect from loading a version.

### 3. Publishing

**Where.** Its own bucket on the companycollect server's RustFS; PulsarProtect gets a read-only
key for it. The `provider-recon` bucket is not written in stage 2.

**Layout.**

- `v1/versions/<version>.json.gz`: one snapshot. Never changed after it is written.
- `v1/latest.json`: `{version, sha256, bytes, created_at}` of the newest snapshot. Written after
  the snapshot it names, so a reader never sees a pointer to a missing file.

All versions are kept: one is about 0.9 MB (measured, below), and a few a day are expected.

**What a snapshot holds.** Everything PulsarProtect matches and shows with, nothing else:

- `version`, `created_at`, and the version of every source it was merged from (the Wappalyzer
  commit is the one the GPL-3.0 credit line names).
- Vendors: key, name, website, icon name, aliases.
- Products, living and retired: key, name, vendor, description, website, icon name, SaaS, open
  source, plain protocol, categories, every name any source gives it, its aliases, and for a
  retired product the key that replaced it, when one is known (section 5).
- Services: key, product, display name, service types, traits, legacy keys, guidance.
- Categories.
- Detection rules that a scanner evaluates (the "not evaluated" ones stay out), with product,
  service, method, subject, matcher type, pattern, constraints, attributes, confidence and
  version capture.
- **Page rules**: the rules of the page methods, written in the fork's own format
  (`technologies` and `categories`) under the central products' names, with all four relations
  (`implies`, `requires`, `excludes`, `requiresCategory`) and their tags, so the browser
  extension's engine reads them unchanged.
  - **Relation targets are written as central names.** The engine looks targets up by exact
    name (`technologiesByName.get(name)`) and silently drops one it does not find, so an
    `implies: "Sendgrid"` would be lost once the product is named "SendGrid". Stage 1's merge
    already resolves them (migration 0004, `product_relations.target_key` and `target_name`):
    in the dev database all 1,413 `implies`, 737 `requires` and 53 `excludes` have a
    `target_key`. The writer uses `target_name` where `target_key` is set; a relation without
    one is left out and counted in the merge report.
  - `requiresCategory` (90 in the dev database) targets category ids, which do not change.

**Measured (2026-12-06, the dev database after the real import of all four sources):** 7,836
products, 16,226 evaluated rules; a JSON of vendors, products, names, aliases, services,
categories, relations and evaluated rules is 10.1 MB, 1.78 MB gzipped. That does not yet hold
the page rules, which repeat the Wappalyzer rules in the fork's format: the browser's baked
fork copy today (`technologies/*.json` and `categories.json`) is 3.2 MB, 0.69 MB gzipped.

**Measured (2026-12-07, the first real snapshot, format v1):** a copy of that dev database,
migrated to 0008, `definitions/` applied and merged as a start does, built by `publish.Build`
on the owner's Mac. 200 vendors, 7,836 products, 274 services, 115 categories, 557 rules (the
evaluated rules of the Go methods; the page methods' rules are only in `page_rules`), 7,596
page technologies; no rule left out, no relation left out. Build 107 ms (median of 5; 72–320
ms); the JSON is 4,424,953 bytes (4.4 MB; `page_rules` 1.33 MB of it). gzip at level 6
(`DefaultCompression`): 878,444 bytes in 73 ms; at level 9 (`BestCompression`): 874,732 bytes
in 100 ms (medians of 5). So a version is about 0.9 MB, and level 9 is used: 0.4 % smaller for
27 ms more, on a publish nobody waits for.

**Measured (2026-12-07, the whole check, HEAD c5e1c02):** a throwaway copy of the dev database
on the test Postgres, migrated to 0013, `definitions/` applied and merged as a start does, then
one publish through the service into a `fileblob` bucket: one published version, `latest.json`
with `sha256` and `bytes` equal to the snapshot file's. 200 vendors, 7,836 products (7,836
living, 0 retired: the count equals living plus retired), 274 services, 115 categories, 557
rules (none with a page method), 7,596 page technologies; `page_rules.technologies` holds
`Apache Tomcat` with its local `html` pattern; the report is `{"left_out": [], "relations_left_out": 0}`
(`Report.LeftOut` is empty and listed). The JSON is 4,425,149 bytes and the file 874,952 bytes
(level 9). The same run on fresh databases gave the two fixtures in `testdata/published/`
(`small`: 262 products, 510 rules, 8 page technologies; `baseline`: 255, 510, 1).

**When.** After a merge, the would-be snapshot (without `version` and `created_at`) is hashed;
when the hash equals the last published one nothing is written.

### 4. Combined rule: run by the vendor

One fixed rule in stage 2, applied by PulsarProtect's layer 2:

> A finding mapped to product P on a host, and a match of **one of P's own services** (a
> service whose product is P) for the same host name (in the same company and domain, any port
> or protocol), make P's finding **run by the vendor**.

Only P's own services count, never any service of P's vendor. A vendor that runs a cloud also
makes software people host themselves: IIS, ASP.NET or Exchange on an Azure VM sits in the
address ranges of `microsoft.azure-cloud`, whose product is Azure, and must not become "run by
Microsoft". (In the registry today, `microsoft.exchange-autodiscover` is a service of the
product Microsoft Exchange, so Exchange with that service matched on its host is Exchange run
by Microsoft, which is right.)

Example: the browser reports Grafana on `dash.example.com`, and the host's CNAME matches a
Grafana Cloud service of the product Grafana: Grafana there is run by Grafana Labs. Without the
service match nothing is claimed: no "self-hosted". A finding that is itself a service's rule
match is run by the vendor by definition. The registry has no Grafana service today
(2026-12-06); one is added in `provider-recon` with `technology: Grafana`, and a service that
should belong to a product but has no `technology` is fixed there the same way.

**Where the service match comes from.** Today's scan writes host-level provider findings only
for the apex and `www` and only for six service types (cdn, paas, hosting, waf,
ddos_protection, iaas); everything else is stored at the domain. So the rule does not wait for
a stored provider finding: layer 2 evaluates the host's **stored DNS records** against the DNS
rules and address ranges of P's services. Those are the host's own records and its chain rows:
`dns_records` keeps every hop of a host's CNAME chain, also the hops at names outside the
domain, as `chain` rows of the domain (migration 0029), and the addresses at its end. That
needs no new scan and no change to what a scan stores, and it is redone on every version like
the rest of layer 2. A service found only at the domain (an SPF include, a verification TXT)
does not count for a host.

**Which records, by time.** An open finding is checked against the host's current records
(`removed_at IS NULL`). An ended finding is checked against the records that existed while it
was seen: those whose `[first_seen, removed_at]` (open-ended when not removed) overlaps the
finding's `[first_seen, ended_at]`.

"Run by the vendor" sits beside the existing `via_provider`, which means something else (a
provider fronts the host, so a header may be the provider's, not the customer's software).

The rule is in PulsarProtect's code, not in the snapshot; a format for rules over several
findings is a later stage's.

### 5. Renamed and retired entries

A product a source drops is retired (stage 1). When a person knows it was renamed (the fork
renamed it, or two entries turned out to be one), they set **replaced by** on the retired
product in PulsarCatalog's admin, or accept an agent's proposal that says so. The snapshot
carries the link. PulsarProtect follows it in layer 2 and for choices (section 8). Stage 1's
merge report already lists each retired product beside the products new in the same merge,
which is where a person sees the candidates.

### 6. Unknown names and proposals

**What PulsarProtect sends.** After every layer 2 run, the whole current list of its unknown
names, which replaces the list it sent before (`POST /api/v1/unknown-names`, client key). Per
name:

- the name as seen and its normalised form;
- where it was seen: `Server` header, `X-Powered-By`, meta generator, mail greeting, browser
  page (DNS findings are always rule matches; the DNS targets no rule knows are
  `provider-recon`'s to research and move with it in stage 3);
- how many domains have it, first and last seen;
- one evidence sample (500 characters at most, as stored), masked as below.

No domain, company or account is sent.

**Masking, done in PulsarProtect before sending.** A plain "word.word" pattern is not used: it
would turn ASP.NET, Node.js, Socket.IO and Next.js into `<host>`. In this order:

1. every domain PulsarProtect watches (of any company) and every host name it has stored under
   them, matched exactly (case-insensitive, also as a suffix of a longer name): `<host>`;
2. IPv4 and IPv6 addresses: `<ip>`; e-mail addresses: `<email>`;
3. any other name that ends in a public suffix (the public suffix list PulsarProtect already
   uses), unless it is the name or an alias of a product in the loaded version (ASP.NET and
   Socket.IO end in `.net` and `.io` and stay): `<host>`.

An unknown name that is itself one of the names of step 1 (a `Server` header that says
`mail.customer.example`) is not sent at all.

**Per client.** PulsarCatalog keeps one unknown-name list per client key: a list sent replaces
only that client's, so companycollect (stage 4) can send its own without overwriting
PulsarProtect's. The admin list shows which clients sent a name and their domain counts.

**In PulsarCatalog.** An **Unknown names** list (server-side search, filters by where seen,
sort by number of domains) and a **Proposals** list with accept and reject (a reason is
required to reject), both in the admin. PulsarProtect's proposal mechanism moves here as it is
(PulsarProtect migration 0081): a proposal is one definition in the format of the own
definitions, with the definition the product had when it was proposed; it is accepted only
while the product is still that; a product has at most one open proposal; decided proposals
are kept, the rejected ones with their reason, so an agent knows what not to send again. A
proposal may also be a replacement link (section 5).

**MCP** at `/api/mcp` with agent keys. The tools PulsarProtect has today, adapted:
`list_unknown_names`, `get_unknown_name`, `search_entries`, `get_entry`, `propose_definition`,
`list_proposals`. An agent only proposes; a person decides.

### 7. PulsarProtect: loading a version

- Every 5 minutes PulsarProtect reads `latest.json`. When it names a higher version than the
  one loaded, it downloads the snapshot, checks the hash, and replaces its catalogue tables in
  one transaction, recording the version in `catalogue_versions`. Postgres tables are the only
  state; each process builds its in-memory catalogue from them and rebuilds it when it sees a
  newer loaded version.
- A version lower than or equal to the loaded one is never loaded. Going back means publishing
  the old content again as a new version.
- After a load commits, the layer 2 run starts as a task (the unified tasks).
- A failed download or a bad hash is logged without any address or key, and the next check
  tries again; the loaded version stays in use.
- An empty database (a new deploy, tests) starts from a snapshot built into the binary for
  tests only; production refuses to scan until a version is loaded.

### 8. PulsarProtect: the two layers

**Layer 1 (detect and store).** The detectors read the rules of the loaded version:

| Detector | Rules from the version |
|---|---|
| `Server`, `X-Powered-By`, meta generator | the names of products, and the header and generator patterns of the own definitions (today's four fact kinds); Wappalyzer's `headers` and `meta` rules stay the browser's only (JavaScript regexes, some not valid in Go, and evaluating them here would find the same thing twice) |
| Mail greeting | `mail_banner` rules |
| DNS, PTR, envelope from, HTTP probes | the registry's rules and the DNS name signals, by service |
| Address ranges | unchanged: the registry sync's documents, by service key |
| Browser page | page rules (section 9) |

Every finding stores what was seen: the name, version text and evidence (the 500 characters as
today), and for a rule match the rule's product and service. A finding without a name, which
the schema allows today, is no longer written; a rule match on DNS or a header (today a
provider slug only) stores the service key it matched, and is shown by the service's name
from the version.

**A finding's identity.** The claim's `value_key` is part of the open-claim unique index
`(item_id, detector, ip, value_key)` and of the periods and history; a new version in it is
what ends one period and starts the next (nginx 1.24 → 1.25), as today. It is:

- for a named finding, what was seen: `raw:<normalised name>/<normalised version>` (no `/…`
  without a version), today's `RawKey`. It does not change when a version maps the name
  differently: "Apache" and "httpd" stay two claims, and the views group them by the mapped
  product;
- for a rule match (a mail greeting, a DNS or header rule): `rule:<service key or, without a
  service, product key>/<normalised version>`. Never the evidence: a greeting with a queue id or
  a time in it, or a TXT token that changes, would otherwise end and open a claim on every scan.
  When a new version's rules match a stored greeting to another product, the claim's identity
  is rewritten in place, keeping its times (and joined with an open claim of the same identity,
  as for a move below); that is a correction, not a change at the domain.

`p:`, `v:`, `pv:` and `prov:` keys are rewritten by the switch.

The provider knowledge index (`internal/provrecon/knowledge`) is compiled from the version's
services and rules plus the ranges of the registry sync's documents, joined by service key.

**Layer 2 (map).** For each finding, the first that applies:

1. a rule match: the rule's product (and service);
2. the name: a product's own name, then any name a source gives it, then an alias, then the
   normalised name when exactly one product has it;
3. otherwise the finding is an unknown name.

A product that is retired with a replacement maps to its replacement. Then the combined rule
of section 4. The result (product key, service key, run by the vendor) is written on the finding
beside what was seen.

**Kind and layer follow the mapping.** Which item a finding belongs to depends on its product,
as today in `detect.foundOf`: a product with services of the six host-level types (cdn, paas,
hosting, waf, ddos_protection, iaas) is a provider finding on that type's layer, in that order
when it has several; any other product is software on its layer (below); an unknown name is on
the detector's default layer. When a new version changes that, the remap **moves the claim**
to the right item (created when missing, with `created_at` = the claim's `first_seen`), keeping
its `first_seen`, `last_seen` and `ended_at`; an item left with no claims is retired. When the
target item already has an open claim with the same identity, the two become one, keeping the
earliest `first_seen` and the latest `last_seen`. A move is a correction of where a finding was
filed, not a change at the domain: it writes no event.

Choices belong to an item (`inventory_choices.item_id`), so a move takes the **rejects** with
it: every reject of the source item that applies to the moved claim (its seen name, its
product, or that with its version) is copied to the target item with the same user, time and
note, unless the target already has it. Otherwise a finding a person rejected would come back
un-rejected on the new item. A "choose" stays on its item: it is what the person said that item
is.

Layer 2 runs at detection time for new findings, and over **all** stored findings, ended ones
included, after every newly loaded version. Mail greetings are matched again against the new
version's `mail_banner` rules from their stored evidence, so a new greeting rule finds past
greetings. Findings the browser made keep the name it reported, and are mapped again by name.

**The remap task** follows PulsarProtect's `providerDetectExec` (`internal/app/providerdetect.go`),
which already rewrites stored providers when the registry catalogue changes:

- every domain carries the catalogue version its findings were last mapped with (the stamp);
- a run takes the domains whose stamp is not the loaded version, a batch at a time, mapping
  with the catalogue it reads from the database, never from the memory of the server that runs
  it;
- the loaded version is read again when a batch comes back empty: when a newer version was
  loaded meanwhile, the run goes on under it, so versions published in quick succession end in
  one pass on the newest, and a domain mapped under an older one is simply stale again;
- a run that used its time budget queues the rest under the other key, as that task does;
- a domain whose mapping fails is logged and not tried again under the same version.

Whether the provider rewrite and layer 2 become one task (both rewrite a domain under the loaded
catalogue) is the builder's call.

A remapping writes no events, opens and closes no issues, sends nothing: only the mapped columns
change. Its duration over production's findings is measured in the switch's dry run (section
11) before it is called a task that may run every few hours.

**Choices.** Stay what they are today: checkpoints for a whole item, applied when the item is
read, never written onto findings. Layer 2 neither writes nor changes them (a move copies
rejects, above). A choice or reject names, as today, either a product or a product's version:

- a product: `p:<central key>`, applying to every finding mapped to it, whatever its version;
- a product's version: `pv:<central key>/<normalised version>`, applying to that version only
  (`v:` and `software_versions` are gone);
- an unknown name: `raw:<normalised name>` (every version) or `raw:<name>/<version>`, applying
  to findings with that seen name whatever they later map to, so a rejected "foo" stays
  rejected after "foo" maps to a product.

`follow_version` keeps its meaning.
When a load retires the chosen product, the choice follows its replacement; when there is
none, the item shows "the chosen product is no longer in the catalogue" and asks a person
again. Nothing is chosen silently.

**Layer.** Stays in PulsarProtect. A product's layer is its first category's default layer, as
today; a small PulsarProtect table holds the exceptions by central key, edited on one admin
page. `provider_key` and `provider_layer` are replaced by the version's vendor and service.
`eol_slug` is dropped.

### 9. The browser scan

- PulsarProtect hands the page rules of the loaded version to the browser service over the
  signed channel it already uses for visits: when it loads a version, and whenever a visit
  answer says the service holds an older one. The browser service never fetches anything itself
  and holds no bucket key.
- The browser service writes them into its runtime copy of the extension, which it already makes
  at start, and reports with each visit which version it analysed with.
- **Files.** `background.js` (`loadTechnologyDefinitions`) fetches `categories.json`,
  `local-html-patterns.json` and the 27 files `technologies/_.json`, `a.json` … `z.json`;
  `wappalyzer.py` refuses to start without `DATA_COMMIT`. The browser service writes the page
  rules in that layout: `categories.json` and all 27 letter files, split by the first letter of
  the central name (`_` for anything else), an empty `{}` for a letter with none. Two small
  code changes: `background.js` no longer loads `local-html-patterns.json` (its pattern is in
  the page rules now), and `wappalyzer.py` reads a `catalogue-version.json` (`{version,
  wappalyzer_commit}`) written with the rules instead of `DATA_COMMIT`. The engine
  (`wappalyzer.js`) is unchanged.
- **Cold start.** A browser service that holds no rules (a fresh container) answers a visit
  with `needs_rules` and the version it holds (none), never with an empty list of
  technologies. PulsarProtect then hands it the rules and sends the visit again once. The same
  answer, with the older version, covers a service that holds an older version.
- The credit line names the Wappalyzer commit from the version.
- `browser/extension/technologies`, `categories.json`, `DATA_COMMIT`,
  `local-html-patterns.json`, `make browser-data` and `scripts/fetch_data.py` are removed.

### 10. Readers that change in PulsarProtect

Products are addressed by central key everywhere a numeric product id is used today:
`/api/me/software` and the instances endpoint, the domain inventory and its choices (the
product picker searches the loaded catalogue on the server), the web-scan detail. No old id is
accepted. The Providers and Software views keep their layout and read the mapped result.

The admin's catalogue pages are replaced by one page: the loaded version, when, its counts,
the number of unknown names last sent, and the layer exceptions.

### 11. The one-time switch

**Before anything moves:** `make catalog-pull-prod` in PulsarProtect, and its result committed,
so the product definitions edited in production (by hand or by an accepted proposal) are in
`catalogue/products/` when those files are copied into PulsarCatalog's `definitions/`. The copy
is made from that commit, and PulsarCatalog's first version is published from it.

**Two deploys of PulsarProtect.**

- **Deploy 1** adds the new tables and columns beside the old ones and ships the new code. The
  app loads the first version at start; until the switch has been applied it starts no scan
  (scheduled or by hand) and no browser visit, and says so on the admin page. Then, on the
  owner's word, the dry run, its report read, and `-apply`. Scans start again after it.
- **Deploy 2**, once the switched data has been looked at: a migration drops the old
  `software_*` tables and the old id columns (step 5 below). No code of deploy 1 reads them
  after the switch, so nothing can see a dropped table before the first version is loaded.

A command `pulsarprotect catalogue-switch`, a dry run unless `-apply`, run in the production
container on the owner's word, after the first version is loaded:

1. **Products to central keys**, for each row of `software_products`, the first that applies:
   the same name as a product's own name; a name any source gives a product; an alias (from
   `software_aliases`) that is a central product's name or alias; the normalised name when
   exactly one central product has it. Stage 1 noted that PulsarProtect's keys are not always
   `Slug` of today's name, so keys are not used to join.
2. **Findings**: a finding with a product but no name gets the old product's name; then
   layer 2 maps every finding.
3. **Choices**: product id to central key by step 1. A choice of a product with no central
   key becomes a choice of its name, and the item shows it as not in the catalogue.
4. **Proposals**: PulsarProtect's `software_proposals`, decided ones included, are sent to
   PulsarCatalog once, with keys by step 1.
5. **Removed in deploy 2**: `software_products`, `software_aliases`, `software_categories`,
   `software_product_facts`, `software_versions`, `software_catalog_imports`,
   `software_proposals`, the product and version id columns of findings and choices.

The dry run prints: products joined by each step, products not joined (each with the number of
findings and choices that point at it), choices that would lose their product, and how long the
layer 2 run over all findings took (it runs it in a transaction it rolls back). The owner reads
it before `-apply`.

### 12. What is removed from PulsarProtect

- The Wappalyzer fork sync: `internal/software/bundle`, `internal/software/catsync`, the CLI
  `catalog-sync`, the admin `/catalogue/sync` and its job.
- The `catalogue/` folder, `applySoftwareDefinitions`, the CLI `catalog-export`,
  `catalog-pull`, `catalog-guard`, `catalog-apply`, and their step in the Makefile's deploy.
- The admin `/catalogue/*` pages, `software_proposals`, and the MCP tools
  `list_unknown_software`, `get_unknown_software_places`, `list_catalogue_software`,
  `get_catalogue_software`, `propose_software`, `list_proposals`. MCP's provider tools stay.
- `internal/provrecon/signals/dns_signals.yaml` and the code that reads it.
- The browser's baked rules (section 9).
- The registry sync stays, for address ranges only.

### 13. Tests

PulsarCatalog:

- Publishing: a merge that changes nothing writes nothing; a change writes the snapshot, then
  the pointer; a pointer never names a missing snapshot (fail between the two writes).
- The snapshot holds no not-evaluated rule, and every product's names and aliases.
- Page rules in the fork's format: a small fork copy imported and written back gives the same
  rules (patterns, tags, all four relations); a relation whose target's spelling differs from
  the central name ("Sendgrid" → "SendGrid") is written with the central name; a target that
  resolves to nothing is left out and reported.
- The `local` source: the folder applied at start; an accept writes, merges, publishes; a
  restart after an accept and before `pull` keeps the accept (the folder's older definition of
  that product is not applied, the log names it); a definition the folder does not name stays;
  the same folder twice applies nothing; the guard stops on an accept not in the folder; `pull`
  writes it; stage 1's `pulsarprotect` records moved to `local` keep every key.
- Go patterns: a folder with a pattern Go cannot compile is not applied; a proposal with one is
  refused at proposing and at accepting; a registry regex rule Go cannot compile is left out of
  the snapshot and reported; Exim's `(?P<version>…)` pattern passes.
- Unknown names: a new list replaces only the same client's; a request without a client key,
  or with an agent key, is refused.
- Proposals: accept while unchanged, refuse when the product changed, one open per product,
  reject needs a reason; replacement links.
- Keys: created, shown once, hash stored, removed.
- Imports on a schedule: no registry import without a new run; no companycollect import with
  an unchanged fingerprint.

PulsarProtect:

- Loading: a newer version replaces the tables in one transaction; an older or equal one is
  not loaded; a bad hash leaves the loaded version.
- Layer 2, one test per step of its order, the combined rule (P's own service matched from the
  host's stored CNAME chain, also through a hop outside the domain; no match; a service of P's
  vendor that is not P's, such as IIS in Azure's ranges; another vendor's service; a service
  found only at the domain; an ended finding matched against the records of its time, not
  today's), a retired product with and without a replacement, a choice never overwritten, a
  reject of an unknown name that later maps.
- A remap that changes a finding's layer or kind moves the claim and keeps its times; two
  claims that land on one identity become one; no event is written; a reject of the moved
  finding on the source item is on the target item afterwards, a choose is not.
- Identity: a new version of a seen name ends one period and opens the next; a greeting whose
  queue id or time changes keeps one claim; a greeting the new rules match to another product
  keeps its row and times.
- Rejects: of a product (every version), of one version, of an unknown name that later maps.
- The remap task: a version loaded between two batches is taken up by the same run, and a
  domain mapped under the older one is mapped again; the budget queues the rest; a failing
  domain is not retried under the same version.
- Remapping: a new alias maps past findings; a new `mail_banner` rule finds a past greeting; no
  event, issue or e-mail comes from it.
- Detectors with rules from a version instead of the old catalogue tables.
- The switch: each step of the product join, a product joined by nothing, a choice of such a
  product, the dry run changing nothing; before the switch is applied no scan or visit starts.
- Masking: a watched domain and its host names (also inside a longer name), an IPv4, an IPv6
  and an e-mail address are masked; ASP.NET, Node.js, Socket.IO and Next.js are not; an unknown
  name that is a customer's host name is not sent.
- The browser service with page rules handed to it, and the version it reports; the 27 letter
  files, empty ones included, read by the extension harness (`tests/test_extension_engine.py`);
  a visit to a service with no rules answers `needs_rules`, PulsarProtect hands the rules and
  the visit is sent again once; an `implies` across two letter files still fires.

Database tests follow PulsarProtect's rule: they skip themselves under `-short`.

## Decided by the owner (2026-12-06)

- A vendor-run offering is a service under its product; one fixed rule, product + its vendor's
  service on the same host = run by the vendor; no self-hosted claim otherwise. (Narrowed in
  review, section 4: only one of the product's own services counts, not any service of its
  vendor, so self-hosted IIS on Azure is not "run by Microsoft".)
- Delivery as a versioned snapshot in a bucket.
- PulsarCatalog runs on the companycollect server beside `provider-recon`, admin on the tailnet,
  publishing to RustFS.
- A new version is published automatically after every merge that changed something.
- Every newly loaded version maps all stored findings again, without a new scan.
- Software proposals, unknown names and MCP move into PulsarCatalog in stage 2 (this moves
  part of stage 3 forward; stage 3 is then taking over `provider-recon`).
- The browser scan takes its page rules from the published version.
- Address ranges stay with the registry sync until stage 3. PulsarProtect's own Wappalyzer sync
  goes away.

## My calls (correct any of them)

- The Wappalyzer import is started by a person (button or command); the registry import runs
  on a new `provider-recon` run, checked every 5 minutes; companycollect daily from a read-only
  checkout.
- PulsarCatalog's own definitions live in `definitions/` of this repository, with the apply
  (per definition, an unpulled accept kept), pull and guard mechanism copied from
  PulsarProtect; the `pulsarprotect` source becomes `local`.
- Every pattern PulsarProtect runs in Go is compiled with Go at apply, at proposing and
  accepting, and before a snapshot is written; a failing source rule is left out and reported.
- Its own bucket, `v1/versions/<n>.json.gz` plus `v1/latest.json`, all versions kept; the page
  rules are in the snapshot in the fork's format.
- PulsarProtect checks for a new version every 5 minutes.
- A person sets "replaced by" on a retired product; layer 2 and choices follow it.
- A person's choice wins over layer 2; a choice of a product that is gone without a
  replacement asks again.
- "Same host" in the run-by-the-vendor rule: the same host name, any port; only a service of
  P itself counts (not any service of P's vendor), matched by layer 2 from the host's stored
  DNS records and chain rows, current ones for an open finding and those of its time for an
  ended one; a domain-level service does not count for a host.
- A finding's identity (`value_key`): the seen name with its version for a named finding; the
  matched service or product with the version for a rule match, never the evidence. A remap
  that changes a finding's kind or layer moves the claim to the right item without an event,
  and copies the source item's rejects that apply to it.
- Choices and rejects name a product, a product's version, or an unknown name (with or without
  version), as today with central keys.
- The Go header detectors do not evaluate Wappalyzer's header and meta rules; the browser does.
- Unknown DNS targets are not sent in stage 2; they stay with `provider-recon` until stage 3.
- Mail greetings are matched again from stored evidence on every new version; browser findings
  are mapped again by name only (the page is not stored).
- A remapping writes no events, issues or e-mail.
- Unknown names are sent as a whole list after every layer 2 run, kept per client key, with no
  domain; samples masked by exact watched names first, then addresses and e-mail, then
  public-suffix names that are not product names.
- The switch: `make catalog-pull-prod` first; two deploys (new tables + switch, then the drop);
  no scan before the switch is applied.
- Client and agent keys in PulsarCatalog, by command.
- The browser service gets page rules from PulsarProtect, never from the bucket; it writes them
  in today's 27-letter-file layout, `background.js` stops loading `local-html-patterns.json`
  and `wappalyzer.py` reads `catalogue-version.json` instead of `DATA_COMMIT`; with no rules it
  answers `needs_rules`.
- Relation targets in the page rules are stage 1's resolved `target_name`; one without a
  `target_key` is left out and reported.
- Layer stays in PulsarProtect: category default plus a table of exceptions; `provider_key` is
  replaced by vendor and service; `eol_slug` is dropped.
- The switch joins products by name (never by key), as a dry run first.
- A daily dump of PulsarCatalog's database into its bucket, the restore tried once.
- TLS from Tailscale; timeouts from measurements.
- Icon files are not moved: the snapshot carries icon names, and PulsarProtect's current icon
  copy serves them. Any name it has no file for is listed on the admin page.

## Left to the builder

- Exact table and column names on both sides, and the snapshot's field names.
- The deploy of PulsarCatalog on the companycollect server (compose file, the read-only
  checkout's location, how the guard is wired in).
- How the browser service swaps its rules in a running Chromium (a new context or a restart of
  the browser process), as long as each visit reports the version it used.
- The batch size of the layer 2 run, from the measurement of the dry run.
