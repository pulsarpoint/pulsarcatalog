# Nmap software: matching and curating software detected by port scans

Short design. Companion to `2026-12-09-network-services-design.md` and
`2026-12-09-shared-cpe-parsing-design.md`. Explains how PulsarCatalog extends its existing
`products` catalogue with canonical application CPEs and port-scanner aliases so software
detected by Nmap `-sV` (`Product`, `Version`, `CPEs`, `Method`) resolves cleanly to central
products without polluting the catalogue or changing existing web/mail detections.

## Why

Today PulsarCatalog's `products` table is driven almost entirely by Wappalyzer (web
technologies) plus 16 local files in `definitions/products/` (mostly mail servers and a few web
servers). When PulsarProtect runs Nmap `-sV` port scans, it detects two kinds of software that
do not match cleanly today:

1. **Products already in PulsarCatalog under a different name:** Nmap's `p/.../` strings often
   include daemon suffixes or descriptive words (for example `Apache httpd`, `Microsoft IIS
   httpd`, `Postfix smtpd`, `Exim smtpd`, `Dovecot imapd`, `PostgreSQL DB`, `Redis key-value
   store`, `HAProxy http proxy`), so exact name lookup misses them even though the product
   already exists.
2. **Server and daemon software Wappalyzer never sees:** Non-web daemons such as `OpenSSH`,
   `Dropbear`, `vsftpd`, `ProFTPD`, `Pure-FTPd`, `Samba`, `ISC BIND`, `PowerDNS`, `Unbound`,
   `OpenLDAP`, `OpenVPN`, `Squid`, `TightVNC`, `TigerVNC`, `Mosquitto`, `RabbitMQ`, `etcd`,
   `Consul`, `ZooKeeper`, and `Microsoft Terminal Services`.

At the same time, Nmap `-sV` emits structured application CPEs (`cpe:/a:<vendor>:<product>`)
for many common daemons, and PulsarCatalog's `products` table already stores `cpe_vendor` and
`cpe_product`—it just does not normalize them with a shared CPE parser or publish them in the
snapshot yet.

## Measured (2026-12-09)

From Nmap 7.98's `nmap-service-probes` (`/opt/homebrew/share/nmap/nmap-service-probes`):

- 2,574,526 bytes; 12,154 `match`/`softmatch` lines; 1,247 distinct service names.
- 7,800 distinct `p/.../` product strings (many are embedded routers, printers, cameras, game
  servers, or daemon-suffixed variants of existing products such as `PostgreSQL DB`, `Apache
  httpd`, `Postfix smtpd`, `HAProxy http proxy`).
- 1,112 distinct application CPE pairs (`cpe:/a:<vendor>:<product>`), including high-signal
  identifiers like `openbsd:openssh`, `apache:http_server`, `postgresql:postgresql`,
  `microsoft:sql_server`, `microsoft:exchange_server`, `proftpd:proftpd`, `haproxy:haproxy`,
  and `cmu:cyrus_imap_server`.
- PulsarCatalog's `definitions/products/` currently holds 16 local product files.

## Decided by the owner (2026-12-09)

- Follow the same curated, feedback-driven approach as `network_services`: extend
  PulsarCatalog's existing `products` catalogue so software detectable by Nmap is covered too,
  connected to the `network_services` those products speak.
- Use one shared pure-Go CPE parsing and normalization package
  (`github.com/pulsarpoint/pulsarprotectcontracts/cpe`) across both PulsarCatalog and
  PulsarProtect so both repositories parse, escape, and normalize CPE URIs (`cpe:/…`) and CPE
  2.3 formatted strings (`cpe:2.3:…`) identically.

## Anti-goals

- **Do not bulk-import all 7,800 `p/.../` strings from `nmap-service-probes`:** Most are
  obscure embedded appliances or duplicates of existing products and would pollute the central
  catalogue.
- **Do not create a second product table for Nmap software:** `OpenSSH`, `PostgreSQL`,
  `Postfix`, and `Nginx` are regular `products` in PulsarCatalog—one central key per product
  across web, mail, DNS, and port scans.
- **Do not match OS or hardware CPEs (`cpe:/o:`, `cpe:/h:`) as software products:** Valid OS
  and hardware CPEs are normalized and retained as scan evidence, but only concrete
  application CPEs (`part == "a"`) enter the product lookup index.
- **Do not ship the catalogue to `pulsarprobe`:** Probes remain stateless and send raw
  `ServiceFingerprint{Port, Transport, Service, RawService, Method, Confidence, Product,
  Version, Tunnel, CPEs}`; resolution runs in PulsarProtect (and other readers).
- **Do not let Nmap-specific aliases alter web or mail `Catalog.Lookup`:** Port-scanner
  aliases are scoped separately so adding a generic Nmap label can never redirect or suppress
  existing web or mail detections.
- **Do not leak customer scan targets:** Every outgoing feedback field (product text, decoded
  CPE vendor/product literals, and service token) passes privacy filtering before leaving
  PulsarProtect—never IPs, domains, hostnames, emails, or raw banners.

## What is built

### 1. Shared CPE parsing, canonical CPEs, and conflict handling

Both PulsarCatalog and PulsarProtect import `github.com/pulsarpoint/pulsarprotectcontracts/cpe`
(specified in `2026-12-09-shared-cpe-parsing-design.md`):

- **Strict parsing and normalization:** `cpe.Parse` parses both NISTIR 7695 §6.1 URI bindings
  (`cpe:/…`) and §6.2 CPE 2.3 formatted strings (`cpe:2.3:…`), preserving literal escaped
  punctuation separately from wildcards, ANY (`*`), and NA (`-`), and lowercasing ASCII letters
  in textual attributes.
- **Application keys:** `Name.ApplicationKey()` returns a comparable `cpe.ApplicationKey`
  (`{vendor, product}` decoded lowercase literals) **only** when `part == "a"` and both vendor
  and product are concrete literals (never wildcards, ANY, NA, OS `o`, or hardware `h`).
  Existing `cpe_vendor` and `cpe_product` fields are adapted through
  `cpe.NewApplicationKey(vendor, product)` after auditing stored Wappalyzer-derived values so
  escape sequences are not double-decoded.
- **Canonical product-level representation:** Curated `cpe_aliases` on `local.Product` and the
  published `products[].cpes` list use canonical **product-level CPE 2.3 formatted strings**
  (`cpe:2.3:a:<vendor>:<product>:*:*:*:*:*:*:*:*`), rather than an ad-hoc `vendor:product`
  shorthand, so escaping and round-tripping follow the CPE standard everywhere.
- **Approved CPE ownership and conflict handling:**
  - Resolve retired product keys via `replaced_by` before comparing ownership so equivalent
    claims for one living product collapse cleanly.
  - Materialize approved application CPE mappings in a dedicated child table
    `product_cpes (cpe_vendor TEXT, cpe_product TEXT, product_key TEXT NOT NULL REFERENCES
    products(key) ON DELETE CASCADE, PRIMARY KEY (cpe_vendor, cpe_product))`.
  - **Local edits and proposals:** refuse any edit or proposal that claims an `ApplicationKey`
    already owned by another living product, checked under `lockCatalogue`.
  - **Upstream / historical collisions:** if imported upstream data (such as Wappalyzer)
    already has two living products claiming the same `ApplicationKey`, report both products in
    `merge.Report.DuplicateProductCPEs` and **omit** the contested CPE from `product_cpes` and
    from the published `products[].cpes` list (so unrelated products still publish cleanly and
    a contested CPE can never resolve arbitrarily).
  - **Reader-side guard:** PulsarProtect runs the same ownership check when loading a snapshot
    into its in-memory CPE index, omitting any contested `ApplicationKey` if an older or
    malformed snapshot ever lists one twice.
- **Gated publishing and forward-only rollback:** Publish `cpes` (and `nmap_aliases`, below) on
  `publish.Product` in `pulsarcatalog/v1` (sorted, included in `ContentHash`), gated off by
  default (`PC_PUBLISH_PRODUCT_CPES`, managed via Ansible `group_vars` + `env.j2` just like
  `PC_PUBLISH_NETWORK_SERVICES`) so existing `DisallowUnknownFields()` readers keep loading
  snapshots cleanly. Rolling back flips the gate off and publishes a higher-numbered snapshot
  that omits the new fields.

### 2. Curated seed of Nmap-detectable products and port-scanner aliases

Using PulsarCatalog's existing `definitions/products/<key>.json` format (so they stay editable
in the admin UI, covered by proposals, and synced by `export-local`/`write-local`/`guard-prod`):

- **Scoped `nmap_aliases` vs shared `aliases`:**
  - `local.Product` gains an optional `nmap_aliases` (`[]string`) field for port-scanner-only
    product strings (such as `"Apache httpd"`, `"Microsoft IIS httpd"`, `"Postfix smtpd"`,
    `"Exim smtpd"`, `"Dovecot imapd"`, `"PostgreSQL DB"`, `"Redis key-value store"`, `"HAProxy
    http proxy"`).
  - Existing web, mail, and DNS detectors keep calling `Catalog.Lookup(name)`, which reads only
    `name`, `names`, and shared `aliases`—so `nmap_aliases` can **never** redirect or collide
    with web/mail lookups.
  - Any addition to shared `aliases` continues to be checked against existing canonical names,
    declared names, and aliases. `nmap_aliases` are validated for uniqueness across living
    products (with collisions reported and omitted from the Nmap alias index rather than picked
    arbitrarily).
  - `publish.Product` publishes `nmap_aliases` (sorted, gated with `cpes` so older readers stay
    compatible).
- **Enrich existing products** with their canonical `cpe_aliases` (where a product has multiple
  real-world CPEs such as `igor_sysoev:nginx` and `f5:nginx`, or `mysql:mysql` and
  `oracle:mysql`) and their `nmap_aliases`.
- **Add ~50–80 high-value non-web daemon products** that Nmap frequently detects on public
  servers:
  - Remote access: `OpenSSH`, `Dropbear`, `Microsoft Terminal Services`, `TightVNC`,
    `TigerVNC`, `RealVNC`, `xrdp`, `PuTTY` / `WinSSHD`.
  - File transfer & sharing: `vsftpd`, `ProFTPD`, `Pure-FTPd`, `FileZilla Server`, `Samba`,
    `rsync`.
  - Databases, caches & brokers: `Memcached`, `Microsoft SQL Server`, `Oracle Database`,
    `ClickHouse`, `Cassandra`, `CouchDB`, `InfluxDB`, `Neo4j`, `RabbitMQ`, `Apache Kafka`,
    `Mosquitto`, `Apache ZooKeeper`, `Apache Solr`, `etcd`.
  - DNS, directory & mail: `ISC BIND`, `PowerDNS`, `Unbound`, `dnsmasq`, `Knot DNS`,
    `OpenLDAP`, `Microsoft Active Directory LDAP`, `Cyrus IMAP`, `Courier Mail Server`.
  - Infrastructure, VPN & proxies: `OpenVPN`, `StrongSwan`, `Squid`, `Traefik`, `Envoy`,
    `Docker Engine`, `Kubernetes API Server`, `Consul`, `Prometheus`, `Grafana`, `Jenkins`,
    `Webmin`, `cPanel`, `Plesk`, `Net-SNMP`.
- Link products to the `network_services` they speak via `network_services.products` (owned by
  `definitions/network_services/<key>.json`, as defined in `2026-12-09-network-services-design.md`).

### 3. Shared port-scan product resolver in PulsarProtect

One shared resolver `ResolvePortProduct(fp ServiceFingerprint)` is used consistently by:
1. the port-scan finding card,
2. the `network_services` service-fallback path (when `service` is `""` or `"unknown"`), and
3. unmapped Nmap product feedback collection.

**Explicit probe provenance dependency:** Requires the optional `ServiceFingerprint.Method`
(`"probed"` | `"table"` | `""`) field from `2026-12-09-network-services-design.md`. Only
confirmed Nmap service detections (`method == "probed"`) are eligible for curated product
badges, service fallback, and unmapped-product reporting. `method == "table"` and historical
`method == ""` fingerprints never trigger unmapped feedback and are never displayed as confirmed
detections.

**Deterministic resolution rules (no arbitrary tie-breaking, no misattributed versions):**

1. **Parse and normalize CPEs independently:** For each entry in `fp.CPEs`, parse with
   `cpe.Parse`. Keep raw CPE strings and normalized full CPEs (`FormattedString()`) as local
   evidence (a single malformed CPE never discards its siblings or the finding; parser errors
   are aggregated locally by error class). Extract `ApplicationKey` values (ignoring `cpe:/o:`
   and `cpe:/h:`).
2. **Resolve CPE candidates and deduplicate:** Look up each `ApplicationKey` in the loaded
   catalogue's non-contested CPE index, resolve any retired product via `replaced_by` to its
   living target (dropping retired products with no living replacement), and deduplicate by
   living product key so equivalent aliases for the same product converge to one candidate.
3. **Resolve corroborating product name:** If `fp.Product` is non-empty, look it up via
   `Catalog.LookupNmapProduct(fp.Product)` (`nmap_aliases` first, then `Catalog.Lookup`,
   following `replaced_by`).
4. **Combine CPE candidates and product-name lookup:**
   - **0 CPE candidates:** If `LookupNmapProduct` resolved to living product B, return resolved
     product B with `fp.Version`. Otherwise return **unresolved**.
   - **1 CPE candidate A:**
     - If `fp.Product` is empty, unmapped, or also resolves to A: return resolved product A with
       `fp.Version`.
     - If `LookupNmapProduct` resolves to a **different** living product B (CPE/name
       disagreement): do **not** attribute `fp.Product`'s `Version` to A. Return **unresolved
       (disagreement)**, display raw `fp.Product` and `fp.Version`, and record a local
       disagreement diagnostic/metric so aliases or CPE mappings can be fixed.
   - **2+ distinct living CPE candidates (e.g., daemon + embedded library):**
     - If `LookupNmapProduct` matches **exactly one** of those CPE candidates: select that
       corroborated candidate with `fp.Version`.
     - Otherwise: leave the product **unresolved (ambiguous)**—never break ties by alphabetical
       product key—and display raw `fp.Product` and `fp.Version` without attaching `Version` to
       an arbitrary library.
5. **Honest fallback & retroactive catch-up:** For any unresolved finding, keep and display the
   raw `Product`, `Version`, and normalized CPEs without inventing a catalogue link, icon, or
   vendor. Loading a newer catalogue version resolves previously stored port-scan fingerprints
   on read without rescanning.

### 4. Feedback and proposal loop (dedicated route, privacy-filtered, independent of remaps)

- **Dedicated versioned wire contract (no overloading `POST /api/v1/unknown-names`):**
  - Existing `POST /api/v1/unknown-names` uses `DisallowUnknownFields()`, a closed web/mail
    place list, domain-count semantics, and primary key `(client, normalized)`. Mixing
    endpoint-counted port-scan findings and CPE fields into that route would break strict
    decoders and collide when the same product spelling appears in both web and port scans.
  - Add a dedicated route `POST /api/v1/nmap-unknown-products` in PulsarCatalog (using the same
    `client`-keyed auth and per-client serialized atomic whole-list replacement semantics so
    retries are idempotent and never touch existing web/mail `unknown_names`).
  - **Deployment order:** Deploy PulsarCatalog with `POST /api/v1/nmap-unknown-products` before
    enabling the sender in PulsarProtect (older PulsarCatalog returns 404 safely without
    affecting existing web/mail `unknown_names` reporting).
- **Privacy filtering on every outgoing field:**
  - Outgoing payload items carry only:
    - `product` (filtered through `unknownnames.Mask` / identifier checks; items whose product
      name fails privacy filtering or collapses to non-product noise are dropped),
    - `cpe` (optional canonical product-level formatted string
      `cpe:2.3:a:<vendor>:<product>:*:*:*:*:*:*:*:*` derived via `cpe.Parse` → `ApplicationKey`,
      included **only** after the decoded `vendor` and `product` literals individually pass the
      same customer/PII/identifier checks; raw CPEs, versions, and OS/hardware CPEs are never
      exported),
    - `nmap_service` (optional sanitized lowercase service token matching
      `^[a-z0-9][a-z0-9._/-]*$`, excluding `""`, `"unknown"`, and `"tcpwrapped"`),
    - `endpoint_count` (distinct `(company_id, ip, transport, port)` endpoints),
    - `first_seen`, `last_seen`.
  - Never export customer IPs, hostnames, domains, emails, raw banners, or unvalidated CPE
    strings.
- **Trigger and observation lifecycle (independent of catalogue changes):**
  - Collection and reporting run on a periodic schedule / after port-scan persistence—not
    coupled to `remap.go`—so newly discovered unmatched products reach curation even while the
    catalogue version stays fixed.
  - Counts reuse the per-endpoint coverage and 30-day rolling expiry rules from
    `2026-12-09-network-services-design.md`: distinct `(company_id, ip, transport, port)`
    endpoints using the most recent assessed `method == "probed"` observation per endpoint, so
    narrower scans or `fingerprint_error` results never erase untouched ports.
- **Proposal acceptance and service-link ownership:**
  - Product proposals (`ProposalDefinition`) continue to accept and merge a complete
    `local.Product` document (including `cpe_vendor`, `cpe_product`, `cpe_aliases`,
    `nmap_aliases`), preserving all existing fields, aliases, and detection rules when updating
    an existing product.
  - Linking a product to a `network_service` stays owned exclusively by
    `network_services.products` (updated in the **Network services** admin UI or
    `definitions/network_services/<key>.json` as an explicit follow-up step once the accepted
    product has its permanent catalogue key)—never a hidden side effect inside product proposal
    acceptance.

### 5. Connection to PulsarProtect's software inventory (phased)

- **Phase 1 (this design):** Resolve Nmap `Product` + `Version` + `CPEs` on port-scan results
  via the shared `ResolvePortProduct` resolver (showing product icon, canonical name, vendor,
  description, and link alongside the `network_service` card), and feed unmapped Nmap products
  to `POST /api/v1/nmap-unknown-products`.
- **Phase 2 (separate follow-up):** File Nmap-detected software into `inventory_claims` as a
  Layer 1 detector (`DetectorNmap`), once the host/machine + IP + OS port-scan data model in
  PulsarProtect is finalized.

### Not in this step

- Bulk importing `nmap-service-probes`.
- OS fingerprinting (`nmap -O`, `cpe:/o:`) or hardware CPEs (`cpe:/h:`) as products.
- Automated CVE / vulnerability matching against CPEs and versions (the shared `cpe` parser and
  published product CPEs lay the groundwork for it later).
- Writing port-scan findings into `inventory_claims` (Phase 2).

## Tests that must exist

- **Shared `cpe` package (`github.com/pulsarpoint/pulsarprotectcontracts/cpe`):**
  - All acceptance fixtures from `2026-12-09-shared-cpe-parsing-design.md`: equivalent URI and
    CPE 2.3 formatted strings, escaped colons/asterisks (`%3A`/`\:`, `%2A`/`\*`), wildcards
    (`%02` → no `ApplicationKey`), packed URI editions (`~~pro~linux~x64~`), NA versions (`-`),
    OS/hardware/empty CPEs (normalize with no `ApplicationKey`), classified errors for malformed
    inputs, round-trip idempotence, and Go fuzz tests.
- **PulsarCatalog:**
  - `local.Read`, `merge`, and `Save` normalize `cpe_vendor`/`cpe_product`/`cpe_aliases` via
    the shared `cpe` package, enforce unique approved ownership via `product_cpes` (`PRIMARY
    KEY (cpe_vendor, cpe_product)`), refuse conflicting local edits/proposals, and suppress +
    report upstream collisions (`DuplicateProductCPEs`).
  - `nmap_aliases` are validated independently and never alter or collide with existing web or
    mail `Catalog.Lookup` names/aliases.
  - Gated publishing and forward-only rollback: when `PC_PUBLISH_PRODUCT_CPES` is off, `cpes`
    and `nmap_aliases` are omitted completely from `publish.Product`; when on, canonical sorted
    lists are emitted and change `ContentHash`; turning the gate off publishes a higher version
    that an older `DisallowUnknownFields()` reader loads cleanly.
  - Seeded Nmap aliases and CPEs resolve representative Nmap 7.98 samples (`OpenSSH`, `Apache
    httpd`, `Postfix smtpd`, `PostgreSQL DB`, `Redis key-value store`, `HAProxy http proxy`,
    `Samba smbd`, `Microsoft IIS httpd`, `vsftpd`, `ProFTPD`, `ISC BIND`, `Dovecot imapd`) to
    their single expected central product key.
  - Accepting a proposal that adds a CPE or `nmap_alias` to an existing product preserves all
    existing fields and detection rules and round-trips through accept → publish →
    `export-local`.
  - `POST /api/v1/nmap-unknown-products` serializes whole-list replacement per client without
    touching existing web/mail `unknown_names` rows.
- **PulsarProtect:**
  - `catalogfmt.Decode` accepts snapshots both with and without `products[].cpes` and
    `products[].nmap_aliases`, and rebuilds without stale CPE claims when absent.
  - Shared `ResolvePortProduct` tests across port card, `network_services` fallback, and
    feedback collector:
    - Multiple CPEs converging to one living product (including via `replaced_by`) succeed.
    - Multiple distinct living CPE candidates select the corroborated product when
      `LookupNmapProduct` agrees with exactly one, and stay **unresolved** otherwise (never
      alphabetical tie-breaking).
    - Single CPE vs product-name disagreement stays **unresolved** and displays raw `Product`
      and `Version` without attributing `Version` to the CPE-selected product.
    - `cpe:/o:` and `cpe:/h:` normalize as evidence without matching products; one malformed
      CPE does not discard valid siblings.
    - Mixed probe versions (`method == "probed"`, `"table"`, `""`): only `"probed"` triggers
      confirmed badges, service fallback, or feedback.
    - Adding an `nmap_alias` never changes existing web/mail `Catalog.Lookup` results.
  - Feedback privacy and scheduling tests:
    - Serialized payload with synthetic customer identifiers in `Product` text and
      percent-encoded/escaped CPE components contains zero leaked identifiers.
    - Mixed web/mail + Nmap reports and retries never lose existing web/mail entries.
    - Newly scanned unmatched products reach curation even when the catalogue version does not
      change, using per-endpoint coverage and 30-day expiry.

## Left to the builder

Exact migration numbers and table/column names for `product_cpes` / `product_nmap_aliases` /
`nmap_unknown_products` on PulsarCatalog and `cat_product_cpes` on PulsarProtect, the exact
initial list of ~50–80 seeded daemon product files, and the admin UI layout for viewing
unmapped Nmap products.
