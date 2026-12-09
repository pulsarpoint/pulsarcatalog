# Nmap software: matching and curating software detected by port scans

Short design. Companion to `2026-12-09-network-services-design.md`. Explains how PulsarCatalog
extends its existing `products` catalogue so software detected by Nmap `-sV` (`Product`,
`Version`, `CPEs`) resolves cleanly to central products, without polluting the catalogue with
thousands of raw `nmap-service-probes` strings.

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
`cpe_product`—it just does not publish them in the snapshot yet.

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

## Anti-goals

- **Do not bulk-import all 7,800 `p/.../` strings from `nmap-service-probes`:** Most are
  obscure embedded appliances or duplicates of existing products and would pollute the central
  catalogue.
- **Do not create a second product table for Nmap software:** `OpenSSH`, `PostgreSQL`,
  `Postfix`, and `Nginx` are regular `products` in PulsarCatalog—one central key per product
  across web, mail, DNS, and port scans.
- **Do not match OS or hardware CPEs (`cpe:/o:`, `cpe:/h:`) as software products:** Only
  application CPEs (`cpe:/a:<vendor>:<product>`) resolve to products.
- **Do not ship the catalogue to `pulsarprobe`:** Probes remain stateless and send raw
  `ServiceFingerprint{Port, Transport, Service, Product, Version, Tunnel, CPEs}`; resolution
  runs in PulsarProtect (and other readers).
- **Do not leak customer scan targets:** Unknown Nmap product feedback carries only masked/
  sanitized product strings, CPEs, service names, and counts—never IPs, domains, or banners.

## What is built

### 1. Publish CPEs on `products` (and allow legacy CPE pairs)

- PulsarCatalog's `products` table already has `cpe_vendor` and `cpe_product`
  (`0002_catalogue.up.sql`), and `local.Product` already parses them.
- Some products have more than one real-world application CPE (for example `igor_sysoev:nginx`
  and `f5:nginx`, `mysql:mysql` and `oracle:mysql`, or `openbsd:openssh` across versions).
  Allow `local.Product` (and `products`) to carry additional `cpe_aliases` (`[]string` of
  `<vendor>:<product>` pairs) alongside the primary `cpe_vendor`/`cpe_product`, all normalized
  to lowercase `vendor:product`.
- Validate on load/merge that no two living products claim the same application CPE pair (warn
  or refuse duplicate claims, never silently pick an arbitrary product).
- Publish `cpe_vendor`, `cpe_product`, and `cpes` (sorted list of all lowercase
  `vendor:product` application CPE pairs for the product, omitted when publishing is gated off)
  on `publish.Product` in `pulsarcatalog/v1` (included in `ContentHash`). Uses the same publish
  gating and forward-only rollback mechanism as `2026-12-09-network-services-design.md`: omit
  the new JSON fields until all readers accept them, and disable the gate + publish a newer
  version if a reader must roll back.

### 2. Curated seed of Nmap-detectable products and aliases

Using PulsarCatalog's existing `definitions/products/<key>.json` format (so they stay editable
in the admin UI, covered by proposals, and synced by `export-local`/`write-local`/`guard-prod`):

- **Enrich existing products** with their Nmap `p/.../` aliases and application CPEs (for
  example `Apache httpd` + `apache:http_server` on `apache-http-server`; `Microsoft IIS httpd`
  + `microsoft:internet_information_services` on `iis`; `Postfix smtpd` + `postfix:postfix` on
  `postfix`; `Exim smtpd` + `exim:exim` on `exim`; `Dovecot imapd` + `dovecot:dovecot` on
  `dovecot`; `PostgreSQL DB` + `postgresql:postgresql` on `postgresql`; `Redis key-value store`
  + `redis:redis` on `redis`; `HAProxy http proxy` + `haproxy:haproxy` on `haproxy`; `MySQL` /
  `MariaDB`; `MongoDB`; `Elasticsearch`; `nginx`).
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
    `Webmin`, `cPanel`, `Plesk`, `SNMP` (`Net-SNMP`).
- Link each product to the `network_services` it speaks (via `network_services.products`, as
  defined in `2026-12-09-network-services-design.md`).

### 3. How PulsarProtect resolves Nmap software

When PulsarProtect resolves a `ServiceFingerprint{Port, Transport, Service, Product, Version,
Tunnel, CPEs}` against the loaded catalogue (`cat_products`):

1. **Application CPE match first:** Extract every `cpe:/a:<vendor>:<product>` (and CPE 2.3
   `cpe:2.3:a:<vendor>:<product>` if present), normalize to `<vendor>:<product>`, and look up
   in the loaded catalogue's CPE index. Follow retired product `replaced_by` chains just like
   name lookups. Ignore `cpe:/o:` (OS) and `cpe:/h:` (hardware).
2. **Product name / alias lookup second (and disagreement rule):** If no CPE matched and
   `Product` is non-empty, look up `Product` via `Catalog.Lookup` (own name, declared names,
   aliases, normalized name; following `replaced_by`). When an application CPE matches product
   A and `Catalog.Lookup(Product)` matches a *different* product B, the structured `cpe:/a:`
   match wins deterministically (because Nmap's CPE is curated per match rule while `p/.../`
   prose is freer), and a warning/metric can note the disagreement so aliases stay clean.
   *(If multiple `cpe:/a:` entries on one port resolve to different products—for example an
   embedded library beside a daemon—pick the one that also matches `Catalog.Lookup(Product)`,
   or the first sorted key if none matches.)*
3. **Unmapped software (honest fallback):** If neither matched, keep and display the raw
   `Product` and `Version` Nmap reported without inventing a catalogue link, icon, or vendor.
   Do not drop the finding. Only confirmed detections (`method == "probed"`) are eligible for
   unknown-name reporting.
4. **Retroactive catch-up:** Because port scans store the raw `ServiceFingerprint`, loading a
   new catalogue version that adds a product, alias, or CPE automatically resolves previously
   stored port scan fingerprints on read without rescanning.

### 4. Feedback and proposal loop (reusing PulsarCatalog's existing pipeline)

Unmapped Nmap software reuses PulsarCatalog's existing **`unknown_names`** and **`proposals`**
workflow rather than inventing a separate pipeline:

- PulsarProtect aggregates unmapped Nmap `Product` values from stored port scans through the
  existing `unknownnames` masking pipeline (stripping hostnames, IPs, emails, and customer
  identifiers) under detector `nmap_portscan`, carrying optional structured context (sanitized
  `cpe:/a:<vendor>:<product>` and `nmap_service` token) and observation count.
- In PulsarCatalog's **Curation → Unknown names** and **Proposals** pages, admins and agents
  can:
  - **Add an alias or CPE** to an existing product (for example mapping a new Nmap `p/.../`
    spelling onto an existing central product),
  - **Propose a new product** (name, vendor, description, website, `oss`/`saas`, CPE, aliases,
    and linked `network_service`), reviewed and accepted through the existing proposals flow, or
  - **Ignore** generic/non-product strings (for example `generic`, router firmware noise).

### 5. Connection to PulsarProtect's software inventory (phased)

- **Phase 1 (this design):** Resolve Nmap `Product` + `Version` + `CPEs` on port scan results
  against `cat_products` (showing product icon, canonical name, vendor, description, and link
  alongside the `network_service` card), and feed unmapped Nmap products into `unknown_names`.
- **Phase 2 (separate follow-up):** File Nmap-detected software into `inventory_claims` as a
  Layer 1 detector (`DetectorNmap`). Kept separate because port scans are IP-scoped while
  service inventory items are `(host, protocol, port)`-scoped—deciding how IP-level port scan
  findings map onto host-level inventory items (and which inventory layer non-web daemons use)
  deserves its own short spec once Phase 1 is running on real scan data.

### Not in this step

- Bulk importing `nmap-service-probes`.
- OS fingerprinting (`nmap -O`, `cpe:/o:`) or hardware CPEs (`cpe:/h:`).
- Automated CVE / vulnerability matching against CPEs and versions (the published CPEs lay the
  groundwork for it later, without coupling it to this step).
- Writing port scan findings into `inventory_claims` (Phase 2).

## Tests that must exist

- **PulsarCatalog:**
  - `local.Read` and `merge` validate and normalize `cpe_vendor`/`cpe_product`/`cpe_aliases`,
    rejecting or warning on duplicate application CPEs across living products.
  - Snapshot `products` includes `cpe_vendor`, `cpe_product`, and sorted `cpes`; changing a
    product's CPE or Nmap alias changes `ContentHash`.
  - Seeded Nmap aliases and CPEs resolve every representative Nmap 7.98 `p/.../` and `cpe:/a:`
    sample (`OpenSSH`, `Apache httpd`, `Postfix smtpd`, `PostgreSQL DB`, `Redis key-value
    store`, `HAProxy http proxy`, `Samba smbd`, `Microsoft IIS httpd`, `vsftpd`, `ProFTPD`,
    `ISC BIND`, `Dovecot imapd`) to the expected single central product key.
  - Proposals adding a new Nmap product or adding a CPE/alias to an existing product round-trip
    through accept → publish → `export-local`.
- **PulsarProtect:**
  - `catalogfmt.Decode` accepts snapshots both with and without the new CPE fields on
    `Product`.
  - `catalogstore.Load` stores product CPEs and builds the in-memory CPE lookup index on
    reload.
  - Resolving a `ServiceFingerprint` matches `cpe:/a:` first, ignores `cpe:/o:` and `cpe:/h:`,
    falls back to `Catalog.Lookup(Product)`, follows retired `replaced_by`, and leaves
    unmapped products as raw text without dropping them.
  - Loading a newer catalogue version that adds an alias or CPE resolves previously stored port
    scan fingerprints without rescanning.
  - Unknown Nmap product reports pass through PII/customer masking and never include customer
    IPs, domains, hostnames, or raw banners.

## Left to the builder

Exact column/migration names for `cpe_aliases` on PulsarCatalog and `cat_product_cpes` on
PulsarProtect, the exact initial list of ~50–80 seeded daemon product files, and how CPE /
service context is shown on the Unknown names admin page.
