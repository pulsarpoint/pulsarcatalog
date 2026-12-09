# Network services: PulsarCatalog describes the port services Nmap detects

Short design. Adds a curated catalogue of network services (the protocols and port services Nmap
`-sV` identifies on open ports) to PulsarCatalog, published with the catalogue so readers such
as PulsarProtect can explain what an exposed port is, what it is used for, what software speaks
it, and what an operator should pay attention to.

## Why

PulsarProtect now runs Nmap port scans (`-sV`) against customer-owned addresses and shows the
open ports and service fingerprints it finds. When a user sees an exposed port (for example TCP
6379 `redis`, TCP 445 `smb`, TCP 3389 `rdp`, TCP 11211 `memcached`, or TCP 9200
`elasticsearch`), a bare Nmap label does not tell them what the service does, whether it belongs
on the public internet, or what security risks to check.

Today, PulsarProtect hardcodes a small normalization table in
`internal/proberpc/portscan/catalog.go` (21 canonical service names, 17 implicit-TLS names, and
6 product hints) with no descriptions or security guidance. Keeping this knowledge in
PulsarCatalog gives every reader one curated, versioned source of truth that can be expanded
and refined without editing Go maps or redeploying probes.

## What exists today (read 2026-12-09)

- **PulsarProtect probe (`internal/proberpc/portscan/catalog.go`, `nmap.go`):** `pulsarprobe`
  parses Nmap `-oX` output into `ServiceFingerprint{Port, Transport, Service, Product, Version,
  Tunnel, CPEs}` and runs `Normalize` against hardcoded `serviceAliases` (21 services),
  `implicitTLS` (17 names), and `productHints` (6 products). Unknown Nmap names are kept as
  Nmap wrote them, while collapsed aliases (`submission`/`smtps` → `smtp`, `imaps` → `imap`)
  and Nmap's `<service method="probed|table" conf="..."/>` attributes are currently discarded.
  Probes are stateless and hold no database or catalogue.
- **PulsarCatalog `services` table:** Already used for cloud/provider services belonging to a
  vendor (`google.workspace-mail`, `aws.cloudfront`, `cloudflare.cdn`). A network port protocol
  is a different concept and must not share that table or name.
- **PulsarCatalog `definitions/protocols.json`:** A flat list of 12 plain protocol names
  (`IMAP`, `POP3`, `SMTP Submission`, `XMPP`, `STUN/TURN`, ...) used to mark protocol entries so
  software detectors do not file them as products.

## Decided by the owner (2026-12-09)

- PulsarCatalog should own network service definitions for services Nmap can detect, because
  port scans connect open ports, network services, and software products together.
- Each service carries a plain-English description of what it is and what its purpose can be,
  plus room for security notices / guidance ("what to pay attention to") when a machine exposes
  that port.

## Anti-goals

- Do not overload PulsarCatalog's provider `services` (`cat_services`): cloud/provider services
  and network port services are separate concepts and tables.
- Do not bulk-import all ~10,000 rows of `nmap-services`: almost all are obscure legacy IANA
  port names with no useful guidance. Curate real services that actually matter on the internet.
- Do not ship the catalogue to `pulsarprobe`: probes stay stateless; resolution against the
  catalogue happens in PulsarProtect (and other readers) when reading or storing results.
- Do not put product-specific alerting or scoring policy ("raise a Critical issue for this
  customer") in PulsarCatalog: PulsarCatalog publishes factual descriptions, exposure
  classification, and general security notices; PulsarProtect's `internal/issues` owns alerting
  policy.
- No made-up limits on the number of services, aliases, or notes.

## What is built

### Definitions and storage in PulsarCatalog

- Owned by PulsarCatalog's `local` source alongside `definitions/products/`:
  - Folder `definitions/network_services/<key>.json`, one JSON file per canonical network
    service, embedded via `definitions.go`.
  - Follows the same edit and export lifecycle as local products: editable in PulsarCatalog's
    admin UI, covered by `export-local`, `write-local`, and `guard-prod`, and fingerprinted by
    the `local` source so any edit triggers a new published version.
  - **Edit marks scoped by definition kind:** Today `local_marks` (`0006_local_marks.up.sql`)
    is keyed by `key TEXT PRIMARY KEY` (product slug alone), so a product and a network service
    sharing a key (for example `redis` or `postgresql`) would collide. `local_marks` is
    migrated to a composite key `(kind, key)` (`kind` in `'product'`, `'network_service'`;
    existing rows become `'product'`). `ApplyLocal`, `export-local`, `write-local`,
    `guard-prod`, and `pulled.json` all scope marks by `(kind, key)` (legacy flat `pulled.json`
    entries read as `'product'`).
- Stored in its own table `network_services` (separate from provider `services`), with unique
  `key` (lowercase slug, e.g. `ssh`, `rdp`, `postgresql`, `smb`, `redis`, `memcached`,
  `telnet`, `snmp`, `http`, `https`).
- Validation on load and edit:
  - Every `nmap_name` alias must be unique across all `network_services` (no two services claim
    the same Nmap name).
  - Reserved Nmap pseudo-service names (`""`, `"unknown"`, `"tcpwrapped"`) are refused as a
    service `key` or `nmap_names` alias, so they can never be accidentally mapped to a
    catalogue entry.
  - Every linked product key (when set) must name a known product in the catalogue (warned in
    the merge report if a linked product is retired or missing, never a hard crash).
  - `exposure` and `category` must come from a small closed vocabulary (below).

### Shape of a network service

Each `<key>.json` (and published object) has:

- **Identity & classification**
  - `key`: stable lowercase slug (`ssh`, `rdp`, `postgresql`, `smb`, `redis`, ...).
  - `name`: human-readable title (`SSH`, `Remote Desktop (RDP)`, `PostgreSQL`, `SMB / Windows File Sharing`).
  - `category`: one of a small fixed set (`web`, `mail`, `dns`, `remote_access`, `database`,
    `cache_queue`, `file_sharing`, `directory`, `messaging`, `monitoring`, `infrastructure`,
    `other`).
- **Nmap matching & ports**
  - `nmap_names`: sorted list of lowercase service names Nmap prints that resolve to this
    service (for example `["ms-wbt-server", "ms-term-serv", "rdp"]` for `rdp`,
    `["microsoft-ds", "netbios-ssn", "cifs", "smb"]` for `smb`). Replaces hardcoded
    `serviceAliases` on readers.
  - `implicit_tls_names`: sorted list of Nmap names that imply TLS from the first byte (for
    example `["imaps", "imap4-ssl"]`, `["ldaps", "ldapssl"]`, `["telnets"]`).
  - `default_ports`: list of `{port, transport, tls}` (`transport`: `"tcp"` | `"udp"`; `tls`:
    `"none"` | `"starttls"` | `"implicit"`). Reference data for display and search (never used
    to guess a service by port number alone when `-sV` could not identify it).
- **Link to software products**
  - `products`: sorted list of central product keys that commonly implement this service (for
    example `["openssh", "dropbear"]` for `ssh`; `["mysql", "mariadb"]` for `mysql`;
    `["postgresql"]` for `postgresql`). Replaces hardcoded `productHints` and lets UIs link
    from a detected service to its software product (and vice versa).
- **Description & security guidance**
  - `summary`: 1–2 plain sentences explaining what the service is and what its purpose can be.
  - `exposure`: typical public-internet posture:
    - `expected_public` — normally exposed to the internet (`https`, `http`, `smtp`, `dns`).
    - `restricted` — sometimes public by design, requires hardening (`ssh`, `imap`, `pop3`,
      `openvpn`, `wireguard`; mail submission/SMTPS and IMAPS/POP3S stay variants under `smtp`,
      `imap`, and `pop3` via their aliases and default ports, matching `portscan/catalog.go`).
    - `avoid_public` — internal or high-risk service that generally should not be exposed to
      the public internet (`redis`, `memcached`, `smb`, `rdp`, `vnc`, `telnet`, `mysql`,
      `postgresql`, `mssql`, `mongodb`, `elasticsearch`, `docker`, `kubernetes-api`, `etcd`,
      `nfs`, `ldap`, `snmp`, `ipmi`, `winrm`).
  - `security_notes`: ordered list of short, concrete points of what to check when this service
    is exposed (for example: unencrypted protocol, default/no authentication, common brute-force
    or amplification target, whether it should sit behind a firewall/VPN/IP allowlist).
  - `notices` *(extensible for later)*: optional list of dated security notices
    `{id, title, body, severity, published_at, url}` for specific service-wide advisories or
    protocol warnings (empty list initially; schema ready when needed).

### What is published

- The snapshot (`pulsarcatalog/v1`, extended in place) adds an optional top-level list
  `network_services`, sorted by `key` (`omitempty` when gated off, sorted empty list `[]` once
  enabled).
- `network_services` is part of `ContentHash`, so adding a service, an alias, a description, or
  a security notice publishes a new catalogue version automatically.
- **Deploy gating and forward-only rollback:** Because PulsarProtect's `catalogfmt.Decode`
  uses `DisallowUnknownFields()` and `latest.json` never moves backwards (`deploy/README.md`),
  an older reader rejects any snapshot that carries `"network_services"`, even as `[]`.
  1. **Gated rollout:** Publishing `network_services` stays gated off by default in
     PulsarCatalog (omitting the JSON field completely) until every reader reading enabled
     targets has been deployed with a `catalogfmt.Decode` that accepts snapshots both with and
     without `network_services`.
  2. **Rollback path:** If a reader must roll back to a build that does not understand
     `network_services`, disable the publish gate in PulsarCatalog and make a **new,
     higher-numbered snapshot version** that omits `network_services`, then push that newer
     version forward to the target. The monotonic pointer rule stays intact and the rolled-back
     reader loads the newer version cleanly.

### Admin UI in PulsarCatalog

- New **Network services** page under **Catalogue** in the shadcn dashboard sidebar
  (`/network-services` and `/network-services/[key]`).
- List view: search by key, name, Nmap alias, or default port; filter by `category` and
  `exposure`; shows linked product count and security notice count.
- Detail/edit view: edit `name`, `category`, `exposure`, `summary`, `nmap_names`,
  `implicit_tls_names`, `default_ports`, linked `products`, `security_notes`, and `notices`.
  Saving commits to Postgres, marks publish pending, and stays in sync with `export-local` /
  `guard-prod`.
- **Unmapped Nmap service names (feedback loop):** Readers report concrete, Nmap-detected
  (`method == "probed"`, excluding reserved pseudo-names) service names that matched no
  `network_services` entry.
  - **What a count represents & narrower/incomplete scans:** distinct `(company_id, ip,
    transport, port)` endpoints of watched domains whose **most recent assessed observation**
    for that specific endpoint has that unmapped service name, within a rolling expiry window
    (30 days, or while the port stays open in `open_ports` once port-check persistence is
    active). Updating per assessed endpoint ensures a narrower profile scan (e.g. `web-ports`
    after `top-1000`) or an address result whose fingerprinting failed (`fingerprint_error` /
    empty `fingerprints`) never erases valid observations on ports it did not fingerprint;
    observations expire automatically once a scan covering that port sees it closed/re-mapped
    or after 30 days without re-observation.
  - **Replace semantics & idempotent retries:** Each report replaces the sending client's whole
    aggregated unmapped-service list in one transaction (same pattern as
    `ReplaceUnknownNames`), so retries after a network failure or timeout never double-count.
  - **Privacy:** Only sanitized lowercase Nmap service token, port, transport, count, and
    timestamps are sent—never customer IPs, hostnames, domains, or raw banners.
  - **Curation actions & Ignore scope:** Admins see unmapped services ranked by endpoint count
    and can **add as an alias** (`nmap_names`) on an existing service, **create a new
    service**, or **ignore** a normalized `service_name` across all ports (with un-ignore
    available in the admin UI).

### How PulsarProtect reads it (and what `pulsarprobe` retains)

- **Additive probe provenance (`ServiceFingerprint`):** `pulsarprobe` stays stateless (no
  database, no catalogue), and `ServiceFingerprint` gains three optional, backward-compatible
  fields (`omitempty` so older probes and existing stored scan JSON still decode cleanly):
  - `RawService string` (`json:"raw_service,omitempty"`): the exact Nmap XML `<service name>`
    before `portscan.Normalize`, so collapsed aliases (`submission`, `smtps`, `imaps`) are no
    longer lost going forward.
  - `Method string` (`json:"method,omitempty"`): Nmap XML `method` attribute (`"probed"` |
    `"table"`).
  - `Confidence int` (`json:"conf,omitempty"`): Nmap XML `conf` attribute (`0`–`10`).
- **Deterministic resolution order (pseudo-names first, then method & TLS tunnel):**
  1. **Normalize input label:** take `raw_service` when present (falling back to `service`),
     trim whitespace, lowercase, and strip any trailing `"?"`.
  2. **Check reserved pseudo-service names BEFORE `method` rules:** Because Nmap emits
     `tcpwrapped` with `method="probed"` and can emit `unknown` with either `method="probed"`
     or `method="table"`, pseudo-names are handled first regardless of `method`:
     - `""` or `"unknown"`: if `method == "probed"` and `product` is non-empty, try
       `Catalog.Lookup(product)` for a single linked `network_service`; otherwise show the
       observational `unknown` explanation (never the port-table guess copy).
     - `"tcpwrapped"`: always show the observational `tcpwrapped` explanation (never treated as
       a concrete protocol detection and never reported as unmapped).
  3. **Resolve concrete label with TLS tunnel precedence:**
     - Compute effective `tunnel`: `fp.Tunnel` when non-empty, else `"ssl"` if the label starts
       with `"ssl/"` or matches `implicit_tls_names`.
     - Look up the label in `cat_network_services` via `nmap_names` (trying the label as-is
       first, e.g. `ssl/http`, then stripping `"ssl/"` if not matched directly).
     - **HTTP + TLS tunnel rule:** if the resolved key is `http` and effective `tunnel ==
       "ssl"` (for example Nmap XML `name="http" tunnel="ssl"` on port 443 or 8443), promote
       the resolved key to `https`—matching `portscan.Normalize`.
  4. **Apply provenance rules to the resolved concrete service:**
     - `method == "probed"`: **Nmap service detection** (covers full matches and softmatches;
       UI may reflect confidence when `conf < 10`). Eligible for the curated service badge,
       exposure rating, security notes, notices, and unmapped-service reporting.
     - `method == "table"`: **unverified port-table guess** (Nmap got no protocol match and
       named the port from `nmap-services`). Never promoted to a service detection badge,
       exposure rating, or unmapped-service report; shown explicitly as an unverified
       port-table guess (for example *"Unverified — port commonly associated with Redis; service
       detection got no protocol match"*).
     - `method == ""` (historical scans and older probes): provenance is unknown, so it is
       treated as **unverified** (never shown as an Nmap detection). Reference
       descriptions, if displayed, are clearly marked unverified.
- **What historical scans can and cannot recover:**
  - Labels that survived `portscan.Normalize` unchanged (including previously unmapped Nmap
    names) can be matched against newer `cat_network_services` versions on read, with
    unverified provenance (`method == ""`).
  - Labels collapsed by `Normalize` in older scans (`submission`/`smtps` → `smtp`, `imaps` →
    `imap`, or `unknown` overwritten by `productHints`) cannot be recovered; historical SMTP /
    IMAP enrichment stays at the protocol-family level (`smtp`/`imap` plus `tunnel: "ssl"`).
  - New scans carrying `raw_service`, `tunnel`, and `method` resolve through the exact order
    above, so future catalogue alias updates re-classify them accurately.
- **Loading and display in PulsarProtect:**
  - `catalogstore.Load` stores `network_services` (and its aliases / ports / product links) in
    `cat_network_services` alongside the other `cat_*` tables and reloads an in-memory index on
    `pg_notify`.
  - For Nmap detections (`method == "probed"` on a concrete service), the port scan UI shows
    the canonical service name, `summary`, exposure badge, `security_notes`, active `notices`,
    and any detected software product/version (matched via `Catalog.Lookup(Product)`).

### When Nmap reports a service not in the catalogue

1. **Keep the raw finding:** PulsarProtect stores the `ServiceFingerprint` as-is (`port`,
   `transport`, `service`, `raw_service`, `method`, `conf`, `product`, `version`, `tunnel`,
   `cpes`). Nothing is dropped because a service is not in `network_services` yet.
2. **Product-name fallback only (no port guessing, no undeclared CPE dependency):** In this
   release, if an Nmap detection (`method == "probed"`) has `service` empty or `unknown`
   and a non-empty `product`, PulsarProtect looks up `product` via `Catalog.Lookup(product)`
   (product names and aliases already in `cat_products`) and resolves the service if that
   product links to a single `network_service`. CPE-based product resolution is scoped to the
   companion `2026-12-09-nmap-software-design.md` spec once `publish.Product` carries CPEs.
   PulsarProtect never guesses a service from port number alone.
3. **Observational handling for `tcpwrapped` and `unknown`:** Because Nmap emits these two
   pseudo-names frequently, both get strictly observational explanations that prompt the
   operator to verify what is listening:
   - `tcpwrapped`: *"The TCP connection was accepted and closed early during service detection.
     The cause and whether the port is protected cannot be determined from this scan; verify
     what is listening on this port."*
   - `unknown`: *"The port responded, but Nmap could not identify the service. Verify what is
     listening on this port and whether it needs to be publicly reachable."*
4. **Honest UI fallback:** For any other unmapped concrete `method == "probed"` service, the UI still shows the open
   port, Nmap's service label (e.g. `distccd`, `rtsp`), transport/port, TLS tunnel if present,
   and any detected software product/version. It omits the curated summary and exposure badge
   (never inventing a risk rating) and shows a neutral note advising the user to verify what is
   listening on that port and whether it needs to be publicly reachable.
5. **Report back and catch up retroactively:** PulsarProtect reports unmapped concrete
   (`method == "probed"`) service names—excluding empty, `unknown`, and `tcpwrapped`—using the
   replace-whole-list semantics above. Once an admin adds the name as an alias or creates a new
   `network_services` entry and PulsarProtect loads the new catalogue version, stored scans
   whose label survived (or carry `raw_service`) pick up the new entry on read without
   rescanning.

### Initial curated seed

Start with ~60–80 real services rather than an automated dump:
1. All 21 canonical services already in `internal/proberpc/portscan/catalog.go` (`http`, `https`,
   `ssh`, `smtp` including submission/SMTPS variants, `imap` including IMAPS variants, `pop3`
   including POP3S variants, `dns`, `redis`, `mysql`, `postgresql`, `mssql`, `mongodb`, `ftp`,
   `smb`, `rdp`, `vnc`, `telnet`, `ldap`, `nfs`, `elasticsearch`).
2. Common exposed services from `Top1000` across databases & caches (`memcached`, `oracle`,
   `cassandra`, `couchdb`, `clickhouse`, `influxdb`, `neo4j`, `solr`, `rabbitmq`, `kafka`,
   `mqtt`, `amqp`, `zookeeper`), remote access & management (`winrm`, `ipmi`, `snmp`, `webmin`,
   `cpanel`, `plesk`, `docker`, `kubernetes-api`, `etcd`, `consul`, `prometheus`, `grafana`,
   `jenkins`), file/network/VPN (`rsync`, `tftp`, `ntp`, `bgp`, `kerberos`, `openvpn`,
   `wireguard`, `ipsec`, `pptp`, `socks`, `sip`, `rtsp`, `ajp`, `upnp`, `mdns`).

### Not in this step

- Bulk importing `nmap-services` or IANA port registries.
- Per-version CVE feeds or automated vulnerability matching (separate future effort).
- Moving PulsarProtect's issue/alerting thresholds into PulsarCatalog.
- Shipping catalogue files or state to `pulsarprobe` (probes only add optional `raw_service`,
  `method`, and `conf` fields from Nmap XML and remain stateless).
- CPE-based product fallback (handled in companion `2026-12-09-nmap-software-design.md`).
- Replacing `definitions/protocols.json` (can be unified later once `network_services` is
  proven in production).

## Tests that must exist

- **PulsarCatalog:**
  - `local.Read` loads `definitions/network_services/*.json`, rejects duplicate `nmap_names`
    across services, reserved pseudo-names (`""`, `"unknown"`, `"tcpwrapped"`), invalid
    `category`/`exposure`, and bad port numbers; fingerprint changes when one network service
    file changes.
  - `export-local` / `write-local` / `guard-prod` / `ApplyLocal` round-trip network service
    edits made in the admin UI, including a round-trip test where a product and a network
    service share the same key (for example `redis`) and editing one leaves the other's mark
    untouched.
  - Publish gating and rollback: when `network_services` publishing is gated off, the field is
    omitted from the snapshot JSON completely; publishing a newer version with the gate turned
    back off omits the field so an older `DisallowUnknownFields()` reader can load it.
  - Snapshot `network_services` is sorted, complete, and changes `ContentHash` when a
    description, alias, or security notice changes.
  - Every service alias currently in PulsarProtect's `portscan/catalog.go` resolves to the exact
    same canonical key via the seeded `network_services`.
- **PulsarProtect:**
  - `ParseNmapXML` preserves `raw_service`, `method` (`probed` vs `table`), and `conf` from
    Nmap XML; existing stored `ServiceFingerprint` JSON without those fields still decodes
    cleanly.
  - `catalogfmt.Decode` accepts snapshots both with and without `network_services`.
  - `catalogstore.Load` loads `cat_network_services` atomically and refreshes the in-memory
    lookup on reload.
  - Pseudo-service names & detection provenance: test every combination of pseudo-names and
    methods—`(unknown, table)` and `(unknown, probed)` always use the observational `unknown`
    explanation (never the port-table guess copy), `(tcpwrapped, probed)` and `(tcpwrapped,
    table)` always use the observational `tcpwrapped` explanation (never promoted to a
    detection or unmapped report); concrete `(redis, table)` (e.g. TCP 6379 `name="redis"
    method="table" conf="3"`) is never promoted to a detection badge, exposure rating, or
    unmapped report; historical `(redis, "")` is treated as unverified; concrete `(redis,
    probed)` renders the Nmap detection badge and security guidance.
  - Raw label + TLS tunnel resolution: `raw_service="http"` with `tunnel="ssl"` resolves to
    `https` (including on a nonstandard port such as TCP 8443), not `http`; `raw_service` is
    preferred over `service`, `implicit_tls_names` sets `tunnel="ssl"`, product-name fallback
    uses `Catalog.Lookup(Product)` when `service` is empty/`unknown`, port-number guessing is
    never used, and unmapped concrete names fall back to the raw label.
  - Historical scans: collapsed labels (`smtp`, `imap`) enrich only at protocol-family level
    with unverified provenance; surviving unmapped labels enrich on read once added to the
    catalogue without rescanning.
  - Unmapped Nmap service reports include only concrete `method == "probed"` entries, exclude
    `unknown` and `tcpwrapped`, count distinct `(company_id, ip, transport, port)` endpoints
    using the most recent assessed observation per endpoint (verified: a narrower later scan or
    a scan with `fingerprint_error`/no fingerprints does not erase observations on untouched
    ports, and observations expire after 30 days or when a scan covering that port sees it
    closed/re-mapped), replace the client's whole list atomically (retries do not double-count),
    never include customer IPs/hostnames/domains, and support alias, create, and ignore (by
    `service_name` across all ports).

## Left to the builder

Exact SQL table/column names and migration numbers on both sides, the initial list of ~60–80
seed JSON files, admin UI layout details on `/network-services`, and whether unmapped Nmap
service reporting shares the unknown-names endpoint or uses a sibling route.
