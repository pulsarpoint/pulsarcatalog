# Security data in PulsarProtect

Since 2026-12-17 the set carries end-of-life data as its eighth list, in format
`pulsarcatalog-security/v2`; see `2026-12-17-end-of-life-in-the-security-set-design.md`, which
changes "The published set (the contract)" below. This text is brought in line with it.

Since 2026-12-17 a location's security data is switched on its own, and the Publishing page shows it
as a target of its own; see `2026-12-17-three-targets-in-one-location-design.md`, which changes how a
target is switched and shown below. The switches were removed the same day (a location always takes all three; see its `Changed on 2026-12-17: no switches`).

Design note, 2026-12-14. This is part C of `2026-12-10-security-lists-design.md` ("Publishing as
a file of its own; PulsarProtect loads and shows it"), widened by what the owner asked for on
2026-12-14: PulsarProtect must also say which of a company's discovered software is affected.
It comes before project 3 (Nuclei scanning in PulsarProtect). Written from the conversation
with the owner on 2026-12-14 and from a read of both repositories on that day. Lines marked
*(my call)* are choices the owner did not make; the ones that matter most are gathered under
"Open for the owner". **The owner approved the architecture on 2026-12-15** after two reviews
of this document, with plan A1 to proceed once ADP containers and the publisher's status
changes were settled (both are, below), and with the consistency of a load and the
environment in the derived tables to be settled before plan B (both are written here and are
looked at again when plan B is written). Plan A2 (`docs/superpowers/plans/2026-12-15-security-published-set.md`)
amended "The published set" and "Making and pushing the set" on 2026-12-15: its own choices are
marked *(my call)*, and the corrections from the owner's review of that plan *(owner's review,
2026-12-15)*.

Two repositories are touched: PulsarCatalog (`github.com/pulsarpoint/pulsarcatalog`, this one)
and PulsarProtect (`github.com/pulsarpoint/pulsarprotect-go`, checkout `pulsarprotectmail`).
The only thing they share is the published set described under "The published set"; that
section is the contract and both plans are written against it.

## Why

PulsarCatalog already imports the public security lists (the CVE list, NVD, CISA KEV, EPSS,
three exploit lists) and shows them in its admin. PulsarProtect already knows, per company,
which software runs where and often in which version. Nothing connects the two: the lists are
not published, and PulsarProtect holds no CVE data at all.

The owner wants a company to be able to check which of its software is vulnerable. That is the
main point. Beside it, a user can search the CVE list by product, open a CVE, and see whether
it touches any application on the company's infrastructure.

## Decided by the owner (2026-12-14)

1. PulsarProtect loads the full data set from S3, not only the CVEs of catalogue products
   (as decided on 2026-12-10, point 3).
2. The filtering and search of the CVE pages are copied from PulsarCatalog's admin.
3. The main view is per company: discovered software against the CVEs that name it. A CVE's
   page says whether it relates to anything on the company's infrastructure.
4. Display only, for now. No issue, alert or score change comes from this data. The owner
   wants a better way to manage and create issues first; that is separate, later work.
5. Three separate states, never mixed: **affected**, **unknown**, **not affected**. "Unknown"
   always carries its reason: the version is not known, or the environment the CVE requires
   is not known (decision 13).
6. A CVE that lists every version of a product as affected makes the product **affected**
   even when no version was detected.
7. Knowing "no patch exists" from a release list (a range that ends at the newest release) is
   a later step, not in this design.
8. The link between software and CVEs is stored as a many-to-many table between a software
   version, named by CPE, and a CVE (approach 3 below).
9. About 15% of published CVEs carry no CPE name, only the publisher's product name as text.
   They are searchable and readable but not matched to software until name linking (part B of
   the 2026-12-10 design) is built. That is accepted for now.
10. The pages as sketched under "Pages".
11. Managed services are out of scope. Only inventory entries whose `effective_delivery` is
    `self_hosted` or `web_tech` are matched. A company that uses a hosted service neither runs
    that software nor can patch it. A product that exists both ways (MongoDB, Exchange) is
    matched only where the entry itself is self-hosted.
12. Everything known about a CVE is shown to the customer, EPSS and the exploit lists
    (Exploit-DB included) among it, with credit and a link to each source. A visible exploit
    gives a user more reason to update than a CVSS of 9.8 does, so exploit evidence leads
    wherever CVEs are summarised or ordered: it comes before severity in the "Affected"
    column, and lists of a company's affected CVEs are ordered by the strongest exploit
    evidence first, then by severity.
13. **The importers keep the conditions first, before anything else is built.** Today both
    importers turn "Apache HTTP Server below 2.4.60, only when running on Windows 10, 11 or
    Server 2022" into "Apache HTTP Server below 2.4.60": they store only the vulnerable CPE
    names and drop the environment, the AND and OR operators, negation, and which version
    range belongs to which environment. The owner's ruling:
    - `sec_cpe_matches` stays as it is, for fast lookup by product.
    - A new table, `sec_cpe_configurations` (`cve_id`, `source`, `configuration_ord`,
      `configuration` JSONB), holds each complete applicability expression: operators,
      negation, vulnerable components, environment requirements, version ranges.
    - The publisher's `affected[].platforms` is kept too.
    - The conditions are part of the published set.
    - In PulsarProtect the result follows the environment: for a CVE that requires Windows,
      Apache 2.4.58 on Windows 11 is **affected**, on Ubuntu **not affected**, on a machine
      whose operating system is not known **unknown**.

## Goals

- A company sees, for each product found on its domains, hosts and machines, which CVEs affect
  the detected version in its environment, and for how many CVEs the version or the
  environment is not known well enough to say.
- A user can search and filter the whole CVE list as in PulsarCatalog's admin and open any CVE.
- A CVE's page shows the company's own software that the CVE names.
- The data follows PulsarCatalog's daily imports without anyone doing anything.

## Non-goals

- Issues, alerts, e-mails, scores or events from this data (decision 4). Nothing in
  PulsarProtect's `rules`, `issuecheck`, `issues`, `alerts`, `notify`, `eventwants`,
  `issuepage`, `internal/catalogue` or the store's alerts and issues files is touched.
- Matching by product name (part B), showing end-of-life data (it is in the set since format v2,
  loaded and not shown), and "no patch exists" from release lists.
- Managed services (decision 11).
- Nuclei templates or findings (project 3).
- A per-company view in PulsarProtect's admin. The admin has none today.
- Anything over MCP.

## Anti-goals

- A page that says "affected" where the data does not support it, or "not affected" where the
  comparison could not be made. When a version cannot be compared, or a required
  environment cannot be confirmed or ruled out, the answer is "unknown" with its reason.
- A product without a detected version listed against thousands of CVEs.
- A scan, a catalogue load or a page outside this feature that fails or slows down because the
  security data is missing, old, loading or broken.
- One company seeing another company's software through a CVE's page.

## What was found (2026-12-14)

**PulsarCatalog**

- Security tables (`sec_*`, migrations 0024, 0025, 0028). Measured on a full import
  (`deploy/README.md`): `sec_cpe_matches` 3.28 million rows, 616 MB; `sec_cves` 445,000 rows,
  319 MB (587 MB after a rewrite); `sec_cna_affected` 1.35 million rows, 233 MB (383 MB);
  `sec_epss` 122 MB; `sec_nvd` 104 MB; `sec_exploits` 73 MB; `sec_exploit_levels` 29 MB; the
  names tables 339 to 568 MB. All `sec_` tables: about 2.1 GB. A backup grows from 40.8 MB to
  187.8 MB when these rows are included, which is the best figure there is for the compressed
  size of the set (about 150 MB).
- The development database holds only part of the NVD import (580,000 CPE match rows). It is
  not a base for any figure.
- A CVE's affected software by CPE is `sec_cpe_matches`: `cve_id, source ('nvd'|'cna'|'adp'),
  ord, part ('a'|'o'|'h'), vendor, product, version, "update", start_including,
  start_excluding, end_including, end_excluding, rest`. `vendor` and `product` are decoded
  lowercase literals. `version` is `''` for ANY, `'-'` for NA, otherwise the CPE 2.3 formatted
  (escaped) string. The four bounds are raw strings as NVD or the publisher wrote them. Only
  vulnerable matches are kept; "running on" configurations are flattened, so an operating
  system precondition is lost.
- **Conditions, measured on 2026-12-14** in three NVD year files (2016, 2022, 2025; the
  script and its output are in the session's scratch folder, not in the repository): of the
  CVEs that have configurations, 14.6%, 19.6% and 16.3% have at least one configuration with
  an environment requirement, and for 12.8%, 18.2% and 16.0% every configuration has one.
  By configuration, most are firmware on hardware (part `o` with part `h`: 3,243, 67,891 and
  32,001); an application on an operating system (part `a` with part `o`) is 1,966, 1,685
  and 973 a year, and the environments named most are `microsoft:windows`, `apple:macos` /
  `mac_os_x` and `linux:linux_kernel`. An application with another application is 36, 119
  and 155. No configuration or node is negated in any of the three files. In them 108,417 of
  167,204 configurations say more than their vulnerable matches; a node's operator is `OR`
  in all but 2 nodes; the largest such configuration has 519 matches and 71,692 bytes as NVD
  writes it, and one CVE has 1,023 of them (CVE-2022-4894).
- **The publisher's side, measured on 2026-12-15** on the CVE list release of 2026-12-14
  (445,818 records, 426,307 published; scripts and output in the session's scratch folder):
  - `cpeApplicability`: 54,344 configurations in 52,022 records, all in the publisher's own
    container, none in an ADP's. Only **292** say more than their vulnerable matches; none
    is negated; every node's operator is `OR`. So nearly all conditions come from NVD.
    Of the 292, 217 are one `OR` node holding vulnerable and not-vulnerable names together:
    that is a statement of what is not vulnerable, not a requirement (see "The environment
    a CVE requires").
  - **A generic CPE name beside restricted versions: 17,686 entries of publishers and
    14,556 of ADPs** (24,831 and 19,090 generic names). Read alone, each would say "every
    version". *(Corrected on 2026-12-15: this said 42,071 and 34,103. The first count read
    the fifth field of a name in the older `cpe:/` form as its version, where it is the
    update, and so counted names such as `cpe:/a:redhat:enterprise_linux:8::appstream` as
    generic; 46,633 and 19,884 names were counted wrongly. The rule that follows from the
    finding does not change.)*
  - An entry with CPE names and no versions: default status `affected` 16,355, `unaffected`
    17,014, `unknown` 2,897.
  - `versions[].changes`: 17,428 version rows in 14,352 records, at most 13 in one row; the
    status changed to is `unaffected` in 19,047 of 19,223 (the "fixed at" marker).
  - `platforms`: 159,992 entries in 19,399 records. The values are free text and mostly an
    architecture ("x64-based Systems" 133,264, "ARM64-based Systems" 41,540, "32-bit
    Systems" 40,067), then "Windows" 3,457, "Linux" 3,398, "Unknown" 3,339.
  - ADP containers per record: none 11,916, one 337,313, two 75,828, three 1,235, four 15.
    Those with `affected` entries are CISA-ADP (20,167), siemens-SADP (2,376) and
    redhat-SADP (1,170); 98 records have two or more such containers.
  - Version types of the version rows beside CPE names: none 73,508, `custom` 68,692,
    **`rpm` 54,776**, `semver` 13,233, `git` 899. A range starts at `0` in 180,232 rows and
    ends at `*` in 122,325; 1,338 rows hold a wildcard inside a version.
  - Every `platforms`, `cpes` and `changes` in the release has the type the format gives it.
- **The full read with the conditions kept, measured on 2026-12-15** (plan A1's last task: the
  NVD's 25 years and the CVE list release of 2026-12-15, 446,647 records, into an empty
  database; scripts and output in the session's scratch folder):
  - `sec_cpe_configurations`: 454,749 rows, 248 MB with its index. 454,457 are NVD's, 292
    the publishers' (the figure counted from the archive beforehand), none an ADP's. **None
    is unreadable**: no operator other than `AND` and `OR`, none over a cap. No expression
    and no node is negated in the whole of either list. NVD's kept expressions are an `AND`
    of nodes in 453,799 cases and an `OR` in 658; 116 of their nodes are an `AND` inside a
    node (2 in the three years measured before).
  - The largest kept expression has 1,133 names and 126,643 bytes as stored (CVE-2023-5113,
    NVD); the most nodes are 18 (CVE-2025-10907, its publisher's; NVD's most is 4). One CVE
    has 2,879 kept configurations (CVE-2021-3942; three CVEs have 1,000 or more).
  - `sec_cpe_matches`: 3,279,063 rows, 652 MB, the same rows by source as before the
    conditions. Of NVD's 2,697,428 rows 649,037 belong to a
    kept configuration; of the publishers' 449,527 rows 1,686 do, and 158,365 come from an
    `affected` entry; all 132,108 rows of ADPs come from an entry. 24,940 of the
    publishers' entry rows and 19,092 of the ADPs' are a generic name. No row points at a
    configuration or an entry that is not stored.
  - `sec_cna_affected`: 1,502,362 rows, 326 MB: 1,360,835 of publishers, all named, and
    141,527 of ADPs, kept for matching only (CISA-ADP 93,013 rows in 20,166 CVEs,
    redhat-SADP 48,514 in 1,170; siemens-SADP's entries list no CPE name and give no row).
    17,432 version rows carry changes, in 14,358 records, at most 13, none unreadable;
    160,001 entries in 19,404 records carry platforms, at most 147, the longest 155
    characters. These are the figures of 2026-12-14 plus one day of the list (17,428,
    14,352, 159,992, 19,399).
  - Time and cost, on a laptop's Docker Postgres 18: the CVE list 119 s with its download,
    1,893 MiB of WAL, 374 MB of memory at most; the NVD 97 s, 2,163 MiB of WAL, 167 MB. The
    largest statement carries 2.5 MB of JSON and the largest write 6.1 MB. Before the
    conditions the two imports took 119 s and 98 s.
- The importers' drop is at `internal/security/nvd/nvd.go:297-317` and
  `internal/security/cvelist/record.go:244-274` (`if m.Vulnerable`); NVD's `operator` fields
  are not even read.
- The link to a catalogue product is by exact `(vendor, product)` with part `a`, through
  `product_cpes`. Versions are ignored everywhere. **No code in either repository compares
  versions.**
- The vendor-or-product search of the CVE list reads the names tables (`sec_names`,
  `sec_vendors`, `sec_cve_names`), built by the "Names for search" job.
- Publishing: the catalogue (`v1/latest.json`, `v1/versions/N.json.gz`), icons, and Nuclei
  archives (`v1/nuclei/latest.json`, `v1/nuclei/archives/<sha256>.tar.gz`, with a per-target
  switch, its own push lock, and a cleanup that deletes archives no pointer names). The tick
  is 5 minutes (`cmd/pulsarcatalog/serve.go`). Security imports run in their own goroutine.
- `sec_` tables are left out of backups by name and re-imported after a restore.
- The CVE list page: filters `q` (CVE id prefix), `severity`, `kev`, `linked`, `exploit`,
  `product`, `vendor`, `vproduct`; sorts `published`, `severity`, `epss`, `cve`; 50 a page;
  five counts on top. The CVE page: header, exploit evidence, summary, scores (publisher and
  NVD), KEV, EPSS, affected by the publisher, affected by CPE.

**PulsarProtect**

- The catalogue is loaded by the `catalogue_sync` task (`internal/app/catalogsync.go`): a
  one-minute tick, a cross-server claim in `job_runs`, a task in the Postgres task queue, the
  bucket from `PP_CATALOGUE_S3_*`, strict decoding in `internal/catalogfmt`, one transaction
  under advisory lock 7040205, failure codes, and an admin page with "Check for updates".
- Inventory (migration 0108): `inventory_entries` (per company; scope domain, host or machine;
  `product_key` → `cat_products`; `status`; `pinned_version_id`), `inventory_versions`
  (`source` detected or manual, `normalized_version`, `raw_version`, `raw_build`, lifecycle).
  `cat_product_cpes(cpe_vendor, cpe_product, product_key)` is loaded from the catalogue.
- A version is normalized by `detect.NormalizeVersion` (`internal/software/detect/version.go`):
  lowercase, dotted, at most four numeric components, an optional letter suffix, a pre-release
  tag kept (`1.2.3-rc1`), a distribution build split off into `raw_build`
  (`8.2.7-1ubuntu4.6` → `8.2.7` and `1ubuntu4.6`). When it fails, only `raw_version` is kept.
- A person can already enter a version by hand (`POST /api/me/inventory/entries/{id}/version`,
  the "Custom version" action); it is stored as a manual version and pinned.
- Nmap fingerprints keep full CPE names with their version (`open_port_fingerprints
  .normalized_cpes`), and machines keep an operating system CPE (`machines.os_cpe`).
- The customer application is `app/web` with shared components in `web/ui`; its API is
  `internal/httpapi` under `/api/me/...`; the company always comes from the session
  (`s.accounts`, `requireUser`), never from the URL. Server-paged tables use `tableQuery` and
  `TableLoader`.
- The admin is a separate binary (`internal/adminapi`, `admin/web`) on the same database.
- Backups are a plain `pg_dump` of everything; nothing is left out today.
- Background work: goroutine ticks with `job_runs` claims, the Postgres task queue, and
  Temporal for scans only. Lock rules are in `docs/lock-order.md`; fixed advisory keys are
  listed in `internal/db/migrate.go` (7040205 is the catalogue load; 7040206 is retired).
- PulsarProtect imports `github.com/pulsarpoint/pulsarcatalog/cpe` at a pseudo-version of a
  pushed commit, without a `replace`. PulsarCatalog's `main` is, today, 81 commits ahead of
  its remote.

### Measured for the published set (2026-12-15, plan A2)

On an empty database with the lists of 2026-12-15 (a laptop's Docker Postgres 18, fsync off):

- The set: 146 parts, 152,035,237 bytes compressed, 8,009,977 rows. `cves` 29 parts, 446,647
  rows, 67.1 MB; `matches` 28 parts, 3,279,063 rows, 29.6 MB; `affected` 26 parts, 1,502,362
  rows, 20.8 MB; `cve-names` 28 parts, 1,482,778 rows, 9.7 MB; `exploits` 67,382 rows, 8.7 MB;
  `configurations` 28 parts, 454,749 rows, 6.9 MB; `names` 206,500 rows, 4.6 MB; `epss` 427,120
  rows, 3.6 MB; `vendors` 55,830 rows, 0.6 MB; `exploit-levels` 85,303 rows, 0.3 MB; `kev`
  1,828 rows, 0.2 MB; `refused` 415 rows (on 54 CVEs), 3.7 kB. The largest part is `cves-2026`:
  111,924 rows, 25.4 MB. The pointer is 19.6 kB.
- Rows left out because their CVE has no record in the CVE list: 186 EPSS scores, 507 exploit
  rows, 489 exploit levels. No NVD item was without a record.
- The first make: 167 s, 225 MB of write-ahead log. A later make: 56 to 74 s; the same rows
  gave the same 146 parts byte for byte; one changed EPSS score gave one new part.
- Every part's rows equal a count by SQL written for the check, and every row names a CVE that
  a `cves` part of its year holds. Ten CVEs of different shapes read the same in the set and in
  the admin's API, with two differences that are meant: the set publishes a version decoded
  (`5.2(1)sv5(1.1)`, form `value`) where the admin shows it as stored (`5.2\(1\)sv5\(1.1\)`),
  and the admin lists the PoC-in-GitHub rows apart from the other exploits.
- No match without a `part` (the unreadable shape) exists in the lists of that day; the fixture
  carries the shape.
- The costs for an operator are in `deploy/README.md`, "The published security set".

## Approaches

**Where the link between software and CVEs lives** (the owner chose 3):

1. *Nothing stored; worked out when a page is opened.* Nothing to keep in step. But version
   order cannot be decided in SQL, so counts, filters and sorting would run in Go over
   thousands of ranges on every page view.
2. *Many-to-many between each company's inventory entry and a CVE.* Pages become plain SQL.
   The same comparison is repeated for every company with the same product and version, and
   every new set means recomputing every company.
3. *Many-to-many between a software version, named by CPE, and a CVE.* Whether nginx 1.18.0 is
   affected does not depend on the company. Computed once per distinct version in use; both
   directions are joins; software that has a CPE but no catalogue product is covered too.

**How the data travels** *(my call)*:

- *One file, as the catalogue.* Simple, but EPSS changes for every CVE every day, so about
  150 MB would be uploaded to every target and five million rows reloaded daily.
- *Parts named by their content (chosen).* The set is cut into parts; a part that did not
  change keeps its name and is neither uploaded nor loaded again. The large tables are cut by
  the year in the CVE id, so a normal day touches the newest years and the small lists.

**Where version comparison lives** *(my call)*: in PulsarProtect only. The 2026-12-10 note
said "one shared Go package", but only PulsarProtect compares versions, and a package in
PulsarCatalog would have to be pushed before PulsarProtect could build. If PulsarCatalog needs
it later it can move then.

## The published set (the contract)

### Objects

- Pointer: `v1/security/latest.json`.
- Parts: `v1/security/parts/<sha256>.jsonl.gz`, named by the SHA-256 of the object's bytes.
- All under the target's prefix, like every other key.

### Pointer

```json
{
  "format": "pulsarcatalog-security/v2",
  "made_at": "2026-12-14T09:00:00.000Z",
  "feeds": {
    "cvelist": {"version": "...", "imported_at": "2026-12-14T08:00:00.000Z"},
    "nvd": {"version": "...", "imported_at": "..."},
    "kev": {"version": "...", "imported_at": "..."},
    "epss": {"version": "...", "imported_at": "..."},
    "exploitdb": {"version": "...", "imported_at": "..."},
    "metasploit": {"version": "...", "imported_at": "..."},
    "pocgithub": {"version": "...", "imported_at": "..."},
    "eol": {"version": "...", "imported_at": "..."}
  },
  "names_built_at": "2026-12-14T08:30:00.000Z",
  "parts": [
    {"name": "cves-2024", "sha256": "...", "bytes": 1234, "rows": 39924},
    {"name": "matches-2024", "sha256": "...", "bytes": 1234, "rows": 250000}
  ]
}
```

(Shown on several lines; it is written on one, with no white space between its tokens and no
newline at its end.) `feeds` repeats `sec_feeds` (version and time of each list as imported):
it has exactly the eight keys `cvelist, nvd, kev, epss, exploitdb, metasploit, pocgithub, eol`,
in that order, each `{"version", "imported_at"}`; the version of `eol` is the SHA-256 (hex) of
the source's whole answer, as its importer records it. A pointer of the format before
(`pulsarcatalog-security/v1`) had the first seven keys only; a reader of v2 refuses it as another
`format`. The pointer is made once, by the make, and
stored with the set; every target is written the same bytes *(my call)*. `parts` is sorted by
name, byte by byte; each part has its `name`, the lowercase hex `sha256` of its bytes, its
`bytes` and its `rows`. Its times are in the form of the parts' times.

**The pointer is refused unless it is whole** *(owner's review, 2026-12-15)*. A reader refuses
a pointer over its size cap (PulsarCatalog neither makes nor reads one over 1 MiB), a text that
is not JSON or has data after the pointer, another `format`, an unknown field, a part name it
does not know the shape of, a part named twice, and a `sha256` that is not 64 lowercase hex
digits. It refuses as well: a text that is not exactly what the writer gives for the pointer
it decodes to (so a missing field, a field written twice, a key in another case or order,
white space); a list among the eight with an empty `version` or an `imported_at` that is not a
time in that form; a `made_at` or `names_built_at` that is not one; `parts` missing, `null` or
empty; no `cves-<year>` part; a part with `bytes` or `rows` below 1. PulsarCatalog's writer
refuses the same, so it never writes such a pointer. A reader drops a part it had loaded only
when a pointer that passes all this no longer names it: a pointer that is not whole is never
read as "this data was removed".

"Exactly what the writer gives" means, for a reader that does not share PulsarCatalog's code:
UTF-8 without a byte order mark; one line, with no newline at its end; no white space outside
strings; the keys in the order shown above; each string escaped as JSON requires and no
further (`"` and `\` as `\"` and `\\`; `\b`, `\f`, `\n`, `\r`, `\t` in their short forms; any
other character below U+0020 as `\u00XX` in lowercase hex; U+2028 and U+2029 as `\u2028` and
`\u2029`; `<`, `>`, `&` and every other character as it is); numbers as plain integers. A
reader in another language may instead check the fields one by one by the rules of the
paragraph above; the byte rule is what PulsarCatalog itself enforces, before it writes a
pointer and when it reads one.

### Parts

Each part is gzip-compressed JSON Lines: one JSON object per line, UTF-8, `\n` after every
line (the last too), keys in the fixed order of the table below, no white space between
tokens, `<`, `>` and `&` not escaped, rows in the order of the part's key. That order compares
each text key byte by byte (`COLLATE "C"`), so `CVE-2024-10000` comes before `CVE-2024-9999`,
and `adp` before `cna` before `nvd`; numbers (`ord`, `configuration_ord`) are compared as
numbers *(my call)*. The same rows always give the same bytes within one build of
PulsarCatalog (fixed compression level, no name or time in the gzip header); a reader must not
expect a part's hash to stay the same across releases for the same rows, and finds parts
through the pointer, never by a hash it remembers. A reader splits a part into lines at `\n`
only: no line holds a raw `\n`, but a line may hold U+2028 or U+2029 unescaped inside
`details`, which is the JSON value as the database holds it (JSONB: an object's keys reordered,
a duplicate key dropped, white space gone), not the source's bytes. Times are RFC 3339 UTC with
milliseconds (`2026-12-14T09:00:00.000Z`); dates are `YYYY-MM-DD`; a missing time, date or
number is left out. A text is always written, empty or not; a list (`cwes`, `platforms`,
`changes`, `sources`) is always written, `[]` when empty. A number that is a decimal
(`cvss_score`, `nvd_cvss_score`, `score`, `percentile`) is a JSON number with exactly the digits
Postgres prints (`7.5`, `10.0`, `0.00043`), never passed through a float *(my call)*.

`<year>` is the year in the CVE id, its four digits after `CVE-` (`CVE-2024-…` → 2024). One part
of a kind exists for every year that has rows; a part with no rows is not made.

| Part | From | Key order | Fields |
|---|---|---|---|
| `cves-<year>` | `sec_cves` with `sec_nvd` | `id` | `id, state, published_at, updated_at, assigner, title, summary, cwes, cvss_version, cvss_score, cvss_severity, cvss_vector, cvss_source, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact, ssvc_at, nvd_status, nvd_modified_at, nvd_cvss_version, nvd_cvss_score, nvd_cvss_severity, nvd_cvss_vector, record_pending, nvd_pending` |
| `matches-<year>` | `sec_cpe_matches` | `cve_id, source, ord` | `cve_id, source, ord, configuration_ord, affected_entry, part, vendor, product, version_form, version, update, start_including, start_excluding, end_including, end_excluding, rest` |
| `configurations-<year>` | `sec_cpe_configurations` | `cve_id, source, configuration_ord` | `cve_id, source, configuration_ord, container, configuration` |
| `affected-<year>` | `sec_cna_affected` | `cve_id, source, ord` | `cve_id, source, ord, entry_ord, container, named, vendor, product, platforms, default_status, version, less_than, less_than_or_equal, version_type, status, changes` |
| `refused` | `sec_cpe_refused` | `cve_id, source, ord` | `cve_id, source, ord, container, vulnerable, configuration_ord, affected_entry, criteria` |
| `cve-names-<year>` | `sec_cve_names` | `cve_id, vendor_key, product_key` | `cve_id, vendor_key, product_key` |
| `kev` | `sec_kev` | `cve_id` | `cve_id, vendor_project, product, name, date_added, due_date, ransomware, short_description, required_action, notes` |
| `epss` | `sec_epss` | `cve_id` | `cve_id, score, percentile` |
| `exploits` | `sec_exploits` | `cve_id, source, source_id` | `cve_id, source, source_id, level, title, url, published, details` |
| `exploit-levels` | `sec_exploit_levels` | `cve_id` | `cve_id, level, sources, entries` |
| `names` | `sec_names` | `vendor_key, product_key` | `vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher` |
| `vendors` | `sec_vendors` | `vendor_key` | `vendor_key, vendor, cves` |
| `eol-products` | `sec_eol_products` | `name` | `name, label, category, link` |
| `eol-cpes` | `sec_eol_cpes` | `name, part, vendor, product` | `name, part, vendor, product` |
| `eol-releases` | `sec_eol_releases` | `name, ord` | `name, ord, cycle, label, release_date, eol_from, eoas_from, is_eol, is_maintained, is_lts, latest, latest_date` |

Both published and rejected CVE records are in `cves-<year>` (the page marks a rejected one);
only published ones are matched. Bookkeeping columns (`record_hash`, `item_hash`) are not
published.

**Every row of every part names a CVE that a `cves-<year>` part holds** *(my call)*. A match
of the NVD, a refused name, a KEV entry, an EPSS score, an exploit or a name whose CVE the CVE
list does not have is left out (the admin shows none of them either); a reader may rely on it.
`names` and `vendors` carry no CVE id and are published whole; so are the three end-of-life
parts (`eol-products`, `eol-cpes`, `eol-releases`), which name no CVE either: the rule has them
as an exception, beside `names` and `vendors`. End-of-life data is from endoflife.date, the
eighth list (added in format v2). The fields of the three parts are all the columns of their
tables, in the order of the table above; the four dates (`release_date`, `eol_from`,
`eoas_from`, `latest_date`) are `YYYY-MM-DD` and left out when NULL; `is_eol`, `is_maintained`
and `is_lts` are always written; `ord` is a number, always written. `eol-cpes.vendor` and
`.product` are in the same form as `matches.vendor` and `.product`: decoded lowercase literals
(both are read by the `cpe` package, whose literals are decoded and lowercased), so a reader
joins them without unescaping; `part` is `a`, `o` or `h`. A part of these kinds is made only
when its table has rows; the pointer is valid without it, and a reader takes an absent part as
that kind without rows.

**Rows not read since the last upgrade are left out, and their CVE says so** *(my call)*. The
match, configuration, `affected` and refused-name rows that come from a CVE record whose
`record_hash` is empty (`source` `cna` and `adp`), and those from an NVD item whose
`item_hash` is empty (`source` `nvd`), are not in the set: they may lack their conditions and
would read as unconditional (see "What a reader of these tables may rely on after the
upgrade"). The CVE itself stays in `cves-<year>`, and its row ends with two marks, always
written: `record_pending` (its CVE record has not been read since the last migration that
clears the marks) and `nvd_pending` (the same of its NVD item; `false` when the NVD has no item
for it). A reader shows "Applicability data pending reimport" for such a CVE and never "no CPE
data", and never matches it as unrestricted. The two counts are kept with the set and shown on
the Publishing page when above zero. Measured on 2026-12-15: none after a full read of both
lists.

`affected-<year>` has `named`, after `container` *(my call)*: `false` for a row whose product
has no usable name. A CVE's page lists every row of the part, the ADPs' and the ones with
`named` false included, exactly as the admin's CVE page does (`CVEAffected` has no such
filter); the search by name and its counts read only rows with `named` true, as
`sec_cve_names` is built; matching reads all.

**The refused names are one part, `refused`** *(my call)*: every row of `sec_cpe_refused`
whose CVE is in the set and whose record or item is not pending (above), in the order
`cve_id, source, ord`. `configuration_ord` and `affected_entry` are left out when NULL
(exactly one is there). A `configuration_ord` may name a configuration that no
`configurations` part holds (a plain list of vulnerable names has none). Nothing is matched
against this part; a reader shows the names on the CVE's page, as text, so "the source named
something that could not be read" is never shown as "the source named nothing". The part is
not made when the table is empty.

In `matches-<year>` the version is published in a form a reader need not unescape:

- `version_form: "any"`, `version: ""` — the match names no version.
- `version_form: "na"`, `version: ""` — the CPE says "not applicable".
- `version_form: "value"`, `version` the decoded literal (`1.0+build`, not `1.0\+build`).
- `version_form: "pattern"`, `version` the formatted string as stored — a version that is not
  a plain value: one that holds a CPE wildcard, or one the `cpe` package cannot read back as a
  version. The text is as stored either way, and a reader never compares it as a version.

`update` and `rest` are published as stored (they are shown, not compared). The four bounds
are published as stored (raw strings).

A match row has `configuration_ord` when it stands in a kept expression, `affected_entry` when
it came from an affected entry's CPE list, and neither when the source listed it plainly (a
configuration that is a plain `OR` of vulnerable names, which is not kept): such a match applies
within its own bounds with no further condition *(my call)*. `configuration_ord` names the
configuration of the same CVE and source that the row came from, so a reader that found a
candidate by product reaches the right expression. `affected_entry` names the `affected` entry,
of the same CVE and `source`, that listed the CPE name; `entry_ord` in an `affected` row is the
same number, so the entry's version rows can be found from the match.

**A CVE can have several ADP containers, and all of them are `source = 'adp'`.** Two ADPs can
each have an entry, or a configuration, at position zero. So `entry_ord` and
`configuration_ord` are not positions inside one container: each is one counter per CVE and
source that runs on through the containers in the order the record lists them, as the `ord`
of a match row already does. `(cve_id, source, entry_ord)` and `(cve_id, source,
configuration_ord)` therefore name exactly one entry and one configuration. Each `affected`
row and each configuration also carries `container`, the short name of the organisation
whose container it came from (`providerMetadata.shortName`), for display *(my call)*.
**This link is load-bearing.** A CPE name in an `affected` entry is usually generic
(`cpe:2.3:a:vendor:product:*:…`) while the entry's `versions` say which versions are meant.
Read alone, the generic name would say "every version". A reader must never do that when
`affected_entry` is set; see "Comparing versions".

`configuration` is one applicability expression as the source gave it, in one fixed shape:

```json
{"operator": "AND", "negate": false, "nodes": [
  {"operator": "OR", "negate": false, "matches": [
    {"vulnerable": true, "part": "a", "vendor": "apache", "product": "http_server",
     "version_form": "any", "version": "", "end_excluding": "2.4.60"}]},
  {"operator": "OR", "negate": false, "matches": [
    {"vulnerable": false, "part": "o", "vendor": "microsoft", "product": "windows_10",
     "version_form": "any", "version": ""},
    {"vulnerable": false, "part": "o", "vendor": "microsoft", "product": "windows_11",
     "version_form": "any", "version": ""}]}]}
```

Each match inside it has the fields of a `matches` row (without `cve_id`, `source`, `ord`,
`configuration_ord` and `affected_entry`) plus `vulnerable`; its empty texts are left out, as `sec_cpe_configurations` stores them, but
`vulnerable`, and for a readable match `part`, `vendor`, `product`, `version_form` and
`version`, are always written. Every configuration is stored and published except the one
trivial kind: a pure `OR` of vulnerable matches, with every operator `OR` (or absent) and no
negation anywhere. That kind is fully described by its match rows and has no configuration row
*(my call)*. Anything else is kept whole: a match that is not vulnerable, an `AND` at the
configuration **or inside a single node**, a negation at either level.

**What cannot be read is carried, not dropped, and its mark is never empty** *(my call)*. A
match the `cpe` package refused is
`{"vulnerable": …, "unreadable": "<the criteria as written, each U+0000 replaced by U+FFFD, or (no criteria)>"}`
with no name fields, so `unreadable` is never `""` (`(no criteria)` is `security.NoCriteria`,
for a source that gave none). A stored match that has neither a `part` nor an `unreadable`
text (written before that rule; `ConfigMatch.Readable()` is false for it) is published as
`{"vulnerable": …, "unreadable": "(no criteria)"}`. A configuration that could not be kept
whole is `{"unreadable": "<why>", "negate": false}` with no `operator` and no `nodes`. A
reader answers "cannot say" for all three, and takes a match without `part` as unreadable
whatever else it holds. An expression with no nodes and a node with no matches exist in the
data (a source's `{"negate": true, "nodes": []}` is kept, and is published as
`{"operator": "OR", "negate": true}`, with no `nodes` key; a node with no matches has
`"matches": []`): a reader answers "cannot say" for an expression that has no `nodes` and for
one with a node whose `matches` is empty, as for an unreadable one.

If the copied list, names and detail queries turn out to read a column or table not listed
here, it is added to the part it belongs to (or as a new whole part) before the format is
first published; after that a change of shape is a new `format`.

### What a reader may rely on

- Every part the pointer names is on the target, with the pointer's `bytes` by a listing made
  in the push that writes it, before the pointer is written *(owner's review, 2026-12-15)*.
- A part's name is the hash of its bytes; a part with a known name has not changed.
- All parts of one pointer were made from one consistent read of PulsarCatalog's tables, at a
  moment when no import of the CVE list or the NVD was left half-done *(owner's review,
  2026-12-15)*.
- A part is not deleted while the current pointer or the one it replaced names it.
- A pointer is whole (see "Pointer"): a part leaves what a reader holds only when a whole
  pointer no longer names it *(owner's review, 2026-12-15)*.
- Every row names a CVE of a `cves-<year>` part (`names`, `vendors` and the three end-of-life
  parts name none). No row of
  `matches`, `configurations`, `affected` or `refused` comes from a record or an NVD item not
  read since the last upgrade; such a CVE says so in `record_pending` and `nvd_pending`
  *(my call)*. The names parts (`cve-names-<year>`, `names`, `vendors`) are as the names build
  made them and may name a CVE whose record or NVD item is pending.
- A match whose `configuration_ord` or `affected_entry` finds no row in the set (no
  `configurations` row of its CVE, source and `configuration_ord`; no `affected` row of its
  CVE, source and `entry_ord`) is "cannot say", never "no condition". PulsarCatalog does not
  make such a set; the rule is for a reader that meets one *(my call)*.
- Every `name` of `eol-cpes` and of `eol-releases` is a `name` of `eol-products` in the same set.
- `(name, ord)` is unique in `eol-releases`, and `ord` is the release's place in the source's
  list (the source lists the newest cycle first).
- `is_eol` and `is_maintained` are what the source said when it was read, not what is true on
  the day a reader shows them. A reader that says "end of life" must also compare `eol_from`
  with its own today, as PulsarCatalog's admin does (`is_eol || eol_from <= today`).

## In PulsarCatalog

### Keeping the conditions (first, decision 13)

- **Both importers read the whole expression.** NVD: each configuration's `operator` and
  `negate`, each node's `operator` and `negate`, and every match with its `vulnerable` flag.
  The CVE list: the same structure in `cpeApplicability` of the publisher's and each ADP's
  container, and `platforms` of every `affected` entry.
- **`sec_cpe_matches` keeps its meaning**: one row per vulnerable match, as today, so every
  existing query and page reads what it read before. Each row gains `configuration_ord`
  (empty for a match from a plain list of CPE names). A negated configuration or node is no
  longer skipped: its vulnerable matches are stored like any other, and the negation is in
  the expression.
- **`sec_cpe_configurations`** holds the expression in the shape given under "The published
  set" (with each version as `sec_cpe_matches` stores it; the make adds `version_form`), for
  every configuration except the one trivial kind: a pure OR of vulnerable matches with no
  negation anywhere. An `AND` is kept wherever it stands, **inside one node as well as
  across nodes**, whether or not every operand is vulnerable. An `AND` over a single operand
  is an `OR` (NVD writes that; measured) and does not by itself make a configuration kept.
- **`sec_cna_affected` gains `platforms`** (the publisher's free text, a list), `entry_ord`
  (the entry the row came from, numbered as described under "The published set"), `source`,
  `container`, and **`changes`**: the record format lets the status change inside one range
  (`versions[].changes[]`, each an `at` version and the status from there on), and today that
  is dropped. It is stored as the record gives it, in the record's order. PulsarCatalog does
  not turn it into separate ranges, because that needs version order, which only the reader
  has. Today only the
  publisher's own container is stored there, and an entry whose product name is empty or
  "n/a" is skipped. From now on the version rows of **every entry that lists CPE names** are
  stored, from the publisher's container and from each ADP's, name or no name, because the
  matches made from those names depend on them. The existing pages and the names build keep
  reading what they read today (the publisher's rows with a usable name) *(my call)*.
- **Each match made from an `affected[].cpes` name records its entry** (`affected_entry`).
  Today such a name is stored with no bounds at all (`add(s, "", "", "", "")` in
  `record.go`), which is where a generic name turns into "every version".
- **Every CPE name inside an expression is read by the `cpe` package**, as the vulnerable ones
  are today. An expression holding a name the package refuses is stored with that match
  marked unreadable rather than dropped, so a reader can answer "cannot say" instead of
  taking the condition for absent. The marker is never empty: it is the criteria as written,
  or `(no criteria)` when the source gave none (`""`, `null` or no `criteria` at all). A
  reader takes any match without a `part` as unreadable too, so an expression stored before
  the marker was never empty reads the same way.
- **A refused name is never only counted.** Every CPE name the package refuses, in a
  configuration (kept or not) or in an `affected` entry's list, is a row of `sec_cpe_refused`
  (`cve_id`, `source`, `ord`, `container`, `vulnerable`, `configuration_ord` or
  `affected_entry`, `criteria` as written, cut to 512 bytes). Nothing is matched against it; the
  CVE page lists these names under "Affected, by CPE", so "the source named something this
  database could not read" is never shown as "the source named nothing". Migration `0031` adds
  it and makes every record be read once more, at no cost when it is applied together with
  `0030`. The one exception is an NVD item left out whole because it holds a U+0000: its
  refused names are counted by the run and, like the item's other rows, not stored. The text is
  stored with each U+0000 replaced by U+FFFD and as `(no criteria)` when the source gave none. A
  row's `configuration_ord` may name a configuration that is not stored (a plain list of
  vulnerable names has no row).
- **Everything is read again once, and every skip is switched off for that run.** There are
  four independent "unchanged" checks, and clearing only some would parse the files again
  while leaving the stored records as they are, without their conditions:
  - NVD, the year file's hash (`sec_nvd_files`, checked at `internal/schedule/security.go:584`);
  - NVD, each item's hash (`sec_nvd.item_hash`, checked at `internal/store/security.go:322`);
  - the CVE list, the release already imported (`sec_feeds`, `internal/schedule/security.go:425`);
  - the CVE list, each record's hash (`sec_cves.record_hash`, `internal/security/cvelist/archive.go`).

  The migration clears all four. A test proves it end to end for each importer: a record
  imported before the migration, whose source file has not changed, has its configurations
  (and platforms) after the next run. The run's result reports how many records were written
  again, and the notes record that number against the table's row count. The 0028 migration
  forced a full read of the CVE list in the same way; its first run took 2 min 21 s and wrote
  about 2.7 GB of WAL.
- **The admin's CVE page shows the condition** in "Affected, by CPE": beside a match, the
  environment it requires ("only when running on or with: Microsoft Windows 10, Windows 11"),
  and the publisher's platforms in "Affected, by the publisher". The list's filters and
  counts do not change.
- **Caps** on an expression (nodes, matches, bytes) are four times the largest measured in
  the first full read, named in a comment; an expression over a cap is counted and stored as
  unreadable, never cut.

**What a reader of these tables may rely on after the upgrade.** A record whose `record_hash` is empty, and an NVD item whose `item_hash` is empty, has not been read since the last migration that clears the marks (`0030`, `0031`): its rows may carry no conditions, no entry links, no platforms and no refused names, and must not be matched as if it had none. The admin's CVE page says so: such a match row shows "Applicability data pending reimport" instead of its versions, and the publisher's card says the record has not been read since the upgrade. A feed whose version is empty has had no complete run since. An id that a source no longer carries is never read again and stays in that state; the published set (plan A2) leaves such rows out and marks their CVE (`record_pending`, `nvd_pending`; see "The published set").

### Making and pushing the set

- **Making.** There is no "a make is needed" flag: the stored pointer already says what its
  set was made from (`feeds`, `names_built_at`), so a make is needed exactly when those differ
  from `sec_feeds` and `sec_names_build` now, or when the stored set was made by another
  `Maker` (a number in the code, raised when the make's output changes for the same rows).
  Nothing is set and nothing is cleared *(my call)*. The 5-minute tick makes when needed, then
  pushes: in one read-only snapshot (`REPEATABLE READ, READ ONLY`) it streams each part's rows
  into its bytes and hash; a part whose hash equals the stored one is kept. Parts are stored in
  a table of their own with a `sec_` name (bytes included), so they stay out of backups and are
  made again after a restore. The stored pointer is replaced in one transaction, after every
  part it names is stored.
- **Never an empty or a half set.** No set is made while any feed the set carries has never
  been imported in this database or has an empty version, or while the names were never built.
  Nor is one made while the names are older than the lists (`sec_names_build`'s
  `cvelist_version` or `nvd_version` is not the one in `sec_feeds`), which would give two sets
  for every daily import, the first holding names that do not fit its matches, or while they
  were built by another rule of the keys than the code's (`sec_names_build.rule` is not
  `namekey.Version`), as the names' own schedule waits (`namesDue`) *(my call)*. The Publishing
  page says why the set waits. After a restore the `sec_` tables are empty; nothing is
  published until the imports have run again.
- **A list whose import is not whole stops the make** *(owner's review, 2026-12-15)*. Both big
  importers commit their batches before they record the list's version, so one consistent
  view of the database can hold half of an import: a run that failed on a file's checksum
  after writing, a run cut off, a run still going. A table `sec_imports_open (feed, opened_at)`
  holds a row for `cvelist` or `nvd` from before the run's first write until the statement
  that records the list's version, which deletes it in the same statement (a table and not a
  column of `sec_feeds`, because a list that was never imported has no row there). No set is
  made while either row exists; the set stored before stays and is still pushed. While a
  list's row exists, its next run takes no shortcut: the CVE list's run reads its archive even
  when the release is the one recorded, and the NVD's run reads every year whatever its file's
  saved hash, so the rows a failed run left are written over by a whole read before the row
  goes. Migration `0032` opens both (nothing says whether an earlier run of this database
  failed half-way), which costs one read of each list in which the records already stored
  whole are skipped by their hash. The six small lists (KEV, EPSS, the three exploit lists
  and end-of-life) replace their rows and record their version in one transaction and need no
  row.
- **Pushing.** A per-target switch "Security data", off by default, beside the catalogue and
  templates switches. A push does not make: the tick makes when needed and then pushes, and
  "Publish security data now" pushes the set that is stored. A target is never written while no
  set is stored *(my call)*. A push uploads the parts the target lacks, writes the pointer,
  records what was written, and, only after the pointer is written, deletes parts under
  `v1/security/parts/` that neither the new pointer nor the replaced one names. The target's
  key needs the delete right there, as it does for `v1/nuclei/archives/`. It has its own push
  lock, like the templates. There is no "target ahead" rule: this data carries no decision of
  a person, and the newest import wins.
- **A target's set is checked, and a lost part is put back** *(owner's review, 2026-12-15)*. A
  part "is there" when a listing of `v1/security/parts/` has its key with the pointer's
  `bytes`. Before a pointer is written, every part it names is there (not only the ones the
  target's old pointer lacked): what is missing or of another size is uploaded. When the
  target already holds the stored pointer, a tick's push does nothing more than read it,
  except when the target's parts were last checked more than a day ago
  (`securityVerifyEvery`) or never: then it lists, uploads what is missing or of another size,
  and records the check. "Publish security data now" always checks.
- **The pointer written is the stored one at the moment of writing** *(owner's review,
  2026-12-15)*. A push reads the stored set again immediately before it writes `latest.json`;
  when the text is no longer the one it uploaded parts for, it starts again (within the three
  tries a templates push has), so a set made during a push is never followed by the older pointer.
- **The Publishing page** gains a line per target for security data (when pushed, how many
  parts and bytes, when its parts were last checked, the last error) and the set's `made_at`,
  with the counts of CVEs whose record or NVD item is pending when above zero and, while no
  set can be made, why it waits.
- **Nothing of this is exposed over MCP.**

## In PulsarProtect

### Loading

- A `security_sync` task shaped like `catalogue_sync`: a tick, a `job_runs` claim, a task with
  a dedupe key, one executor. It reads the same bucket (`PP_CATALOGUE_S3_*`). The interval is
  its own setting, 15 minutes by default *(my call)*. The admin can queue a run.
- A run reads the pointer and compares its parts with what is loaded (a table of loaded parts:
  name, sha256, rows, when). Every part that is new or changed is first downloaded to a
  temporary file and checked (size and hash against the pointer, strict decoding), before
  anything is written. Parts are not held in memory whole.
- **A load is one whole.** One transaction replaces the rows of every changed part (written
  with `COPY`), removes the parts the pointer no longer names, and recomputes the link tables
  (below) against the new rows. Only then does it commit. Until that moment every page reads
  the previous set with the results worked out from it; after it, the new set with its own
  results. A reader never sees new matches beside old conditions, or new data beside results
  from the old.
- A failure of any kind (bucket, pointer, size, hash, decode, database, the recomputation)
  loads nothing, leaves the previous set and its results in use, whole, records a code and a
  public text as the catalogue sync does, and is tried again at the next tick. Nothing
  outside this feature reads these tables.
- If the first real set shows that one transaction for a first load is too long to be safe
  (it is measured, with its WAL), the builder reports it with the figure. The fallback that
  keeps the rule is to load into a second set of tables and switch which set is read in one
  short transaction; loading part by part in place is not an option.
- Caps (pointer size, part size, rows) are four times a figure measured on the first real set,
  named in a comment.
- The loaded tables mirror the parts, with `sec_` names, and carry the indexes the copied
  queries need. All `sec_` tables, the derived ones below included, are left out of
  PulsarProtect's backup (`pg_dump --exclude-table-data`); after a restore the table of loaded
  parts is empty, so the next run loads everything and the match runs after it. Until then the
  pages say that the security data is being loaded.
- A new fixed advisory key for the load (7040207 *(my call)*; 7040206 is retired and not
  reused), listed with the others, and a place in `docs/lock-order.md`.

### Comparing versions

A new package in PulsarProtect (for example `internal/vercmp`). It answers, for a detected
version and one match row: **yes**, **no** or **cannot say**. Binding rules:

- The detected side is `inventory_versions.normalized_version` (or a CPE's version passed
  through `detect.NormalizeVersion`). The list side is a match's `version` (form `value`) or
  its bounds.
- Numeric components compare as numbers (`1.10` is above `1.9`). A trailing letter orders
  after the bare number (`1.1.1w` is above `1.1.1`). A pre-release tag orders before its
  release (`1.2.3-rc1` is below `1.2.3`).
- A component the **list** side lacks counts as zero (`< 2.5` means `< 2.5.0`). A component
  the **detected** side lacks is not known: if the detected version is equal to the bound as
  far as it goes and the bound goes further (`2.4` against `< 2.4.50`), the answer is
  "cannot say".
- A version that does not parse on either side (a commit hash, free text, `version_form:
  "pattern"`), gives "cannot say". Form `na` never matches.
- `raw_build` is not compared. A row whose entry has a distribution build carries a note that
  the distribution may have backported the fix.

A match row **without** `affected_entry` decides as follows: form `any` with no bound is
"every version"; form `value` with no bound is an exact comparison; bounds give a range (form
`any` with bounds is the common NVD shape).

A match row **with** `affected_entry` never decides alone. Its entry's version rows decide:

- The entry has no version rows: its default status decides. `affected`: "every version".
  `unaffected`: **no**. `unknown`, or none given: "cannot say" — never "every version".
- The entry has version rows: the detected version is looked up in them. A row is one version
  (`version` alone) or a range (`version` up to `less_than`, exclusive, or
  `less_than_or_equal`, inclusive). The status at the detected version is the row's own
  status, unless the row has `changes`: then it is the status of the last change whose `at`
  is at or below the detected version (1.0 to 1.4 affected, 1.5 to 1.7 unaffected, 1.8 to 1.9
  affected is one row with two changes). `affected`: **yes**. `unaffected`: **no**.
  `unknown`: "cannot say". In no row: the entry's default status decides (`affected` yes,
  `unaffected` no, `unknown` or none "cannot say").
- A change whose `at` cannot be ordered against the detected version: "cannot say" for that
  row.
- These rules are the CVE record format's own
  (`github.com/CVEProject/cve-schema`, `schema/docs/versions.md`). The builder reads that
  document before writing the comparison; whatever of it the package does not implement
  (a version type it cannot order, a wildcard bound such as `5.4.*`) is "cannot say", never
  a guess.
- The record format's own conventions hold: `0` as the start of a range means "from the
  first version", and `*` as its end means "no upper bound".
- A row whose `version_type` cannot be ordered (a commit hash, free text) or whose bound the
  comparison cannot parse: "cannot say" for the versions that row could cover.
- When the CPE name itself carries a version value, that value must also equal the detected
  version.

**One comparator per version type** *(the owner's direction, 2026-12-15)*. The comparison
package is built around separate comparators, chosen by the row's `version_type`:

| Version type | In plan B |
| --- | --- |
| numeric (dotted numbers, the default for a CPE range) | implemented |
| `semver` | implemented |
| `rpm` | investigated, and implemented when enough package data is there |
| `custom` | compared conservatively: only what the numeric rules can order with certainty |
| `git` (a commit) | "cannot say" unless an order is available |
| anything else | "cannot say" |

RPM's order alone does not say whether a distribution backported a fix: that also needs the
package's build and the distribution it was built for, which the inventory must then hold.
Plan B's first task on `rpm` reports what the inventory knows of a package (name, epoch,
version, release, distribution) and how many results the comparator would move, before it
is built.

So "every version is listed as affected" is only ever said from a match that names no
version, has no bounds, and either has no `affected_entry` or whose entry restricts nothing.
The builder writes the test table from real rows and records of the first set; it must
include every rule above, and a generic CPE name beside a restricted `versions` list.

### The environment a CVE requires (decision 13)

The version decides whether a match applies. Its configuration, when it has one, decides
under which environment. The two are kept apart because they depend on different things: the
version comparison is the same for every company; the environment is a fact about one machine.

- **What a configuration requires** is worked out once, when a version is matched, and reduced
  to a form SQL can test: either "no requirement", or a set of operating system families
  (`windows`, `macos`, `linux`, `android`, `ios`, … — a small table in code that classifies
  the environment names seen in the data, starting from the frequent ones measured above),
  plus a mark "requires something else" when the expression holds a requirement that is not
  an operating system (hardware, another application — including a second vulnerable
  component joined by `AND`, inside one node or across nodes), a negation, an unreadable
  match, or an operating system name the table does not know.
- **Only another node can be a requirement.** A not-vulnerable name in the same `OR` node as
  a vulnerable one says that name is not vulnerable; it demands nothing of the vulnerable
  one (217 of the publishers' 292 kept configurations are exactly this).
- **What is known about an entry's environment** is the operating system of the machine it
  was seen on (`machines.os_family`, `os_cpe`), when the entry is tied to a machine and the
  machine's operating system is known without conflict. For an entry known only by domain or
  host with no machine behind it, the environment is not known.
- **The result**, for a match whose version applies:
  - no requirement → **affected**;
  - the entry's operating system family is in the required set, and nothing else is required
    → **affected**, with the reason naming the environment;
  - the entry's operating system family is known, is not in the set, and nothing else is
    required → **not affected**;
  - anything else → **unknown**, with the requirement shown ("applies only when running on
    Microsoft Windows; this machine's operating system is not known").
- **"Not affected" by environment is only ever said between two known families.** `windows_10`
  against a requirement of `windows` is the same family, not a mismatch. A name the table
  cannot place never produces "not affected".
- **A requirement of one release.** A requirement can name the family only
  (`microsoft:windows`, the most frequent) or one release or range of it (`windows_10`, a
  kernel range). The family alone is decided by the family. A release or range is **met only
  when it can be verified** from the machine's operating system CPE (the same product, and
  the version inside the range when one is given, by the comparison above). Same family but
  the release cannot be verified, or is a different release: **unknown**, with the
  requirement shown. A different family: **not affected**. So "not affected" by environment
  is only ever said across families *(the last point is my call: a release mismatch inside
  one family stays "unknown", because the machine's release comes from a fingerprint)*.
- When a CVE has several configurations for one product (below 2.4.60 on Windows, below
  2.4.55 on Linux), each is decided on its own and the strongest result wins: affected, then
  unknown, then not affected.

### The link tables (derived, rebuildable)

- **A software version in use** is `(part, cpe_vendor, cpe_product, version)`:
  - for every active inventory entry that is not rejected and whose `effective_delivery` is
    `self_hosted` or `web_tech` (decision 11; a `managed_service` entry is never matched,
    listed or counted anywhere in this feature): each CPE of its product
    (`cat_product_cpes`, part `a`) with the version to compare — the pinned version if a
    person pinned one, otherwise every currently detected version that has a
    `normalized_version`;
  - for every current Nmap fingerprint: each of its CPE names whose `(vendor, product)` no
    catalogue product claims, with the CPE's own version;
  - for every machine: its operating system CPE with its version.
- **Checked versions**: one row per software version in use that has been compared, with when,
  against which load, and how many CVEs were affected and undecided. A version with no row
  has not been checked yet and is shown as "being checked", never as clean.
- **Version–CVE rows**: `(part, cpe_vendor, cpe_product, version, cve_id, state, reason)` plus
  the match row it came from, a reference to its configuration (`source`,
  `configuration_ord`), and what that configuration requires, kept in full: each required
  operating system with its vendor, product, version and bounds, exactly as the expression
  has them, beside the reduced form used to filter (nothing; the set of operating system
  families; the "something else" mark). `state` is `affected` or
  `undecided` **by version**; "not affected" is not stored. `reason` is `range`, `exact` or
  `all`. `version = ''` with `reason = 'all'` holds "every version is listed as affected" and
  is written for every CPE name that has such a match under the rules of "Comparing
  versions" (never from a generic name whose entry restricts versions), in use or not. One CVE can have more
  than one row for a version when its configurations require different environments; among
  rows with the same requirement, `affected` wins over `undecided`. The environment is
  applied when a page joins these rows to a company's entries, because it depends on the
  machine, not on the version.
- **Requirements that name a release are decided ahead of time**, against each distinct
  operating system CPE the machines in use have, and the answers are stored (met, cannot be
  verified). The family alone cannot decide them, and a page must not decide them by a rule
  of its own: a list, a count and a detail page all read the same stored answer. How it is
  stored is the builder's choice.
- **Counts per CPE name**: how many published CVEs name it at all and how many list every
  version, so "unknown" for software without a version is a number, not a scan.
- The link tables are recomputed **inside the load's transaction** whenever the load changed
  anything a result depends on — any `matches`, `configurations` or `affected` part, or a
  `cves` part (a CVE that becomes rejected, or published, must leave or enter the results).
  Between loads a `security_match` task covers what the inventory adds: it takes the load's
  lock, so it always works on one complete set, and compares the versions not yet checked.
  It must pick up a new or newly pinned version within about two minutes without waiting for
  a load. Where it is triggered from is
  the builder's choice; it follows `docs/lock-order.md` and brings the concurrent test that
  document asks for.

### The three states, exactly

For one inventory entry (or one CPE found directly) and one published CVE that names its CPE:

- **Affected** — a version–CVE row with `state = 'affected'` exists for one of the entry's
  compared versions, or the `all` row exists, and the row's environment requirement is
  absent or met by the entry's machine. The reason is shown: "version 1.18.0 is in the
  affected range (from 1.0 up to, not including, 1.19.2)", "version 5.1 is listed", or "every
  version is listed as affected"; with a requirement, also "running on Windows, as the CVE
  requires".
- **Unknown** — the CVE names the CPE, it is not affected as above, and one of: the entry has
  no comparable version; the row's state is `undecided`; the version applies but the
  environment requirement can be neither confirmed nor ruled out. The reason says which.
- **Not affected** — everything else that names the CPE: the version is outside every range,
  or the version applies only under an operating system family the entry's machine is known
  not to have. Hidden by default.

A CVE that does not name the entry's CPE is none of the three.

### API

All under `/api/me/...` behind the existing company and session checks; the company comes
from the session; every inventory join is by `company_id` and respects the same domain
visibility as the inventory pages.

- The software table of the "My software" tab (server-paged, filters below).
- The CVE list, its names lookup and a CVE's detail, with PulsarCatalog's parameters, where
  `linked` and `product` are replaced by "affects my software", and the detail carries the
  company's affected and unknown entries, each with its reason.
- A product's CVEs, for the tab on the product page.
- Admin: the load's state and "check for updates" under `/api/admin/...`.

The SQL of the list, the names lookup and the detail is copied from PulsarCatalog
(`internal/db/queries/security.sql`, `security_names.sql`) and adapted; the page size and the
table conventions are PulsarProtect's.

### Pages

A new "Vulnerabilities" section in the customer dashboard with two tabs.

**My software** (default):

```
Product      Version       Where         Affected                                   Unknown
nginx        1.18.0        3 hosts       12  (2 exploited, 3 public exploit, 1 crit)  –
WordPress    –             example.com   3   (every version; 1 public exploit)        1,204  no version   [Enter version]
Apache       2.4.58        web-3 (OS ?)  4   (1 public exploit)                       2      needs Windows
OpenSSH      8.9p1 Ubuntu  10.0.0.5:22   cannot compare                               87     no version
```

- The "Unknown" cell says why: no comparable version, or an environment the CVE requires
  that is not known for that machine.

- The "Affected" cell leads with exploit evidence (decision 12), in PulsarCatalog's four
  levels and their names: exploited (KEV or SSVC active), weaponised, public exploit,
  unverified; then the highest severity.
- Default order: products with the strongest exploit evidence among their affected CVEs
  first, then by highest severity, then by number affected.
- Filters: domain, severity, KEV, exploit evidence, "only affected".
- A row opens the product's existing page (the software page or the web-technology page),
  which gains a "Vulnerabilities" tab: the CVEs with the state and the reason beside each,
  the exploit evidence, severity and EPSS, ordered by exploit evidence first and then
  severity, "not affected" behind a switch. The provider pages get no such tab (decision 11).
- "Enter version" is the existing custom-version action.
- Software known only by a CPE name (no catalogue product) and operating systems are listed
  under their CPE vendor and product.
- The page states: "Matched by CPE name. CVEs that name a product only as text are not
  matched."

**CVE list**: PulsarCatalog's list — the CVE id field, the vendor-or-product search, severity,
exploit evidence, KEV, the sortable columns, paging — with "Affects my software" in place of
"Of catalogue products" and a "My software" column.

**A CVE's page**: PulsarCatalog's sections (summary, scores, KEV, EPSS, exploit evidence,
affected by the publisher, affected by CPE) without the Nuclei card, and on top a card "On
your infrastructure": the affected entries (product, version, where, reason), then the
entries whose version is unknown, or "None of your discovered software is named by this CVE."

Every text a person reads is a tested function, as on both sides today. Text that comes from
the lists (titles, summaries, names, reasons) is shown as text, never as markup; links only
to http and https.

**Admin**: one "Security data" page — the loaded set's `made_at`, the feeds' versions, parts
and rows, the last run's result and error, how many versions are checked, and "Check for
updates".

## Terms of the sources

Read from each source's own pages on 2026-12-14. This is fact-finding, not legal advice. The
2026-12-10 and 2026-12-13 notes left these open "before anything is published"; here the data
is also shown to customers, which is why it matters now.

| Source | Terms | Showing it to customers | What the pages ask for |
|---|---|---|---|
| CVE list (with CISA's SSVC inside the records) | CVE Terms of Use (`cve.org/Legal/TermsOfUse`): a no-charge, irrevocable licence to reproduce, display and distribute | allowed | "reproduce MITRE's copyright designation and this license in any such copy" |
| NVD | NIST data is in the public domain; the API terms ask for a notice | allowed | shown prominently: "This product uses data from the NVD API but is not endorsed or certified by the NVD."; content that was changed must not be attributed to NVD |
| CISA KEV | CC0 1.0 | allowed | nothing; no CISA logo or DHS seal, no implied endorsement |
| EPSS (FIRST) | **no licence text on the current pages**; "published daily, free of charge"; "Attribution is requested when EPSS data is used in publications or products" | **unclear** | credit to FIRST with a link to `first.org/epss`; no exact wording is given |
| Exploit-DB | the repository is GPL-2.0; the website's terms forbid reproducing "any portion of the Service" without written permission | **unclear** for an index of ids, titles, dates and links taken from the repository | nothing prescribed; GPL notices when distributing copies |
| Metasploit | BSD 3-clause (Rapid7) | allowed | the copyright line and the licence conditions when redistributing; Rapid7's name not used to endorse |
| PoC-in-GitHub | CC0 1.0 for the list itself | allowed | nothing; the linked repositories are other people's |

What the design does with this:

- A "Data sources" note is reachable from every page of the Vulnerabilities section. It names
  each list with a link, carries MITRE's copyright line with a link to the CVE Terms of Use,
  the NVD notice as worded above, a credit to FIRST for EPSS, and a line that no source
  endorses PulsarProtect. Its text is one tested function.
- NVD's scores are shown unchanged and labelled NVD. Anything PulsarCatalog derives (the
  exploit level, the state of a match) is labelled as PulsarProtect's own, never as a source's.
- Exploit-DB and Metasploit entries are shown as id, title, date and a link to the source.
  No exploit code or module code is stored or shown.
- PulsarCatalog's import reads NVD's year files, not the API; the notice above is NVD's own
  wording and is used as it stands.
- EPSS and Exploit-DB are the two sources whose terms do not plainly cover this use. The
  owner decided on 2026-12-14 to show them (decision 12), with credit and a link. The set
  carries them as parts of their own (`epss`, `exploits`), so leaving one out later changes
  no other part.

## Known limits (stated on the pages or in the notes)

- Matched by CPE name only (decision 9).
- Of a CVE's conditions, only the operating system is evaluated, and only for software tied
  to a machine whose operating system is known. A requirement of hardware or of another
  application is shown and leaves the result "unknown"; so does a requirement of one release
  of an operating system when the machine's release cannot be verified. The publisher's
  `platforms` is free text: shown, not evaluated.
- A condition can only be as good as the source wrote it. Where NVD or the publisher gave
  no environment, none is assumed.
- A distribution's backported fix is not known; the row says so.
- **Red Hat's version rows are `rpm` versions (54,776 rows).** Until the comparison learns
  RPM's order they are "cannot say" (see "Comparing versions").
- Some old CVEs list every version because the fixed version was never recorded; the reason
  shown lets a person judge.
- A CVE's range as the publisher wrote it by name (`affected-<year>`) is shown but not used
  for matching.

## Measured during the build, written into the notes

The size of every part and of the set, the time of a make and of a daily make, the time and
size of a first load and of a daily load in PulsarProtect, the size of the loaded and derived
tables, the time of a full match, and the time of each list. Targets *(my call)*: a daily
load and match finish within 10 minutes; each list page answers within 300 ms by default
plans; a figure that misses is reported with what costs it.

## Order of work

1. **Plan A1, PulsarCatalog: the importers keep the conditions** (decision 13). The schema,
   both importers, the one full read again, the admin's CVE page. Its first task measures
   the publisher's side (`cpeApplicability`, `platforms`) on a real archive. Nothing on the
   PulsarProtect side starts before this is merged, because it fixes what the set can carry.
2. **Plan A2, PulsarCatalog: the published set.** The format, the make, the push with its
   switch and cleanup, the Publishing page line. Its tests produce a small fixture set (a
   pointer and its parts) that is committed in both repositories, as `testdata/published`
   is today.
3. **Plan B, PulsarProtect:** the load, the comparison package, the environment rule, the
   link tables and the match, the API, the pages, the admin page, the backup change. It is
   built against the fixture and needs nothing pushed from PulsarCatalog.
4. One end-to-end check against a local S3 stand-in with a real set, on throwaway databases.

## Left to the builder

Table and column names in PulsarProtect, indexes, batch sizes, the exact trigger points of the
match, the JSON shapes of the API, how the copied pages are split into components, the
comparison package's API, the gzip level, and how parts are streamed in PulsarCatalog.

## Open for the owner

- **EPSS and Exploit-DB** are shown by the owner's decision (12) although their terms do not
  plainly cover it (see "Terms of the sources"). Asking FIRST, at the address on its terms
  page, is the way to be certain about EPSS; that is the owner's to do or leave.
- **The delete right** on `v1/security/parts/` for each target's key.
- **Disk**: PulsarProtect's database grows by an estimated 1.5 to 2 GB (to be measured).
- *(my call)* End-of-life data is in this set since format v2, as three parts; see
  `2026-12-17-end-of-life-in-the-security-set-design.md`.
- *(my call)* The admin gets a status page only.
- *(my call)* Version comparison lives in PulsarProtect, not in a shared package.
- *(my call)* Every configuration is stored except a pure OR of vulnerable matches without
  negation, which is its match rows.
- *(my call)* Each match row names its configuration, so a candidate found by product leads
  to the right expression.
- *(my call)* Of a requirement only the operating system is evaluated; "not affected" by
  environment is said only between two known families; a release that cannot be verified,
  and everything else, is "unknown".
- *(my call)* A publisher's version rows are used for matching wherever its entry lists a
  CPE name, from ADP containers too; the existing pages and the names build are unchanged.
- *(my call)* Entries and configurations are numbered by one counter per CVE and source
  across all its containers, instead of a container number; the container's short name is
  kept for display.
- *(my call)* Status changes inside a range are stored and published as the record gives
  them; the reader applies them.
- *(my call)* A load and the recomputation of its results are one transaction; the fallback,
  if that proves too long, is a second set of tables switched at once.
- *(my call)* An entry's environment is the operating system of the machine it was seen on;
  software known only by domain or host has no known environment.
- *(my call)* The compared version is the pinned one, otherwise every detected version.
- *(my call)* Software with a CPE but no catalogue product, and operating systems, are matched.
- *(my call)* The security tables are left out of PulsarProtect's backups and reloaded.
- *(my call)* The security sync runs every 15 minutes.
