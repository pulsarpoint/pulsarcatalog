# Security lists in PulsarCatalog

Design note, 2026-12-10. Written from the proposal the owner discussed on 2026-12-10; the
owner has not yet read this document.

## Why

PulsarCatalog knows which software exists and how it is detected. It knows nothing about
which of that software has known security problems. The owner wants PulsarCatalog to hold
the public security lists (CVE and similar), link them to its software, and publish them to
PulsarProtect together with the applications and the links.

## Decided by the owner (2026-12-10)

1. PulsarProtect only **shows** this data. No issue, alert or score change is ever generated
   from it.
2. First sources: the CVE list with NVD, CISA KEV, EPSS, endoflife.date.
3. The data is **not limited to catalogue products**. Every CVE with usable "affected" data
   is kept, and later published, so PulsarProtect can also match directly by a CPE it has
   seen (Nmap, operating systems, devices).
4. PulsarCatalog suggests links by name; CVE product names with no catalogue product are
   listed as candidates for a new product.
5. Everything is started and seen in the admin; no command lines.

## Parts

| Part | What | Plan |
| --- | --- | --- |
| A | PulsarCatalog imports the five lists and shows them; products are linked through the CPEs they already have | `docs/superpowers/plans/2026-12-10-security-lists-part-a.md` |
| B | Linking: several CPE names per product from suggestions, publisher names, candidates for new products | written when A is built and its tables are measured |
| C | Publishing as a file of its own; PulsarProtect loads and shows it | written after B |

This document designs part A in full and fixes only the direction of B and C.

## Measured on 2026-12-10 (one run, public files of that day)

| | |
| --- | --- |
| CVE list archive (`…_all_CVEs_at_midnight.zip.zip`, release of CVEProject/cvelistV5) | 694,939,266 bytes; 424,661 published and 19,504 rejected records |
| NVD yearly files 2002 to 2026 (`nvdcve-2.0-<year>.json.gz`) | 25 files, 257,107,869 bytes; the 2025 file unpacks to 296,947,923 bytes |
| CVEs with CPE data in NVD | 329,060, as 2,697,753 CPE match rows over 122,454 names (65,937 applications, 47,126 operating systems, 9,391 devices) |
| CVEs without CPE data in NVD | 95,601; for 89,907 the publisher gives a product name with a version or range; 30,818 carry a CPE in the record itself |
| Share of a year's CVEs with CPE data in NVD | 2023: 100%, 2024: 80.6%, 2025: 62.7%, 2026: 40.0% |
| Publisher version rows in the CVE list | 1,319,323 over 91,427 (vendor, product) names |
| CISA KEV | 1,933,675 bytes, 1,824 entries |
| EPSS (`epss_scores-current.csv.gz`) | 2,973,250 bytes, 424,895 rows |
| endoflife.date (`/api/v1/products/full`) | 3,086,712 bytes, 490 products, 9,520 releases, 510 CPE identifiers on 293 products |
| Catalogue products with a CPE (local development copy) | 491 of 7,893; 473 of them have CVEs in NVD |

## Sources

| Feed | Address | What identifies its state |
| --- | --- | --- |
| `cvelist` | newest release of `CVEProject/cvelistV5` (GitHub API `releases/latest`), the asset whose name ends `_all_CVEs_at_midnight.zip.zip` | the asset's name |
| `nvd` | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz` and its `.meta` (lines `lastModifiedDate`, `size`, `zipSize`, `gzSize`, `sha256`) | per year, the `.meta` sha256 |
| `kev` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `catalogVersion` |
| `epss` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`; first line `#model_version:…,score_date:…`, then `cve,epss,percentile` | `score_date` |
| `eol` | `https://endoflife.date/api/v1/products/full` | sha256 of the answer |

Terms: KEV is CC0. endoflife.date is MIT. NVD data is public. The CVE list's terms of use and
EPSS's terms were not confirmed on 2026-12-10 and are confirmed before part C publishes
anything; part A only stores and shows the data inside the admin.

## Part A design

### Storage

Each feed owns its tables, so the feeds import in any order and none waits for another.

- `sec_cves`: the CVE list's record (state, dates, title, summary, CWE ids, the publisher's
  CVSS or, without one, an ADP's).
- `sec_cna_affected`: the publisher's "affected" statements by name, one row per version
  entry. Stored and shown in A; used for linking in B.
- `sec_nvd`: NVD's status, modified date and CVSS per CVE.
- `sec_cpe_matches`: every "affected" statement by CPE, with its version or range and its
  source (`nvd`, or `cna`/`adp` for CPEs inside the CVE record). Vendor and product are stored
  as decoded lowercase literals, the same form as `product_cpes`.
- `sec_kev`, `sec_epss`: one row per CVE.
- `sec_eol_products`, `sec_eol_cpes`, `sec_eol_releases`.
- `sec_feeds` (what each feed imported last) and `sec_nvd_files` (the sha256 of each year).

Links in part A are two views, not tables: `sec_product_cves` and `sec_product_eol` join
`product_cpes` to the CPE names. A product that gains a CPE (a merge, an Nmap mapping) has its
CVEs at once, with nothing to rebuild.

### Imports

- A record whose content did not change is skipped: the CVE list by the sha256 of the
  record's file, NVD by the sha256 of the record's JSON, an NVD year by its `.meta` sha256.
  Dates inside the records are not trusted for this.
- A rejected CVE stays as a row with state `rejected`, loses its "affected" rows and is left
  out of every list.
- KEV, EPSS and endoflife.date are small: each is replaced whole in one transaction when its
  state changed.
- The CVE list archive is downloaded into the temporary folder under its asset name; a file
  already there with the release's size is used again, so a run that failed does not
  download 695 MB again. The archive is a zip holding one zip; the inner one is unpacked
  beside it, so a run needs about 1.4 GB of temporary disk.
- CPE strings are read by the repository's `cpe` package. A string it refuses is counted and
  skipped, never guessed.

### Schedule and buttons

Five jobs on serve's 5-minute tick, each due 24 hours after its last start (the existing
`schedule` rule: a run that failed is due again on the next tick). Each has its own lock and
its row in `schedule_runs`. The Imports page gets a "Security lists" section with one card
per feed: last run, what it did, and "Import now".

### Pages

- **Vulnerabilities** (`/vulnerabilities`): server-side list; filters: CVE id, severity,
  in KEV, linked to a catalogue product, one product, one CPE name; sorted by publish date or
  EPSS. Counts on top.
- **A CVE** (`/vulnerabilities/CVE-…`): record, CVSS from the publisher and from NVD, KEV,
  EPSS, the publisher's affected names and versions, the CPE matches with their ranges, each
  with the catalogue product that holds that CPE.
- **End of life** (`/end-of-life`, `/end-of-life/<name>`): products with the catalogue
  product linked by CPE, and a product's releases.
- **An entry's page**: a Security section with its CVE and KEV counts, its newest CVEs and
  its end-of-life releases.

### My calls in part A

- Size caps on downloads follow the repository's rule (four times the measured size, the
  measurement named in the comment); a download over its cap fails the run with a text that
  names the cap.
- Backups leave out the rows of the `sec_` tables (`pg_dump --exclude-table-data`): they are
  public data the feeds bring back, about 4 million rows a day would otherwise go into every
  dump. After a restore the tables are empty and the next tick imports everything again.
- The CVE list is imported as it was at midnight UTC; the hourly delta files are not used.
- No search in summaries (it needs an index of its own); the list is searched by CVE id.
- References of a CVE are not stored; the CVE page links to cve.org and NVD.

## Direction for B and C (not designed here)

- **B.** Measured: a catalogue product often has several CPE names over time (Concrete CMS: 8
  CVEs under the CPE the catalogue holds, 198 under its newer name), and an exact name match
  with one answer was wrong for 2 of 258 known products (generic words: "Play", "Lightbox").
  So suggestions are confirmed by a person unless the vendor also agrees; an accepted CPE is
  added to the product's local definition (`cpe_aliases`), the way an Nmap mapping does today.
- **C.** A file of its own beside the catalogue, with its own pointer, pushed to the same
  targets; PulsarProtect loads it into its own tables, matches versions locally with one
  shared Go package, and shows it. No issues. A missing or old file never stops a scan.

## Not in any part

- Issues, alerts or score changes from this data.
- WordPress plugin lists (Wordfence) and JavaScript library lists (Retire.js): later, own
  design.
