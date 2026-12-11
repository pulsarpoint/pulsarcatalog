# Search the vulnerabilities by vendor and product

Design note, 2026-12-11. Follows `2026-12-10-security-lists-design.md` (part A, merged). The owner
agreed to the direction on 2026-12-11; the owner has not yet read this document.

## Why

The Vulnerabilities page can be filtered by CVE id, severity, KEV and "of catalogue products".
A vendor or a product can only be reached by a link from another page, and only as an exact CPE
name. The owner, 2026-12-11:

1. A CPE is not enough: a filter must also find the CVEs that have no CPE.
2. Search by vendor must exist, and it must be fuzzy.
3. The database needs indexes made for this filtering and searching.

## Goals

- Type a vendor or a product name on the Vulnerabilities page and get suggestions with their CVE
  counts; a typing mistake still finds the name.
- Pick a vendor (or several) and see all its CVEs, whichever source names it; pick a product and
  see that product's CVEs.
- The list stays server-side (filter, sort, paging and counts in SQL), and stays fast for the
  largest vendors.

## Not in this change

- Linking these names to catalogue products or vendors (part B). The names table built here is
  what part B will read its candidates from.
- Publishing (part C).
- Search in summaries.

## Measured on 2026-12-11

One run on a copy of the development database (`pc_names`: the CVE list of 2026-12-11 and NVD of
the same day), Postgres 18 in Docker on the Mac. Trial tables were built by SQL in the copy.

| | |
| --- | --- |
| Published CVEs | 425,524 |
| Published CVEs with a vendor or product name from either source | 421,579 |
| ... of them with a vendor name | 418,174 |
| CVEs whose only vendor is "n/a", "Unknown" or empty (findable by product only) | 23,942 |
| Vendor spellings, both sources, exact | 64,677 |
| Vendors after the grouping rule below | 55,879 |
| (vendor, product) names | 209,738: 119,162 only as CPE, 76,414 only from publishers, 14,162 both |
| (name, CVE) pairs | 1,501,825 (from 3,277,127 CPE rows and 1,354,542 publisher rows) |
| Trial tables on disk | pairs with their key 210 MB, names 35 MB, vendors 6 MB |
| Building the pairs in SQL | 14.4 s; its key 0.65 s; names 0.3 s; the two search indexes 0.6 s |
| Vendor search (fuzzy), generic plan | "microsft" 0.4 ms, "fortin" 0.4 ms, "soft" 1.2 ms, one letter "a" 27 ms |
| Product search (fuzzy), generic plan | "fortios" 4.8 ms, "wordpres" 10 ms, "openshh" 4.5 ms, "server" 31 ms |
| First page of a vendor's CVEs, newest first | linux (24,553 CVEs) 45 ms, microsoft (20,499) 65 ms |
| Count of a vendor's CVEs | linux 54 ms (measured through the separate vendor table below, not through the pairs) |
| First page of a product's CVEs | linux kernel 28 ms, fortios 2 ms |

Two findings from the run:

- A step that read a freshly built table before it was analysed ran for more than 10 minutes; the
  same statement after `ANALYZE` took 0.5 s. The build analyses each table before it reads it.
- A separate (vendor, CVE) table was tried and gave the same times as reading the pairs table
  (microsoft 61 ms against 65 ms). It is not built.

## Approaches

1. **Name tables built from the two sources (chosen).** A small table of names with a search
   index, and one table of (name, CVE) pairs the list filters through. Fuzzy search runs over
   56,000 vendors and 210,000 names, not over millions of rows; spellings of one vendor fall
   together; the counts are ready.
2. **Search indexes directly on `sec_cpe_matches` and `sec_cna_affected`**, and a free-text
   filter in the list. Less to build. Refused: the indexes would sit on 4.6 million rows and be
   maintained on every import, "Microsoft" and "Microsoft Corporation" stay two vendors, and a
   CVE count per suggestion needs a scan.
3. **A search engine beside Postgres.** Refused: one more service to run for 210,000 names that
   Postgres searches in milliseconds.

## Design

### Keys

Two functions in Go, each with table tests, are the only place the rule lives:

- `VendorKey(s)`: lowercase (Unicode); "n/a", "unknown", "unspecified", "none", "-", "*" and the
  empty text give `""`; a leading "the " is dropped; legal forms at the end are dropped (inc,
  incorporated, corp, corporation, ltd, limited, llc, gmbh, co, company, plc, ag, sa, bv, srl,
  pty), as long as something remains; then every space and punctuation mark is removed.
  "Fortinet, Inc." and the CPE vendor `fortinet` give `fortinet`; "Red Hat" and `redhat` give
  `redhat`; "D-Link" and `dlink` give `dlink`.
- `ProductKey(s)`: lowercase, `_` to a space, runs of spaces to one. `internet_explorer` and
  "Internet Explorer" give `internet explorer`.

What the rule does on the real names: 64,677 spellings become 55,879 vendors. Of 50 groups read
where the rule joined different spellings, one was wrong: "Fox-IT" (3 CVEs) falls together with
"Foxit". What it leaves apart: `apache` (3,623 CVEs) and "Apache Software Foundation" (3,288)
stay two vendors; the page lets several vendors be picked for that.

### Tables (migration 0025)

All three carry the `sec_` prefix: they are rebuilt from the lists, so backups leave their rows
out like the others.

- `sec_cve_names (vendor_key, product_key, cve_id)`, primary key in that order: one row per name
  a published CVE has, from the publisher's statements and from every CPE match.
- `sec_names (vendor_key, product_key, vendor, product, cves, has_cpe, has_publisher)`: one row
  per name, with the spelling shown (the most used one) and its CVE count. A trigram index
  (`pg_trgm`, in the image, switched on by the migration) on `product_key`.
- `sec_vendors (vendor_key, vendor, cves)`: one row per vendor with its number of distinct CVEs.
  A trigram index on `vendor_key`.
- `sec_names_build`: one row saying which CVE-list and NVD versions the three were built from,
  when, and how long it took.

### The build

A sixth job, "Names for search", beside the five lists, with its own row in `schedule_runs`, its
own advisory lock and its own card on the Imports page with "Build now".

- It is due when the versions in `sec_names_build` differ from the versions the CVE list and NVD
  have in `sec_feeds`. So it runs after an import that changed something, after a restore once
  the lists are back, and on the first start after this migration, with no special case.
- On the tick it runs after the five lists. An "Import now" of the CVE list or NVD runs it when
  the import has finished, so a development machine with the schedule off gets it too.
- It reads the distinct vendor and product spellings, computes their keys in Go, writes them as
  a mapping, and builds the three tables in SQL in one transaction: delete, insert, analyse.
  Readers see the old rows until it commits; nothing is locked against reading.
- A failed build leaves the old tables, shows its error on the card, and is tried again after an
  hour like the lists. The imports never wait for it and never fail because of it.

### API

- `GET /api/vulnerabilities/names?q=`: up to 10 vendors and up to 10 products that match the
  typed text, each with its CVE count. The text is turned into a key by the same Go functions.
  A match is: the key contains the text, or is similar to it by trigram. Order: the exact key
  first, then by CVE count. On the real names this gives: "microsft" → microsoft; "aple" →
  apple; "cisko" → cisco; "fortin" → fortinet; "soft" → microsoft, apache software foundation,
  foxit software.
- `GET /api/vulnerabilities` takes two more filters: `vendor` (a vendor key, may repeat) and
  `vproduct` (a product key, with exactly one `vendor`, which may be empty for the "n/a"
  vendors). They combine with severity, KEV, "of catalogue products" and both sorts.
- The exact CPE filter stays for the links from a CVE's CPE rows.

### Pages

- **Vulnerabilities:** a "Vendor or product" search field. While typing it shows two groups,
  Vendors and Products, each row with the name and its CVE count. Picking a vendor adds a chip;
  more vendors can be added. Picking a product sets one chip "vendor · product". Each chip has
  "Remove". The filters are in the address, as the others are.
- **A CVE:** the vendor and the product in the publisher's table and in the CPE table become
  links to the list filtered by that vendor or that product.
- **Imports:** the "Names for search" card: last build, what it was built from, duration,
  "Build now".

## Left to the plan

- The statements for the list with the new filters (they follow the existing split by driving
  table) and their plans under generic plans, measured on the copy database before the commit.
- The build with the keys computed in Go, measured (time, and the size of the tables after a
  second build, since delete and insert leave dead rows until vacuum).
- Whether `sec_names` needs a second trigram index on the vendor column for the product search
  to match "fortinet fortios" typed together.

## My calls

- The grouping rule above, with its one known wrong merge in 50.
- Suggestions are ranked by CVE count after an exact match, not by similarity: by similarity,
  "aple" put Apple last.
- 10 suggestions per group; typing more narrows them. No minimum length (one letter answers in
  27 ms).
- Text keys in the pairs table, not numbers: 210 MB, and a rebuild needs no stable ids.
