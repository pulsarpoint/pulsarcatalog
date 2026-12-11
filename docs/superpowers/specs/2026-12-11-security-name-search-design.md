# Search the vulnerabilities by vendor and product

Design note, 2026-12-11. Follows `2026-12-10-security-lists-design.md` (part A, merged). The owner
agreed to the direction on 2026-12-11; the owner has not yet read this document. Revised the same
day after an outside review of the first version; every point of that review was checked against
the code and the copy database before it was taken or refused (see "The review" at the end).

## Why

The Vulnerabilities page can be filtered by CVE id, severity, KEV and "of catalogue products".
A vendor or a product can only be reached by a link from another page, and only as an exact CPE
name. The owner, 2026-12-11:

1. A CPE is not enough: a filter must also find the CVEs that have no CPE.
2. Search by vendor must exist, and it must be fuzzy.
3. The database needs indexes made for this filtering and searching.

## Goals

- Type a vendor or a product name on the Vulnerabilities page and get suggestions with their CVE
  counts; a typing mistake in a vendor's name still finds it.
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
the same day), Postgres 18 in Docker on the Mac, statements prepared under
`plan_cache_mode = force_generic_plan`. Trial tables were built by SQL in the copy. They still
contain the publisher rows marked "unaffected" (see below), so the built tables will be a little
smaller than these figures.

| | Trial tables | Built tables (Task 7, 2026-12-11), where they differ |
| --- | --- | --- |
| Published CVEs | 425,524 | |
| Published CVEs with a vendor or product name from either source | 421,579 | |
| ... of them with a vendor name | 418,174 | |
| CVEs whose only vendor is "n/a", "Unknown" or empty (findable by product only) | 23,942 | |
| Vendor spellings, both sources, exact | 64,677 | 64,663; 202,457 product spellings |
| Vendors after the grouping rule below | 55,879 | 55,719 |
| (vendor, product) names | 209,738: 119,162 only as CPE, 76,414 only from publishers, 14,162 both | 206,163 |
| (name, CVE) pairs | 1,501,825 (from 3,277,127 CPE rows and 1,354,542 publisher rows) | 1,479,990 |
| Publisher rows marked unaffected | 191,439 rows; 19,531 (name, CVE) pairs exist only through such rows, on 5,168 CVEs (11,827 of the pairs are Red Hat's) | |
| Trial tables on disk | pairs with their key 210 MB, names 35 MB, vendors 6 MB | after the first build: pairs 231 MB, names 64 MB, vendors 11 MB, the two spelling tables 33 MB (339 MB); after the second: 373, 115, 18 and 59 MB (564 MB); after the third 568 MB |
| Building the pairs in SQL | 14.4 s; its key 0.65 s; names 0.3 s; the search indexes 0.6 s | the whole build (keys in Go, analyses, vacuum) 32.3 s, then 40.5 s and 36.2 s: the pairs 10 to 16 s, the vendors 6 to 7 s, the names 10 to 11 s, the vacuum 1.0 to 2.3 s |
| Vendor search (fuzzy) | "microsft" 0.4 ms, "fortin" 0.4 ms, "soft" 1.2 ms, one letter "a" 27 ms | generic plan: "microsft" 0.6 ms, "fortin" 0.5 ms, "soft" 1.2 ms, "a" 16.5 ms |
| Product search over vendor and product text (fuzzy) | "fortinet fortios" 4 ms, "exchange" 1 ms, "server" 10 ms, "openshh" 6 ms | ranked by edit distance at 0.45, generic plan: "fortinet fortios" 7.8 ms, "server" 44.5 ms, "openshh" 20.7 ms, "windws server" 60.7 ms |
| Product search, one or two letters | substring only: "a" 141 ms, "ne" 130 ms; with the similarity test as well: "ne" 500 ms | generic plan: "a" 150 ms, "ne" 144 ms (custom plan 21 and 15 ms) |
| First page of a vendor's CVEs, newest first | linux (24,553 CVEs) 45 ms, microsoft (20,499) 65 ms, the three largest together (63,012) 67 ms | custom / generic plan: linux 135 / 339 ms, microsoft 193 / 386 ms, the three 660 / 847 ms |
| Count of a vendor's CVEs, through the pairs | linux 10 ms, microsoft 63 ms, the three largest together 80 ms | linux 46 / 222 ms, microsoft 104 / 323 ms, the three 83 / 605 ms |
| Vendor and "in KEV" together | microsoft: 32 ms with the names first, 41 ms with KEV first | microsoft 85 / 271 ms (the names first) |
| First page of a product's CVEs | linux kernel 28 ms, fortios 2 ms | linux kernel 79 / 78 ms, fortios 3 / 3 ms |
| Names with letters outside ASCII | 243 vendors (640 CVEs), 3,750 products | |
| Placeholders used as a product name ("unspecified", "na", "unknown", empty) | 7 names, 15 CVEs | |
| 25 example product searches, first suggestion right | by CVE count 16 of the first 20; by word edit distance 21 of 25 (similarity threshold 0.6), 23 of 25 (0.45), 22 of 25 (0.35) | 23 of 25 at 0.45 through the API (chorme and ngnix wrong; tomcta right) |
| Product search ranked by word edit distance, threshold 0.35 | "openshh" 25 ms, "windws server" 80 ms, "server" (10,501 candidates) 79 ms, "win" 52 ms | |

The third column was measured on the tables the service built in the same copy (Task 7; its
report holds the commands): the build three times, then each statement prepared and run five
times (no run before them), median, custom plan (`plan_cache_mode` auto) / generic plan
(`force_generic_plan`, the worst case). Which of the two the service runs was checked on the same
copy (each list statement prepared, run nine times under `auto`, the tenth under `EXPLAIN
ANALYZE`): the vendors statements stay on custom plans, plain and with "of catalogue products",
because their generic plans are costed higher (933,336 to 933,352 against 14,150 to 22,393, and
858,575 to 860,560 with "of catalogue products"), so the custom figures are what the page sees;
the name statements turn generic, at the same cost as their custom plans, and their two figures
are alike. The development Postgres
runs with fsync off and shared_buffers 128 MB, and the laptop was busy. The list figures held one
made-up EPSS score per published CVE in a transaction rolled back after (the copy has no EPSS). The
generic plans of the vendor statements are estimated past `jit_above_cost`: 144 to 385 ms of each
is JIT compiling; of the custom plans the service runs, only those with "of catalogue products"
are (71 to 198 ms in the check's tenth runs). For one vendor without "of catalogue products" that is most of the difference
between the custom and the generic figures (linux: list 135 / 339 ms with 198 ms of JIT, count
46 / 222 ms with 146 ms). For the three largest vendors together it depends on the statement:
JIT is about the whole difference for the list plain (660 / 847 ms, 212 ms of JIT) and with kev
(308 / 509, 204), and for the count with kev (289 / 476, 252) and with linked (984 / 1,100, 152);
it is not for the plain count (83 / 605, 220), the list with linked (1,228 / 1,675, 301), or
with severity=critical (list 511 / 1,623 with 385; count 1,043 custom against 574 generic).

Findings from the run:

- A step that read a freshly built table before it was analysed ran for more than 10 minutes; the
  same statement after `ANALYZE` took 0.5 s. The build analyses each table before it reads it.
- A separate (vendor, CVE) table was tried and gave the same times as reading the pairs table
  (microsoft 61 ms against 65 ms). It is not built.
- With "in KEV" first and the vendor as a check, Postgres joined the vendor's whole set by hash
  (41 ms); it did not fall into a row-by-row loop. No second index on the pairs is added; the
  plan measures every combination of filters again on the built tables.
- The database runs with locale C, where trigrams see only ASCII letters and digits
  (`show_trgm('müller')` gives the pieces of "m" and "ller"; a Chinese name gives none).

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

### Which rows count

- From the publisher's statements (`sec_cna_affected`): every row except those the publisher
  marked unaffected, which is `status = 'unaffected'`, or no status with
  `default_status = 'unaffected'`. A row with status "unknown" counts. The rule is written once,
  as the SQL function `sec_affected_counts` (migration 0025, inlined by the planner); the build's
  statements and the CVE page's publisher table use it. On a CVE's page a row that does not count
  carries empty keys, so its names are plain text and not links to a list without that CVE.
- From the CPE matches (`sec_cpe_matches`): every row (the import already keeps only the
  vulnerable ones).
- Only published CVEs.

### Keys

Two functions in Go, each with table tests, are the only place the rule lives. Both first apply
Unicode NFKC (as `internal/names` does), fold case, and turn Latin letters with a mark into the
plain letter ("Müller" → "muller"), so the trigram search works for them. The marks are stripped
in every script, not only in Latin: "й" becomes "и".

- `VendorKey(s)`: split into words at spaces and punctuation, dots inside a word dropped
  ("S.A." → "sa"); a leading "the" dropped; legal forms at the end dropped, repeatedly, as long
  as a word remains (inc, incorporated, corp, corporation, ltd, limited, llc, gmbh, co, company,
  plc, ag, sa, bv, srl, pty), so "Co., Ltd." and "Pty. Ltd." go, and so does a legal form that
  is part of a name ("Software AG" gives `software`); then everything that is not a
  letter or a digit is removed, symbols such as ® and ™ included. "n/a", "na", "unknown",
  "unspecified", "none", "not applicable", "-", "*" and the empty text give `""`.
  "Fortinet, Inc." and the CPE vendor `fortinet` give `fortinet`; "Red Hat" and `redhat` give
  `redhat`; "D-Link" and `dlink` give `dlink`.
- `VendorWords(s)`: the same words before they are joined, with one space between them:
  "Fortinet, Inc." gives `fortinet`, "Palo Alto Networks" gives `palo alto networks`.
  `VendorKey` is `VendorWords` without the spaces.
- `ProductKey(s)`: `_` to a space, runs of spaces to one, trimmed. The same placeholders give
  `""`. `internet_explorer` and "Internet Explorer" give `internet explorer`.

What the rule does on the real names: 64,677 spellings become 55,879 vendors. Of 50 groups read
where the rule joined different spellings, one was wrong: "Fox-IT" (3 CVEs) falls together with
"Foxit". What it leaves apart: `apache` (3,623 CVEs) and "Apache Software Foundation" (3,288)
stay two vendors; the page lets several vendors be picked for that.

Accepted limit: a name written in a script other than Latin is found by typing a part of it
exactly, not by a similar spelling.

### Tables (migration 0025)

All carry the `sec_` prefix: they are rebuilt from the lists, so backups leave their rows out
like the others.

- `sec_cve_names (vendor_key, product_key, cve_id)`, primary key in that order: one row per name
  a published CVE has. A row whose two keys are both empty is not written; a row with a vendor
  and an empty product is (the CVE is still that vendor's).
- `sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)`:
  one row per name with a product, with the spelling shown and its CVE count. `search` is
  `VendorWords` of the vendor's shown spelling, a space, and the product key, so both halves are
  folded the way the typed text is and "fortinet fortios" typed as one text is found even when
  the vendor is shown as "Fortinet, Inc."; a GIN trigram index on it (`pg_trgm`, switched on by
  the migration, as is `fuzzystrmatch` for the edit distance below).
- `sec_vendors (vendor_key, vendor, cves)`: one row per vendor with its number of distinct CVEs.
  A GIN trigram index on `vendor_key`.
- `sec_names_build`: one row saying which CVE-list and NVD versions the tables were built from,
  when, what it counted, and the rule of the keys it used (`rule`, `namekey.Version`: raised with
  any change of the rule).
- `sec_vendor_spellings` and `sec_product_spellings`: every spelling the lists use with its key,
  written by the build from the Go functions and read by its SQL.

The spelling shown is the one most CVEs use (counted by distinct CVEs, not by rows: one CVE has
up to 9,196 publisher rows). A publisher's spelling wins over a CPE's when there is one
("Palo Alto Networks", not `paloaltonetworks`); equal counts are settled by byte order.

### The build

A sixth job, "Names for search", beside the five lists, with its own row in `schedule_runs`, its
own advisory lock and its own card on the Imports page with "Build now".

- It is due when the versions in `sec_names_build` differ from the versions the CVE list and NVD
  have in `sec_feeds`, or when its `rule` is not the code's `namekey.Version` (the CVE page makes
  its keys with the running code's rule, so after a deploy that changes the rule the tables are
  built again); a missing row counts as an empty version on either side. So it runs after
  an import that changed something, after a restore once the lists are back, and on the first
  start after this migration. On a database where neither list was ever imported and nothing
  was built, both sides are empty: it is not due and the card says "Not built yet".
- It downloads nothing, so the tick checks it even when the daily import is switched off
  (`PC_SECURITY_SCHEDULE=off`). On the tick it comes after the five lists.
- "Import now" of the CVE list or NVD starts it after the import has ended: the import's lock is
  free and its card says done before the build begins.
- One transaction with one snapshot (repeatable read) does everything: it reads the two versions
  from `sec_feeds`, reads the distinct spellings, takes their keys from Go, writes them as a
  mapping, deletes and fills the tables, analyses each before the next statement reads it, and
  writes `sec_names_build` with the versions it read at the start. So an import that commits
  during a build can neither lose a name in it nor be recorded as built.
- After the commit it runs `VACUUM (ANALYZE)` on the three tables, so the rows a rebuild leaves
  dead are freed at once, and it looks at `sec_feeds` again: versions that moved meanwhile mean
  one more build.
- A spelling too long for an index entry (Postgres refuses a btree entry over 2,704 bytes) is
  left out and counted: a vendor over 512 bytes, a product over 2,147 bytes (spelling or key;
  measured 2026-12-11, see `secNameVendorMaxBytes` in `internal/store/security_names.go`). The
  count is the build's `skipped` and is said on the card ("3 names too long, left out"). The
  longest names of the lists of 2026-12-11 (a product of 2,048 bytes, a vendor of 232) are kept.
- Readers see the old rows until the commit; nothing is locked against reading.
- A failed build leaves the old tables and shows its error on the card. Whether a build is due
  depends on the versions only, never on the last run: it downloads nothing, so unlike the lists
  it does not wait an hour after a failure; a failed build is tried again at the next tick, and
  one cut off by a stop at the next start. A build that was recorded but whose clean-up after the
  commit failed is not built again (its tables are right). The imports never wait for it and
  never fail because of it.
- A restore clears this job's row in `schedule_runs` together with the five lists' rows, and the
  Imports page keeps refreshing while it runs, as it does for an import.

### API

- `GET /api/vulnerabilities/names?q=`: up to 10 vendors and up to 10 products for the typed
  text, each with its key, shown spelling and CVE count, and whether the names were ever built
  (`built`). Before a build both groups are empty and nothing is searched; whether they are built
  and the suggestions are one read (one snapshot).
  - Vendors: the text goes through `VendorKey`; a vendor matches when its key contains it or is
    similar to it (`%`). Order: the exact key first, then by CVE count. Measured: "microsft" →
    microsoft, "aple" → apple, "cisko" → cisco, "fortin" → fortinet, "redhat" and "red hat" →
    redhat.
  - Products: the text goes through `ProductKey`; a name matches when `search` contains it
    (`LIKE` with `\`, `%` and `_` escaped) or holds a similar word (`<%`). Order: by the edit
    distance between the typed words and the name's words (for each distinct typed word the
    nearest word of the name; a word that begins with the typed word counts as zero), then by CVE
    count. The similarity test and the order take the first 157 distinct typed words, the most
    distinct words one name's search text held on 2026-12-11; the containing test takes the
    whole text.
    Measured: "openshh" → OpenSSH, "windws server" → Windows Server 2019, "exchnage server" →
    Exchange Server, "fortin" → FortiOS.
  - Fewer than three characters match by containing only and are ordered by CVE count, a
    vendor's exact key first ("hp", "f5", "ge"; no similarity test, no edit distance).
  - From three characters on, the containing test and the similarity test are two sets, each
    read from its trigram index, joined by `UNION`, and both statements run under generic
    plans: a custom plan of a long text left the index and ran the similarity test on every
    row (a vendor key of 2,006 characters: 4.7 s; under the generic plan 11 ms).
  - A text whose key is empty ("n/a", "-") gives that group empty.
- `GET /api/vulnerabilities` takes two more filters:
  - `vendor`: a vendor key; may repeat (several vendors); the same key twice counts once.
  - `vproduct`: a product key, with one `vendor` or with none (none means the names without a
    vendor). An empty `vendor=`, or `vproduct` with two or more vendors, is a bad request, as
    other bad filters are.
  - Whenever one of them is set, the statement starts from `sec_cve_names`; severity, KEV, "of
    catalogue products", the catalogue product and the CVE id are conditions on that set. Both
    sorts work.
  - The answer carries the shown spelling of every active vendor and product filter, so the
    chips show names and not keys after a reload or a link.
- `GET /api/vulnerabilities/{id}`: every row of the publisher's table and of the CPE table
  carries its `vendor_key` and `product_key`, so the page builds links without knowing the rule.
- The exact CPE filter of the list (`cpe_part`, `cpe_vendor`, `cpe_product`) is removed with its
  statements: the name filter finds the same CVEs and those without a CPE.

### Pages

- **Vulnerabilities:** a "Vendor or product" search field. While typing it shows two groups,
  Vendors and Products, each row with the name and its CVE count. Picking a vendor adds a chip;
  more vendors can be added. Picking a product puts one chip "vendor · product" in place of any
  vendor chips; picking a vendor while a product chip is set puts the vendor in its place. Each
  chip has "Remove". The filters are in the address, as the others are.
- **A CVE:** in both tables the vendor links to the list filtered by that vendor and the product
  to the list filtered by that product. A name whose key is empty is plain text.
- **Imports:** the "Names for search" card: its last build and what it counted, "Build now".

## Left to the plan

- The statements for the list with the new filters, every combination measured under generic
  plans on the built tables, counts through `sec_cve_names` included.
- The build with the keys computed in Go, measured: time, and table sizes after a second build.
- The similarity threshold for product candidates, chosen against the list of 25 example
  searches (which becomes a test on fixed rows) and timed on the built tables.
- That the role the service uses in production may switch on `pg_trgm` and `fuzzystrmatch`, and
  that the restore test passes with the extensions in the dump.
- The existing schedule tests that run with the daily import off or without sources, now that
  the tick checks the sixth job in both cases.

## My calls

- The grouping rule above, with its one known wrong merge in 50.
- Vendors are ranked by CVE count after an exact match, not by similarity: by similarity, "aple"
  put Apple last.
- 10 suggestions per group; typing more narrows them. No minimum length: one or two letters
  answer in 27 ms for vendors and about 140 ms for products.
- Text keys in the pairs table, not numbers: 210 MB, and a rebuild needs no stable ids.
- No limit on how many vendors one address may name beyond what the web server already accepts
  as an address; no measurement gives a number.
- The exact CPE filter goes (above). It was built yesterday and has no other user.
- Accepted limit of the product search: two letters swapped in a short word are not found
  ("ngnix", "tomcta"), because trigrams bring no candidate to rank. Vendors have the same limit.

## The review

An outside review of the first version, checked point by point on 2026-12-11.

Taken as written: unaffected publisher rows are left out (confirmed: 5,168 CVEs would be found under
names their publisher marked unaffected); the build's one snapshot, the version check after the
commit, and the import ending before the build starts; the restore and the page refresh for the
sixth job; Latin letters with marks folded, other scripts an accepted limit (confirmed with
`show_trgm`); placeholders as product names; legal forms with dots and in a row, symbols, NFKC;
the empty key; `LIKE` escaping; GIN named; no similarity test under three characters (confirmed:
500 ms against 130 ms); a search text of vendor and product for "fortinet fortios" (confirmed:
found in 4 ms); the shown spelling by distinct CVEs with the publisher's first; keys in the CVE
answer; the address contract and the chips; the shown names in the list's answer; the vacuum
after the commit; the count measured through the pairs.

Different from what the review said:

- A second index on (CVE, vendor) is not added. The feared row-by-row plan did not appear
  (41 ms with KEV first), and the name filter now always comes first (32 ms).
- Placeholders as product names do not flood the suggestions today: 7 names, 15 CVEs. They are
  dropped all the same.
- The first version's product search already used word similarity; the note now says so.
- The first build with the daily import off: solved by letting the tick check this job always,
  not by a note.
- No cap on repeated vendors (see "My calls").

The reviewer's reply to this revision added two points, both taken: the vendor half of `search`
is folded like the typed text (`VendorWords`), and similar products are ranked by edit distance
(the reply showed why trigrams alone prefer OpenShift to OpenSSH for "openshh"; measured above).
