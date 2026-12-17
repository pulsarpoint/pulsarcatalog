# Published security set (fixture)

A small set exactly as the real make gives it: `latest.json` is the pointer
(`v1/security/latest.json` in a target) and `parts/<sha256>.jsonl.gz` are its parts
(`v1/security/parts/<sha256>.jsonl.gz`). The format is `pulsarcatalog-security/v2`; the full
contract is in PulsarCatalog's
`docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md`, "The published set
(the contract)". The rules a reader needs are repeated below ("Reading a part"), as the spec is
not copied with this folder.

It is for PulsarProtect: its plan B copies this folder as the input of its loader's tests. The
set is small (29 parts, 8,890 bytes) but holds every case of the contract a reader must handle
(the table below); `internal/catalog/security_set_test.go`
(`TestTheSecurityFixtureIsWhatTheMakeGives`) checks each case of the table but the five
end-of-life ones is where this table says, so none is here by luck; `TestTheEOLRowsOfTheSet`
(in the same file) pins the five end-of-life cases.

Do not edit these files by hand; build them again:

    make security-fixture

That runs `TestTheSecurityFixtureIsWhatTheMakeGives` with `PC_UPDATE_SECURITY_FIXTURE=1` in a
throwaway database of the tests' Postgres (`make test-db`): it fills the database with
`fillSecurity`, makes the set once (`Service.MakeSecuritySet`), and writes `latest.json` and the
parts, removing part files the pointer no longer names; it writes nothing when the set lacks a
case of the table below. Without the variable the same test
compares the folder with what the make gives: the pointer's text byte for byte, the list of part
files, and each part's decoded lines. Two builds on two fresh databases give the same bytes.

The parts are gzip streams; a new Go release may change the bytes `compress/gzip` writes for the
same lines, and with them each part's SHA-256 (its file name) and the pointer. The test then
fails on the pointer; build the folder again. The decoded lines are what the test compares, and
they do not change with the compressor. A reader finds parts through the pointer, never by a hash
it remembers.

## Real CVE ids, invented content

The CVE ids `CVE-2013-4011`, `CVE-2021-44228`, `CVE-2024-0002`, `CVE-2024-3400`, `CVE-2024-6387`
and `CVE-2025-1000` are real ids, and the Exploit-DB entry `50001` and the Metasploit module
`exploit/aix/local/ibstat_path` are real names, but **no row here is the real record of that CVE
or entry**. Texts are shortened or invented, and scores, EPSS figures, KEV fields (`ransomware`,
`short_description`, `notes`, …), products (`ignored_negated`, `widget_pro`), dates and exploit
details are invented or changed for the tests. The ids of the year 2099 are made up. Use the
folder to test a reader, never as data about these CVEs.

## Reading a part

What a reader must know to read this folder (the full contract is the spec named above):

- The pointer names each part with its `sha256`, `bytes` and `rows`; a part's hash changes across
  PulsarCatalog releases for the same rows, so a reader finds parts through the pointer only.
- A part is one gzip member of JSON Lines: one JSON object per line, UTF-8, `\n` after every
  line (the last too). Split at `\n` only: a line may hold U+2028 and U+2029 raw (inside an
  exploit's `details`). Keys come in the fixed order of the row's type; a missing time, date or
  number is left out, a text is always there (maybe `""`), a list is always there (maybe `[]`).
  Decimals (`cvss_score`, `nvd_cvss_score`, `score`, `percentile`) are JSON numbers with
  Postgres' digits (`7.5`, `10.0`, `0.00043`): read them as decimals, not through a float.
- Rows are in the order of the part's key, each text compared byte by byte (`CVE-2099-10000`
  before `CVE-2099-1001`).
- Every row names a CVE of a `cves-<year>` part, except those of `names`, `vendors`, `eol-products`,
  `eol-cpes` and `eol-releases`, which name none.
- A match row has `configuration_ord` when it stands in a kept expression (find it in
  `configurations-<year>` by CVE, `source` and `configuration_ord`), `affected_entry` when it
  came from an `affected` entry's CPE list (the `affected` rows of that CVE and `source` with
  that `entry_ord` hold its versions, and a generic name must never be read as "every version"),
  and neither when the source listed it plainly: it then applies within its own bounds with no
  further condition.
- A match whose `configuration_ord` or `affected_entry` finds no row in the set is "cannot say",
  never "no condition". PulsarCatalog does not make such a set (this folder has none); the rule
  is for a reader that meets one.
- A match is written in two shapes. In a `matches-<year>` row every text is always there:
  `update`, the four bounds and `rest` are `""` when empty (`"update":"","start_including":"",…,
  "rest":""`). Inside a `configurations-<year>` expression, a readable match always has
  `vulnerable`, `part`, `vendor`, `product`, `version_form` and `version`, and leaves out its
  other empty texts: `update`, the four bounds and `rest` are there only when not empty
  (`{"vulnerable":true,"part":"a","vendor":"acme","product":"gadget","version_form":"any",
  "version":"","end_excluding":"4.2"}`). Read a missing one as `""`.
- `version_form` says how to read `version`: `any` (`version` is `""`) — the match names no
  version; `na` (`version` is `""`) — the CPE says "not applicable"; `value` — `version` is the
  decoded literal (`1.0+build`, not `1.0\+build`); `pattern` — `version` is the formatted string
  as stored, a version that holds a CPE wildcard or that cannot be read back as a version
  (`CVE-2099-1007`: `1.*`). A reader never compares a `pattern` as a version.
- Of a match's name, `vendor` and `product` are decoded lowercase literals; `version` is as
  `version_form` says; `update` and `rest` are published as stored (they are shown, not
  compared); the four bounds are published as stored, raw strings as the source wrote them.
- "Cannot say", never "affected" or "not affected": a match inside an expression without `part`
  (it has `unreadable`, never empty, `(no criteria)` when the source gave none); an expression
  with `unreadable` (`{"unreadable":…,"negate":false}`, no `operator`, no `nodes`); an expression
  with no `nodes` key; an expression with a node whose `matches` is `[]`.
- `record_pending` (the CVE record was not read since the last upgrade: its `cna` and `adp`
  rows are left out) and `nvd_pending` (the same for its NVD item and the `nvd` rows): show the
  CVE as "Applicability data pending reimport", never as "no CPE data", and never match it as
  unrestricted.
- `affected.platforms` that could not be decoded are published as `[]`; `platforms` is shown and
  never evaluated.
- `affected.named` is false for a row whose product has no usable name, and for every ADP row,
  even one with a usable name: the search by name reads only rows with `named` true; a CVE's page
  lists them all; matching reads all.
- `refused` names a CPE name the source wrote and PulsarCatalog could not read: show it on the
  CVE's page as text, never match it. Its `configuration_ord` may name a configuration that no
  `configurations` part holds (a plain list, not kept).
- `exploit-levels` carries `kev` and `ssvc` in `sources` beside the exploit lists, and its
  `entries` (the exploit entries counted) may be 0 (`CVE-2024-3400`: level 4 from SSVC alone).

## The fixed clock

Every time in the set is fixed, so the same code gives the same bytes. The lists are imported at
`2026-12-15T00:00:00.000Z` and a minute apart after it, the names are built at
`2026-12-15T00:10:00.000Z`, and the set is made at `2026-12-15T00:30:00.000Z`:

| list | version | imported_at |
| --- | --- | --- |
| `cvelist` | `2026-12-15_all_CVEs_at_midnight.zip.zip` | `2026-12-15T00:00:00.000Z` |
| `nvd` | `2026-12-14T23:00:00.000Z` | `2026-12-15T00:01:00.000Z` |
| `kev` | `2026.12.10` (the file's `catalogVersion`) | `2026-12-15T00:02:00.000Z` |
| `epss` | `2026-12-14` | `2026-12-15T00:03:00.000Z` |
| `exploitdb` | the SHA-256 of `exploitdb.csv` | `2026-12-15T00:04:00.000Z` |
| `metasploit` | the SHA-256 of `metasploit.json` | `2026-12-15T00:05:00.000Z` |
| `pocgithub` | `pocgithub-fixture-1` | `2026-12-15T00:06:00.000Z` |
| `eol` | `0e0f` repeated 16 times (64 characters) | `2026-12-15T00:07:00.000Z` |

No store write stamps the wall clock into a column that is published (the times of the rows are
the sources' own), so no column is fixed by SQL for determinism; the rows carry no database id.

## What it is built from

`fillSecurity` in `internal/catalog/security_set_test.go`, through the store's own writes, as the
imports do:

- The CVE list: the records of `internal/security/testdata/cve-conditions/` (`CVE-2099-1001` to
  `CVE-2099-1006`) and `internal/security/testdata/cve/` (`CVE-2024-0002`, `CVE-2024-3400`,
  `CVE-2024-6387`, `CVE-2025-1000`), read by the CVE list's reader; and five records written in
  the test (`fixtureRecords`): `CVE-2021-44228` and `CVE-2013-4011` (real ids that the KEV and
  Metasploit files name, their texts shortened for the fixture), `CVE-2099-1007`, whose names
  are written in each odd way the contract carries, `CVE-2099-1008`, whose expressions take each
  shape, and `CVE-2099-10000`, five digits, with no dates and texts that need JSON's escapes.
- The NVD: `internal/security/testdata/nvd-2024.json` and three items written in the test
  (`fixtureNVD`, of `CVE-2099-1002`, `CVE-2099-1004` and `CVE-2025-1000`), read by the NVD's
  reader. The version
  of both lists is recorded with `SaveSecFeed`, which closes the two marks the migration opened.
- KEV, Exploit-DB and Metasploit: `kev.json`, `exploitdb.csv` and `metasploit.json` of
  `internal/security/testdata/`, fetched by their own readers from a server of the test.
- EPSS and PoC-in-GitHub: written in the test (`fixtureEPSS`, `fixturePoC`), there being no file
  of either under `internal/security/testdata/`.
- End-of-life: written in the test (`fixtureEOL`), through the store's `ReplaceEOL`, there being
  no file of it under `internal/security/testdata/`.
- The names for search: built once (`BuildSecNames`).
- Then, by SQL, after the names were built: `sec_cves.record_hash` of `CVE-2025-1000` and
  `sec_nvd.item_hash` of `CVE-2099-1002` are emptied, as a migration that clears the marks
  leaves a record and an NVD item not read since. This is not for determinism; it is the case of
  a CVE whose rows are pending a reimport (see below).

Several lists name CVEs the CVE list does not have (the NVD's `CVE-2024-0001`, EPSS's
`CVE-2024-0001`, Exploit-DB's `CVE-2009-3699` and `CVE-2021-45046`, Metasploit's `CVE-2007-4387`
and `CVE-2009-1234`): their rows are left out, as the contract says (every row names a CVE of a
`cves-<year>` part). `names`, `vendors` and the three end-of-life kinds are published whole.

## The parts

| part | rows | bytes |
| --- | ---: | ---: |
| `affected-2013` | 2 | 221 |
| `affected-2021` | 3 | 275 |
| `affected-2024` | 4 | 327 |
| `affected-2099` | 10 | 445 |
| `configurations-2024` | 1 | 330 |
| `configurations-2099` | 7 | 484 |
| `cve-names-2013` | 1 | 85 |
| `cve-names-2021` | 1 | 111 |
| `cve-names-2024` | 3 | 146 |
| `cve-names-2025` | 2 | 99 |
| `cve-names-2099` | 16 | 206 |
| `cves-2013` | 1 | 326 |
| `cves-2021` | 1 | 358 |
| `cves-2024` | 3 | 649 |
| `cves-2025` | 1 | 365 |
| `cves-2099` | 9 | 774 |
| `eol-cpes` | 2 | 86 |
| `eol-products` | 2 | 139 |
| `eol-releases` | 4 | 274 |
| `epss` | 4 | 141 |
| `exploit-levels` | 5 | 170 |
| `exploits` | 4 | 863 |
| `kev` | 2 | 249 |
| `matches-2024` | 4 | 253 |
| `matches-2025` | 1 | 183 |
| `matches-2099` | 15 | 419 |
| `names` | 17 | 523 |
| `refused` | 5 | 236 |
| `vendors` | 5 | 153 |

Every one of the fifteen kinds is there, the yearly ones in five years (2013, 2021, 2024, 2025,
2099; not every kind in every year: `cves-2025` has no `affected-2025` beside it, see below).

## The cases of the contract, and where each is

| case | where |
| --- | --- |
| every one of the fifteen kinds of part | the table above |
| two years or more | `cves-2013`, `-2021`, `-2024`, `-2025`, `-2099` |
| a match with `version_form` `any` | `CVE-2024-6387` (`matches-2024`, `cna` 0) |
| a match with `version_form` `na` | `CVE-2099-1007` (`cna` 0, `cpe:2.3:h:acme:router:-:…`) |
| a match with `version_form` `value` | `CVE-2024-6387` (`nvd` 1, `4.4` with `update` `p1`) |
| a `value` decoded from an escaped version | `CVE-2099-1007` (`cna` 2: `1.0\+build` as written, `1.0+build` published) |
| a match with `version_form` `pattern` | `CVE-2099-1007` (`cna` 1, `1.*`) |
| a match with `configuration_ord` | `CVE-2024-6387` (`nvd` 0 to 2) |
| a match with `affected_entry` | `CVE-2024-6387` (`cna` 0); also `CVE-2099-1002`, `CVE-2099-1003` (`adp`) |
| a match with neither link (unconditional within its own bounds) | `CVE-2025-1000` (`nvd` 0, a plain `OR` of the NVD); also `CVE-2099-1004` and `CVE-2099-1008` (`cna`) |
| a match with `rest`, `start_excluding` and `end_including` | `CVE-2025-1000` (`nvd` 0: `rest` `*:*:*:node.js:*:*`, `1.0` to `1.9`) |
| a match whose product a CPE name escapes, published decoded | `CVE-2099-1008` (`cna` 5: `widget\+plus` written, `widget+plus` published) |
| a kept configuration with an `AND` and a match that is not vulnerable | `CVE-2099-1004` (`cna` 1, `nvd` 0: Gadget on Windows) |
| a kept configuration with a negated node | `CVE-2024-6387` (`nvd` 0) |
| a kept configuration with an unreadable match | `CVE-2024-6387` (`nvd` 0: `cpe:2.3:a:*:broken:…`) |
| a kept configuration with a match whose `unreadable` is `(no criteria)` | `CVE-2099-1007` (`cna` 0) |
| an unreadable expression (`{"unreadable":…,"negate":false}`) with matches pointing at it | `CVE-2099-1008` (`cna` 0: `operator "XOR"`; match `xor_tool`) |
| an expression with no `nodes` key | `CVE-2099-1008` (`cna` 1: `{"operator":"OR","negate":true}`) |
| a node with `"matches":[]`, and an `AND` inside one node | `CVE-2099-1008` (`cna` 2) |
| `negate` true on an expression with nodes | `CVE-2099-1008` (`cna` 3) |
| a refused name that stood in a configuration | `CVE-2024-6387` (`nvd` 0, `configuration_ord` 0) |
| a refused name from an `affected` entry's list | `CVE-2024-6387` (`cna` 0, `affected_entry` 0: `cpe:/a:broken`) |
| a refused name that was only a requirement (`vulnerable` false) | `CVE-2099-1007` (`cna` 1) |
| a refused name with no criteria (`(no criteria)`) | `CVE-2099-1007` (`cna` 0) |
| a refused name whose `configuration_ord` names no stored configuration | `CVE-2099-1008` (`cna` 0, configuration 4: a plain list, not kept) |
| a CVE with `record_pending` true | `CVE-2025-1000` |
| a CVE with `nvd_pending` true | `CVE-2099-1002` |
| an `affected` row with `named` false | `CVE-2099-1003` (its two ADP rows) |
| an `affected` row of the publisher with `named` false | `CVE-2099-1008` (vendor and product `n/a`, kept for its CPE name) |
| an `affected` row with `platforms` | `CVE-2099-1001` (also `CVE-2099-1005`'s Gadget) |
| an `affected` row with `changes` | `CVE-2099-1001` (also `CVE-2099-1005`: a change the record wrote oddly, published as `{"at":"","status":"unknown"}`) |
| a rejected CVE | `CVE-2024-0002` (also `CVE-2099-1006`) |
| a CVE with SSVC | `CVE-2024-3400` |
| a CVE with an NVD score | `CVE-2024-6387` (also `CVE-2099-1002`, `CVE-2099-1004`) |
| a decimal `10.0` | `CVE-2025-1000` (`nvd_cvss_score`) |
| a CVE with more than one CWE | `CVE-2099-10000` |
| a CVE without `published_at` and `updated_at` | `CVE-2099-10000` |
| texts that need JSON's escapes (`"`, `\`, `\n`, non-ASCII, `<script>&`) | `CVE-2099-10000` (`title`, `summary`) |
| a CVE id of five digits, before a four-digit id in byte order | `CVE-2099-10000`, first in `cves-2099`, before `CVE-2099-1001` |
| a CVE with a score of its record's ADP | `CVE-2025-1000` (`cvss_source` `adp`) |
| a KEV entry with `due_date` | `CVE-2024-6387` |
| a KEV entry without `due_date` | `CVE-2021-44228` |
| an exploit of Exploit-DB | `CVE-2021-44228` |
| an exploit of Metasploit | `CVE-2013-4011` |
| an exploit of PoC-in-GitHub | `CVE-2024-6387` |
| an exploit without `published` | `CVE-2099-10000` |
| U+2028 and U+2029 raw in a line | `CVE-2099-10000` (the `details` of its exploit) |
| `<`, `>` and `&` written as they are | `CVE-2024-6387` (the `details` of its PoC-in-GitHub exploit; also Metasploit's of `CVE-2013-4011`) |
| an end-of-life product with two CPE names | `acme-widget` (`eol-products`; `eol-cpes`: `widget` and `widget_pro`) |
| an end-of-life product with no CPE name and no `link` | `orphan-os` (`eol-products`, `link` `""`; no row in `eol-cpes`) |
| a release with all four dates, `is_lts` true and an end of life in the future | `acme-widget` `3` (`eol-releases`, `ord` 0: `eol_from` `2099-01-01`, `is_maintained` true) |
| a release with no date, `is_eol` true and no `latest` | `acme-widget` `1` (`eol-releases`, `ord` 2: the four dates left out, `latest` `""`) |
| a release with a release date only | `orphan-os` `2026.1` (`eol-releases`, `ord` 0: `release_date` only, `latest` `2026.1.3`) |
| every row names a CVE of a `cves-<year>` part, except the rows of `names`, `vendors` and the three `eol-` kinds | every part; the rows of the CVEs above that the CVE list lacks are left out |

### The two pending CVEs

`CVE-2025-1000`'s record and `CVE-2099-1002`'s NVD item are marked as not read since the last
upgrade (their hashes emptied by SQL, after the names were built). Their rows of that source are
in the database (the test checks it) and in no part: `CVE-2025-1000` has no `cna` or `adp` row in
any `matches`, `configurations`, `affected` or `refused` part (so `affected-2025` does not exist)
while its NVD item's match stays (`matches-2025`), and `CVE-2099-1002` has no `nvd` row in any of
them while its record's `cna` rows stay: each shows the other's mirror. Both CVEs stay in their `cves-<year>` part with the mark set. (PulsarCatalog keeps the counts,
one record and one NVD item left out, with its stored set; they are not in the pointer.)

Their names were built before the marks were set, so `cve-names-2025` and `cve-names-2099` still
hold the names that came from the pending rows (`CVE-2025-1000`: acme widget and acme widget pro).
A reader shows such a CVE as pending ("Applicability data pending reimport"), never as "no CPE
data", and never matches it as unrestricted, whatever names it finds for it.
