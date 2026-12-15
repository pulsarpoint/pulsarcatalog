# Published security set (fixture)

A small real security set exactly as PulsarCatalog's make gives it: `latest.json` is the pointer
(`v1/security/latest.json` in a target) and `parts/<sha256>.jsonl.gz` are its parts
(`v1/security/parts/<sha256>.jsonl.gz`). The format is `pulsarcatalog-security/v1`, written down
in `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md`, "The published
set (the contract)".

It is for PulsarProtect: its plan B copies this folder as the input of its loader's tests. The
set is small (25 parts, 7,505 bytes) but holds every case of the contract a reader must handle
(the table below); `internal/catalog/security_set_test.go`
(`TestTheSecurityFixtureIsWhatTheMakeGives`) checks each case is where this table says, so none
is here by luck.

Do not edit these files by hand; build them again:

    make security-fixture

That runs `TestTheSecurityFixtureIsWhatTheMakeGives` with `PC_UPDATE_SECURITY_FIXTURE=1` in a
throwaway database of the tests' Postgres (`make test-db`): it fills the database with
`fillSecurity`, makes the set once (`Service.MakeSecuritySet`), and writes `latest.json` and the
parts, removing part files the pointer no longer names. Without the variable the same test
compares the folder with what the make gives: the pointer's text byte for byte, the list of part
files, and each part's decoded lines. Two builds on two fresh databases give the same bytes.

The parts are gzip streams; a new Go release may change the bytes `compress/gzip` writes for the
same lines, and with them each part's SHA-256 (its file name) and the pointer. The test then
fails on the pointer; build the folder again. The decoded lines are what the test compares, and
they do not change with the compressor. A reader finds parts through the pointer, never by a hash
it remembers.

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

No store write stamps the wall clock into a column that is published (the times of the rows are
the sources' own), so no column is fixed by SQL for determinism; the rows carry no database id.

## What it is built from

`fillSecurity` in `internal/catalog/security_set_test.go`, through the store's own writes, as the
imports do:

- The CVE list: the records of `internal/security/testdata/cve-conditions/` (`CVE-2099-1001` to
  `CVE-2099-1006`) and `internal/security/testdata/cve/` (`CVE-2024-0002`, `CVE-2024-3400`,
  `CVE-2024-6387`, `CVE-2025-1000`), read by the CVE list's reader; and three records written in
  the test (`fixtureRecords`): `CVE-2021-44228` and `CVE-2013-4011` (real CVEs that the KEV and
  Metasploit files name, their texts shortened for the fixture), and `CVE-2099-1007`, whose names
  are written in each odd way the contract carries.
- The NVD: `internal/security/testdata/nvd-2024.json` and two items written in the test
  (`fixtureNVD`, of `CVE-2099-1002` and `CVE-2099-1004`), read by the NVD's reader. The version
  of both lists is recorded with `SaveSecFeed`, which closes the two marks the migration opened.
- KEV, Exploit-DB and Metasploit: `kev.json`, `exploitdb.csv` and `metasploit.json` of
  `internal/security/testdata/`, fetched by their own readers from a server of the test.
- EPSS and PoC-in-GitHub: written in the test (`fixtureEPSS`, `fixturePoC`), there being no file
  of either under `internal/security/testdata/`.
- The names for search: built once (`BuildSecNames`).
- Then, by SQL, after the names were built: `sec_cves.record_hash` of `CVE-2025-1000` and
  `sec_nvd.item_hash` of `CVE-2099-1002` are emptied, as a migration that clears the marks
  leaves a record and an NVD item not read since. This is not for determinism; it is the case of
  a CVE whose rows are pending a reimport (see below).

Several lists name CVEs the CVE list does not have (the NVD's `CVE-2024-0001`, EPSS's
`CVE-2024-0001`, Exploit-DB's `CVE-2009-3699` and `CVE-2021-45046`, Metasploit's `CVE-2007-4387`
and `CVE-2009-1234`): their rows are left out, as the contract says (every row names a CVE of a
`cves-<year>` part). `names` and `vendors` are published whole.

## The parts

| part | rows | bytes |
| --- | ---: | ---: |
| `affected-2013` | 2 | 221 |
| `affected-2021` | 3 | 275 |
| `affected-2024` | 4 | 327 |
| `affected-2099` | 9 | 427 |
| `configurations-2024` | 1 | 330 |
| `configurations-2099` | 3 | 379 |
| `cve-names-2013` | 1 | 85 |
| `cve-names-2021` | 1 | 111 |
| `cve-names-2024` | 3 | 146 |
| `cve-names-2025` | 2 | 99 |
| `cve-names-2099` | 10 | 151 |
| `cves-2013` | 1 | 326 |
| `cves-2021` | 1 | 358 |
| `cves-2024` | 3 | 649 |
| `cves-2025` | 1 | 334 |
| `cves-2099` | 7 | 613 |
| `epss` | 4 | 141 |
| `exploit-levels` | 4 | 161 |
| `exploits` | 3 | 753 |
| `kev` | 2 | 249 |
| `matches-2024` | 4 | 253 |
| `matches-2099` | 9 | 323 |
| `names` | 11 | 421 |
| `refused` | 4 | 220 |
| `vendors` | 5 | 153 |

Every one of the twelve kinds is there, the yearly ones in five years (2013, 2021, 2024, 2025,
2099; not every kind in every year: `cves-2025` has no `matches-2025` beside it, see below).

## The cases of the contract, and where each is

| case | where |
| --- | --- |
| every one of the twelve kinds of part | the table above |
| two years or more | `cves-2013`, `-2021`, `-2024`, `-2025`, `-2099` |
| a match with `version_form` `any` | `CVE-2024-6387` (`matches-2024`, `cna` 0) |
| a match with `version_form` `na` | `CVE-2099-1007` (`cna` 0, `cpe:2.3:h:acme:router:-:…`) |
| a match with `version_form` `value` | `CVE-2024-6387` (`nvd` 1, `4.4` with `update` `p1`) |
| a `value` decoded from an escaped version | `CVE-2099-1007` (`cna` 2: `1.0\+build` as written, `1.0+build` published) |
| a match with `version_form` `pattern` | `CVE-2099-1007` (`cna` 1, `1.*`) |
| a match with `configuration_ord` | `CVE-2024-6387` (`nvd` 0 to 2) |
| a match with `affected_entry` | `CVE-2024-6387` (`cna` 0); also `CVE-2099-1002`, `CVE-2099-1003` (`adp`) |
| a kept configuration with an `AND` and a match that is not vulnerable | `CVE-2099-1004` (`cna` 1, `nvd` 0: Gadget on Windows) |
| a kept configuration with a negated node | `CVE-2024-6387` (`nvd` 0) |
| a kept configuration with an unreadable match | `CVE-2024-6387` (`nvd` 0: `cpe:2.3:a:*:broken:…`) |
| a kept configuration with a match whose `unreadable` is `(no criteria)` | `CVE-2099-1007` (`cna` 0) |
| a refused name that stood in a configuration | `CVE-2024-6387` (`nvd` 0, `configuration_ord` 0) |
| a refused name from an `affected` entry's list | `CVE-2024-6387` (`cna` 0, `affected_entry` 0: `cpe:/a:broken`) |
| a refused name that was only a requirement (`vulnerable` false) | `CVE-2099-1007` (`cna` 1) |
| a refused name with no criteria (`(no criteria)`) | `CVE-2099-1007` (`cna` 0) |
| a CVE with `record_pending` true | `CVE-2025-1000` |
| a CVE with `nvd_pending` true | `CVE-2099-1002` |
| an `affected` row with `named` false | `CVE-2099-1003` (its two ADP rows) |
| an `affected` row with `platforms` | `CVE-2099-1001` (also `CVE-2099-1005`'s Gadget) |
| an `affected` row with `changes` | `CVE-2099-1001` (also `CVE-2099-1005`: a change the record wrote oddly, published as `{"at":"","status":"unknown"}`) |
| a rejected CVE | `CVE-2024-0002` (also `CVE-2099-1006`) |
| a CVE with SSVC | `CVE-2024-3400` |
| a CVE with an NVD score | `CVE-2024-6387` (also `CVE-2099-1002`, `CVE-2099-1004`) |
| a CVE with a score of its record's ADP | `CVE-2025-1000` (`cvss_source` `adp`) |
| a KEV entry with `due_date` | `CVE-2024-6387` |
| a KEV entry without `due_date` | `CVE-2021-44228` |
| an exploit of Exploit-DB | `CVE-2021-44228` |
| an exploit of Metasploit | `CVE-2013-4011` |
| an exploit of PoC-in-GitHub | `CVE-2024-6387` |
| `<`, `>` and `&` written as they are | `CVE-2024-6387` (the `details` of its PoC-in-GitHub exploit; also Metasploit's of `CVE-2013-4011`) |
| every row names a CVE of a `cves-<year>` part | every part; the rows of the CVEs above that the CVE list lacks are left out |

### The two pending CVEs

`CVE-2025-1000`'s record and `CVE-2099-1002`'s NVD item are marked as not read since the last
upgrade (their hashes emptied by SQL, after the names were built). Their rows of that source are
in the database (the test checks it) and in no part: `CVE-2025-1000` has no `cna` or `adp` row in
any `matches`, `configurations`, `affected` or `refused` part (so `matches-2025` and
`affected-2025` do not exist), and `CVE-2099-1002` has no `nvd` row in any of them (its record's
`cna` rows stay). Both CVEs stay in their `cves-<year>` part with the mark set. (PulsarCatalog keeps the counts,
one record and one NVD item left out, with its stored set; they are not in the pointer.)

Their names were built before the marks were set, so `cve-names-2025` and `cve-names-2099` still
hold the names that came from the pending rows (`CVE-2025-1000`: acme widget and acme widget pro).
A reader shows such a CVE as pending ("Applicability data pending reimport"), never as "no CPE
data", and never matches it as unrestricted, whatever names it finds for it.
