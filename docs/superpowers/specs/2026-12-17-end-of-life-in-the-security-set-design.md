# End-of-life in the published security set: the eighth list, format v2

It changes the contract of `2026-12-14-security-data-in-pulsarprotect-design.md` ("The published
set (the contract)") and that design's non-goal "end-of-life data". Everything that design says
and this one does not change stands.

## Why

The owner looked at what PulsarCatalog publishes (2026-12-17) and found that end-of-life, which
PulsarCatalog imports every day beside the other lists, stays behind in its admin: "this means
that we need to push everything". What PulsarCatalog imports about security is to reach
PulsarProtect as one set, so that nothing PulsarProtect may later show has to be fetched some
other way.

## Decided by the owner (2026-12-17)

- End-of-life is published. It is **an eighth list in the same set** ("yes, eighth list in the
  same set"), not a publication of its own.
- The outline was shown to him and approved: the set waits for an end-of-life import as it waits
  for the other seven; PulsarProtect's load gets tables for it; the format's name goes to v2 and
  PulsarProtect reads only v2.

He did not say what PulsarProtect does with the data once it is loaded. *(my call)* It is
published and loaded now; whether and where a customer sees it is decided with the customer
pages (plan B3). Nothing in this design shows it to a customer.

## Goals

- A made set carries every end-of-life row PulsarCatalog holds, read in the same view of the
  database as the other lists.
- PulsarProtect loads those rows into tables of its own with the rest of the set, in the same
  transaction, under the same rules (a part is loaded whole or not at all; an absent part is
  that kind without rows).
- The two sides change together: after both are on v2 a load works with nothing done by hand,
  also on a database or a bucket that held v1.

## Non-goals

- Showing end-of-life in PulsarProtect: no customer page, no customer API, no line on an
  inventory entry. Plan B3 decides.
- Matching end-of-life to a company's software (by CPE name or otherwise).
- Issues, alerts, e-mails, scores or events from it, and anything over MCP (as the first design).
- The Nuclei templates: they keep their own publication.
- The full CPE dictionary: the set carries the names the lists use, as before.
- Reading v1 in PulsarProtect beside v2. No v1 set was ever published outside a development
  machine.

## Anti-goals

- A reader must never take "end-of-life was not loaded" for "this product has no end-of-life
  date": a set without `feeds.eol` is not a set (the pointer is refused), and the loaded state
  says which set the tables are from.
- A target or a database that holds v1 must not stay broken until someone deletes something by
  hand.
- The existing parts' bytes must not change for the same rows: a target and a PulsarProtect that
  hold them keep them (same SHA-256, nothing uploaded or downloaded again but the pointer and
  the new parts).

## Approaches

- **A. An eighth list in the same set, format v2 (chosen by the owner).** One pointer, one view of
  the database, one load. It costs a new format name on both sides and a fixture made again.
- **B. A publication of its own** (`v1/eol/…`): the set stays as it is, but PulsarProtect gets a
  second loader, task and schedule, and PulsarCatalog a fourth thing to push, for about 10,000
  rows.
- **C. New parts inside v1.** Refused: the contract says a change of any part's shape is a new
  format, and PulsarProtect's reader on `main` refuses a pointer with a part it does not know.

## The contract, as it changes

### The pointer

- `format` is `pulsarcatalog-security/v2`. The object keys do not move: `v1/security/latest.json`
  and `v1/security/parts/<sha256>.jsonl.gz` (the `v1` there is the layout of the bucket, not the
  format of the set).
- `feeds` has eight keys, in this order: `cvelist`, `nvd`, `kev`, `epss`, `exploitdb`,
  `metasploit`, `pocgithub`, `eol`. `eol` has `version` and `imported_at` like the others. Its
  version is the SHA-256 (hex) of the source's whole answer, as the importer records it.
- Everything else of the pointer is as in v1. A pointer is whole only with all eight.

### Three new parts

Whole kinds (one part each, no year), *(my call: three, one for each table on both sides, where
the outline said two; PulsarProtect's load is one kind to one table, and the CPE names are
wanted as rows to join on, not as a list inside a product)*:

| Part | A row | Sorted by |
|---|---|---|
| `eol-products` | `name`, `label`, `category`, `link` | `name` |
| `eol-cpes` | `name`, `part`, `vendor`, `product` | `name`, `part`, `vendor`, `product` |
| `eol-releases` | `name`, `ord`, `cycle`, `label`, `release_date`, `eol_from`, `eoas_from`, `is_eol`, `is_maintained`, `is_lts`, `latest`, `latest_date` | `name`, `ord` |

- The fields are the columns of `sec_eol_products`, `sec_eol_cpes` and `sec_eol_releases`, all of
  them, in that order.
- They are written by the format's existing rules: a text is always written; the four dates
  (`release_date`, `eol_from`, `eoas_from`, `latest_date`) are `YYYY-MM-DD` and left out when
  NULL; the three booleans are always written; `ord` is a number, always written.
- `eol-cpes.vendor` and `.product` are in the form `sec_eol_cpes` holds them (what
  `cpe.ParsePrefix` gave). The contract says which form that is in the words it uses for
  `matches.vendor` and `.product`; if the two forms differ, it says so.
- These rows name no CVE. The rule "every row names a CVE of a `cves-<year>` part of the same
  set" gets them as an exception, beside `names` and `vendors`.
- A part is made only when its kind has rows (as every part). The pointer is valid without them;
  a reader takes an absent part as that kind without rows.

### What a reader may rely on (added)

- Every `name` of `eol-cpes` and of `eol-releases` is a `name` of `eol-products` in the same set.
- `(name, ord)` is unique in `eol-releases`, and `ord` is the release's place in the source's
  list (the source lists the newest cycle first).
- `is_eol` and `is_maintained` are what the source said when it was read, not what is true on
  the day a reader shows them. A reader that says "end of life" must also compare `eol_from`
  with its own today, as PulsarCatalog's admin does (`is_eol || eol_from <= today`). This is a
  note for plan B3; nothing here shows the fields.
- Also for plan B3: the first design's table "Terms of the sources" has no line for
  endoflife.date. It needs one before a customer is shown this data.

## PulsarCatalog

- **The format package** gets the format's new name, `eol` in the lists, the three kinds and their
  rows. `Maker` stays, unless the build finds that an existing part's bytes change.
- **The make** reads the eighth list's version and the three kinds in the same view as the rest.
  The set waits with the existing sentence when end-of-life was never imported ("the list eol
  was never imported"). End-of-life is replaced whole in one transaction by its importer, so it
  needs no mark of an import that is not whole.
- **A new make when end-of-life changes**: the lists' versions are compared as before, so an
  end-of-life import with another answer makes a set at the next tick. With the daily imports
  that is the make the other lists cause anyway.
- **A stored v1 set** cannot be read as v2: the existing path makes it again at the next tick.
- **A target that holds a v1 pointer** *(my call)*: a pointer whose `format` is exactly
  `pulsarcatalog-security/v1` is an older set of this program and is written over like a target
  that holds none. Its parts that the new pointer does not name are deleted by the usual
  clean-up; they need not be kept for a reader, because no reader of v1 remains. Any other
  pointer that cannot be read is still never written over. Without this, a development target
  pushed to before the upgrade fails at every tick until its pointer is deleted by hand.
- **Texts**: the Publishing page's note on what a target that takes the security data is written
  names end-of-life; the operator's notes say eight lists and name the eighth; the first design
  (non-goal, "not in this set", the contract's section) is brought in line, in both
  repositories' copies.
- **The fixture** (`testdata/published-security`) is made again by `make security-fixture`, as v2,
  with end-of-life rows that show: a product with two CPE names; a product with none; a release
  with all four dates; a release with no date and `is_eol` true; a release with `eol_from` in
  the future and `is_eol` false; an LTS release; a release without `latest`. Its README is
  brought in line (format, parts, lists, kinds, the rule's exception). This is the one fixture
  that is changed on purpose: it is the format's example and the format changes.

## PulsarProtect

- **The reader** (`internal/secfmt`) reads `pulsarcatalog-security/v2` only: eight lists, the
  three kinds, each row read as strictly as the others. A v1 pointer in a bucket is "another
  format": the sync fails with `format_unsupported` as today, and what is loaded stays.
- **Three tables** in a new migration, with the columns of the three parts and the `part_name`
  column and index every loaded table has: `sec_eol_products` (key `name`), `sec_eol_cpes` (key
  `name, part, vendor, product`), `sec_eol_releases` (key `name, ord`; the four dates `DATE`,
  NULL when absent). No foreign keys, as the other loaded tables. They are left out of a backup
  by the existing `sec_*` rule.
- **A database that loaded a v1 set** *(my call)*: the migration deletes the one row of
  `sec_loaded_set`. The loaded parts and their rows stay, so the next sync downloads the pointer,
  the three new parts and whatever else changed, and the admin page says "not loaded" for the
  minutes between instead of failing on a pointer it cannot read. The down migration drops the
  three tables, deletes the three kinds' rows of `sec_loaded_parts` (an older build's load would
  stop at a loaded part of a kind it does not know) and does not bring the row back; the next
  sync does.
- **The admin page** of the security data shows eight lists. End-of-life's version is a
  64-character hash; how much of it the page shows is the builder's, as for the other lists.
- **Docs**: the operator's notes say eight lists and get the line for `format_unsupported` that
  their table of failures lacks.
- **The fixture** is the byte-for-byte copy of PulsarCatalog's new one; the tests that pin its
  numbers (parts, rows, kinds, lists) follow.
- **Plan B2** (the match, not started) is written against migrations 0172 and 0173 and 21 `sec_`
  tables: its numbers move by one migration and three tables when it starts.

## Order and rollout

1. PulsarCatalog, on its own branch: the format, the make, the v1 pointer on a target, the
   fixture, the texts.
2. PulsarProtect, on its own branch, from the fixture step 1 made: the reader, the tables, the
   load, the admin page, the docs.

Each is a plan of its own. Between the two, a PulsarProtect on v1 that meets a v2 set fails its
sync with `format_unsupported` every 15 minutes and keeps what it has; nothing is deployed, so
only a development machine sees it.

## What is checked at the end

- In PulsarCatalog, on a throwaway database with the real lists: a make gives the three new
  parts with the rows of the three tables (counted), and every part of the other kinds has the
  SHA-256 it had before the change.
- In PulsarProtect: that set loads, the three tables hold the same counts, and a second sync
  downloads nothing.
- The owner's own check in `pulsarcatalog-dev` (import the lists, switch the security data on,
  push) is his to press; nothing here writes to that database.

## Measured during the build

On 2026-12-17, read only, on the development database, which held a v1 set made that day from
the lists as they still were (448,783 CVE records among them): this branch's read of the set's
rows, its parts built in memory and compared with the stored v1 pointer.

- All 146 parts of the v1 set came out the same: name, SHA-256, bytes and rows. None differed.
- Three parts are new: `eol-products` 490 rows and 7,852 bytes, `eol-cpes` 313 rows and 3,958
  bytes, `eol-releases` 9,573 rows and 222,004 bytes; 10,376 rows and 233,814 bytes together.
- The three parts' row counts equal the three tables' counts, counted on the same day: 490
  products, 313 CPE names and 9,573 releases.
- The read of every kind took 44 s.

Not run on the real lists: a whole make with its writes (keeping the parts, storing the set) and
a push. The plan's throwaway copy was not made: the lists take 3.5 GB and the tests' Postgres
has 512 MB. The fixture's tests run the make and the push.

## Left to the builder

- The names of the row types and of the migration; where the new rows sit in the order the make
  reads the kinds.
- Whether `Maker` has to be raised (only if an existing part's bytes change).
- Whether the v1 pointer's parts are deleted at the first clean-up or one set later.
- The exact new wording of the texts and of the contract's section.
