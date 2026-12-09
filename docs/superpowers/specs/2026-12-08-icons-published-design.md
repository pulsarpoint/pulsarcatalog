# Icons: PulsarCatalog collects the icon files and publishes them with the catalogue

Short design. First of three steps toward "what PulsarCatalog publishes is complete" (then:
PulsarCatalog owns companycollect's six files; then address ranges, stage 3). One step at a
time, each finished and tested before the next (owner, 2026-12-08).

## Why

The published catalogue carries only each product's and vendor's icon file name. The files
come from somewhere else on each reader's side, and one of those ways is gone: PulsarProtect's
software icons arrived with its own Wappalyzer sync, which stage 2b removed, so a new
technology gets no icon. The owner wants the published output to be complete, so the icon
files are published by PulsarCatalog too.

## How companycollect does it today (the model, read 2026-12-08)

Its weekly Dagster job (`technology_catalog/icons.py`) finds each technology's icon file (a
frozen Wappalyzer extension bundle in the repository, then `custom/icons`, then GitHub raw of
`enthec/webappanalyzer` pinned to a commit) and each vendor's logo (`custom/icons/vendors`,
named in `vendors.json`), and uploads them to the RustFS bucket `technology-icons` as
`icons/<technology slug>.<ext>` and `icons/vendors/<vendor>.<ext>`, skipping an object whose
size is already the same. The object key goes into the ClickHouse catalogue row; the
backoffice serves icons through a proxy; PulsarProtect copies `icons/vendors/*` from there.

## Measured (2026-12-08)

- `enthec/webappanalyzer` `main`, the archive PulsarCatalog's Wappalyzer import already
  downloads: 29.1 MB, 85 MB unpacked. 7,725 technologies, 7,527 name an icon; 7,019 distinct
  icon files, every one present, none unused; 69,162,342 bytes together (27.5 MB gzipped);
  median 2,101 bytes; the largest 1,419,324 bytes; 40 are over 256 KB, 3 over 1 MB.
- companycollect's vendor logos: 183 vendors, 132 name a logo, all present; the largest
  465,602 bytes; 1.3 MB together.

## Measured (2026-12-08, with icons)

One real version built with this step's code (`internal/catalog/measure_build_test.go`, tags
`fixtures,measure`) in a throwaway database of the tests' Postgres on the LAN, from
`enthec/webappanalyzer` `main` (commit `4efc7afc`, src/ unpacked from the 29,103,378-byte
archive), the companycollect checkout of 2026-12-08 (its six files and 132 logos) and
`definitions/`: 7,802 products (living and retired) and 183 vendors; the icon list has 7,151
entries (7,019 product icons, 132 vendor logos) naming 7,014 distinct objects of 69,148,210
bytes together, with no warning from either reader. The snapshot's JSON is 5,374,825 bytes, of
which the icon list is 1,150,501 (4,224,324 without it); the version file (gzip level 9) is
1,197,791 bytes. Building the snapshot took 606 ms and the whole make (build, compare, gzip,
record) 1.3 s. The icon tables (`icon_blobs` and `icon_refs`, with their indexes and TOAST)
take 47,472,640 bytes in the database for the 69 MB of files (Postgres compresses the SVGs); the
whole database grew 106.7 MB over an empty one with every import, the merge and the version.
The first Wappalyzer import with its icons took 9.4 s (the records alone 0.9 s; one statement
per blob had taken 40 s), its merge 4 s; during that import the process's Go heap in use rose
from 78 MB (the batch read) to at most 273 MB, its memory from the OS to at most 404 MB (peak
resident size 400 MB), against Postgres's 1 GB ceiling on the one array value. Every one of the
7,019 icon files and 132 logos passes the SVG/PNG start check (an SVG starts with `<?xml`,
`<svg`, `<!DOCTYPE svg` or `<!--`). With PulsarProtect's registry baseline imported too:
7,846 products, 200 vendors, JSON 5,581,845 bytes, version file 1,215,379 bytes (the file
PulsarProtect's `catalogueMaxSnapshotBytes` is to be set from). The size of a dump with the
icons was not measured.

## Decided by the owner

- The work goes one step at a time; icons first.
- "We need to make that work on the pulsarcatalog": PulsarCatalog collects and publishes the
  icon files (approach A). Copying technology icons from companycollect's RustFS bucket into
  PulsarProtect (B) keeps companycollect's job as the source; links to GitHub in the published
  file (C) break when the fork moves or GitHub does not answer.
- No size limit on an icon: PulsarProtect's 256 KB cap dropped 40 real icons and is removed
  (merged 2026-12-08).

## Anti-goals

- A reader must never see a version that names an icon file its bucket does not hold yet.
- An icon object in a target never changes: its name is its content. On PulsarProtect's side,
  where an icon is served under its file name, the address carries the content's version, so
  a browser never keeps old bytes under an address it may have cached.
- No size limit on an icon and no other made-up limit.
- Nothing new on a page, in an answer or in a log that is a secret.

## What is built

### PulsarCatalog collects

- Two tables. `icon_blobs`: one row per content (`sha256`, `bytes`, `content_type`, `data`).
  `icon_refs`: which content a name has (`kind` `product` | `vendor`, `name` — the file name
  the definitions use, for example `Nginx.svg`, `adobe.svg` —, `source`, `sha256`). A blob is
  removed only when no ref names it and the newest published version does not list it, so an
  import that changes `Foo.svg` while that version is still being pushed cannot take the bytes
  away from the push, and the same content named twice is stored once. *(my call: the files
  live in Postgres, as the newest version's file does, so every target gets the same bytes, a
  target added later gets all of them, and a restore brings them back. About 70 MB in the
  database; a dump grows by about 28 MB.)*
- The newest published version's icon list is kept beside its file (the push and the pruning
  read it from a table, not out of the gzip).
- The Wappalyzer import keeps `src/images/icons/<name>` of every icon a technology names, from
  the archive it already unpacks (kind `product`).
- The companycollect import also reads the vendors' logos (`custom/icons/vendors/<file>`, the
  names in `vendors.json`; kind `vendor`), and `make import-companycollect` copies that folder
  with the six files. Its fingerprint also covers the logo files' bytes, so a logo changed
  alone gives a new source version and is published.
- When both sources bring the same kind and name, companycollect's wins (the order the fields
  already have). Icons of PulsarCatalog's own definitions are not part of this step: they come
  with the step in which PulsarCatalog owns companycollect's files. An icon is SVG or PNG by
  its file name, as today; a file whose start is not that type is left out and named in the
  import's report.
- Built (2026-12-08): icons do not go through the merge. An import stores its source's icon
  refs in its own transaction, and the next version lists them, also when that import's merge
  failed: such a version carries the new commit's icon bytes while its `sources` still names the
  source version merged before. This touches only traceability (which source version an icon
  came from); readers are not affected, since every listed icon's bytes are in the target and
  named by their sha256.

### What is published

- Each icon file is an object of its own, named by its content: `v1/icons/<sha256>.<ext>`.
  It never changes and is uploaded to a target once.
- The snapshot (format `pulsarcatalog/v1`, extended in place: no reader is deployed yet) gets
  a list `icons`: `kind`, `name`, `sha256`, `bytes`, `content_type`, sorted. Products and
  vendors keep their `icon` name; a reader joins by kind and name. The list is part of the
  content hash, so a changed icon makes a new version. *(my call: one list, not fields on
  every product, so a reader's copy is one loop.)*
- A push to a target uploads the icon objects the target does not hold yet, then the version
  file, then the pointer; the pointer moves only when every icon of that version is there.
  - Which objects a target holds is recorded per target, as each object is uploaded: a push
    that stops resumes where it was, and the page can show its progress.
  - That record is cleared when the target's endpoint, bucket or prefix changes (the same
    moment its pushed version is reset): a new place holds nothing.
  - "Push now" lists the target's `v1/icons/` and uploads what is missing, also when the
    pointer already names the newest version.
  - A push of version N that finds one of N's icons gone, because a newer version was made
    meanwhile and the blob only N listed was removed, does not fail: it goes on to the newer
    version at once (as a push already does when the version moved under it).
- The Publishing page shows, per target, icons pushed of icons total.
- The first push to a target uploads about 7,150 objects one after another; its time is
  measured on the first real push and written next to the code (no parallel uploads and no
  limit before that measurement).
- The list makes the version file larger (about 7,150 entries with a sha256 each). The real
  file is measured again with the list in it, and PulsarProtect's limit on the file a pointer
  may name (`catalogueMaxSnapshotBytes`, 4 × the measured 874,952 bytes today) is set from the
  new measurement together with the fixtures.

### PulsarProtect takes them from the catalogue bucket

**Changed 2026-12-09 (the owner):** PulsarProtect does not copy the icons. When an icon is asked
for, it reads `v1/icons/<sha256>.<ext>` from the catalogue bucket directly, finding the object by
kind and name in the loaded version's `icons` list. Nothing changes in what PulsarCatalog
publishes (the list, the objects, their names, the order icons → version file → pointer). What
follows from it on this side: a reader fetches an icon object on demand for as long as a version
is loaded, so an icon object, once pushed, is never deleted from a target (the push only writes;
nothing in PulsarCatalog deletes from a target, and removing a target leaves its bucket as it
is); and the reader's key on the target needs GET of `v1/icons/*` beside `v1/latest.json` and
`v1/versions/*` (LIST is needed only by the push's own key, for Push now's repair). The text
below, about copying into PulsarProtect's assets store, is superseded; it is kept for the
record.

*Superseded (2026-12-09):*

- A load stores the version's icon list with the other `cat_` tables.
- After a load, a task copies the icons into its assets store: kind `product` to
  `software-icons/<name>`; kind `vendor` to `provider-icons/<vendor key>.<ext>` for every
  vendor of the version that names that logo (the vendor is found by its `icon` name, not by
  the file's name; a logo two vendors share is stored for each). It fetches
  `v1/icons/<sha256>.<ext>`, checks the sha256 and the size of what it got, and removes
  nothing a living product or vendor still names.
- What it holds is recorded in a table of its own (kind, name or vendor key, sha256). The
  store's listing gives no sha256 (only an MD5, and not always), so that table is the record
  of the content, and the listing only says whether the file is still there: an icon is
  fetched when the table has no row with that sha256, or the listing lacks the file.
- When a vendor's logo changes its type (`foo.svg` to `foo.png`), the file of the other type
  for that vendor is deleted: left behind, the `.svg` would be served forever.
- When the task changed a file it sends a reload signal, so every app server forgets the
  software icons it cached and reads the providers' icon list again. Between a load and the
  end of the copy a new icon may answer "not found" for a moment (that answer is kept for a
  minute at most and forgotten at the signal).
- A software icon's address carries its content's version, `/api/software/icons/<name>?v=<first
  12 of the sha256>`, as a provider icon's already does, so the day-long browser cache never
  shows old bytes. The version in the address is the sha256 of what the assets store holds
  (the task's own record, read again at the reload signal), never the one the loaded version
  asks for: between a load and the end of the copy the store still has the old bytes, and an
  address with the new version would let a browser keep the old bytes under it for a day.
- Its copy of vendor logos from companycollect's `technology-icons` bucket
  (`internal/providericons` sync, `PP_PROVRECON_ICONS_BUCKET`) goes away, and the 1 MB limit
  with it: the size of each icon is known from the list.
- The admin's "icons missing" list covers both kinds: products and vendors that name an icon
  the store does not hold.

### Order of the two deploys

PulsarProtect's reader refuses a field it does not know. So the PulsarProtect that is deployed
(its deploy 1 has not happened yet) must already read the `icons` list before PulsarCatalog
pushes a version that has one; a version without the list is still accepted by the new
reader. The deploy runbook says so.

### Not in this step

companycollect keeps filling its own `technology-icons` bucket for its backoffice; it moves
to PulsarCatalog's output with the next steps.

## Tests that must exist

- The Wappalyzer import keeps exactly the icons technologies name, with the right bytes; the
  companycollect import keeps the named logos; a file that is not SVG or PNG by its start is
  left out and reported; companycollect's icon wins a clash; a logo changed alone changes the
  companycollect fingerprint.
- The same content under two names is one blob; an import that changes a name's content
  while the newest version still lists the old one keeps the old blob until a newer version is
  published; a blob nothing names any more is removed.
- The snapshot's `icons` list is sorted, complete, and changes the content hash when one
  icon's bytes change; the fixtures are rebuilt and both repositories' copies agree.
- A push uploads only objects the target lacks, in the order icons, version, pointer; a push
  that stops while uploading icons leaves the old pointer and resumes without uploading again
  what is recorded; a second target and a target added later get every icon; a target moved to
  another bucket or prefix gets every icon again before its pointer moves; "Push now" on a
  target that is up to date repairs a deleted icon object.
- A push of a version that is replaced while it uploads icons, one of which is removed, goes
  on to the newer version and ends pushed.
- An icon of 1,419,324 bytes and a larger one go through whole, end to end.
- *(Superseded 2026-12-09 with the copy, see "PulsarProtect takes them from the catalogue
  bucket"; PulsarProtect's tests follow its new reading.)* PulsarProtect: after a load the store holds every named icon under its name with the right
  bytes; an icon whose sha256 or size does not match is refused and reported; an unchanged
  icon is not fetched again; a file deleted from the store is fetched again although the
  table has its row; a changed icon replaces the old file, and its address changes only once
  the new file is in the store (a request between the load and the copy gets the old address
  and the old bytes); a vendor
  logo that changes its type leaves no file of the old type; a logo is stored for the vendor
  that names it, whatever the file is called; nothing a living product names is removed; the
  reload signal is sent when a file changed and every server then serves the new icon; the
  admin lists a missing vendor logo.
- A snapshot without an `icons` list is still read; the limit on the snapshot's size follows
  the new measurement.
- No answer, log line or page carries a bucket name, an endpoint or a key.

## Left to the builder

Table and column names, the migration numbers on both sides, the task's name and wiring in
PulsarProtect, how the per-target record of pushed icons is kept, the report texts.
