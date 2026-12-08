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
- An icon's bytes never change under a name a reader may have cached.
- No size limit on an icon and no other made-up limit.
- Nothing new on a page, in an answer or in a log that is a secret.

## What is built

### PulsarCatalog collects

- Table `icon_files`: `kind` (`product` | `vendor`), `name` (the file name the definitions
  use, for example `Nginx.svg`, `adobe.svg`), `source`, `sha256`, `bytes`, `content_type`,
  `data`; one row per kind and name. *(my call: the files live in Postgres, as the newest
  version's file does, so every target gets the same bytes, a target added later gets all of
  them, and a restore brings them back. About 70 MB in the database; a dump grows by about
  28 MB.)*
- The Wappalyzer import keeps `src/images/icons/<name>` of every icon a technology names, from
  the archive it already unpacks (kind `product`).
- The companycollect import also reads the vendors' logos (`custom/icons/vendors/<file>`, the
  names in `vendors.json`; kind `vendor`), and `make import-companycollect` copies that folder
  with the six files.
- When two sources bring the same kind and name, the order is own definitions, companycollect,
  Wappalyzer (the order the fields already have). An icon is SVG or PNG by its file name, as
  today; a file whose start is not that type is left out and named in the import's report.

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
  Which objects a target holds is recorded per target; "Push now" looks at the target's
  `v1/icons/` listing and uploads what is missing.
- The Publishing page shows, per target, icons pushed of icons total.
- The first push to a target uploads about 7,150 objects one after another; its time is
  measured on the first real push and written next to the code (no parallel uploads and no
  limit before that measurement).

### PulsarProtect takes them from the catalogue bucket

- After a load, a task copies the loaded version's icons into its assets store: kind
  `product` to `software-icons/<name>`, kind `vendor` to `provider-icons/<vendor key>.<ext>`
  (a vendor's key is a provider's slug). It fetches `v1/icons/<sha256>.<ext>` only for a name
  it does not hold with that sha256, checks the sha256 and the size of what it got, and
  removes nothing a living product or vendor still names.
- Its copy of vendor logos from companycollect's `technology-icons` bucket
  (`internal/providericons` sync, `PP_PROVRECON_ICONS_BUCKET`) goes away, and the 1 MB limit
  with it: the size of each icon is known from the list.
- The icon routes and the admin's "icons missing" list stay as they are.

### Not in this step

companycollect keeps filling its own `technology-icons` bucket for its backoffice; it moves
to PulsarCatalog's output with the next steps.

## Tests that must exist

- The Wappalyzer import keeps exactly the icons technologies name, with the right bytes; the
  companycollect import keeps the named logos; a file that is not SVG or PNG by its start is
  left out and reported; the source order decides a clash.
- The snapshot's `icons` list is sorted, complete, and changes the content hash when one
  icon's bytes change; the fixtures are rebuilt and both repositories' copies agree.
- A push uploads only objects the target lacks, in the order icons, version, pointer; a push
  that stops while uploading icons leaves the old pointer; a second target and a target added
  later get every icon; "Push now" repairs a deleted icon object.
- An icon of 1,419,324 bytes and a larger one go through whole, end to end.
- PulsarProtect: after a load the store holds every named icon under its name with the right
  bytes; an icon whose sha256 or size does not match is refused and reported; an unchanged
  icon is not fetched again; a changed icon replaces the old file; nothing a living product
  names is removed; the vendor logo route serves the catalogue's logo.
- No answer, log line or page carries a bucket name, an endpoint or a key.

## Left to the builder

Table and column names, the migration numbers on both sides, the task's name and wiring in
PulsarProtect, how the per-target record of pushed icons is kept, the report texts.
