# Nuclei templates in PulsarCatalog

Since 2026-12-17 a location's templates are switched on their own and shown as a target of their own; see `2026-12-17-three-targets-in-one-location-design.md`, which changes how a target is switched and shown below. The switches were removed the same day (a location always takes all three; see its `Changed on 2026-12-17: no switches`).

Design note, 2026-12-14. Project 2 of three (1: exploit evidence, merged 2026-12-14; 3: Nuclei
scanning in PulsarProtect). Written from the conversations with the owner on 2026-12-13 and
2026-12-14. Revised on 2026-12-14 after the review in
`2026-12-14-nuclei-templates-design-review.md`; what each finding changed is listed at the end.
Lines marked *(my call)* are choices the owner did not make; the ones that matter most are
gathered under "Open for the owner". **Approved by the owner on 2026-12-14 as written**,
including: no exploit level from templates, and the deletion of old archives from a target.

## Why

PulsarProtect is to scan customers' hosts with Nuclei (project 3). Nuclei runs templates: small
YAML files, each one check. They come from several public collections of very different trust:
ProjectDiscovery's official set, a WordPress set generated from Wordfence data, and others. The
owner wants PulsarCatalog to be the one place where these collections are collected, read and
decided on, so that a scanner only ever gets templates somebody chose to give it.

## Decided by the owner (2026-12-13, 2026-12-14)

1. Templates live in PulsarCatalog, scanning in PulsarProtect.
2. Templates get tables of their own; they are not rows of the exploits table.
3. A menu section of its own.
4. Several template sources can be added and imported. The official set and the WordPress set
   are separate sources.
5. A template's information and its content can be opened and read in the admin.
6. Each template can be allowed or disallowed. Only allowed templates are published to the
   storage targets (S3).
7. Admin first.

Still in force: an allow or disallow is a person's work and must be in the backup; nothing here
is given to agents over MCP.

## Goals

- An admin adds a source, imports it, and sees every template it holds with what the template
  says about itself and its exact content.
- For every template the admin can tell at a glance whether it is published and why.
- The published set changes only by an import or by a person's decision, and a decision reaches
  the storage targets within minutes.
- What is published runs in Nuclei exactly as the source wrote it, signatures included.

## Not goals

- Scanning, and choosing which templates run against which host (project 3).
- Writing, editing or uploading templates in the admin. A team's own templates come in as one
  more source (a private repository with a token).
- Running Nuclei in PulsarCatalog, for validation or anything else.
- Checking a template's signature. PulsarCatalog records whether a signature line is present;
  Nuclei checks it.
- Publishing workflows (207 in the official set). A workflow runs other templates by path, so
  it is only as reviewed as everything it names. They are imported and shown, and not
  published *(my call)*.
- Saying which target may receive which source. A target that takes templates takes every
  publishing source's.
- A verdict about exploits. A template that names a CVE is shown on that CVE's page as a check
  that exists; it changes no exploit level, headline, filter or count.
- A view of what changed between two versions of a template (the page links to the source's
  history).
- Anything over MCP or for client keys.

## What would make this a failure even if it works

- **A template nobody chose reaches a scanner.** A source is somebody else's repository. A
  template that runs code on the scanner's own machine, or that changes or breaks the target,
  must not be published because a repository gained a file overnight.
- **A changed template rides on an old approval.** An allow given to one check must not cover a
  different check that later appears under the same name.
- **Published bytes differ from the source's.** One changed byte breaks the signature, and
  Nuclei then refuses the template (code, JavaScript) or warns on it.
- **A bad import empties the scanner.** A source that answers with nothing, or with a broken
  archive, must leave the published set as it was.
- **PulsarCatalog runs what it stores.** It never executes a template, a helper file or Nuclei.
- **Crying wolf on the CVE page.** A template that only compares a version number must not make
  a CVE look as if a working exploit were public.

## Measured on 2026-12-14 (archives of `main` of that day)

| | `projectdiscovery/nuclei-templates` | `topscoder/nuclei-wordfence-cve` |
| --- | --- | --- |
| Licence of the repository | MIT | MIT (the Wordfence data's own terms were not read) |
| Archive | 10,563,285 bytes | 15,321,226 bytes |
| Files, unpacked | 15,133 files, 48,423,783 bytes | 95,487 files, 150,290,065 bytes |
| Templates (YAML with `id` and `info`) | 14,755, 37,648,650 bytes | 95,454, 150,072,416 bytes |
| Size of one template | median 1,371; largest 10,079,081 (`wordpress-plugin-detect`); 2 over 1 MB | median 1,558; largest 3,938 |
| Other files | 334, 10,705,468 bytes; 291 under `helpers/` | 27 (the generator's own) |
| What a template runs | `http` 12,585; `code` 961; `file` 449; `tcp` 337; `headless` 224; `workflows` 207; `javascript` 200; `ssl` 42; `dns` 34 | `http` on all 95,454 |
| Signature line (`# digest:`) | on 14,548; the 207 without are the workflows | on none |
| Ids | 14,754 distinct: one id is used by two files | all distinct |
| Names a CVE | 4,881 | 46,433 |
| Severity | info 5,470; high 3,273; medium 2,999; critical 2,225; low 522; unknown 59; none 207 | low 44,066; medium 24,353; high 17,889; critical 9,146 |
| Tags that say something about risk | `intrusive` 727; `fuzz` 38; `dos` 12; `bruteforce` 1; `passive` 149 | none |
| Names a file under `helpers/` | 282 templates, 268 distinct files | none |
| Multi-document YAML, NUL bytes, invalid UTF-8 | none | none |
| Last commit | 2026-12-14 (daily); releases every one to three weeks, with no archive attached | 2026-12-12 (a bot adds templates continuously) |

Measured by the built service on 2026-12-14 (official at `129694c`, WordPress at `31913f9`; a
copy of the development database, Postgres 18.6 in Docker on a laptop):

| | official | WordPress |
| --- | --- | --- |
| Templates kept | 14,755 (14,754 ids) | 95,454 |
| Files not kept | 1: `http/cves/2021/CVE-2021-32030.yaml`, U+0000 in info or a kept text | none |
| Helper files kept; paths named by templates | 292; 268 named (241 by templates published by default) | none |
| First import | 8.0 s; the service's memory 285 MB at its peak (5.4 to 6.8 s, 260 to 340 MB before the staging tables) | 24.4 s; 265 MB (27.8 to 35 s, 190 to 220 MB before) |
| Read again of the same commit | the first after the first import 7.8 s, 333 MB; the third 5.7 s, 315 MB | the first after the first import 26.5 s, 185 MB; the third 25.4 s, 308 MB (33 to 42 s before) |
| Read again, 200 templates changed in the copy first (100 checks, 50 deleted, 50 strangers added) | 8.1 s | 23.1 s |
| Decisions' lock held by an import | first import 1.0 s; read again 0.8 to 0.9 s, 1.8 s the first time after a first import (about 5 s before) | first import 8.5 s; read again 1.6 to 1.9 s, 6.6 s the first time after a first import (26 to 41 s before) |
| A decision made during an import | while the archive streams 19 to 657 ms; while the lock is held 0.9 to 2.6 s | while the archive streams 6 to 909 ms; while the lock is held 1.7 to 2.0 s, 7.4 to 7.9 s the first read again, 9.3 s the first import |
| A decision on one template (idle) | 98 to 238 ms before the index of the ids; 17 and 105 ms after | 75 to 251 ms before the index of the ids; not timed after |
| Allow by a filter (before the index of the ids) | | allow of 9,146 (critical) 936 ms, its reset 393 ms; 17,889 (high): allow 1,004 ms, disallow 721 ms, reset 777 ms |
| Change of the source's rules | preview 0.1 to 0.5 s, save 0.4 to 0.7 s | preview 0.7 to 2.6 s, save 2.3 to 6.2 s (86,307 states rewritten) |
| Archive made and pushed | 11,947 published: 12,189 files, 5,730,392 bytes, about 2 s | 95,453 published: 95,454 files, 14,927,266 bytes, 11 s; memory 180 to 350 MB |

Tables after the first import of both: `sec_nuclei_templates` and `sec_nuclei_contents` about
180 MB each; 468 MB and 499 MB after 40 minutes of the measuring run (16:07 to 16:45 UTC: 7
imports, 4 of official of which one stopped and was applied, 3 of WordPress; about 29 saves of
a source's rules, about 15 of them rewriting 86,307 WordPress states or more; allows and
decisions). Once an import stages its rows, a read again writes only what changed: after the
first import of both and three reads again of each (the second with 200 templates changed in
the copy first), `sec_nuclei_templates` held a 277 MB heap (184 MB after the first imports; the one read
again that writes every template, its flag of a change in the last read falling, made the
difference) and `sec_nuclei_contents` 176 MB, and neither grew over the two reads again of each
after it.
The staging tables are empty between imports and grow while imports follow each other (699 MB
of staged contents' heap after eight imports in three minutes); autovacuum gives the space back
(the staged templates' and contents' heaps were 0 bytes 80 s after the last import, their TOAST
and keys 25 MB and 100 MB). A page of the list then, by default over
HTTP (32 filters and pairs, 11 runs each): 350 of 352 runs took 3 to 227 ms, two 407 and 416 ms
(no filter). Under `force_generic_plan` (list plus state counts, psql, 10 warm runs each) the
300 ms target is not met in all 10 runs for `source=wordpress` at page 1500 (308 to 439 ms) and
`sort=changed` at page 2000 (350 to 391), in 7 of 10 for no filter at page 2000 (285 to 633),
and in 1 to 3 of the 10 for `source=official`, `source=wordpress`, `state=workflow`,
`reason=tag:intrusive`, `tag=wordpress` and `source=official` with `state=held` (up to 522 ms);
the other 281 of 320 runs took 80 to 297 ms. Which statement costs it (the list, then the state
counts, over the ten runs): no filter at page 2000 both (198 to 420 ms, 87 to 374, each alone
over 300 in some runs); `source=wordpress` at page 1500 neither alone (197 to 245, 106 to 227:
only their sum is over); `sort=changed` at page 2000 the list mostly (242 to 281, 105 to 123:
only their sum is over); `state=workflow` the counts (52 to 78, 120 to 470);
`reason=tag:intrusive` the list (103 to 343, 84 to 113); the other four neither alone (each
statement at most 272 ms).

Every WordPress-set template that was read fetches a plugin's `readme.txt` (or WordPress's own
pages), takes the version from it and compares: a version check, nothing more.

The official repository also carries `.nuclei-ignore`: the tags `dos`, `local`, `fuzz`,
`bruteforce`, `txt-service` and 14 files that Nuclei leaves out of a default scan. It also
rewrites its templates by script for reasons that change nothing in the check (EPSS scores,
KEV tags, product metadata: `.github/scripts/update-epss.py` and others).

What Nuclei does, read on 2026-12-14 in its documentation and source (v3.11.1 of 2026-08-08):

- Any change to a signed file after signing breaks the signature. An unsigned `code` template
  is refused; so is an unsigned `javascript` template; other unsigned templates run with a
  warning. Workflows are not signed.
- `code`, `headless`, `file`, `dast` (fuzzing) and self-contained templates each run only when
  the scanner is started with their flag.
- Paths to payload files and, in workflows, to other templates are relative to the templates'
  root folder. A subset must keep the source's layout.
- When two loaded templates have the same id, the second is skipped.
- No field states the Nuclei version a template needs.
- Nuclei can copy templates out of an S3 bucket by itself, file by file, with no check that it
  got a complete or matching set.

With the kinds listed below as always held, 2,805 of the 14,755 official templates are held and
11,950 would be published once that source is set to publish what nobody decided on (held
because of what they run: 1,991; `intrusive`: 727; under `dast/`: 252; a tag of
`.nuclei-ignore`: 205; a file of `.nuclei-ignore`: 11; some for several reasons). Of the 268
helper paths the official templates name, a rough match found 263 as files and 2 as folders;
the plan measures the rest properly.

## Approaches

### How a template comes to be published

**A. Published unless disallowed.** New and changed templates go out at once. Nothing waits for
a person, and nothing protects against a source that gains a harmful file: the first failure
above.

**B. Held until allowed.** Nothing goes out without a person. Safe, and unworkable: 110,209
templates today, with new ones every day from both sources, all waiting for a click.

**C. Rules per source, a person's decision above them.** *(my call; the owner was shown the three
on 2026-12-14 and has not picked.)* Each source says what happens to a template nobody has
decided on (publish, or hold), and names the kinds that are always held until a person allows
them. A person's allow or disallow on one template wins over the rules. The official set can
flow while its dangerous kinds wait; a community set can be held whole, or flow with everything
that is not a plain `http` check held.

### The form of what is published

**A. Nuclei reads the bucket itself**, one object per template. Removing a disallowed template
means deleting objects under a reader, a scanner can copy a half-written set, and nothing tells
it the set is complete.

**B. One object per template named by its content, with a list**, as the icons are published.
110,000 objects to upload one after another on a first push, and a reader has to rebuild the
folders.

**C. One archive per source, named by its content, and a pointer.** *(my call.)* The same shape
as the catalogue's version file and `latest.json`: a reader takes the pointer, downloads the
archives it names, checks their sha256 and unpacks them. A set is whole or absent. The two
archives are 10 and 15 MB today.

### Where the content is kept

In Postgres, as the icon files and the published version file are, so that every target gets
the same bytes, a target added later gets everything, and the admin can show a template without
reaching GitHub. About 188 MB of YAML before Postgres compresses it. It is public data that an
import brings back, so it is left out of the backup like the security lists; the sources and
the decisions are in the backup.

## What is built

### Sources

A source is a GitHub repository, a branch and optionally a folder inside it, with:

- a name, and a short fixed `slug` used in the published layout;
- an optional token for a private repository, stored encrypted with the machine's key and never
  read back (as the publish targets' keys and the Wappalyzer token are);
- automatic import on or off;
- **publishing on or off.** While it is off nothing of the source is in any archive, whatever
  its templates' states are. Switching it off withdraws the source from every target at the
  next push. This is the one switch that says "this source may be distributed";
- **for templates nobody has decided on:** publish, or hold;
- **always held until a person allows them:** a list of things a template runs (`code`,
  `headless`, …), a list of tags, a list of folders;
- the folders whose files are helper files (default `helpers/`);
- a licence note: free text an admin writes (the licence, a required attribution), shown on
  the source and carried in the pointer and in the archive.

Two sources are seeded. Both start with automatic import off, publishing off and "hold" for
what nobody decided on: importing a source, trusting its future changes and distributing it
are three separate choices, each made by a person.

| | Official (`projectdiscovery/nuclei-templates`, `main`) | WordPress (`topscoder/nuclei-wordfence-cve`, `main`, folder `nuclei-templates`) |
| --- | --- | --- |
| Always held: runs | `code`, `headless`, `javascript`, `file` | everything but `http` |
| Always held: tags | `intrusive` | none |
| Always held: folders | `dast/` | none |

A new source added by an admin starts as the WordPress column does.

Changing "nobody decided" to publish, switching publishing on or off, and changing an
always-held list each show, before the Save, how many templates would start or stop being
published. The count is of what the targets get: a source with publishing off has none published,
so switching it on counts all of its published templates as starting, and switching it off all
of them as stopping.

Removing a source asks for confirmation, says how many published templates leave with it, and
removes its templates and decisions.

### Import

- Runs once a day with the security lists for a source with automatic import on, and from
  "Import now". Requests carry `User-Agent: pulsarcatalog` and, for a source with a token, the
  token to GitHub only (the Wappalyzer client's rule on redirects).
- It asks GitHub for the branch's newest commit and downloads the archive of that commit. It
  stops as "no change" only when all three hold: that commit is the one imported, the source's
  templates are in the database, and the folder and helper folders are the ones that import
  was read with.
- The archive is read as a stream. An entry that is not a regular file, or whose path climbs
  out of the archive, is skipped. Nothing is unpacked to disk and nothing is run.
- **The path rule.** A file whose stored path is not valid UTF-8, holds U+0000, a control
  character (Unicode Cc) or a backslash, or is over 1,024 bytes is rejected by name, whatever it
  is (a template, a helper file, a licence file): the report shows the path quoted and cut, and
  a rejected path that was kept before is matched by the sha256 of its path and counts in the
  stop rule below. No path that breaks the rule is kept whole. The longest path of the real
  sources, measured, is 136 bytes (WordPress; official's 88), and none breaks the rule. The
  archive's fingerprints rely on it: no stored path holds a newline.
- Caps of what one template may say, each four times the largest measured: an id of at most
  504 bytes (the longest real one is 126), at most 8 helper paths named (the most a real
  template names is 2). Templates are handed to the database in batches of at most 500 and at
  most 16 MiB (the largest real batch is 11.9 MB, the one holding official's 10 MB template).
- Each statement of an import before it takes the lock decisions take is capped at 62 s (four
  times the longest measured phase, 15.5 s): one that runs longer fails the import, which
  stores nothing and leaves nothing staged.
- A `.yaml` or `.yml` file whose top level has `id` and `info` is a template, in whatever
  folder it lies, a helper folder included. Other YAML files (profiles, CI files) are not, and
  are only counted.
- A template is kept with its exact bytes and with what it says: id, name, severity, authors,
  tags, the CVE ids of its classification, `metadata.verified`, what it runs (its top-level
  keys), whether it carries a signature line, and its whole `info` block.
- A template file that cannot be kept is named in the run's report and is not stored: YAML that
  does not parse, more than one document, an id that is not of Nuclei's form
  (`^([a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$`), a file over the limit.
- Files under the helper folders that are not templates are helper files, kept with their exact
  bytes. The licence files at the source's root are kept too.
- The source's `.nuclei-ignore`, when it has one, is read: its tags and its files. One that is
  there and cannot be read (it does not parse, or is over the limit) fails the read with an error
  that names it: the source keeps its last read and its lists, since empty lists would publish
  what the file holds back. An entry holding U+0000, or a file entry that breaks the path rule
  or is no clean relative path, is dropped and named in the report; the other entries hold.
- Two fingerprints per template: the sha256 of the file, and a **fingerprint of the check**:
  the sha256 of the parsed template without its `info` block, written in one fixed form, plus
  the sha256 of every helper file it names. A helper file is named when a text value anywhere
  in the parsed template is its path, or the path of a folder of helper files. Comments, the
  signature line and everything under `info` do not move the fingerprint. *(my call: the
  official set rewrites `info` by script all the time; an approval tied to the whole file would
  lapse every week for no reason.)*
- One import replaces the source's templates, helper files and saved commit in one transaction,
  or changes nothing. The archive streams into staging tables (unlogged, emptied before the
  commit) and is compared with what is stored before the import takes the lock decisions take:
  under that lock only what changed is written and the states are worked out again. Measured on
  the real sources, a read again of WordPress holds the lock 1.6 to 1.9 s, its first import
  8.5 s, the first read again after a first import 6.6 s (every template's flag of a change in
  the last read falls). A decision, a save or "Publish anyway" made while an import holds the
  lock waits for it up to 10 s, then answers 409 "An import is being written. Try again in a
  moment." and writes nothing; the five-minute tick then makes and pushes the archives at the
  next tick, with no failure recorded on the targets.
- **An import that would lose something is not applied by itself.** An automatic import stops,
  and the source keeps everything it had, when the archive could not be read whole, when it
  holds no template, or when a file that was kept as a template by the last import can no
  longer be kept (it does not parse, its id is bad, it is over the limit). This is the rule the
  Wappalyzer sync already follows. "Import now" then shows the report (rejected, gone, new,
  changed in the check, changed only in `info`, and how many published templates would leave
  the targets: the rejected ones that were kept and the gone ones, counted when the import
  stopped, none for a source with publishing off) and applies that same commit only after a
  person confirms it. An import with no template is
  never applied.
- Templates a source has simply removed are gone with the import and are counted in its
  report. No threshold decides that "too many" are gone *(my call: there is no measured figure
  to take one from)*.
- Limits are four times the largest figure measured above, each named with its measurement in
  the code: the archive, the unpacked bytes, the number of files, one template, one helper
  file.
- The time and memory of the first full import of the WordPress set are measured and written
  next to the code.

### Whether a template is published

Worked out in one place, which the list, the template's page and the publishing all use. A
source with publishing off publishes nothing; the states below are still worked out for it, so
an admin sees what switching it on would do. The first line that applies decides:

1. A person disallowed it: **not published.** A disallow belongs to (source, template id). It
   covers every file with that id, and it holds through every later change, a move to another
   folder, and a leave-and-return.
2. It is a workflow: **not published** in this version, and cannot be allowed.
3. A person allowed it, and it is still what they allowed: **published.** "Still" means the
   check's fingerprint is the one they saw, and it has no hold reason beyond the ones it had
   when they allowed it.
4. A person allowed it, and it is no longer what they allowed: **held**, as "changed since
   allowed" (the fingerprint differs) or as "a new reason since allowed" (a tag, a folder, the
   ignore list or another kind below now applies that did not then). Its other hold reasons are
   shown beside it. Only a fresh allow or "Back to the source's rules" ends this state: an
   earlier decision of a person is never replaced by a rule.
5. It is of a kind that is always held: **held**, with every reason that applies:
   - set on the source: something it runs is on the list; it has a tag on the list; it is in a
     folder on the list;
   - the source's `.nuclei-ignore` names it by tag or by file;
   - always, on every source: it has a top-level key this version of PulsarCatalog does not
     know; its id is used by more than one file of the source; a source added earlier has a
     template with the same id; it names a helper file the source does not have.
6. The source publishes what nobody decided on: **published.**
7. Otherwise: **held**, as "new".

An allow is given on one file and records the fingerprint and the hold reasons the admin saw,
who gave it and when. Where several files of a source share an id, it covers those whose check
is the one allowed; the others stay held. "Back to the source's rules" removes a decision.

**A decision is bound to what the admin looked at.** An allow on a template's page sends the
fingerprint and the reasons that page showed. An action on a filtered list sends the filter,
the import each source in it was showing, and the decisions' revision number (a counter that
every decision and every change of a source's rules or switches raises). All of it is checked
again inside the transaction that writes; when anything differs (an import came in between,
another admin decided something) the whole action is refused, nothing is written, and the admin
is asked to look again. This is how accepting a proposal already works.

What this means for the failures named above: in a source set to publish by default, a changed
plain check that nobody ever decided on flows without a person, and that is the trust the
setting expresses; a check that becomes dangerous in kind is held; a kind PulsarCatalog has
never seen is held; and a person's allow never covers a different check, nor a risk they were
not shown.

### Pages

A menu group **Nuclei** with two entries.

**Templates.** The list of all templates: id, name, source, severity, what it runs, its state
with the reasons, when the check last changed. Filters: source, state, reason, severity, what
it runs, tag, folder, a CVE, text in id or name, "changed in the last import". Counts per
state. Two actions on the whole filtered list, each behind a confirmation that states the
number: "Allow these" and "Disallow these".

**A template's page.** What it says about itself; its state and the line of the rules that
gave it; Allow, Disallow, Back to the source's rules; who decided and when; "Signature line
present · not verified" or "No signature line" (never a word that suggests the signature was
checked); the helper files it names; a link to the file in the source at the imported commit;
when another file or another source holds the same id, a line saying so (Nuclei runs only the
first it loads); and the content, as plain text, exactly as stored.

**Sources.** Each source with its last import (when, which commit, new / changed / gone, or the
error, or the report that waits for a person), how many of its templates are published, held
and disallowed, its switches and settings in a sheet with an explicit Save, "Import now", and
Remove.

Elsewhere:

- **Publishing page:** each target gets a switch "Nuclei templates" (off for existing
  targets). Per target the page shows, apart from each other: the decisions' revision the
  target is confirmed to hold, whether a newer one is waiting to be pushed, the last error,
  and how many old archives could not be deleted. After a disallow an admin can see on which
  targets the older set may still be published. "Publish templates now" pushes without waiting
  for the tick.
- **A CVE's page:** a card "Nuclei templates" lists the templates of every source that name the
  CVE, with source, state, and what the template says of itself (`verified`, `passive`,
  `intrusive`, `kev`, `vkev`), each a link to its page. It says a check exists. The Exploits
  card, the level, the Vulnerabilities filter and the "with a public exploit" count are not
  touched.

All routes are for signed-in admin sessions, with the same-origin check on writes.

### What is published

Under a target's prefix, beside the catalogue and untouched by its version numbers:

- `v1/nuclei/archives/<sha256>.tar.gz`: one source's set. It holds the published templates and
  the helper files those templates name, at the paths they have in the source, every file byte
  for byte as imported; the source's licence files; and the licence note as
  `PULSARCATALOG-NOTICE.txt`, so that the notice travels with an archive used without its
  pointer. No other file of the source is in it. The name is the sha256 of the archive.
- `v1/nuclei/latest.json`: format `pulsarcatalog-nuclei/v1`, when it was made, the decisions'
  revision, and the sources in the order they were added, each with its slug, name, repository,
  commit, licence note, archive name, sha256, size and number of templates.

What a reader is told (the contract for project 3, documented with the layout): load the
sources in the pointer's order; check each archive's sha256; when an archive the pointer names
is gone, read the pointer again and start over.

Rules:

- A new archive is made for a source when the list of (path, file sha256) it would hold
  differs from the last one made: after an import, and after a decision or a change of the
  source's rules or switches (picked up by the five-minute tick, or at once by "Publish
  templates now"). What waits to be made is cleared only once every archive is made, and only
  when nothing asked for a make meanwhile: a make that fails, or is cut off by a crash or a
  restart, leaves it waiting, and the next tick makes it. A change that touches only the pointer (a source's name, its licence note)
  writes a new pointer and leaves the archive as it is.
- The newest archive of each source is kept in Postgres, so every target gets the same bytes.
- A push of one target runs under a lock of that target, the same for the tick and the button,
  as the catalogue's push does. It reads the target's pointer first.
- **A target that is ahead is not overwritten.** When the target's pointer carries a decisions'
  revision above the database's, the database is older than what was published (a restore):
  nothing is written or deleted there, and the page says so. A person looks at the decisions
  and presses "Publish anyway", which raises the database's revision above the target's. A
  disallow made after the backup is therefore not undone silently. A restore also leaves a
  floor on every target (see Backup and restore): a pointer above it is ahead too, even once
  later decisions have raised the database's revision past it.
- Otherwise the push uploads the archives the target lacks, checks that it still holds the
  lock, writes the pointer, and records what the target now holds. A failure is recorded on
  that target and holds back nothing else: not the catalogue's push, not another target.
- When the pointer changed, archives that neither the new pointer nor the one it replaced
  names are deleted from the target *(my call: otherwise a target grows by about 25 MB on every
  day something changes)*. A push that changes nothing deletes nothing; a push that lost its
  lock deletes nothing; a delete that fails is counted and shown, and is not an error. The
  deploy notes change with this: today nothing in PulsarCatalog deletes from a target, and a
  target's key needs no delete right; it needs one under `v1/nuclei/archives/` only.
- A source that was never imported, has publishing off, or has no published template has no
  entry.
- **A source waiting to be read again holds back only itself.** A source that was imported
  before and has no templates in the database (the state after a restore) keeps, on each
  target, the entry that target's own pointer has for it, with the archive that is already
  there. The other sources are made and pushed as usual, so a disallow on a healthy source
  still goes out. Switching the waiting source's publishing off, or removing it, withdraws it
  at once. An empty table never unpublishes anything.

A disallow therefore reaches every switched-on target that answers within five minutes, or at
once with the button; a target that does not answer is shown as holding the older revision.
How soon a scanner stops using the template is project 3's reading interval. A target that is
switched off, or no longer takes the templates, keeps the pointer it holds: the Publishing page
says which revision it still holds and that later decisions do not reach it.

### Backup and restore

In the backup: the sources with their settings, switches, encrypted tokens and the commit last
imported; the decisions and their revision number; the targets' switches. Not in the backup
(tables named `sec_…`, which the dump already leaves out): the templates, the helper files, the
archives.

After a restore every source that had been imported is read again **at the commit the backup
names**, whether or not its automatic import is on, so that the same decisions meet the same
files. A source with automatic import on then moves to the branch's newest commit at its next
daily run, by the usual rules. When that commit can no longer be downloaded (the repository is
gone, private without a working token, or its history was rewritten), the source waits and the
Sources page says so; "Import the newest instead" is a person's choice.

The archives made afterwards may differ in bytes from the ones the targets hold, and are then
pushed once under their new names.

A restore sets the restored decisions' revision as a floor on every target, switched on or
off, taking the templates or not. While a target's floor is set, a pointer on it above the
floor is handled as ahead, even when decisions made after the restore have raised the
database's revision past the pointer's: the pointer may hold a disallow made after the backup,
and a push would undo it. A person checks and presses "Publish anyway". The floor is cleared
when a push writes the target's pointer and records it, and when "Publish anyway" completes; a
pointer at or below the floor, none or one that cannot be read is handled as before.

## Tests that must exist

- State: each of the seven lines, and their order. In particular the four cases of an allowed
  template whose check changes (the source publishes or holds by default; the new check meets
  an always-held kind or not): all four are held as "changed since allowed", with the other
  reasons beside it. The same four for a change of a helper file it names.
- An allowed template whose `info`, comments or signature line change stays published. One
  that gains a tag on the hold list, moves into a held folder, or newly appears in
  `.nuclei-ignore` is held as "a new reason since allowed". A fresh allow and "Back to the
  source's rules" each end the state. A disallowed one stays out through a change, a move, and
  a leave-and-return.
- Two files with one id in a source: both held; an allow on one publishes the files with that
  check and not the other; a disallow covers both. The same id in two sources: the later
  source's is held.
- Stale decisions: an import that swaps one template for another under the same count between
  the list and the confirmation; a template's page left open over an import; another admin's
  disallow in between. Each is refused whole, with nothing written.
- A source with publishing off has no entry whatever its templates' states; switching it off
  removes its entry at the next push.
- Published bytes: every file in an archive is byte for byte the source's, signature line
  included; the layout is the source's; the licence files and the notice are there.
- Archive membership: a helper file is there only when a published template names it; adding
  an unrelated file to a helper folder leaves the archive unchanged; a YAML file with `id` and
  `info` in a helper folder is a template with a state, not a helper file; a template naming a
  helper file that is not there is held; a workflow is never in an archive.
- Import refusals: no template; an archive over each limit; a size field that lies; a path
  that climbs out; a link; an archive cut short. The source keeps what it had and its archive
  stands.
- Starting from one published set: an automatic import in which every published file no
  longer parses, with one held template still fine, changes nothing and waits for a person;
  the same commit confirmed by hand is applied; "disallow all" by a person takes effect at
  once.
- "No change": the same commit with the templates in the database stops; the same commit with
  empty tables, with another folder, or with other helper folders is read again.
- A hostile template shown in the admin stays text: no markup is rendered, and only `http` and
  `https` references become links. A malformed signature line is still only "present · not
  verified".
- Pointer and push: a target switched on later gets the same archive bytes; a failing target
  does not hold back the catalogue or another target; the pointer is written only after its
  archives; the tick and the button never write one target at the same time; a push that lost
  its lock writes no pointer and deletes nothing.
- Cleanup: archives other than the new and the replaced pointer's are deleted; a push that
  changes nothing deletes nothing; two changes in quick succession, with a reader still on the
  first pointer, leave that reader a missing archive and the documented way on; a failed
  delete is counted and is not an error. A change of a source's name alone gives a new pointer
  and the same archive.
- A target ahead: back up with A allowed, disallow A, publish, restore the backup. Nothing is
  written to the target and A is not republished until a person confirms.
- After a restore: sources and decisions are back; each source is read at the backup's commit
  (unchanged branch, advanced branch, with automatic import off) and the same decisions give
  the same published list. With one source whose repository cannot be reached: it keeps its
  entry on each target, a disallow on another source still reaches the targets, and switching
  the unreachable source's publishing off withdraws it.
- Delivery shown per target: with two targets and one unreachable, a disallow is shown as
  confirmed on one and pending on the other.
- The token: stored encrypted, never in an answer, a log or an error, sent to GitHub only.
- Client and agent keys get 401 or 403 on every route; MCP lists nothing new.
- The list's queries on the measured size (110,000 templates), pinned the way the CVE list's
  are.
- The CVE page's card: a version-only check without the `passive` tag, a private source's
  check and a WordPress check all appear in it, and none of them changes the CVE's level, its
  headline, the Vulnerabilities filter or the summary's counts.

## Left to the builder

Table and column layout within the split above, the migration number, index choices measured as
`security.sql` records them, the fixed form behind the check's fingerprint, the exact shape of
the API answers and of the pointer's fields, lock keys, the page layouts and texts, how runs are
recorded (as the lists' runs are), where the published layout and the reader's contract are
documented for project 3, and the split into tasks. The order: one source imported and listed
(read-only, nothing published) first; then states and decisions; then publishing; then restore.

## Open for the owner

All six were put to the owner on 2026-12-14 and stand as written (approved).

1. **The model** (approach C), now with both seeded sources starting on hold with publishing
   off, as the review asked. Each source is opened up by a person in three separate steps.
2. **No exploit level from templates.** The exploit evidence design gave this project the task
   of writing templates into the exploit table. The review argues against it and this revision
   follows the review: templates are shown on the CVE's page as checks that exist and move no
   level, because no field of a template says whether it attacks or only reads a version. This
   reverses a direction of 2026-12-13 and needs the owner's word.
3. **Workflows are not published** in this version.
4. **Old archives are deleted from a target**, and a reader that finds one missing reads the
   pointer again. A target's key then needs a delete right under `v1/nuclei/archives/`. The
   alternative keeps every archive ever pushed (about 25 MB per day with a change).
5. **A switch per target, none per source and target.** A private source's templates go to
   every target that takes templates.
6. **The Wordfence data's terms: settled for this project** (owner, 2026-12-14). Pushing an
   archive to the storage targets is how templates reach PulsarProtect's own scanner. The
   buckets are private and nothing is handed to a third party, so it is not distribution and
   the terms do not hold back switching the WordPress source's publishing on. What the terms
   ask where Wordfence-derived findings are shown to customers (an attribution, a notice) is
   a question for project 3, which shows them. The licence note and the notice file stay: they
   cost nothing and carry whatever project 3 turns out to need.

## What the review of 2026-12-14 changed

| Finding | Outcome |
| --- | --- |
| 1. An expired approval needs its own rule | Taken: lines 3 and 4 of the state; an allow also lapses on a new hold reason; both sources start on hold; previews before a rule changes |
| 2. Bind confirmation to what was reviewed | Taken: an allow is given on one file with its fingerprint; a shared id is held; every decision is rechecked in its transaction and refused whole when stale |
| 3. Helper files and publication | Taken: only helper files named by published templates are in an archive; a template is a template in any folder; a missing helper holds the template. Workflows: not published at all, instead of tracking what they name. Audiences per source and target: not built, said plainly |
| 4. Keep the last good import | Taken for what can be stated without a threshold: a lost or unreadable file that was kept before stops an automatic import, as the Wappalyzer sync does. Plain removals by the source still flow |
| 5. Revocations across restore and pushes | Taken: the decisions' revision in backup and pointer, a target ahead is not overwritten, one lock per target, a waiting source holds back only itself, a source's publishing switch as the emergency withdrawal, delivery shown per target |
| 6. Recovery independent of the branch | Taken: a restore reads the backup's commit; "no change" needs the data and the same settings |
| 7. Coverage is not an exploit verdict | Taken, pending the owner's word (item 2 above) |
| 8. Evidence ownership | No longer applies: no row is written to the exploit table |
| 9. Archive retention | Taken in part: cleanup only on a changed pointer, never by a push that lost its lock, failures counted, the delete right scoped. No time-based grace: the reader's contract covers a missing archive |
| 10. Label only what can be verified | Taken: "Signature line present · not verified"; delivery per target |
| WordPress release condition | The publishing switch per source and the notice inside the archive are taken. Not taken as a condition: the owner ruled that sending templates to PulsarProtect's own scanner is not distribution (item 6 above) |
