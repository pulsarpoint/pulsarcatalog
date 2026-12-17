# Publishing: tasks, what S3 holds, and a check against S3

Date: 2026-12-17. Approved by the owner in conversation the same day ("yes" to the sketch below).
Builds on `2026-12-17-three-targets-in-one-location-design.md` as changed that day (no switches: a
location always takes the catalogue, the Nuclei templates and the security data).

## Why

The owner pressed the publish buttons on the development instance and the page told him nothing: not that
a publish was running, not how far it was, not that it finished, not what the bucket now holds. Both
publishes had in fact gone through. For four minutes the security publish waited while the stored set was
made again in the new format, and that was visible only in the server's log.

The cause is structural. A publish runs in the background and leaves two things on the target: "last
pushed at" and "last error". There is no record of a run, no progress, no history. And "pushed" is this
database's memory of what it wrote, not a look at the bucket.

His words: "Add tasks in pulsarcatalog, and allow user to see status of progress and status when it is
published and status of published.. also to show what is published and to compare is this local content
is in sync with s3". And: every button that publishes reads "Publish".

## Goals

1. Every publish is a recorded **task**: what, to which location, who started it, when, its status, its
   progress while it runs, its result or error when it ends. Past tasks stay readable.
2. Each of a location's three targets shows, at a glance: its **state**, **what S3 holds**, what this
   database holds when that differs, and its last task.
3. "What S3 holds" and "in sync" come from **reading the bucket**, not from memory.
4. Nothing that takes more than a moment happens silently: making the security set and the templates'
   archive are tasks too, because a publish waits on them.

## Not goals

- Cancelling a running task.
- A job queue with workers or priorities: a task records a run that the existing code already starts.
- Imports and backups as tasks (they keep their own pages for now) *(my call)*.
- Anything in PulsarProtect.

## Anti-goals

- A state that claims more than was looked at. "In sync" is said only after a check of the bucket found
  it so; a check that could not read says "Could not check", never "Behind" or "Never published".
- A history drowned in noise: a scheduled run that found nothing to do records nothing, and a scheduled
  failure that repeats does not make a new row each time.
- A check that writes to, or deletes from, the bucket.

## Approaches

1. **A task record around the existing runs, plus a read-only check** (chosen). The pushes and makes stay
   as they are; each is wrapped in a task row that it updates as it goes. A check reads the pointers and
   lists the files. Smallest change that gives progress, history and a real comparison.
2. Better status lines from what exists today (the locks say "running", the target row says "last pushed
   at"). No history, no progress, no look at the bucket: it does not answer the request.
3. A general job queue (queued tasks, workers, retries). More than this service needs; the scheduler and
   the per-target locks already decide what runs when.

## Tasks

A task is one run of one of:

| kind | what it is | has a location |
|---|---|---|
| `publish-catalogue` | the catalogue's version, its icons and pointer to one location | yes |
| `publish-templates` | the Nuclei templates' archives and pointer to one location | yes |
| `publish-security` | the security set's parts and pointer to one location | yes |
| `check` | one location's three targets read and compared | yes |
| `make-security-set` | the security set made from the lists | no |
| `make-templates` | the templates' archive made | no |

It records: kind; the location (its id and, kept after the location is removed, its name); who started
it (a user's name, or `schedule`); status; the step it is in, as a short text, with a count done and a
count in all where there is one; when it started and finished; a one-line result; the error.

Status: `running`, `done`, `nothing` (it found nothing to do), `failed`, `interrupted`.

Rules:

- **Started by a person** (a button, a save of a location, adding one): always recorded, also when it
  finds nothing to do ("Nothing to do: the target holds version 20 already") or is refused ("already
  running").
- **Started by the schedule**: recorded from the moment it has work to do, or when it fails. A tick that
  finds everything in place records nothing.
- **A scheduled failure that repeats** (same kind, same location, same error as that pair's last task,
  which was itself a scheduled failure) does not make a new row: that row counts the repeat and takes the
  new time.
- **Progress** is written at most about once a second.
- **Interrupted**: when the service starts, a task still marked running whose lock nobody holds is marked
  interrupted (the service stopped under it).
- **Kept for 30 days** *(my call)*; older rows are removed once a day.

"Publish all" starts one task per kind per location.

## What a target shows

```
pulsarcatalog-dev                         Checked against S3 2 min ago  [Check]
https://…   bucket/prefix   region                          [Edit] [Remove...]

Catalogue          In sync                                       [Publish]
  On S3: version 20 · 131 icons · published 11 Dec 22:46

Nuclei templates   Publishing… archive 1 of 2                    [Publish]
  On S3: revision 0 · 0 templates · published 17 Dec 17:28
  Here:  revision 3 · 412 templates

Security data      Behind                                        [Publish]
  On S3: set of 16 Dec · 146 parts · 142 MB
  Here:  set of 17 Dec 17:31 · 149 parts · 146 MB
  Last task: failed 17:40 — access denied under v1/security/parts/   History
```

- **State**, one of:
  - `Publishing…` with the running task's step and count (also `Checking…`, and for a kind whose make is
    running, the make's step: "The security set is being made: part 40 of 149").
  - `In sync`: the last check found the bucket's pointer to be the one this database would publish now,
    and every file it names present with the right size.
  - `Behind`: the bucket holds an older one than this database.
  - `Newer on S3`: the bucket holds a newer one than this database (the catalogue and the templates
    already know this case and refuse to write over it without a confirmation; that stays).
  - `Incomplete`: the pointer is the right one, but files it names are missing or of another size (how
    many).
  - `Differs`: the bucket holds a pointer this database did not write or cannot read (another format,
    or another content under the same version).
  - `Never published`: the bucket holds no pointer for this kind.
  - `Failed`: the last publish failed and none succeeded since; the reason is shown. What S3 holds is
    still shown beside it.
  - `Not checked yet` / `Could not check` (with the reason).
- **On S3**: what the last check read: for the catalogue the version, the icons, when it was published;
  for the templates the revision and what the pointer counts; for the security data when the set was
  made, its parts and size, and the eight lists it was made from, each with its version and when it
  was imported (the owner asked where the security lists are: they are on Imports, and Publishing
  links there). With "checked <when>" on the location's line.
- **Here**: what this database holds now, shown only when it is not what S3 holds.
- **Last task**: its outcome and time, shown when it failed or is the reason for the state; `History`
  opens the Tasks page for this location and kind.
- One button, **Publish**. While a task of that kind runs for the location it is disabled.

The state is not stored. It is worked out each time the page asks, from what the last check read, what
this database holds now, and the tasks: so a version made after the check turns "In sync" into "Behind"
without another look at the bucket.

While any task runs, the page looks again every two seconds, and stops when none does.

## The check

For one location, for each of the three kinds, reading only:

1. Get the kind's pointer (`v1/latest.json`, `v1/nuclei/latest.json`, `v1/security/latest.json`).
2. List the files that pointer names (the version file and the icons; the archives; the parts) and
   compare names and sizes.
3. Record, per location and kind: when, what the pointer says (enough to show "On S3" and to compare with
   this database), how many files are missing or of another size, or the error.

It runs:

- as the last step of every publish, for that kind (so a finished publish says "In sync" from the bucket,
  not from itself);
- once a day for every location;
- when **Check** is pressed on a location (a task of kind `check`).

The security data's own daily verification, which also puts a missing part back, stays as it is.

## The Tasks page

Operations → Tasks. Running tasks first, then the past ones, newest first, in pages: what, the location,
who started it, when, how long, status, result. A running row shows its step and count. A failed row
shows its error in full. Filters: kind, location, status. A link from a target's row lands here
filtered.

## What is left to the builder

- The table's and columns' names, the task recorder's shape in Go, how the progress count is threaded
  into the three publishes and two makes.
- Exactly which fields of each pointer are kept for "On S3", as long as the sketch's lines can be
  written from them.
- The wording of steps and results, in the page's existing voice; the texts of the states are as above.
- The look of the state (a badge) and of the progress (a count; a bar only if it comes cheap).

## Calls I made

- Imports and backups are not tasks yet.
- 30 days of history.
- A scheduled no-op records nothing; a repeated scheduled failure updates one row.
- No cancel.
- The catalogue's version make is not a task (it takes a moment and belongs to its publish).

## As built

What the build decided or did differently from the sketch above.

- **The check of a publish is a step, not a task.** A publish ends with the check of its own kind, inside
  its push lock and after its record, as the step `Checking what the target holds` of the publish's task.
  Only the daily check and the Check button make a task of kind `check`. A scheduled publish that found
  nothing to write makes no check (the daily one covers it); a person's publish that found nothing to write
  does.
- **A check never waits for a lock.** Each kind is read under its own push lock taken without waiting; a
  kind whose publish runs is left as it was and the result says `being published, left as it was`. A check
  that finds all three locks taken records nothing when scheduled and a `nothing` task when a person
  pressed it. A check holding a kind's lock makes a publish of that kind that starts meanwhile say
  `Busy`; a check takes a few listings.
- **The result of a check** names the three kinds with their states, in the page's words, lower-cased
  (`catalogue: in sync; templates: never published; security: could not check (…)`). A check in which a
  kind could not be read ends `failed`, with that text as its error; every other check ends `done`.
- **What is compared.** Only a pointer equal to what this database would publish has its files listed.
  The catalogue compares the version file's size with the pointer's `bytes` and every icon of the newest
  version with its `bytes` in `published_icons` (the store's icon objects carry it). A pointer that does not
  read as the kind's (or is over 1 MiB) is kept as text and is `differs`.
- **The daily check is the tick's.** `StartChecksDue` runs at the end of every tick (also when the tick
  returns early because an import is being written) and starts one scheduled `check` task per location
  that has a kind never checked or last checked a day ago. Nothing starts without the machine's key.
- **A make that only a publish needs.** A press of Publish on the security data, a save, an add and
  "Publish all" try a make first. A make that is not needed records nothing, as for the schedule; one that
  waits records `Not made: <reason>` when a person pressed, nothing when the schedule did.
- **The list's additions.** `templates_local` (what a templates publish would write now: revision, archives,
  templates, bytes; null when there is nothing to publish) and `security_set.feeds` (the eight lists of the
  stored set) join the fields of the sketch; the security pointer's `format` is the text
  `pulsarcatalog-security/v2`, not a number. Every other field of the list is unchanged.
- **The list reads once.** The states, the tasks of the page's locations, the running makes and the
  templates' view are read once per request, not per location.
