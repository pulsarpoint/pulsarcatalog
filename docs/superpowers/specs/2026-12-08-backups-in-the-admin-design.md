# Backups in PulsarCatalog's admin: settings, list, back up now, restore

Short design. It replaces stage 2a's fixed daily dump (`backups/<date>.dump`, never deployed) and
the manual restore of `deploy/README.md`.

## Why

PulsarCatalog's database is the only copy of the product keys (PulsarProtect stores every
finding, choice and reject by them, and an import into an empty database can give other keys),
of what people decided (proposals, "replaced by" links, users, API keys) and of definitions
edited in the admin but not yet pulled into git. The owner wants the backup to be a job of
PulsarCatalog that is set up, watched and restored from PulsarCatalog's own admin.

## Decided by the owner (2026-12-08)

- The dumps go into the R2 bucket PulsarProtect's database backups already use, under a prefix
  of PulsarCatalog's own. He accepts that PulsarCatalog's key on that bucket can also read
  PulsarProtect's dumps (R2 keys are per bucket).
- Defaults: one backup a day, the newest 30 kept.
- Restore: beside the live database, then swap (approach A). A restore over the live database
  (approach B, less code) was rejected: a failure half way leaves the service with no database.
- The job and its settings live in PulsarCatalog and are configured in its admin; the page can
  also restore.

## Anti-goals

- No secret on a page, in an answer or in a log: never a bucket name, endpoint, key or database
  address. The bucket's address and keys stay in `.env`; the page only knows "configured or not".
- A restore that fails must leave the live database exactly as it was.
- No client or agent key reaches any of this: signed-in admin users only.
- No made-up limits: nothing here gets a cap or a timeout without a measurement next to it.

## What is built

### Settings and files

- `.env`: `PC_BACKUP_S3_*` as today, plus `PC_BACKUP_S3_PREFIX` (default `pulsarcatalog/`). The
  backup bucket must still not be the publish bucket.
- A dump is `pg_dump --format=custom` (what PulsarProtect writes; `pg_restore` reads it), named
  `<prefix><YYYYMMDD>T<HHMMSS>Z-<kind>.dump`, UTC, kind one of `scheduled`, `manual`,
  `before-restore`. The name carries everything the list shows, so the list is read from the
  bucket alone and works on a new server whose database is empty. *(my call)*
- Table `backup_settings`, one row: `enabled` (default true), `every_hours` (default 24, at
  least 1), `keep` (default 30, at least 1), `updated_by`, `updated_at`.
- Table `restores`: `restored_from`, `restored_at`, `restored_by`, `previous_database` — one row
  per restore, written into the restored database before the swap, so the page can say what
  happened after the restart. *(my call)*

### The job

- Runs from serve's 5-minute tick as today, under the `backup` session lock: off when no bucket
  is configured or `enabled` is false; due when the last start is `every_hours` old, and at the
  next tick after a failed or unfinished run (as today).
- After a dump is written, it deletes every dump of its own name pattern under the prefix
  except the newest `keep` (all kinds count). It never touches an object that does not match
  the pattern. *(my call: so no bucket lifecycle rule is needed)*
- "Back up now" runs the same dump with kind `manual`, in the background (the request answers
  at once; the page shows the run's state), like the Wappalyzer import button.
- The state of the last run is `schedule_runs` (`backup`), as today.

### Restore (approach A)

One restore or backup at a time (the `backup` lock; a second one is refused as busy). In the
background, each step recorded so the page can show it (`schedule_runs` row `restore`):

1. The name must be a dump in the list (exact, own pattern, under the prefix).
2. The database user must be allowed to create and rename databases (the compose's `pc` is
   the superuser of its own Postgres); otherwise refuse with a plain text.
3. Take a backup first, kind `before-restore`, so the restore can be undone.
4. Download the dump to a temporary file; create an empty database `<db>_restore_<stamp>`;
   `pg_restore --no-owner --exit-on-error` into it.
5. Check it: its migration version is readable, not dirty and not newer than this build's;
   migrate it forward to this build's version; write the `restores` row. *(my call: a dump
   that does not migrate is found before anything is swapped)*
6. Swap: close the service's own connections; on a maintenance connection end the other
   sessions of the live database, rename it to `<db>_before_<stamp>` and the restored one to
   `<db>` — both renames in one transaction if Postgres allows it, otherwise the first is
   renamed back when the second fails.
7. The process exits and its supervisor starts it again (`restart: unless-stopped`; the dev
   compose's `app` gets the same). The normal start applies `definitions/`, merges and
   publishes; a published version number never goes back (stage 2a). *(my call: a restart
   instead of re-opening everything in the running process)*

A failure before step 6 drops the restore database, removes the temporary file, leaves the
live database untouched and shows the error on the page. The old database stays as
`<db>_before_<stamp>` until a person deletes it on the page.

After a restore the users, sessions and keys are the dump's: the person is signed out, and a
key made after the dump is gone.

### API (signed-in admin sessions only; same-origin check as every write)

- `GET /api/backups` → `configured`, `settings`, `last_run` (started, finished, result, error),
  `restore` (running step or the newest `restores` row), `items` (name, kind, at, bytes; newest
  first; read on the server from the bucket), `old_databases` (name, bytes).
- `PUT /api/backups/settings` `{enabled, every_hours, keep}`.
- `POST /api/backups` → 202 (back up now).
- `POST /api/backups/restore` `{name, confirm}` → 202; `confirm` must equal `name`.
- `DELETE /api/backups/old-databases/{name}` `{confirm}`; only a name of the pattern
  `<db>_before_<stamp>`, never the live database.

Errors from the bucket are reduced to their class; none carries a bucket, endpoint or key.

### Admin page "Backups" (nav entry after Imports)

- Not configured: one line saying the backup bucket is not set (`PC_BACKUP_S3_*`).
- Settings with an explicit Save (on/off, every N hours, keep N).
- Last run and, when one happened, the last restore ("Restored from … at … by …; the previous
  database is kept as …").
- "Back up now".
- The list of dumps with Restore on each row: a dialog that explains what happens (a backup is
  taken first, the service restarts, you are signed out, keys made after the dump are gone) and
  asks for the dump's name typed in.
- Old databases with Delete (name typed in).

### Docs

`deploy/README.md`: `PC_BACKUP_S3_PREFIX`; the shared bucket and what PulsarCatalog's key on it
can read; restore from the page first, the manual `pg_restore` commands kept for a server on
which the service does not start.

## Tests that must exist

- A dump is written under the prefix with the kind in its name; a failed dump leaves no object.
- Retention keeps the newest `keep` of the pattern and never deletes another object (an object
  of another prefix and one of another name under the prefix survive).
- The job is off when disabled, due by `every_hours`, retried after a failure.
- The list comes from the bucket alone (an empty database lists the dumps).
- Restore, end to end against a real Postgres: data changed after the dump is gone after the
  restore, the old database is kept under its dated name, the `restores` row is there, the
  before-restore dump exists.
- A dump newer than the build, a name not in the list, a `confirm` that differs, a user who
  may not create databases: each refused, the live database untouched, no restore database
  left behind.
- A restore that fails in `pg_restore` (a corrupt file): live database untouched, restore
  database dropped, temporary file removed.
- A backup or restore while another runs is refused as busy.
- No answer, log line or page text carries the bucket, endpoint, a key or the database address
  (a bucket error that names them is the test's input).
- Client and agent keys get 401/403 on every route.
- Web: the settings form, the typed-name check of both dialogs, the not-configured state.

## Left to the builder

Package and file layout (the job lives beside today's `internal/schedule/backup.go`; follow the
repository's patterns), the migration number (next free), the exact step texts, how the process
exits for the restart, the page's layout.
