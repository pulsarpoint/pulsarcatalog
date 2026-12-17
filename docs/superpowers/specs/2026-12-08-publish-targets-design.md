# Publish targets: the catalogue is pushed to a list of buckets set up in the admin

Since 2026-12-17 a location's catalogue, templates and security data are switched each by itself and shown as three targets; see `2026-12-17-three-targets-in-one-location-design.md`, which changes how a target is switched and shown below. The switches were removed the same day (a location always takes all three; see its `Changed on 2026-12-17: no switches`).

Short design. It replaces stage 2a's one publish bucket from the environment
(`PC_PUBLISH_S3_*`), which was never deployed with a bucket.

## Why

Both PulsarProtect and companycollect read the published catalogue, from different places:
PulsarProtect from R2, companycollect's services from RustFS on their own network, and more
readers may come. The owner wants the places the catalogue is pushed to be a list that is set
up in PulsarCatalog's admin and kept in its database, with a push button.

## Decided by the owner (2026-12-08)

- Publishing goes to a list of S3 buckets (R2 and RustFS, "or even more"), each with its own
  credentials, configurable in the admin, stored in the database. One target (my "R2 only") was
  rejected.
- A push is available to the admin as a button.
- The design below was shown to him in outline and approved ("that looks good"), including
  secrets encrypted in the database with a key that lives only on the machine.

## Anti-goals

- A target that fails or hangs must not hold back the other targets, an import, a merge, or a
  person's request.
- Two targets must never hold different files under the same version number.
- A target's "latest" pointer never moves backwards, also after a database restore.
- No secret on a page, in an answer or in a log: an access key or secret key is written in the
  admin and never read back; logs and errors name a target by its name only (never its
  endpoint or bucket). The endpoint, bucket, prefix and region are shown to signed-in admins on
  the targets page, which is where they are managed, and nowhere else.
- Signed-in admin sessions only: no client or agent key reaches any of this.
- No made-up limits.

## What is built

### Data

- Table `publish_targets`: `id`, `name` (unique), `endpoint`, `region`, `bucket`, `prefix`
  (default empty; when set, the layout below sits under it), `access_key` and `secret_key`
  (encrypted, below), `enabled`, and its state: `pushed_version` (0: none), `pushed_at`,
  `last_error`, `updated_by`, `updated_at`.
- The file of the newest published version is kept in Postgres (`published_file`: one row —
  version, the gzip bytes, sha256, size), replaced when a new version is made. *(my call:
  every target must get the same bytes for a version, also a target that was down or is added
  later; building again from the tables could give other bytes.)*
- `publish_state` gets `version_floor`: the next version number is above it (below).
- Secrets: `access_key` and `secret_key` are stored encrypted (AES-256-GCM, a random nonce per
  value) with the key in `PC_SECRET_KEY` (32 bytes, hex). The deploy makes that key once on the
  machine, like the Postgres password, and it is never in git or in a database dump. Without
  the key no target can be saved and the page says so; a value that does not decrypt with the
  machine's key (a database restored onto another machine) marks its target "enter the
  credentials again" and that target is not pushed. *(my call: `compose.dev.yml` carries a
  fixed development key, named as such.)*
- `PC_PUBLISH_S3_*` is removed everywhere (config, Compose, the Ansible role and vault example,
  docs). No fallback.

### Two steps instead of one: make the version, then push it

**Make** (as today under the publish lock, database only, no bucket): when a change is pending,
build the snapshot; when its content differs from the newest published version, or
`version_floor` is not below the newest version, take the next number (above both), store the
`published_versions` row and the file in one transaction, clear pending. This is what an
accept, a "replaced by" change, an import or the 5-minute tick waits for; it never waits for a
bucket.

**Push** (one target at a time under a lock of its own, never under the publish lock): for a
target that is on and whose `pushed_version` is below the newest version (or on "Push now"):
read the target's `latest.json`;

- it names a version above ours, or our number with another sha256: this target is ahead of
  the database (a restore). Raise `version_floor` to that version, set pending, record the
  reason; nothing is written to the target. The next make takes a number above it, and that
  version is pushed everywhere.
- it names our version with our sha256: record it as pushed.
- otherwise: write `v1/versions/<n>.json.gz` only if it does not exist (when it exists, compare
  its sha256: the same is fine, another is the "ahead" case), then write `v1/latest.json`, then
  record `pushed_version`, `pushed_at` and clear `last_error`.

A failure records `last_error` (reduced, without endpoint, bucket or key) and leaves the target
behind; nothing else is affected.

**When pushes run:** right after a version is made (every enabled target, each on its own, at
the same time); from the 5-minute tick for every enabled target that is behind; from the
buttons. A target added or switched on gets the newest version on its next push.

**Commands** (`import`, `merge`): make, then push to every enabled target and print each
target's result; a target that fails does not fail the command's import or merge.

### API (signed-in admin sessions only; same-origin check on writes)

- `GET /api/publish-targets` → the newest version (number, time, size, sha256), whether the
  machine has its secret key, and the targets: `id`, `name`, `endpoint`, `region`, `bucket`,
  `prefix`, `enabled`, `credentials` (`set` | `unreadable`), `pushed_version`, `pushed_at`,
  `last_error`, `running`. Never a key.
- `POST /api/publish-targets`, `PUT /api/publish-targets/{id}`: name, endpoint, region, bucket,
  prefix, enabled, and the two keys (on an edit, keys left empty keep the stored ones).
  Refused: a name already used; a target that is the backup bucket (same endpoint and bucket:
  the dumps hold password and key hashes); two targets with the same endpoint, bucket and
  prefix.
- `DELETE /api/publish-targets/{id}`: removes the target from the list; nothing in its bucket
  is deleted.
- `POST /api/publish-targets/{id}/push` and `POST /api/publish-targets/push` (all): 202, the
  push runs in the background and the page shows its state.
- The answers of an accept and of "replaced by" keep `published` (the version made) and drop
  the wait on a bucket; `busy` stays for a make that finds the publish lock held.

### Admin page "Publishing" (nav entry before Backups)

The newest version; the list of targets with their state; Add and Edit in a sheet with an
explicit Save (keys are password fields, shown as "set"); on/off; "Push now" per target and
"Push to all"; Remove behind a confirmation that says the bucket keeps its files. Without the
machine's secret key: one line saying so, and no Add.

### Deploy

The Ansible role makes `/opt/pulsarcatalog/secret.key` once (mode 600, whole or not at all, as
the Postgres password) and writes `PC_SECRET_KEY` into `.env`; the publish group leaves
`group_vars`, the vault example and the role's checks. `deploy/README.md`: targets are set up
in the admin; what PulsarProtect needs is a read-only key of its own on the R2 target; after a
restore onto another machine the targets' credentials are entered again.

## Tests that must exist

- A version is made without any target and without touching a bucket; the file kept in the
  database is byte for byte what a target receives.
- Two targets both receive the same version file and pointer; a target that fails leaves the
  other pushed, records its error, and is pushed by the next tick.
- A target that hangs does not hold back another target's push, a make, or a request (an
  accept returns while a target's bucket never answers).
- A target added later, or switched on, gets the newest version; a target switched off gets
  nothing.
- A target whose pointer is ahead (a version above ours; our number with another sha256; a
  version file of our number with other bytes): nothing is written there, the floor rises, the
  next make takes a number above it and that version reaches every target; no pointer moves
  back.
- "Push now" on a target that is up to date checks it and changes nothing; on one whose
  pointer or file is missing, writes them.
- Keys: stored encrypted (the table never holds the plain value), never in an answer, a log or
  an error (a bucket error that quotes endpoint, bucket and key is the test's input); an edit
  with empty keys keeps them; a value that does not decrypt marks the target unreadable and
  skips its push; without `PC_SECRET_KEY` a save is refused with a plain text.
- Refusals: duplicate name, the backup bucket as a target, the same endpoint+bucket+prefix
  twice; client and agent keys get 401/403 on every route.
- The prefix: a target with a prefix holds the layout under it.
- The commands print each target's result and succeed when only a push failed.
- Web: the form's checks, the key fields never prefilled, the no-secret-key state.
- The deploy role's checks still pass with the publish group gone (syntax check; the settings
  checks with made-up values).

## Left to the builder

File and package layout (follow `internal/publish`, `internal/catalog`, `internal/store`,
`internal/api`), the migration number (next free), lock keys, the exact texts, the page's
layout, how running pushes are shown from the tables.
