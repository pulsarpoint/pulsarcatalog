# Deploying PulsarCatalog

PulsarCatalog runs on a machine of its own (`pulsarcatalog` on the tailnet), in Docker
(`deploy/compose.yml`: the service and Postgres 18). The service uses the host's network and
listens only on the machine's tailnet address; `tailscale serve` puts TLS in front of it.

The deploy is Ansible (`deploy/ansible`), run with `make deploy` from this repository:

    make deploy

It deploys the committed `HEAD` (work that is not committed is not shipped) to the machine in
`deploy/ansible/inventory.yml`, as root over ssh. In order, it:

1. stops when `definitions/` has uncommitted changes (`make guard-committed`), and, when a
   service already runs, when production holds a definition edited in the admin that this
   checkout does not have (`make guard-prod`; pull it first, below);
2. installs Docker and Compose;
3. makes the Postgres password once, on the machine (`/etc/pulsarcatalog/postgres.password`,
   mode 600; it is never on the control machine or in git);
4. ships the source into `/opt/pulsarcatalog/src` (unpacked beside it and swapped in only when
   complete) and writes `/opt/pulsarcatalog/DEPLOYED` (the commit);
5. writes `/etc/pulsarcatalog/env` (root, mode 600), links `/opt/pulsarcatalog/.env` to it
   for Compose interpolation and the service environment, and copies `compose.yml`;
6. runs `docker compose up -d --build --wait` and waits until the admin answers;
7. runs `tailscale serve --bg --https=443` in front of it;
8. says what is deployed, the admin's address, and what is left for a person (no user yet, which
   jobs are off).

Nothing it prints holds a secret.

## Settings

What is no secret is in `deploy/ansible/group_vars/pulsarcatalog_servers/main.yml`. The bucket
settings are secrets and come from `vault.yml` beside it:

    cd deploy/ansible/group_vars/pulsarcatalog_servers
    cp vault.yml.example vault.yml      # fill in
    ansible-vault encrypt vault.yml

The vault password is read from `.vault_pass` (at the repository root or in `deploy/ansible`;
git ignores both). Two groups of five (endpoint, region, bucket, access key, secret key):

- the registry's bucket (provider-recon's, a read key): the registry import;
- the backup bucket (R2, the one PulsarProtect's database backups use): the dumps go under
  `pulsarcatalog/` (`pulsarcatalog_backup_s3_prefix`).

A group left empty switches its job off (the registry poll, the backup); the deploy says which
are off, and `serve` says so once at start. Without a `vault.yml` both are off and the service
still runs.

### Production settings and machine credentials

Ansible keeps the environment, database password and encryption key under
`/etc/pulsarcatalog` (root, mode 700). A fresh server generates its own secrets. On upgrade,
the role moves existing `postgres.password` and `secret.key` from `/opt/pulsarcatalog` and
stops if a previously deployed host has lost either file. The environment is rendered
before the Compose link is updated. The local development `.env` stays on the developer
machine. The GitHub token is entered in the admin and stored encrypted in PostgreSQL.

Back up the machine credentials securely and separately from database dumps. Restore
them before redeploying to recover access to encrypted database values.

### The secret key of the machine

The deploy makes `/etc/pulsarcatalog/secret.key` once (64 hex characters, mode 600, written
whole or not at all, as `postgres.password`) and writes it into `.env` as `PC_SECRET_KEY`. It
seals publish credentials and the Wappalyzer GitHub token in the database (AES-256-GCM). It is
never in git, the vault or a database dump: keep it with the machine. A deploy that finds the
file cut short stops and says so; look at it before anything else, the stored keys are sealed
with the key it had.

### Private web technology source

Migration 0027 keeps the public repository and manual imports as the defaults. Configure
the private source before the first Wappalyzer import to include OpenVidu Server and the
custom Tomcat rule. Use an HTTPS admin connection.

1. Create a fine-grained GitHub token for `pulsarpoint/webappanalyzer` only, with read-only
   access to Contents. Keep `PC_SECRET_KEY` available to both the server and any import CLI.
2. Open **Imports → Wappalyzer → Settings**. Set the repository to `pulsarpoint/webappanalyzer`
   and the branch to `main`. Enter the token and leave automatic synchronization off.
3. Use **Test connection** to check branch and archive access without saving or importing.
   Save, start a manual import, and verify the commit, warnings and icon counts. Check the
   resulting version on Publishing and confirm the reader can load the OpenVidu icon.
4. Enable **Automatic synchronization**, choose **5 minutes** and save. Checks run at startup
   and on five-minute ticks when due. Unchanged commits skip the archive download. Manual
   imports remain available. Check the Wappalyzer card for the last check and any failure.
   If the reader would drop a definition or icon, automatic import stops before writing.
   Fix the warning in GitHub or review it before importing manually.

Leave the token field empty to keep the saved token. To rotate it, test and save a replacement
before revoking the old token. After restoring on a host with a different machine key, replace
the unreadable token or explicitly remove it for public access. To pause updates, turn off
automatic synchronization. To roll back a definition, revert it on `main` and import again.
A CLI import pinned with `-ref` lasts only until the next synchronization with the branch.

### Publish targets (the buckets the catalogue is published to)

They are set up in the admin, on the Publishing page, not in the vault: a name, the endpoint,
the region (`auto` on R2), the bucket, an optional prefix (the files then sit under it), the
access key and the secret key (written there, stored sealed, never shown again; an edit with the
keys left empty keeps them). A saved location is shown on the page as three targets, in this
order: the catalogue, the Nuclei templates and the security data. A location always takes all
three: there is no switch for any of them. Each has its own state lines and error and its own
Publish button. Adding a location starts a publish of all three at once, and so does saving it; the
header's "Publish all" does the same for every location. To stop publishing to a location,
remove it (its bucket keeps what it holds). Each version of the catalogue is published to every
location, each on its own: a target that fails or hangs holds back neither the others nor an
import, a merge or a person's request; it shows its last error and is tried again on every
5-minute tick and by its Publish button.

- The key a target is given needs to read, list and write under its prefix (`v1/latest.json`,
  `v1/versions/`, `v1/icons/`; the list is for Publish's repair of icon objects). Readers get
  keys of their own: PulsarProtect a read-only key on the R2 target, companycollect's services
  one on the RustFS target. A reader's key must allow GET of `v1/latest.json`, `v1/versions/*`
  and `v1/icons/*`: PulsarProtect reads an icon object from the bucket when the icon is asked
  for, by the loaded version's `icons` list (it keeps no copy); it needs no list.
- An icon object, once published, is never deleted from a target: readers fetch icon objects on
  demand for as long as a version is loaded, and an older version's objects stay valid. The
  catalogue's push only writes (removing a target leaves its bucket as it is), so do not clean
  `v1/icons/` in the store by hand either.
- Every location also holds `v1/nuclei/latest.json` and
  `v1/nuclei/archives/<sha256>.tar.gz`, published on their own (their own lock, their own line on the
  page): a failure of one push holds back neither the other nor another target. Apart from the
  security set's old parts (the next item), this is the only delete PulsarCatalog does on a
  target: after it writes a new `v1/nuclei/latest.json`, it deletes the archives that neither the
  new pointer nor the one it replaced names. Its key then needs read, write and list under its
  prefix as above, and delete under `v1/nuclei/archives/` only. Without the delete right nothing
  fails: the old archives stay, and the page counts those it could not delete. A removed
  location keeps its last pointer and archives, and later decisions do not reach it: to withdraw
  templates from its readers, switch the source's publishing off and publish before removing the
  location, or remove the objects in the bucket by hand. A reader
  needs GET of `v1/nuclei/latest.json` and `v1/nuclei/archives/*`, and no list. What a reader is
  told: load the sources in the pointer's order. Check each archive's sha256 against the pointer.
  When an archive the pointer names is gone, read the pointer again and start over.
- Every location also holds `v1/security/latest.json` and
  `v1/security/parts/<sha256>.jsonl.gz` (the CVE list, NVD, CISA KEV, EPSS, the exploit lists and
  end-of-life as one set: 146 parts and 152 MB on 2026-12-15, before end-of-life was in it, which
  the page shows as 145.0 MB, counting in units of 1024; end-of-life adds three parts and 234 kB,
  measured on 2026-12-17), published on their own (their own lock, their own line on the page). The
  parts go up first and the pointer last; after a new pointer is written, the parts that neither
  it nor the pointer it replaced names are deleted. The target's key then needs read, write and
  list under its prefix as above, and delete under `v1/security/parts/` only. The list right is
  needed: a push that cannot list the parts fails and writes nothing. Without the delete right
  nothing fails: the old parts stay, and the page counts those it could not delete. A reader needs GET of
  `v1/security/latest.json` and `v1/security/parts/*`, and no list. What a reader is told: a
  part's name is the sha256 of its bytes, so check it (PulsarCatalog itself takes a part on a
  target as there when a listing shows its key with the pointer's size, and does not read it
  back); when a part the pointer names is gone, read the pointer again and start over. See "The
  published security set" below.
- Each version's icon files go up before the version: `v1/icons/<sha256>.svg|.png`, one object
  per content, never changed, uploaded to a target once (a publish that uploads them shows
  its progress as the step `Icons`, done of total). Publish also lists the target's `v1/icons/` and uploads any that is missing. The
  first push to a target uploads about 7,000 objects one after another; its time is not measured
  yet: write it into `pushIcons` (internal/catalog/push.go) after the first real push.
- A version with an `icons` list is refused by a PulsarProtect whose reader does not know the
  field: deploy the PulsarProtect that reads it (and its icons from the bucket) before a PulsarCatalog
  that publishes it pushes to PulsarProtect's target. A version without the list is still read
  by the new PulsarProtect.
- The backup bucket is refused as a target (readers read the targets; the dumps hold password
  and key hashes), and serve switches the backup off when a later backup setting names a
  target's bucket. A backup is refused into any location's bucket.
- Removing a target only takes it off the list: its bucket keeps every file, so its readers keep
  the last version pushed there until the files are deleted in the store itself.
- Since the change of 2026-12-18 a product's `"cpes"` carry operating-system (`o`) and hardware
  (`h`) CPE names besides application (`a`) names. A reader that accepts only `a` names refuses
  the whole catalogue and keeps the version it had (PulsarProtect does until its matching
  upgrade). Upgrade such a reader before a PulsarCatalog with this change is deployed, and check
  every reader of every location (PulsarProtect on R2, companycollect's services on RustFS)
  for this before the deploy.

#### The upgrade that removes the switches (migration 0034)

The first build of the three targets (migration 0033) gave each of them a switch. Migration 0034
drops the three switch columns: a location always takes all three, so every location that exists
takes the templates and the security data from the next tick on, whatever it had switched off, and
its key then needs the delete rights above (read, write and list under the prefix, and delete under
`v1/nuclei/archives/` and `v1/security/parts/`; without the delete nothing fails, the old archives
and parts stay and are counted). To stop publishing to a location, remove it: a location that
must not receive anything (a bucket that is not ready, or one taken out of use whose keys still
work) is removed on the Publishing page BEFORE the upgrade, because after it the first tick
publishes to it and the cleanups delete what the new pointers do not name. Going down (the
migration's down file) brings the three columns back, all on. A backup made before the upgrade
restores as before: the restore migrates the restored database forward, which drops the columns.
Reload a Publishing page left open from before the upgrade: its switch buttons are gone from the
service and its save ignores the old fields.

A location whose catalogue was switched off before the upgrade now takes the catalogue too: its
first publish uploads every icon file (about 7,000 objects, one after another). Every location is
checked at every start, as the others are (the first check after the start reads each location's
`v1/latest.json`; the first make waits for it), so a location that cannot be reached holds the
first make until it answers or is removed (the Publishing page names it).

#### Tasks, the states of a target and the check

Every publish (the catalogue, the Nuclei templates, the security data), every check and the two
long makes (the security set, the Nuclei archives) is a task: a row with who started it (a
person's name, `schedule` or `cli`), its status, the step it is at with its count, and its result
or its error. The Tasks page lists them, the running ones first, and filters them by kind,
location and status; each row of the Publishing page shows its last finished task (what it did, when,
by whom and its result: `Published … by <name> — …`, `Nothing to do …`, `Failed …`) and links to that
location's history. The statuses are `running`, `done`, `nothing` (it found nothing to do),
`failed` and `interrupted`. A person's run is always recorded. A scheduled run is recorded from the
moment it has work, or when it fails: a tick that finds nothing to do leaves no row, and a scheduled
failure that repeats the last one of its location and kind adds no row but counts in that row's
`repeats`. A make that only runs because a publish needs its set records nothing when none is
needed. Tasks are kept 30 days. A task that was running when the service stopped reads
`interrupted` after the next start, and a new publish can start at once.

Each of a location's three targets shows one of nine states, from what the last check read from
the bucket, compared with this database, and from the target's last error:

| State | Page | Meaning | What to do |
|---|---|---|---|
| `in_sync` | In sync | S3 holds what this database would publish, every file the pointer names there and of its size | nothing |
| `behind` | Behind | S3 holds an older version, revision or set | Publish (the tick does it too) |
| `newer` | Newer on S3 | S3 holds a newer one than this database, or this database holds nothing of the kind | check whether the database was restored from an older dump; for the templates, "Publish anyway" |
| `incomplete` | Incomplete | the pointer is the one this database holds, but a file it names is missing or of another size (the page counts them) | Publish: it puts them back |
| `differs` | Differs | S3 holds something this database did not write: a pointer it cannot read, another file as the same catalogue version, a set of the older format, another set made at the same time; the reason says which | read the reason; remove the object in the bucket by hand if it is not wanted |
| `never` | Never published | the bucket holds no pointer of the kind | Publish |
| `failed` | Failed | the kind's last publish failed; the reason is its error | read it; the next tick or Publish tries again |
| `unchecked` | Not checked yet | no check of the kind is recorded for this place | wait for the check, or press Check |
| `check_failed` | Could not check | the check could not read or list; the reason says why. The state never says `behind` or `never` for a bucket that could not be read | see below |

Each row also says what S3 holds and when this service published it there (`· published <time>`), and
what this database would publish; a kind with no set here says why (`Here: no set made yet — …`). While a
check of a location runs, its Publish buttons (and "Publish all") are off.

A running task is shown over the state as `Publishing…` or `Checking…`. A kind with a failed publish
shows `Failed` whatever the last check found.

A check reads, per kind and read-only: the pointer (`v1/latest.json`, `v1/nuclei/latest.json`,
`v1/security/latest.json`). When it is the one this database would publish, the check also lists
the files it names, with their sizes: the version file and every icon of the newest version
(`v1/icons/`), every archive of every source (`v1/nuclei/archives/`), every part
(`v1/security/parts/`), and counts those missing or of another size. It never writes to a bucket
or deletes from one. It takes the kind's push lock without waiting: a kind that is being published
is left as it was, and that publish ends with its own check, as a step of its task. A check is
recorded only while the location is still at the place it read: a location saved to another place
loses its checks and reads `Not checked yet` there, and so does every location after a restore (a
restore clears the checks: what the buckets hold is not known of the restored database). A bucket that
does not exist, or that cannot be listed, reads `Could not check`, never `Never published`: when a
pointer is absent the check lists `v1/` once to tell the two apart.

A check runs after every publish that wrote something (and after a person's publish that found
nothing to write), once a day for each location (the five-minute tick starts the checks that are
due, one task of kind `check` for the location), and when Check is pressed on the location. It
needs the key to list under `v1/icons/`, `v1/nuclei/archives/` and `v1/security/parts/`: without
the list right the kind reads `Could not check`, with the text that the target's key may lack the
list permission, and the publish itself is unaffected (it ends `done`).

After the upgrade that brings the tasks (migration 0035) and the checks (0036), every location
reads `Not checked yet` until the first tick checks it, within five minutes. The tasks start empty.

## First deploy, in this order

1. `make deploy`. At its end it prints the admin's address and what is left. On its start the
   service applies the internal definitions built into it.
2. Make the first user and the keys; each key is printed once:

        ssh -t root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec pulsarcatalog pulsarcatalog user-add NAME'
        ssh root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add pulsarprotect -role client'
        ssh root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add AGENT-NAME -role agent'

   The client key goes into PulsarProtect's settings; the agent key into the agent's MCP
   settings (`/api/mcp`). `key-list` shows the keys, never the key itself. Once the user is
   made, the admin's Keys page does the same as `key-add`, `key-list` and `key-remove`
   (signed in; the key is shown once there too); the commands stay.
3. Fill in the vault (above) and `make deploy` again: the registry import and the backup are on.
4. On the Publishing page add the locations (R2 for PulsarProtect, RustFS for companycollect's
   services) with their keys: a new location takes the catalogue, the templates and the security
   data, and all three are published to it as soon as it is added.
5. [Configure and import Wappalyzer](#private-web-technology-source) and run the Nmap import
   on the Imports page. Then wait for the schedule's first registry
   import; the Publishing page shows the newest version and that each location holds it
   (`v1/latest.json` in each bucket).
6. On the Backups page press "Back up now", then try a restore once (below).

When HTTPS certificates are not switched on for the tailnet, the deploy does not start
`tailscale serve` (it would wait for a person) and says so; the service still runs on
`http://<tailnet address>:9020`. Switch the certificates on in the tailnet's admin and deploy
again.

A machine that was deployed before but whose service is not running cannot be asked for
definitions edited in the admin, so the deploy stops there; start the service, or deploy with
`ANSIBLE_ARGS='-e pulsarcatalog_skip_guard=true'` when you know there are none.

## Later deploys

    make deploy

When the guard stops it, production holds a definition edited in the admin that this checkout
does not have. Pull it, commit, and deploy again:

    make pull-prod     # writes the definitions edited in production into this checkout
    git add definitions && git commit

On start the service applies `definitions/` and merges, so what was pulled and committed comes
back unchanged. The same holds for `definitions/custom/` (the technologies and vendors),
so a change to them is a commit and a deploy. `PROD=user@host` overrides the machine `pull-prod` and `guard-prod` ask
(default `root@pulsarcatalog`); the machine the deploy itself goes to is the inventory's.
`make deploy` is the way in: it runs `guard-committed` first and refuses a `vault.yml` that is
not encrypted, which a bare `ansible-playbook` does not.

## Security lists

The service imports eight public lists by itself, each once a day: the CVE list (cve.org), the
NVD's yearly files, CISA KEV, EPSS, endoflife.date, and three lists of exploits: Exploit-DB,
Metasploit and PoC-in-GitHub. On a new machine they start at the first
tick; the Imports page shows each one's last run and starts one by hand ("Import now"). Nothing
needs setting up: the lists are public and need no key. `PC_SECURITY_SCHEDULE=off` turns only
the daily import off (the development stack sets it; "Import now" still works); production does
not set it. Outgoing, the exploit lists add three hosts to the ones the lists already called:
`gitlab.com` (Exploit-DB), `raw.githubusercontent.com` (Metasploit) and `codeload.github.com`
(PoC-in-GitHub); a firewall that allows outgoing hosts by name needs all three.

The CVE records already imported get their CISA SSVC assessment with the first CVE list release
after the upgrade (in practice the next daily run); until then their Exploits card shows no SSVC.

The upgrade that brings the exploit lists (migration 0028) costs once, on top of the daily runs.
The migration rewrites every row of `sec_cves` (it clears each record's hash), and the first CVE
list run after it reads every record again and rewrites each one with its affected names and CPE
rows: on the measuring copy that run took 2 min 21 s and wrote about 2.7 GB of write-ahead log
(read from the log position, with the copy's other writers included). Measured on 2026-12-14 on a
copy of the development database after both rewrites (a laptop's Docker Postgres 18.6; the copy
has no NVD, so `sec_nvd` is empty and `sec_cpe_matches` holds only the records' own CPE rows):
`sec_cves` 587 MB (319 MB on 2026-12-10) and `sec_cna_affected` 383 MB (233 MB). These sizes
include the space the two rewrites left behind: vacuum frees it for later writes but does not
give it back to the disk. The new tables take `sec_exploits` 73 MB and `sec_exploit_levels`
29 MB.

The upgrade that keeps the conditions of a CVE (migration 0030: `sec_cpe_configurations`, the
platforms, the status changes and the ADPs' entries) costs once as well. The migration clears the
hash of every CVE record and of every NVD item, forgets the NVD's yearly files and the versions of
both lists, so the next run of each list reads and writes everything again. Until that run a
list's card on the Imports page shows no version, and no CVE already stored has its conditions,
its platforms or the ADPs' rows. The run is the next daily one, or "Import now" on the CVE list
and on the NVD. The names for search are built once more after the migration, on unchanged data
(the versions they were built from are gone).

Stop the old service before the new one starts (the new binary migrates when it starts). A process
of the old version that is still importing while the migration runs would store a record's hash
without its conditions, and that record would not be read again until its source changes it. An
old binary started after the migration refuses the database.

Migration 0031 ships with it and adds `sec_cpe_refused`: every CPE name of a CVE that could not be
read, which until then an import only counted (`cpe_refused`); the CVE page lists them under
"Affected, by CPE". It clears the same marks as 0030, but only where one is set, so applied
together with 0030 it rewrites nothing and the cost below is the whole cost. On a database that
already imported after 0030 it forces that full read of both lists once more. There the
migration itself rewrites every row of `sec_cves` and `sec_nvd` again, as 0030 did. Until a CVE
has been read again its CPE rows say "Applicability data pending reimport" instead of their
versions, and its page says the record has not been read since the upgrade.

Measured on 2026-12-15 on a database imported that day by the previous version (a laptop's Docker
Postgres 18.6, the CVE list and the NVD only): the migration took 7 s and wrote 1.0 GB of
write-ahead log; the CVE list's run after it took 1 min 54 s and wrote 4.9 GB, the NVD's 2 min 7 s
and 5.7 GB. A first import into an empty database writes 1.8 GB and 2.1 GB and takes as long as
it did (119 s and 97 s): a run that reads everything again also deletes every row it writes.
`sec_cves`, `sec_nvd`, `sec_cna_affected`, `sec_cpe_matches` and the new `sec_cpe_configurations`
grew from 1.3 GB to 2.4 GB together: `sec_cves` 330 to 642 MB and `sec_nvd` 104 to 170 MB (the
migration's rewrite), `sec_cpe_matches` 623 to 913 MB, `sec_cna_affected` 235 to 447 MB, and
`sec_cpe_configurations` 248 MB. As after 0028, these sizes include the space the rewrites left
behind: vacuum frees it for later writes but does not give it back to the disk. A database
imported fresh with this version holds 1.6 GB in the same five tables (`sec_cna_affected` 326 MB,
`sec_cpe_matches` 652 MB), about 370 MB more than before. So the estimate below of about 2.1 GB for a
machine with every list becomes about 2.5 GB, and about 3.2 GB right after this upgrade.

After both runs have ended, check that no row was left behind:

```sql
SELECT count(*) FROM sec_cves WHERE record_hash = '';
SELECT count(*) FROM sec_nvd WHERE item_hash = '';
```

Both should give 0. A row counted there was not read again (a CVE its source no longer carries,
or a record the reader refuses): it keeps what it had before the upgrade and has no conditions.
Each list's stored counts (`sec_feeds.counts`; no page shows them) gain `configurations` and
`configurations_unreadable`: how many expressions the run kept, and how many of those it could not
read (none on 2026-12-15, of 454,457 of the NVD and 292 of the CVE list). `cpe_refused` there now
also counts a refused name that is only a requirement (the NVD's went from 325 to 327).

Each import of an exploit list whose file changed replaces that list's rows and rebuilds the
levels; PoC-in-GitHub's file changes every day. Measured on 2026-12-14 (the statements in
rolled-back transactions): the replace writes about 71 MB of write-ahead log for Exploit-DB,
12 MB for Metasploit and 70 MB for PoC-in-GitHub, and each rebuild of the levels 28 to 40 MB (the
CVE list's import rebuilds them too), so up to about 310 MB a day when all four change. A run
whose file did not change writes nothing but its check time and its longest wait.

Every run of the CVE list that finds a new archive (in practice every day: a new one is published
each midnight) downloads and unpacks it again, so it needs about 1.5 GB of temporary disk in the
container's `/tmp` each time (the 695 MB archive and its 768 MB inner zip side by side; both are
removed after the run). The
compose file mounts nothing on `/tmp`, so this is the container's writable layer on the host's
Docker disk; a `tmpfs` on `/tmp` would have to hold 1.5 GB of memory. Measured on 2026-12-10: the
first import of the five older lists took about 4 minutes (NVD 98 s, CVE list 119 s, the three others under
3 s each); a daily run takes about a minute (the CVE list 51 s, the NVD 16 s for the year that
changed). The database grew by about 1.5 GB (`sec_cpe_matches` 616 MB, `sec_cves` 319 MB,
`sec_cna_affected` 233 MB, `sec_epss` 122 MB, `sec_nvd` 104 MB); each daily EPSS replace writes
about 145 MB of WAL. Those were the five older lists alone, before the names for search (below)
and the exploit lists.

What a first run needs on the machine, in total: about 1.5 GB of temporary disk for the CVE list's
archive and its inner zip, and the database growth of all `sec_` tables. On 2026-12-10 the five
older lists took 1,464,721,408 bytes after their first import. On 2026-12-14 the measuring copy
above, with the names for search and the exploit lists and after the upgrade's rewrites, held
1,701,257,216 bytes (1.6 GB) of `sec_` tables without any NVD; NVD adds `sec_nvd` (104 MB on
2026-12-10) and its CPE rows (`sec_cpe_matches` was 616 MB with them, 187 MB on the copy without),
so a machine with every list should count on about 2.1 GB (about 2.5 GB with the conditions
kept since migration 0030, see above). Not measured: the write-ahead log of
the first import of the five older lists and the service's memory during an import. Check the
machine's free disk and memory before the first deploy that carries the lists.

A stop of the service during a list's import (a deploy, a restart, a restore's restart) cuts that
run off: the list keeps what it had written and runs again an hour after the cut-off run started,
or at once with "Import now" on the Imports page.

Every database a restore keeps (`pc_before_<stamp>`, see below) is now about 2.5 GB larger (the
estimate above, names for search, exploit lists and conditions included): it holds the lists' rows, which the
restored database does not. The names for search alone took 339 to 568 MB (measured 2026-12-11).

Backups leave these rows out (`pg_dump --exclude-table-data=sec_*`: the `sec_` prefix is reserved
for public feed data that can be imported again), so a dump stays at the size it was (41 MB
instead of 188 MB). A restored database has the tables but no rows; the next tick imports the
lists again by itself.

The Vulnerabilities page searches vendor and product names in tables built from the CVE list and
NVD ("Names for search" on the Imports page). The service builds them by itself after an import
of either list, and at a tick when the lists' versions are not those of the last build and no
import of a list with rows is unfinished; "Build now" builds them by hand. After the upgrade that
brings migration 0032 (below) that can mean waiting until each list with rows has had its next
whole run: with the daily import on, a list runs 24 hours after its last run started (an hour
after the start of a run that failed or was cut off), so within a day; with
`PC_SECURITY_SCHEDULE=off`, when "Import now" has been pressed for each list that has rows.
They are not built while an import of a list that already has rows is running or did not finish
(the list's mark, `sec_imports_open`, under the published security set below): the tick then
builds nothing and records no run, and "Build now" says "The names for search wait: an import of
the list … is running or did not finish." They are built when that import has ended, by the
import itself or at the next tick after it. A list never imported (no rows) holds nothing back,
so a machine that imports only the CVE list still gets its names.
The build reads only the lists already in the database: it downloads nothing and needs no
network, so a build that failed or was cut off by a stop is not held back an hour as an import
is: it runs again at the next tick when the versions still differ. Measured on 2026-12-11 on a copy with the lists of that day (the development Postgres,
which runs with fsync off, so production may take longer): three builds took 32.3, 40.5 and
36.2 s and wrote 1,479,990 pairs, 206,163 names and 55,719 vendors. A build spills to temporary
files on the database's disk (at work_mem 4 MB: 267 MB for the pairs, sorts of 160 MB and 63 MB
for the vendors); the write-ahead log a build writes and the service's memory during a build were
not measured. The five tables (`sec_cve_names`, `sec_names`,
`sec_vendors`, `sec_vendor_spellings`, `sec_product_spellings`) took 339 MB after the first
build, 564 MB after the second (about 1.7 times) and 568 MB after the third: each rebuild writes
the new rows beside the old ones and the vacuum after it frees the old ones for the next build.
The names' trigram index still grew in the third build (40 to 44 MB); more builds were not
measured. They are `sec_` tables: backups leave their rows out, and after
a restore they are built again once the lists are imported again.

The deploy that brings the names runs migration 0025, which switches on two extensions,
`pg_trgm` and `fuzzystrmatch` (`CREATE EXTENSION`). The service's role must be allowed to create
them. Both are marked trusted in the `postgres:18` image, so a role with the CREATE right on the
database may create them; the role `pc` of `compose.yml` is the image's superuser
(`POSTGRES_USER`), as read from `compose.yml`, not checked on the production machine. On the measuring copy the role `pc` was a superuser, but both extensions had
been created there by hand before the migration ran, so the copy did not show the migration
creating them.

## The published security set

The security lists above are also published as one set, for PulsarProtect to load: a pointer
(`v1/security/latest.json`) and the parts it names, each a gzip file of JSON lines named by the
sha256 of its bytes. The set is made in this service's database (`sec_set`, `sec_set_parts`) and
pushed to every location (see publish targets above). Nothing needs setting up beyond the target
key's rights.

When a set is made: at a 5-minute tick, when no set is stored, when the stored one cannot be
read, or when what the stored set was made from has changed: the version or the import time of
any of the eight lists (so also a list imported again at the same version: the forced whole read
after the upgrade or after a cut-off run moves its import time), the time of the names build, or
the release's way of making a set. A make reads every list in one view of the database, so a set
is never a mix of two states. No set is made, and the stored one stays and is still pushed (a
stored set of the format before cannot be read by this release, and is not pushed), while the
Publishing page says the set waits:

- "the list … was never imported": one of the eight lists (the CVE list, NVD, CISA KEV, EPSS,
  Exploit-DB, Metasploit, PoC-in-GitHub, end-of-life from endoflife.date) has no import yet; the
  page names the list by its key (`cvelist`, `nvd`, `kev`, `epss`, `exploitdb`, `metasploit`,
  `pocgithub`, `eol`), for example "the list eol was never imported". A new machine, or a
  restored database, has no set until all eight have run; with `PC_SECURITY_SCHEDULE=off` each of
  the eight needs "Import now".
- "the list … has had no complete import since the last upgrade": an upgrade forgot the list's
  version (migrations 0030 and 0031 do so for the CVE list and the NVD). The list's next run
  ends it, the daily one or "Import now".
- "an import of the list … is running or did not finish": the CVE list or the NVD is being
  written, or its last run was cut off (a stop of the service, a failure after its first
  batch). Such a run leaves the list part new and part old, so it is marked (`sec_imports_open`)
  before its first write and the mark goes only when the run has recorded its version. Nothing
  needs doing: the list's next run ends it, the daily one, the one an hour after a cut-off run
  started, or "Import now" on the Imports page. That run reads the whole list even when the
  source has not changed.
- "the names for search were never built": the service builds them by itself after an import of
  the CVE list or the NVD (or "Build now" on the Imports page); the set is made at the tick after
  the build.
- "the names for search are older than the lists": the names are built after the import; the
  set is made at the tick after the build.
- "the names for search were built by an older rule": a release changed how the names are
  keyed; the names are built again at the next tick (or by "Build now"), and the set is made at
  the tick after.

When a make fails (for example when the database's disk has no room for its sort files), the
page says "the last make failed: …", the stored set is still pushed and checked as in any other
round, and the make is tried again at every tick; the message goes at the first make that does
not fail, and also when the service is restarted (the error is kept in the service's memory),
and comes back if the next make fails.

The upgrade that brings the set (migration 0032) adds the three tables, six columns on a publish
target and two small indexes, and marks both big lists as not whole: it cannot know whether the
last run before the upgrade ended. So after the upgrade no set is made until the CVE list and
the NVD have each run once more, and that run reads the whole list. The names for search are
not built again until then either; the names built before the upgrade stay searchable meanwhile.
Records already stored whole are compared and skipped: measured on 2026-12-15, the CVE list took
49 s (446,647 records, 0 changed, 39 MB of write-ahead log) and the NVD 1 min 12 s (25 years, 0
changed). Applied together with migrations 0030 and 0031, which make both lists be rewritten,
the cost is theirs (see "Security lists" above) and this adds nothing.

Measured on 2026-12-15 on an empty database with the lists of that day (a laptop's Docker
Postgres 18 with fsync off, so production may take longer; the write-ahead log is read from the
log position with the server's other writers included):

- The first make took 167 s and wrote 225 MB of write-ahead log: 146 parts, 152,035,237 bytes,
  8,009,977 rows. By kind: the CVEs 29 parts and 67 MB, the CPE matches 28 parts and 30 MB, the
  affected rows 26 parts and 21 MB, the names of each CVE 28 parts and 10 MB, the exploits 8.7 MB,
  the kept conditions 28 parts and 6.9 MB, the names for search 4.6 MB, EPSS 3.6 MB, the rest
  under 1 MB each. The largest part is the CVEs of 2026 (111,924 records, 25 MB).
- A later make took 56 to 74 s, whatever changed, because it reads every list again. With
  nothing changed in the rows it gave the same 146 parts byte for byte and wrote 246 kB; with
  one EPSS score changed it gave one new part and wrote 7.6 MB.
- A make spills its sorts to temporary files on the database's disk: about 330 MB at once for
  the CPE matches and 214 MB for the affected rows (7.6 s and 5.9 s of the make).
- The service's memory during a make stayed under 175 MB (one part is held whole at a time);
  during an import of a big list it reached 432 MB.
- `sec_set_parts` took 151 MB after the first make and 158 MB after three more. It holds the
  stored set's parts; a replaced part is deleted when the next set is stored (vacuum then frees
  its space for later parts), and the parts of a make that failed stay until the next make ends.
- A cut-off import, tried: the service was stopped while the NVD's run had written 60,486 of
  444,338 items. After the start the page said the set waits for the NVD, the stored set was
  byte for byte the one before, and nothing new was pushed; the NVD's next run took 3 min 54 s
  and the tick after the names build made the next set.
- A push to an S3 stand-in on the same machine (no network between them, so this is not the
  time of a real target): the first push uploaded the 146 parts and the pointer in 9 s; a push
  of the same set wrote nothing; a set with one new part uploaded that part and the pointer, and
  the part it replaced was deleted one set later (a target keeps the parts of the pointer
  before, for a reader that is still loading it). Not measured: a first push to R2.

Once a day for each target, and whenever Publish on the Security data row is pressed, the parts on
the target are listed and any that is missing, or not of the pointer's size, is put back from
the database (tried: a part removed by hand was back after the button, and the pointer was not
written again). A tick that brings a new set also lists the target and checks every part the new
pointer names before it writes the pointer. The other ticks read only the target's pointer. A
push that failed is checked in full again at the next tick. That Publish pushes
the stored set and makes none; the tick makes first and pushes after.

A target whose `v1/security/latest.json` cannot be read as a pointer (written by hand, or by
another program) is never written over: its push fails at every tick, the page shows the error,
and it does not heal by itself. Delete that object in the bucket, then press "Publish security
data now": the stored set is pushed as to a new target, and the old parts it does not name go
at the next change of the set. One pointer that cannot be read is no such case: a pointer of
the format before, `pulsarcatalog-security/v1`, is written over by itself, as if the target
held none, and its parts go when the set next changes. Two installations publishing to one
bucket and prefix overwrite each other's pointer at every tick; publish one installation to
each place.

The line "N … were not read since the last upgrade" can stay for good: a record or an NVD item
that its source no longer carries is never read again. The set is right without it, and nothing
needs doing.

The three tables are `sec_` tables: backups leave their rows out. A restored database has no
set and none of the lists; its targets keep what they hold, nothing is pushed to them, and the
first set is made when all eight lists have been imported again. Rows that are the same give
parts of the same names, so a target that already holds them is then written only the pointer.
Every database a restore keeps (`pc_before_<stamp>`) is larger by the set, about 150 MB.

### The upgrade to format v2

The set's format is `pulsarcatalog-security/v2`: end-of-life is its eighth list, in three more
parts (`eol-products`, `eol-cpes`, `eol-releases`, about 10,000 rows). There is no migration. The
stored set is made again at the next tick, once end-of-life has been imported. The existing
parts keep their names, so a target is uploaded the pointer and the three new parts only. This
holds for the same rows, that is when no list changed since the last v1 set was made; a part
whose rows changed is uploaded as on any day. A PulsarProtect that reads v1 fails its sync with
`format_unsupported` until it is upgraded, and keeps what it has.

This release cannot read the stored v1 set. Until the first v2 set is made, nothing is pushed,
and each target keeps the v1 set it holds, so readers of v1 keep working. A make waits while
end-of-life has no import (with `PC_SECURITY_SCHEDULE=off` that is until "Import now" is pressed
for it, and where endoflife.date cannot be reached it is until it can be), while an import is open,
or while the names are older than the lists. In that time the Publishing page says for the set:
"the stored security set cannot be read; it is made again at the next make", with the reason the
make waits, for example "the list eol was never imported". The target's own state is not
`Failed`: its error stays empty. Each tick's failed push per target is a task, not only a log line:
the Tasks page shows one `Publish security data` row per target, `failed` with the error
`<name>: security set not published: the stored security set cannot be read: …`, and its
`repeats` counts the ticks that repeated it (the log keeps one line per tick, such as
`publish target <name>: security set not pushed: …`). A person's press of Publish on the Security
data row records the make it starts as a `Make security set` task that did nothing, with
`Not made: <the reason>`; the tick's own waiting make records nothing, and a make that runs
(the v1 set made again as v2) is a `Make security set` task, `done`, with the set's parts and
bytes as its result.
Once end-of-life has an import, the next tick makes the v2 set and the push succeeds with nothing
done by hand. So before upgrading, check on the Imports page that end-of-life has an import (with
the schedule off, press "Import now" for it): the time without a push is then one tick.

Going back to the release before is not safe on a target that holds a v2 pointer: that release
cannot read it and never writes it over, so its push fails at every tick. Delete
`v1/security/latest.json` in the bucket by hand, then press Publish on its Security data row.

## Nuclei templates

The deploy that brings the Nuclei templates (migration 0029) seeds two sources, `official`
(`projectdiscovery/nuclei-templates`) and `wordpress` (`topscoder/nuclei-wordfence-cve`), both
with the automatic import off and publishing off: nothing is downloaded until a person presses
"Import now" on the Sources page, and nothing reaches a target until a source's publishing is
switched on. Outgoing, an import calls
`api.github.com` (the newest commit) and `codeload.github.com` (the archive; with a token,
`api.github.com` serves it).

Measured on 2026-12-14 on a copy of the development database (a laptop, Postgres 18.6 in
Docker, the service started as `serve` with an empty environment):

- First import: official (14,755 templates, a 10.6 MB archive) 5.4 to 6.8 s, the service's memory
  peaking at 260 to 340 MB; WordPress (95,454 templates, 15.3 MB) 27.8 to 35 s, peaking at 190
  to 220 MB before the import staged its rows; 8.0 s and 24.4 s with them. A read of a commit
  already imported takes as long (5.7 s and 25.4 s). An import reads the archive into staging
  tables and compares it with what is stored without the decisions' lock, and takes the lock
  only to write what changed: measured, 1.0 s for official's first import and 8.5 s for
  WordPress's, 0.8 to 1.9 s for a read again (200 templates changed included), and 6.6 s for
  WordPress's first read again after its first import (every template is written once more
  then). A decision, a source's save or "Publish anyway" made meanwhile waits for the lock up
  to 10 s, then answers "An import is being written. Try again in a moment." and writes
  nothing; Publish on a Nuclei templates row and the five-minute tick leave the archives for the next
  tick (one log line, no failure on the targets).
- Disk: right after the first import of both sources `sec_nuclei_templates` and
  `sec_nuclei_contents` take about 180 MB each (the contents are every template byte for byte,
  188 MB of YAML); after 40 minutes of the measuring run (7 imports, about 29 saves of a source's
  rules, about 15 of them rewriting 86,307 WordPress states or more, and pushes) they took 468 MB
  and 499 MB, `sec_nuclei_archives` 26 MB, `sec_nuclei_files` 4 MB, so count on about 1 GB.
  Every import and every change of a source's rules rewrites rows (a change of WordPress's rules
  rewrites up to 95,454 states and takes 2.3 to 6.2 s); vacuum frees the space for later writes
  but does not give it back to the disk. A read again writes only what changed (after three
  reads again of each source the two tables were 277 MB and 176 MB of heap); an import's rows
  wait in the unlogged `sec_nuclei_staged_*` tables while it runs, which grow while imports
  follow each other (699 MB after eight in three minutes) and are given back by autovacuum
  within minutes. The service's database role must own the `sec_nuclei_staged_*` tables (it
  does when the service runs the migrations with its own role): an import ANALYZEs them so the
  planner knows the rows it staged, and ANALYZE by a role that may not analyze a table only
  warns, so the import's plans would then be made without knowing them. They are `sec_` tables: backups leave their rows out, and after a restore
  each source is read again at once.
- Push: an archive of official's 11,947 published templates is 5.7 MB and is made and pushed in
  about 2 s; WordPress with all 95,453 published 14.9 MB in 11 s, the service's memory rising
  from 180 to 350 MB while it is made. The pointer is under 1 KB. A target needs the delete right
  under `v1/nuclei/archives/` described under publish targets above; without it the old archives
  stay. A decision reaches the targets at the next five-minute tick (or at once with Publish on its
  Nuclei templates row).
- A `.nuclei-ignore` that is in the source and cannot be read (it does not parse, or is over
  the limit) fails the import with an error naming the file: the source keeps its last read and
  its lists until the file is fixed.
- A file whose path holds a control character or a backslash, is not UTF-8 or is over 1,024
  bytes is rejected by name (none of the real sources has one; their longest path is 136
  bytes). Each statement of an import before it takes the decisions' lock is capped at 62 s; one
  that runs longer fails the import, which stores nothing.
- A stopped import (it would lose templates kept before) of a source with the automatic import
  on is tried again every hour until a person applies or leaves it: each try downloads the
  archive again (10.6 MB for official, 15.3 MB for WordPress, about 250 and 370 MB a day) and
  holds the decisions' lock only to record that it stopped.

## Backups and restore

The Backups page of the admin sets the backup up: on or off, every how many hours, and how many
dumps to keep (the defaults: on, every 24 hours, the newest 30). serve's 5-minute tick takes a
backup when the last one started that many hours ago (and at the next tick after one that failed
or did not finish). A dump is `pg_dump --format=custom`, named
`<prefix><YYYYMMDD>T<HHMMSS>Z-<kind>.dump` (UTC; kind `scheduled`, `manual` or `before-restore`).
After each dump the newest `keep` of that pattern are kept and the older ones deleted; an object
of another name or prefix is never touched, so the bucket needs no lifecycle rule for them.

### Restore from the page (first choice)

Before a restore, check the free disk space of the Postgres volume and of the service's
temporary directory: at least twice the database's size plus the dump's (the before-restore
dump is streamed to the bucket; the dump is downloaded to a temporary file, and the restored
database stands beside the live one until the old one is deleted).

Restore on a dump's row, and type its name. In the background the service:

1. takes a backup first (kind `before-restore`), so the restore can be undone;
2. downloads the dump and restores it into a new database `pc_restore_<stamp>` beside the
   live one (`pg_restore --no-owner --exit-on-error`);
3. checks its migration version (readable, not dirty, not newer than the running build),
   migrates it forward, records the restore in it, clears the checks of the locations and signs
   everybody out in it;
4. closes its own connections, ends the other sessions of `pc`, and renames `pc` to
   `pc_before_<stamp>` and the restored database to `pc`, both in one transaction;
5. exits with status 75; compose's `restart: unless-stopped` starts it again on the restored
   database, which applies `definitions/`, merges, makes a version and, as on every start, checks every location.

A failure before the swap drops the restore's database and leaves `pc` as it was; the page shows
the error. The replaced database stays as `pc_before_<stamp>` (listed on the page) until a person
deletes it there. Changes made while the restore ran (after its before-restore dump, before the
swap) exist only in that replaced database, in no dump: delete it only when they are no longer
needed.

Outside Docker (the bare binary, `go run`) nothing starts the service again after a restore: it
exits with status 75; start it again by hand.

A failed `pg_dump` or `pg_restore` shows only its exit status (its output can hold addresses
and keys). To see its message, run the same command by hand on the server, for example
`docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres pg_restore -U pc -d scratch --no-owner --exit-on-error < the.dump`
into a scratch database (below). After a restore everybody is signed out, and users and keys made after the
dump are gone. The database user must be allowed to create and rename databases: the compose's
`pc` is the superuser of its own Postgres.

### By hand (a server on which the service does not start)

Fetch the dump with your S3 client, then restore into a scratch database first:

    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres createdb -U pc scratch
    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres pg_restore -U pc -d scratch --no-owner < 20261208T030000Z-scheduled.dump
    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres psql -U pc -d scratch -c 'select count(*) from products'
    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres dropdb -U pc scratch

To restore for real: `docker compose stop pulsarcatalog`, drop and create `pc`, `pg_restore -U pc
-d pc --no-owner` the same way, `docker compose start pulsarcatalog`. The service migrates
forward on start if the dump is older than the code.

A restored dump is older than the publish targets: its `published_versions` rows, its kept
file and its version sequence end before the versions pushed after the dump. Nothing has to be
done about it by hand. What keeps a version number from being given twice with other bytes:

- A restore from the Backups page writes the live database's newest version (or its floor,
  when higher) into the restored database as its floor: no number at or below it is made
  again, whatever any location holds, also one that is unreachable.
- On every start (and before the commands make a version) each location is checked first: its `latest.json` is read, and one that names a version above the database's
  newest (or the same number with another file, or holds a file of that number with other bytes)
  is ahead. Nothing is written there, the floor rises to it, and no version is made until every
  location was checked; then the next version is made above all of them and pushed to every
  location. Until then the admin's changes are kept
  (pending) and made right after. A target whose check never answers holds that first version
  (there is no timeout): the Publishing page names it; remove it to go on without it.
- A version file is only written when the target does not hold that number yet (it is looked
  at first, and written with If-None-Match as well), and `latest.json` never moves back.
- The Nuclei templates: a restore from the Backups page sets the restored decisions' revision as
  a floor on every location. A target whose `v1/nuclei/latest.json` names a revision
  above the floor may hold a disallow made after the backup, so it is shown as ahead and nothing
  is written there, even once decisions made after the restore have raised the revision past
  it. Look at the decisions, then press "Publish anyway" on that target. The floor is cleared by
  the first push that writes the target's pointer, and by "Publish anyway".

The limit: after a restore done outside the admin page (by hand, below), a location that
was removed or unreachable when the targets are checked is not accounted for. Its
`latest.json` may name a number the restored database then makes again with other bytes;
adding it again later finds it ahead (nothing is written there, a version above it follows),
but the number it holds is then held by other targets with other bytes. Before adding such a
location again, compare its `latest.json` with the Publishing page's newest version. Leave the
buckets' files as they are (do not delete `latest.json` or versions to "match" the restored
database).

On another machine (a restore after the machine was lost) the database comes without its
`secret.key`: every target shows "Enter both keys again" and is not pushed until both its keys
are typed in again on the Publishing page. Replace the saved GitHub token in Wappalyzer settings too.
