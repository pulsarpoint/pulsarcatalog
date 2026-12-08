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
3. makes the Postgres password once, on the machine (`/opt/pulsarcatalog/postgres.password`,
   mode 600; it is never on the control machine or in git);
4. makes a read-only deploy key for the companycollect checkout once
   (`/opt/pulsarcatalog/ssh/`), and, when GitHub accepts it, clones the paths the daily import
   reads (shallow and sparse) into `/opt/pulsarcatalog/companycollect`;
5. ships the source into `/opt/pulsarcatalog/src` (unpacked beside it and swapped in only when
   complete) and writes `/opt/pulsarcatalog/DEPLOYED` (the commit);
6. writes `/opt/pulsarcatalog/.env` (mode 600) from `group_vars` and the vault, and copies
   `compose.yml`;
7. runs `docker compose up -d --build --wait` and waits until the admin answers;
8. runs `tailscale serve --bg --https=443` in front of it;
9. says what is deployed, the admin's address, and what is left for a person (no user yet, the
   deploy key not yet added, which jobs are off).

Nothing it prints holds a secret.

## Settings

What is no secret is in `deploy/ansible/group_vars/pulsarcatalog_servers/main.yml`. The bucket
settings are secrets and come from `vault.yml` beside it:

    cd deploy/ansible/group_vars/pulsarcatalog_servers
    cp vault.yml.example vault.yml      # fill in
    ansible-vault encrypt vault.yml

The vault password is read from `.vault_pass` (at the repository root or in `deploy/ansible`;
git ignores both). Three groups of five (endpoint, region, bucket, access key, secret key):

- the registry's bucket (provider-recon's, a read key): the registry import;
- the publish bucket (R2): PulsarCatalog writes versions and reads `v1/latest.json`;
  PulsarProtect reads it with a read-only key of its own;
- the backup bucket (R2, the one PulsarProtect's database backups use): the dumps go under
  `pulsarcatalog/` (`pulsarcatalog_backup_s3_prefix`). It must not be the publish bucket: the
  deploy stops, and the service would refuse to start.

A group left empty switches its job off (the registry poll, publishing, the backup); the deploy
says which are off, and `serve` says so once at start. Without a `vault.yml` all three are off
and the service still runs.

## First deploy, in this order

1. `make deploy`. At its end it prints the admin's address and what is left.
2. Add the deploy key it prints to the companycollect repository on GitHub (Settings, Deploy
   keys, read-only), then `make deploy` again: the checkout is cloned and the daily
   companycollect import is on.
3. Make the first user and the keys; each key is printed once:

        ssh -t root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec pulsarcatalog pulsarcatalog user-add NAME'
        ssh root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add pulsarprotect -role client'
        ssh root@pulsarcatalog 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add AGENT-NAME -role agent'

   The client key goes into PulsarProtect's settings; the agent key into the agent's MCP
   settings (`/api/mcp`). `key-list` shows the keys, never the key itself.
4. Fill in the vault (above) and `make deploy` again: the registry import, publishing and the
   backup are on.
5. In the admin, press the Wappalyzer import. Then wait for the schedules' first registry and
   companycollect imports; confirm version 1 in the publish bucket (`v1/latest.json`).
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
back unchanged. `PROD=user@host` overrides the machine `pull-prod` and `guard-prod` ask
(default `root@pulsarcatalog`); the machine the deploy itself goes to is the inventory's.
`make deploy` is the way in: it runs `guard-committed` first and refuses a `vault.yml` that is
not encrypted, which a bare `ansible-playbook` does not.

## The companycollect checkout

The daily import runs `git pull --ff-only` in `/opt/pulsarcatalog/companycollect` as uid 10001
inside the container. The repository is private, so the pull goes over ssh with the deploy key
in `/opt/pulsarcatalog/ssh` (mounted read-only; GitHub's host key is pinned there, and the
image has an ssh client for it). The checkout holds only the paths the import reads
(`pulsarcatalog_companycollect_paths`) and belongs to the container's user. Until the key is
added to the repository, `PC_COMPANYCOLLECT_DIR` is empty and the import is off.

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
   migrates it forward, records the restore in it and signs everybody out in it;
4. closes its own connections, ends the other sessions of `pc`, and renames `pc` to
   `pc_before_<stamp>` and the restored database to `pc`, both in one transaction;
5. exits with status 75; compose's `restart: unless-stopped` starts it again on the restored
   database, which applies `definitions/`, merges and publishes as on every start.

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

A restored dump is older than the publish bucket: its `published_versions` rows and its version
sequence end before the versions published after the dump. Nothing has to be done about it by
hand. Every publish reads `v1/latest.json` first and takes a number above the version it names
(and above the newest row), so a number already in the bucket is never given again and
`latest.json` never moves back; the first publish after the restore writes a new version even
when the content is the one `latest.json` names. A version file is only written when it does
not exist yet: a publish that would write over one fails, leaves the publish pending, and the
next tick takes the next number. Leave the bucket's files as they are (do not delete
`latest.json` or versions to "match" the restored database).
