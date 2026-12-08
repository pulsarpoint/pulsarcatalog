# Deploying PulsarCatalog

PulsarCatalog runs on the companycollect server, in Docker (`deploy/compose.yml`: the service and
Postgres 18). The service uses the host's network and listens only on the server's tailnet
address; `tailscale serve` puts TLS in front of it. Everything below is run by the owner;
nothing in the repository connects to a server by itself.

`PROD` is the ssh target of the server (for example `PROD=user@host`). It comes from your
environment and is never written into a file.

On the server, `/opt/pulsarcatalog` holds `compose.yml` (this folder's file), `src/` (the source
the image is built from) and `.env` (the settings, mode 600).

## Settings (`/opt/pulsarcatalog/.env`)

    PC_LISTEN=100.x.y.z:9020                  # the server's tailnet address (tailscale ip -4); loopback or tailnet, else serve warns
    PC_POSTGRES_PASSWORD=...                  # a new random password; URL-safe (hex or base64url), it is put into PC_DATABASE_URL
    PC_COMPANYCOLLECT_HOST_DIR=/srv/companycollect   # the checkout the daily import pulls (git pull --ff-only)
    PC_REGISTRY_S3_ENDPOINT=...  PC_REGISTRY_S3_REGION=...  PC_REGISTRY_S3_BUCKET=...  PC_REGISTRY_S3_ACCESS_KEY=...  PC_REGISTRY_S3_SECRET_KEY=...
    PC_PUBLISH_S3_*=...                       # the bucket PulsarProtect reads (same five names)
    PC_BACKUP_S3_*=...                        # the bucket of the dumps (same five names); never the publish bucket
    PC_BACKUP_S3_PREFIX=pulsarcatalog/        # optional; the prefix of PulsarCatalog's dumps in that bucket (this is the default)

A group left empty switches its job off (the registry poll, publishing, the backup); `serve`
says so once at start. Nothing prints a setting. A backup bucket that is the publish bucket (the
same endpoint and bucket) is refused at start: PulsarProtect reads the publish bucket, and the
dumps hold password and key hashes.

The backup bucket is the R2 bucket PulsarProtect's database backups already use; PulsarCatalog's
dumps are under `PC_BACKUP_S3_PREFIX`. R2 keys are per bucket, so PulsarCatalog's key on it can
also read (and write) PulsarProtect's dumps: the owner accepted that (2026-12-08). PulsarCatalog
itself only lists, writes and deletes names of its own pattern under its prefix (below).

A development instance (`make up`, a bare `serve`) gets no backup bucket, or its own
`PC_BACKUP_S3_PREFIX` (for example `pulsarcatalog-dev/`): with the default prefix its dumps
would sit among production's, be pruned by production's `keep`, and be offered on production's
page for a restore.

## First deploy, in this order

1. In `pulsarprotectmail`: `make catalog-pull-prod`, then commit.
2. Copy `catalogue/products/*.json` from that commit into `definitions/products/` here again (and
   the Tomcat and protocol files if they changed); commit.
3. First start on the server (`make deploy` cannot be used yet: its guard asks the running
   service, and none runs):

        ssh $PROD 'mkdir -p /opt/pulsarcatalog/src'
        git archive HEAD | ssh $PROD 'tar -x -C /opt/pulsarcatalog/src'
        scp deploy/compose.yml $PROD:/opt/pulsarcatalog/compose.yml
        # write /opt/pulsarcatalog/.env (above), then
        ssh $PROD 'cd /opt/pulsarcatalog && docker compose up -d --build --wait'

   Later deploys are `make deploy` (below).
4. TLS: on the server, `sudo tailscale serve --bg --https=443 http://<PC_LISTEN address>:9020`
   (the admin is then `https://<machine>.<tailnet>.ts.net`; `tailscale serve status` shows it).
5. Make the first user and the keys; each key is printed once:

        ssh -t $PROD 'cd /opt/pulsarcatalog && docker compose exec pulsarcatalog pulsarcatalog user-add NAME'
        ssh $PROD 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add pulsarprotect -role client'
        ssh $PROD 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog key-add AGENT-NAME -role agent'

   The client key goes into PulsarProtect's settings; the agent key into the agent's MCP
   settings (`/api/mcp`). `key-list` shows the keys, never the key itself.
6. In the admin, press the Wappalyzer import. Then wait for the schedules' first registry and
   companycollect imports; confirm version 1 in the publish bucket (`v1/latest.json`).
7. On the admin's Backups page, press "Back up now" and see the dump in the list. Try a restore
   into a scratch database once by hand (below).

## Later deploys

    PROD=user@host make deploy

`make deploy` runs `make guard-committed` and `make guard-prod` first. `guard-committed` fails
when `definitions/` differs from `HEAD` (a change not committed, or a file git does not track):
the deploy ships `HEAD`, and the guard below reads the working tree, so they must be the same.
`guard-prod` fails, and nothing is copied, when production holds a definition edited in the
admin that this checkout does not have. Pull it
first, commit, and deploy again:

    PROD=user@host make pull-prod     # writes the definitions edited in production into this checkout
    git add definitions && git commit

Then `deploy` copies the source of `HEAD` (committed work only) and `deploy/compose.yml`, and
runs `docker compose up -d --build --wait`. On start the service applies `definitions/` and
merges, so what was pulled and committed comes back unchanged.

## The companycollect checkout

The daily import runs `git pull --ff-only` in the mounted checkout as uid 10001 inside the
container. `compose.yml` sets git's `safe.directory` for it (`GIT_CONFIG_*`), so a checkout
owned by another user is accepted; it also has to be writable, so give it to the container's
user: `sudo chown -R 10001 $PC_COMPANYCOLLECT_HOST_DIR`. The remote must be readable without a
prompt (a public URL or a deploy key that the container can use).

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
