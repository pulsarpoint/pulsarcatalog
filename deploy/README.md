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
    PC_BACKUP_S3_*=...                        # the bucket of the daily dump (same five names); never the publish bucket

A group left empty switches its job off (the registry poll, publishing, the backup); `serve`
says so once at start. Nothing prints a setting. A backup bucket that is the publish bucket (the
same endpoint and bucket) is refused at start: PulsarProtect reads the publish bucket, and the
dumps hold password and key hashes.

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
7. Try a backup restore into a scratch database once (below).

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

## Restore of a backup

The daily backup is `backups/<date>.dump` (`pg_dump -Fc`) in the `PC_BACKUP_S3_*` bucket. Fetch
it with your S3 client, then restore into a scratch database first:

    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres createdb -U pc scratch
    docker compose -f /opt/pulsarcatalog/compose.yml exec -T postgres pg_restore -U pc -d scratch --no-owner < 2026-12-07.dump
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
