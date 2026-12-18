# PulsarCatalog

A central catalogue of vendors, products, services and detection rules. It reads its sources
(the Wappalyzer fork, Nmap's service probes, PulsarProtect's provider registry, and its own
internal definitions), merges them into one Postgres database and shows the
result in a read-only admin: Entries, Vendors, Detections and Imports. Nothing in the admin
changes an entry, a vendor or a rule.

The design is `docs/superpowers/specs/2026-12-06-stage-1-central-catalogue-design.md`; the plan
of this stage is next to it in `docs/superpowers/plans/`.

## Run it natively

    make dev-db     # Postgres for development (container pulsarcatalog-dev-postgres-1, 127.0.0.1:55443, database pc)
    make build      # builds the admin (make web), then bin/pulsarcatalog with the admin embedded
    export PC_DATABASE_URL='postgres://pc:pc@127.0.0.1:55443/pc?sslmode=disable'

    bin/pulsarcatalog user-add NAME      # asks for a password twice; the migrations run on first use
    bin/pulsarcatalog serve              # admin and API on PC_LISTEN (default 127.0.0.1:9020)

On start `serve` applies its internal definitions, which are built into it (below).
The admin's Imports page can start Wappalyzer and Nmap imports, a registry check or a
merge. Wappalyzer can also check for new commits automatically. For development the same imports run from the command line too; each import is one
transaction and is followed by one merge (also one transaction), and run again, an unchanged
source says `+0 ~0 -0`:

    bin/pulsarcatalog import wappalyzer                  # the fork's newest commit (`-ref COMMIT` for another)
    bin/pulsarcatalog import nmap                        # `-ref COMMIT` or `-file FILE` for another
    bin/pulsarcatalog import registry -file provider-recon-baseline.json.gz
    bin/pulsarcatalog import custom -dir DIR             # a folder laid out as definitions/custom/
    bin/pulsarcatalog merge                              # merges the stored records again without importing

The folder and the files are only read. `import registry -bucket` reads the registry's newest
published run from the object store; it needs the `PC_REGISTRY_S3_*` settings in `.env`.

## Web technology definitions and icons

Use **Imports → Wappalyzer → Settings** to select a GitHub repository and branch. The admin,
scheduler and CLI read the same database settings. The initial source is `enthec/webappanalyzer`
on `main` with manual imports. See [deployment](deploy/README.md#private-web-technology-source)
to switch to `pulsarpoint/webappanalyzer` and enable five-minute checks.

For new technologies, follow [the private repository guide](https://github.com/pulsarpoint/webappanalyzer/blob/main/PULSAR.md).
Add definitions to `src/technologies/pulsar.json` and icons to `src/images/icons/`. Edit existing
technologies in their original files. Keep product mappings, CPEs, Nmap and DNS rules in
PulsarCatalog. A single Git commit supplies the definitions and icons for each import.
The usual merge and publish jobs deliver the page rules in the versioned snapshot and the
icons under `v1/icons/`. Downstream readers only need their existing bucket access.

## The internal definitions

Two sources are PulsarCatalog's own and live in this repository, built into the service; the
admin shows both as "Internal definitions", and its lists filter them with one option:

- `local`, the product definitions: `definitions/products/`, `definitions/network_services/`,
  `protocols.json` and `pulled.json`.
  A product file may set `cpe_part` to `o` (operating system) or `h` (hardware) for its
  `cpe_vendor`/`cpe_product` pair; absent means `a` (application), and `cpe_aliases` accepts
  names of the three parts.
- `custom`, the technologies and vendors: `definitions/custom/` holds `technologies.json`,
  `categories.json`, `vendors.json`, `technology_vendors.json`, `technology_aliases.json`,
  `dns_signals.yaml` and the vendors' logos in `logos/`.

A change to either is a commit and a deploy. On start the service applies each when it differs
from what it applied last, and merges. The files of `custom` were taken over from companycollect
on 2026-12-10 and are edited here from now on; companycollect still holds its own copy for its
own pipeline until it reads PulsarCatalog's published catalogue.

## Nuclei templates

**Nuclei → Sources** reads GitHub repositories of Nuclei templates (`official` and `wordpress`
are set up, both off until someone presses "Import now") and stores every template byte for
byte; PulsarCatalog never runs one. **Nuclei → Templates** lists them with their state:
published, held (and why) or disallowed; a person allows or disallows one, or every template a
filter matches. A source whose publishing is on is packed into one archive, pushed with
`v1/nuclei/latest.json` to the targets whose "Nuclei templates" box is ticked. On 2026-12-14 the
two sources held 110,209 templates; the first import took 6 to 8 s (official) and 24 to 35 s
(WordPress), and a decision made during an import waits for it at most 10 s (then the page says
an import is being written). What the upgrade costs on a server:
[deployment](deploy/README.md#nuclei-templates).

## Run it in Docker

For a fresh development database, generate a private `PC_SECRET_KEY` once before saving
GitHub or S3 credentials. Compose reads it from the ignored `.env` file. Keep it private
and preserve it across rebuilds and restores.

    # Only for a new setup with no .env file
    (umask 077 && set -C && key=$(openssl rand -hex 32) && printf 'PC_SECRET_KEY=%s\n' "$key" > .env)

Databases created with the former shared development key need their existing publish
credentials re-encrypted or re-entered when switching to a new key. Keep publishing off
until the target and imported rules have been verified. Without a key the service still
supports public imports.

    make up       # builds the image (admin, then Go binary, then a small image) and starts the service
                  # on 127.0.0.1:9020 and the development Postgres (compose profile `stack`)
    docker compose -f compose.dev.yml -p pulsarcatalog-dev exec app pulsarcatalog user-add NAME
    make logs
    make down     # removes this project's containers (the service, the development Postgres and the test Postgres) and
                  # its network; the development database's volume stays

## What the report says

Every import ends with a merge and the merge writes a report: what a person should look at.
`import` prints the counts and the first lines of each list; the Imports page in the admin
(`/imports/<id>`) shows every list that is not empty (its first 100 lines; the whole report is in
the database). The lists: names joined by their normalised spelling, names one source spells
two ways, keys that got a number, entries named by their service, entries whose identity kind
changed, new, retired and returned entries, service keys listed twice, vendors joined, vendor
and field disagreements between the sources, technologies on two providers, vendor lines,
protocol marks and rules without a product, unknown vendor keys and categories, technologies
only the registry names, and rules the parsers did not understand. The counts say how many
products, vendors, services and detections the merge produced; `not_evaluated` are rules that
no scanner evaluates.

## Development

    make test-db   # Postgres for the tests (in memory, 127.0.0.1:55444)
    make gen       # sqlc generate
    make check     # gofmt, vet, staticcheck, sqlc diff, tests, web check and tests
    make web-dev   # vite on :5175, /api proxied to a running `serve` on 127.0.0.1:9020

Settings come from the environment: `PC_DATABASE_URL` (a `postgres://` or `postgresql://`
URL; a key/value setting is refused), `PC_LISTEN` (default `127.0.0.1:9020`),
`PC_TEST_DATABASE_URL` (tests only), `PC_REGISTRY_S3_*` and `PC_SECRET_KEY` (64 hex
characters, the machine key that encrypts publish credentials and the optional GitHub token
in the database). Without this key, only public GitHub imports are available and publish
credentials cannot be saved. Every merge that changed something
makes a new version in the database (the snapshot's gzip file is kept there), which is pushed to
every publish target that is on, each on its own, as `v1/versions/<n>.json.gz` plus
`v1/latest.json` (under the target's prefix). The targets (S3 buckets: R2, RustFS, …) are set up
on the admin's Publishing page, with a push button each and one for all. `serve` also runs the registry
poll (every 5 minutes, with `PC_REGISTRY_S3_*`; the Imports page runs it now too) and the database
backup (`pg_dump` 18 to `<PC_BACKUP_S3_PREFIX><time>-<kind>.dump` in the `PC_BACKUP_S3_*` bucket,
as often and with as many kept as the admin's Backups page says; the page also backs up now and
restores, see `deploy/README.md`); each is off, and says so once at start, when its setting is
empty. Nothing prints a database
address, a key or a token; a bucket or an endpoint appears only on the Publishing page (a
target's, to signed-in admins); logs and errors name a target by its name.

The HTTP server's timeouts are measured values (see `cmd/pulsarcatalog/serve.go`). `serve` warns when `PC_LISTEN` is neither
loopback nor a tailnet address. The deployment (Ansible, on a machine of its own) is in `deploy/README.md` (`make deploy`).

Commands: `serve`, `import`, `merge`, `user-add`, `user-password`.

The admin (`web/`, SvelteKit) is built to `internal/webui/dist` and embedded by the binary.
Without a build the pages answer 503 "run make web".
