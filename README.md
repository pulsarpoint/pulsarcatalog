# PulsarCatalog

A central catalogue of vendors, products, services and detection rules, merged from four
sources into one Postgres database and shown in one read-only admin list.

## Development

    make test-db   # Postgres for the tests (in memory, 127.0.0.1:55444)
    make dev-db    # Postgres for development (127.0.0.1:55443)
    make gen       # sqlc generate
    make check     # gofmt, vet, staticcheck, sqlc diff, tests, web check and tests

Settings come from the environment: `PC_DATABASE_URL` (a `postgres://` or `postgresql://`
URL; a key/value setting is refused), `PC_LISTEN` (default
`127.0.0.1:9020`), `PC_TEST_DATABASE_URL` (tests only) and `PC_REGISTRY_S3_*`.
Nothing prints a database address, key or token.

Commands: `serve`, `import`, `merge`, `user-add`, `user-password`.

The admin interface (`web/`, SvelteKit) is built to `internal/webui/dist` and embedded by the
binary: run `make web` before `go build`, then `pulsarcatalog serve` serves it with the API
on `PC_LISTEN`. For development run `serve` and `make web-dev` (vite on :5175, `/api` proxied
to 127.0.0.1:9020). Without a build the pages answer 503 "run make web".
