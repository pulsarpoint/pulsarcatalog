# PulsarCatalog

A central catalogue of vendors, products, services and detection rules, merged from four
sources into one Postgres database and shown in one read-only admin list.

## Development

    make test-db   # Postgres for the tests (in memory, 127.0.0.1:55444)
    make dev-db    # Postgres for development (127.0.0.1:55443)
    make gen       # sqlc generate
    make check     # gofmt, vet, staticcheck, sqlc diff, tests

Settings come from the environment: `PC_DATABASE_URL` (a `postgres://` or `postgresql://`
URL; a key/value setting is refused), `PC_LISTEN` (default
`127.0.0.1:9020`), `PC_TEST_DATABASE_URL` (tests only) and `PC_REGISTRY_S3_*`.
Nothing prints a database address, key or token.

Commands: `serve`, `import`, `merge`, `user-add`, `user-password`.
