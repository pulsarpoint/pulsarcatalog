COMPOSE := docker compose -f compose.dev.yml -p pulsarcatalog-dev
GO_TEST := go test -count=1 -p 2

.PHONY: dev-db test-db gen sqlc-check fmt-check test check

# the development Postgres (compose.dev.yml, port 55443, database pc)
dev-db:
	$(COMPOSE) up -d --wait postgres

# the tests' Postgres (in memory, port 55444)
test-db:
	$(COMPOSE) up -d --wait postgres-test

gen:
	cd internal/db && sqlc generate

sqlc-check:
	cd internal/db && sqlc diff

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "not gofmt-formatted (run gofmt -w):"; echo "$$out"; exit 1; fi

test: test-db
	$(GO_TEST) ./...

# Everything that must pass before a merge. From Task 15 on it also runs
# `pnpm --dir web check` and `pnpm --dir web test`.
check: fmt-check sqlc-check test-db
	go vet ./...
	staticcheck ./...
	$(GO_TEST) ./...
	@echo "check: all passed"
