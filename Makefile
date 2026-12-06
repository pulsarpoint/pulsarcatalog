COMPOSE := docker compose -f compose.dev.yml -p pulsarcatalog-dev
GO_TEST := go test -count=1 -p 2

.PHONY: dev-db test-db gen sqlc-check fmt-check test check web web-dev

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

# the admin interface: build it into internal/webui/dist, which the binary embeds
web:
	pnpm --dir web install --frozen-lockfile
	pnpm --dir web build

# vite dev server on :5175, /api proxied to a running `pulsarcatalog serve` on 127.0.0.1:9020
web-dev:
	pnpm --dir web dev

# Everything that must pass before a merge.
check: fmt-check sqlc-check test-db
	go vet ./...
	staticcheck ./...
	$(GO_TEST) ./...
	pnpm --dir web check
	pnpm --dir web test
	@echo "check: all passed"
