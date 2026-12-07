COMPOSE := docker compose -f compose.dev.yml -p pulsarcatalog-dev
GO_TEST := go test -count=1 -p 2

.PHONY: pull-prod guard-prod guard-committed deploy dev-db test-db fixtures gen sqlc-check fmt-check test check web web-dev build up down logs

# the development Postgres (compose.dev.yml, port 55443, database pc)
dev-db:
	$(COMPOSE) up -d --wait postgres

# the tests' Postgres (in memory, port 55444)
test-db:
	$(COMPOSE) up -d --wait postgres-test

# rebuild testdata/published/ (internal/catalog/fixtures_build_test.go) in throwaway databases
# of the tests' Postgres; BASELINE is the path of PulsarProtect's
# internal/provrecon/baseline/provider-recon-baseline.json.gz
fixtures: test-db
	@test -n "$(BASELINE)" || { echo "BASELINE=<path of PulsarProtect's provider-recon-baseline.json.gz> is required"; exit 1; }
	PC_FIXTURE_BASELINE="$(BASELINE)" $(GO_TEST) -tags fixtures -run '^TestBuildPublishedFixtures$$' ./internal/catalog/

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

# the binary, with the admin embedded (native; bin/pulsarcatalog)
build: web
	go build -o bin/pulsarcatalog ./cmd/pulsarcatalog

# the service in Docker (profile stack): builds the image, starts it and the development Postgres
up:
	$(COMPOSE) --profile stack up -d --build --wait

down:
	$(COMPOSE) --profile stack down

logs:
	$(COMPOSE) --profile stack logs -f app

# Everything that must pass before a merge.
check: fmt-check sqlc-check test-db
	go vet ./...
	staticcheck ./...
	$(GO_TEST) ./...
	pnpm --dir web check
	pnpm --dir web test
	@echo "check: all passed"

# PROD (ssh target of the production host) comes from the environment.
EXPORT_PROD := ssh $(PROD) 'docker compose -f /opt/pulsarcatalog/compose.yml exec -T pulsarcatalog pulsarcatalog export-local'

# copy the definitions edited in production into this checkout
pull-prod:
	@out=$$($(EXPORT_PROD)) && printf '%s' "$$out" | go run ./cmd/pulsarcatalog write-local -dir .

# stop when production holds an edit this checkout has not pulled (deploy runs this first)
guard-prod:
	@out=$$($(EXPORT_PROD)) && printf '%s' "$$out" | go run ./cmd/pulsarcatalog guard -dir .

# stop when definitions/ differs from HEAD (a change not committed, or a file git does not
# track): guard-prod reads the working tree, deploy ships `git archive HEAD`, so the two must
# be the same for the guard to check what is shipped (deploy runs this first)
guard-committed:
	@git diff --quiet HEAD -- definitions/ || { echo "definitions/ has changes not committed: commit them (deploy ships HEAD)"; exit 1; }
	@test -z "$$(git ls-files --others --exclude-standard -- definitions/)" || { echo "definitions/ has files git does not track: commit or remove them (deploy ships HEAD)"; exit 1; }

# Build and start the committed HEAD on the production host (PROD from the environment; the
# owner runs it, see deploy/README.md). guard-committed and guard-prod run first: a failure
# of either stops the deploy, nothing is copied. The source of HEAD (git archive, extracted on the server into a fresh directory and swapped in only when complete) and deploy/compose.yml go to /opt/pulsarcatalog.
DEPLOY_TAR := /tmp/pulsarcatalog-src.tar

deploy: guard-committed guard-prod
	git archive HEAD > $(DEPLOY_TAR)
	scp $(DEPLOY_TAR) $(PROD):/opt/pulsarcatalog/src.tar
	rm -f $(DEPLOY_TAR)
	ssh $(PROD) 'set -e; cd /opt/pulsarcatalog && rm -rf src.new && mkdir src.new && tar -x -C src.new -f src.tar && rm -rf src && mv src.new src && rm src.tar'
	scp deploy/compose.yml $(PROD):/opt/pulsarcatalog/compose.yml
	ssh $(PROD) 'cd /opt/pulsarcatalog && docker compose -f compose.yml up -d --build --wait'
