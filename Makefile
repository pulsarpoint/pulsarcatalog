COMPOSE := docker compose -f compose.dev.yml -p pulsarcatalog-dev
GO_TEST := go test -count=1 -p 2

.PHONY: pull-prod guard-prod guard-committed deploy import-companycollect dev-db test-db fixtures gen sqlc-check fmt-check test check web web-dev build up down logs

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

# PROD is the ssh target of the machine PulsarCatalog runs on (deploy/ansible/inventory.yml
# names the same machine); PROD=user@host overrides it.
PROD ?= root@pulsarcatalog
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

# Deploy the committed HEAD to the machine (deploy/ansible; see deploy/README.md). The playbook
# installs what the machine needs, ships the source of HEAD (complete or not at all), writes the
# settings from the vault and starts the service. guard-committed runs first here; the playbook
# runs guard-prod itself when a service already runs (the first deploy has none to ask). A
# failure of either stops the deploy before anything is copied. ANSIBLE_ARGS adds arguments
# to ansible-playbook.
ANSIBLE_DIR := deploy/ansible
VAULT_PASS  := $(firstword $(wildcard $(CURDIR)/.vault_pass $(CURDIR)/$(ANSIBLE_DIR)/.vault_pass))
VAULT_ARG   := $(if $(VAULT_PASS),--vault-password-file $(VAULT_PASS),)

VAULT_FILE  := $(ANSIBLE_DIR)/group_vars/pulsarcatalog_servers/vault.yml

deploy: guard-committed
	@test ! -e $(VAULT_FILE) || head -c 14 $(VAULT_FILE) | grep -q '^\$$ANSIBLE_VAULT' || { echo "$(VAULT_FILE) is not encrypted: run ansible-vault encrypt on it first"; exit 1; }
	cd $(ANSIBLE_DIR) && ansible-playbook site.yml $(VAULT_ARG) $(ANSIBLE_ARGS)

# TEMPORARY, until PulsarCatalog owns these files itself: copy the six files the companycollect
# import reads (internal/sources/companycollect) and the vendors' logos (custom/icons/vendors/)
# from a local checkout to the machine and import them there. The machine has no checkout of the
# private repository and the daily import is off, so run this again when one of the files or a
# logo changes. COMPANYCOLLECT is the checkout's path.
CC_CUSTOM := corpscout/services/dagster_v3/src/dagster_v3/defs/technology_catalog/custom
CC_FILES  := $(CC_CUSTOM)/technologies.json $(CC_CUSTOM)/categories.json $(CC_CUSTOM)/vendors.json \
             $(CC_CUSTOM)/technology_vendors.json $(CC_CUSTOM)/technology_aliases.json \
             corpscout/services/provider_recon/detect/signals/dns_signals.yaml \
             $(CC_CUSTOM)/icons/vendors

# The local files are checked first; the copy is unpacked on the machine into a staging folder,
# and only when the whole archive arrived (the local tar did not fail: pipefail, under bash; the
# remote tar did not fail: set -e) is the logos folder replaced. The paths removed are literal.
CC_MACHINE := /opt/pulsarcatalog/companycollect
CC_STAGING := /opt/pulsarcatalog/companycollect.incoming

import-companycollect: SHELL := /bin/bash
import-companycollect:
	@test -n "$(COMPANYCOLLECT)" || { echo "COMPANYCOLLECT=<path of a companycollect checkout> is required"; exit 1; }
	@for f in $(CC_FILES); do test -e "$(COMPANYCOLLECT)/$$f" || { echo "$(COMPANYCOLLECT)/$$f is missing"; exit 1; }; done
	@test -d "$(COMPANYCOLLECT)/$(CC_CUSTOM)/icons/vendors" || { echo "$(COMPANYCOLLECT)/$(CC_CUSTOM)/icons/vendors is not a folder"; exit 1; }
	set -o pipefail; COPYFILE_DISABLE=1 tar -C "$(COMPANYCOLLECT)" -cf - $(CC_FILES) | ssh $(PROD) 'set -e; rm -rf $(CC_STAGING); mkdir -p $(CC_STAGING) $(CC_MACHINE); tar -x -C $(CC_STAGING) -f -; rm -rf $(CC_MACHINE)/$(CC_CUSTOM)/icons/vendors; cp -R $(CC_STAGING)/. $(CC_MACHINE)/; rm -rf $(CC_STAGING); chown -R 10001:10001 $(CC_MACHINE)'
	ssh $(PROD) 'cd /opt/pulsarcatalog && docker compose exec -T pulsarcatalog pulsarcatalog import companycollect -dir /data/companycollect'
