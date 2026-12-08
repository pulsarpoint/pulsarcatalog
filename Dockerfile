# The admin interface is built first (node + pnpm) into internal/webui/dist, then the Go
# binary is built with that directory embedded, then a small image runs the binary.

FROM node:22-alpine AS web
RUN npm install --global pnpm@10
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
# vite writes to ../internal/webui/dist
RUN pnpm build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -o /out/pulsarcatalog ./cmd/pulsarcatalog

# The runtime base is alpine:3.23, not 3.22. The daily backup runs pg_dump, and a pg_dump older
# than the server refuses to dump it; the database is Postgres 18. Looked up in Alpine's
# package index (APKINDEX of dl-cdn.alpinelinux.org, 2026-12-07): v3.22 main has no
# postgresql18-client (its community repo stops at postgresql15-client in that listing), and
# v3.23 main has postgresql18-client 18.7-r0. So the base moves to the first release that
# has it. The image is not built here; the owner's `make up` builds it, and
# TestBackupWritesADump fails when the pg_dump on PATH is not 18.
FROM alpine:3.23
# ca-certificates: the Wappalyzer import downloads from GitHub over HTTPS
# git, openssh-client: the daily companycollect import runs `git pull --ff-only` in
# PC_COMPANYCOLLECT_DIR, over ssh with a deploy key (deploy/compose.yml)
# postgresql18-client: pg_dump 18 for the daily backup
RUN apk add --no-cache ca-certificates git openssh-client postgresql18-client && adduser -D -u 10001 pulsarcatalog
COPY --from=build /out/pulsarcatalog /usr/local/bin/pulsarcatalog
USER pulsarcatalog
EXPOSE 9020
ENTRYPOINT ["pulsarcatalog"]
CMD ["serve"]
