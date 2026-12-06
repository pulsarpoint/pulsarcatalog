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

FROM alpine:3.22
# ca-certificates: `import wappalyzer` downloads from GitHub over HTTPS
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 pulsarcatalog
COPY --from=build /out/pulsarcatalog /usr/local/bin/pulsarcatalog
USER pulsarcatalog
EXPOSE 9020
ENTRYPOINT ["pulsarcatalog"]
CMD ["serve"]
