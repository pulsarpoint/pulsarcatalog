# Provider documents

- `cloudflare.json` is a real provider-recon/v1 document, copied byte for byte from provider-recon's `detect/knowledge/testdata/providers/cloudflare.json` (companycollect repository, `corpscout/services/provider_recon`) on 2026-12-09: 22 active address ranges, IPv4 and IPv6.
- `examplecloud.json` is written by hand in the same shape, following provider-recon's `model/document.go` and `internal/assemble`: one range of each life an entry has there (active; missing with `missing_since`; removed by `grace_expired`, which keeps `missing_since`; removed by `definition_removed`; restored, active with `restored_at`; and a `bgp` range of the `ripestat_announced` collector, confidence 0.8).
