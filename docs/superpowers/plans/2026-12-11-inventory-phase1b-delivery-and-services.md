# Phase 1B Implementation Plan: Deterministic `delivery`, Local Services, AWS ELB & Unknown Places (`pulsarcatalog`)

**Design spec:** `/Users/graovic/pulsarpoint/pulsarprotectmail/docs/superpowers/specs/2026-12-11-two-system-inventory-design.md`  
**Deploy prerequisite:** **Phase 1A MUST be deployed in `pulsarprotectmail` first** so `catalogfmt.Decode()` accepts the new `delivery` field on `Product` and the 4 new service types (`load_balancer`, `edge_proxy`, `api_gateway`, `object_storage`).  
**Goal:** Make PulsarCatalog the authoritative source of `delivery` (`self_hosted | managed_service | hybrid | web_tech | protocol`), curate AWS ELB (`aws.elb`) + missing AWS/cloud infrastructure definitions + first `server_regex` rules, fix the corrupted `aws-certificate-manager` CPE, and accept `nmap_sv` / `protocol_banner` unknown-name reports.

---

## Task 1: Migration `0026_product_delivery` & SQL Queries

**Files:**
- Create: `internal/db/migrations/0026_product_delivery.up.sql`
- Create: `internal/db/migrations/0026_product_delivery.down.sql`
- Modify: `internal/db/queries/merged.sql`, `internal/db/queries/publish.sql`, `internal/db/queries/lists.sql`
- Run: `make gen` (`sqlc generate`)

**Migration (`0026_product_delivery.up.sql`):**
```sql
ALTER TABLE products
    ADD COLUMN delivery TEXT NOT NULL DEFAULT 'self_hosted'
        CHECK (delivery IN ('self_hosted', 'managed_service', 'hybrid', 'web_tech', 'protocol'));
```
**Down migration (`0026_product_delivery.down.sql`):**
```sql
ALTER TABLE products DROP COLUMN delivery;
```
Update `merged.sql` (insert/update `products`), `publish.sql` (select `delivery` for snapshot), and `lists.sql` (include `delivery` in admin product list/detail queries).

---

## Task 2: Deterministic 5-Step `delivery` Derivation in `internal/merge`

**Files:**
- Modify: `internal/sources/local/read.go`, `internal/sources/local/read_test.go`
- Modify: `internal/merge/types.go`
- Create: `internal/merge/delivery.go`, `internal/merge/delivery_test.go`
- Modify: `internal/merge/merge.go`
- Modify: `internal/store/merged.go`, `internal/publish/snapshot.go`, `internal/publish/snapshot_test.go`

**Steps:**
1. Add `Delivery *string \`json:"delivery,omitempty"\`` to `local.Product` (`internal/sources/local/read.go`), validating against `{"self_hosted", "managed_service", "hybrid", "web_tech", "protocol"}` during `local.Read()`.
2. Add `Delivery string` to `merge.Product` (`internal/merge/types.go`) and `Delivery string \`json:"delivery,omitempty"\`` to `publish.Product` (`internal/publish/snapshot.go`).
   - **Retired products must also carry `delivery`:** Phase 1A's `catalogfmt.Decode()` enforces an all-or-nothing rule across all products in `Snapshot.Products` (living **and** retired). Ensure `publish.Snapshot` emits a valid `delivery` for retired products too (stored on `products.delivery` before retirement, or defaulted via `computeDelivery` during migration backfill).
   - *Optional gating:* follow the existing publish-gate pattern if needed, or emit `Delivery` directly once Phase 1A is live in all PulsarProtect targets.
3. Implement `computeDelivery(p Product, localOverride string) string` in `internal/merge/delivery.go` using the exact 5-step deterministic precedence:
   1. Explicit `localOverride` (from `definitions/products/*.json`) wins.
   2. `p.Protocol == true` → `"protocol"`.
   3. `len(p.Services) > 0` → `"managed_service"`.
   4. `len(p.Categories) == 0` → `"self_hosted"` (protects all 54 category-less server/network products: OpenSSH, Postfix, Exim, Dovecot, PowerDNS, Pure-FTPd, ISC BIND, HAProxy, Microsoft SQL Server, ClickHouse, Kubernetes, etc.).
   5. Mixed/categorized products: if **any** category ID in `p.Categories` is in `selfHostedCategoryIDs` → `"self_hosted"`; else → `"web_tech"`.
   ```go
   var selfHostedCategoryIDs = map[int]bool{
       1: true,  // CMS
       2: true,  // Message boards
       3: true,  // Database managers
       8: true,  // Wikis
       9: true,  // Hosting panels
       11: true, // Blogs
       13: true, // Issue trackers
       18: true, // Web frameworks
       21: true, // LMS
       22: true, // Web servers
       23: true, // Caching
       27: true, // Programming languages
       28: true, // Operating systems
       30: true, // Webmail
       33: true, // Web server extensions
       34: true, // Databases
       37: true, // Network devices
       38: true, // Media servers
       44: true, // CI
       45: true, // Control systems
       46: true, // Remote access
       50: true, // DMS
       60: true, // Containers
       64: true, // Reverse proxies
   }
   ```
4. Unit tests in `internal/merge/delivery_test.go`:
   - Explicit override beats categories, services, and `saas`.
   - `protocol = true` → `"protocol"`.
   - Service-backed product without override → `"managed_service"`.
   - Category-less product without services (e.g., `Exim`, `OpenSSH`, `PowerDNS`) → `"self_hosted"`.
   - Mixed-category product (`Express`: Web frameworks + Web servers, or a product with CMS + Analytics) → `"self_hosted"` (any self-hosted category wins).
   - Pure web-tech categories (`lit-element`, `core-js`, `Google Analytics`) → `"web_tech"`.
   - `WordPress` (`saas = true`, CMS) → `"hybrid"` (with override) or `"self_hosted"` (without override — never misclassified via `saas`).

---

## Task 3: Allow Local Service & DNS Rule Definitions in `definitions/products/`

Currently, `merge.go` builds `liveService` rows and `dns_record` rules **only** from `source.Registry` (`provider-recon/v1`). To curate cloud infrastructure services like `aws.elb` and `google.cloud-lb` directly in `pulsarcatalog` (without waiting on an external `companycollect` registry sync):

**Files:**
- Modify: `internal/sources/local/read.go`, `internal/sources/local/read_test.go`
- Modify: `internal/merge/merge.go`, `internal/merge/detections.go`, `internal/merge/vendors.go`, `internal/merge/merge_test.go`

**Steps:**
1. Extend `local.Product` with optional fields:
   - `Vendor *string \`json:"vendor,omitempty"\`` (allows `definitions/products/*.json` to link a product to an existing vendor key like `"aws"`, `"google"`, `"microsoft"`).
   - `Services []LocalService \`json:"services,omitempty"\`` where:
     ```go
     type LocalService struct {
         Key         string          `json:"key"`
         DisplayName string          `json:"display_name,omitempty"`
         Types       []string        `json:"types"`
         DNSRules    []LocalDNSRule  `json:"dns_rules,omitempty"`
     }
     type LocalDNSRule struct {
         RecordType    string  `json:"record_type"`     // e.g. "CNAME"
         MatchField    string  `json:"match_field"`     // e.g. "target"
         MatcherType   string  `json:"matcher_type"`    // e.g. "suffix"
         Pattern       string  `json:"pattern"`         // e.g. "elb.amazonaws.com"
         Confidence    float64 `json:"confidence,omitempty"`
         Priority      int     `json:"priority,omitempty"`
         CaseSensitive bool    `json:"case_sensitive,omitempty"`
     }
     ```
2. In `internal/merge/merge.go`:
   - Collect `LocalService` entries into `services` alongside `source.Registry` services (if both `registry` and `local` define the same `service_key`, `registry` wins or merges rules without duplicating the service key).
   - Feed `local.Product.Vendor` into `vendorOfProduct` (at `local` precedence).
3. In `internal/merge/detections.go`:
   - Emit `methodDNSRecord` (`dns_record`) rows for each `LocalDNSRule` on a `LocalService`, marked `Evaluated: true`, with `ServiceKey = svc.Key`.
   - Also allow `ServerPatterns` on a `local.Product` with a single `Service` (or explicit service key) to emit `server_regex` rules cleanly (`Evaluated: true`).
4. Add merge + snapshot tests verifying a `local.Product` with `vendor`, `services`, `dns_rules`, `server_patterns`, and `nmap_aliases` publishes into `cat_services` + `cat_rules` (`dns_record` + `server_regex`) + `cat_product_nmap_aliases`.

---

## Task 4: Curate Initial Definitions, Overrides & Bug Fixes

**Files:**
- Create/Modify in `definitions/products/` & `definitions/custom/`:
  1. **AWS Elastic Load Balancing (`definitions/products/amazon-elb.json`):**
     - `name: "Amazon ELB"`, `vendor: "aws"`, `delivery: "managed_service"`
     - `nmap_aliases: ["AWS Elastic Load Balancing"]`
     - `server_patterns: ["(?i)^awselb(?:/(?P<version>\\d+(?:\\.\\d+)*))?\\b"]`
     - `services: [{ key: "aws.elb", display_name: "AWS Elastic Load Balancing", types: ["load_balancer"], dns_rules: [{ record_type: "CNAME", match_field: "target", matcher_type: "suffix", pattern: "elb.amazonaws.com", confidence: 0.95 }] }]`
     - Mark `amazon-alb` retired with `replaced_by = "amazon-elb"` (or add `"Amazon ALB"` as alias on `amazon-elb` and pull `Amazon ALB` in `definitions/pulled.json` + set `replaced_by` in PulsarCatalog so existing references resolve cleanly).
  2. **Check Point SVN Foundation (`definitions/products/check-point-svn-foundation.json` or existing product):**
     - `delivery: "self_hosted"`, `nmap_aliases: ["Check Point SVN foundation httpd"]`, `server_patterns: ["(?i)^Check Point SVN foundation\\b"]` (eliminates the `raw_product = 'Check'` whitespace-split bug in `pp_dev`).
  3. **Missing AWS & Cloud Load Balancer vendor/service links (`definitions/custom/technology_vendors.json` + `definitions/products/`):**
     - Link `Amazon ELB`, `Amazon ALB`, `Amazon ECS`, `Amazon Aurora`, `Amazon Cognito`, `Amazon EFS`, `AWS Certificate Manager`, `AWS WAF Captcha` → `"aws"`.
     - Link `Google Cloud Load Balancing` → `"google"` with `delivery: "managed_service"` and `load_balancer` service.
     - *Note on existing v15 services:* in v15, `aws.s3` is typed `hosting` (so S3 endpoints are port-scanned today) and `aws.api-gateway` is typed `paas`; `object_storage` and `api_gateway` only take effect on those services once retyped in the registry / local definitions. Likewise, v15 has no `elb.amazonaws.com` rule yet, so Phase 1A's new CNAME chain walk for `load_balancer` takes effect as soon as Phase 1B publishes `aws.elb`.
  4. **Explicit `delivery` overrides for core `hybrid` & exception products (`definitions/products/`):**
     - `hybrid`: `microsoft-exchange`, `wordpress`, `gitlab`, `jira`.
     - `web_tech` overrides (in self-hosted categories or SaaS page SDKs): `sentry`, `shopify`, `wix`, `squarespace`.
     - `self_hosted` overrides (in Ecommerce category 6): `woocommerce`, `magento`, `prestashop`.
  5. **Fix corrupted `aws-certificate-manager -> awstats:awstats` CPE:**
     - Inspect `pc` database (`raw_records` / `product_cpes` / `proposals`) to identify the source that attached `awstats:awstats` to `aws-certificate-manager` and remove/correct it.

---

## Task 5: Extend `UnknownPlaces` for Nmap & Protocol Banners

**Files:**
- Modify: `internal/store/unknown.go` (line 14: `UnknownPlaces`)
- Modify: `internal/db/migrations/` (check if `unknown_names` has a `CHECK` constraint on `places` — verify `0012_unknown_names.up.sql` and update if needed)
- Modify: `internal/store/unknown_test.go`, `internal/api/unknown_test.go` (if present), and web UI place labels in `web/` if listed there.

**Change:**
```go
var UnknownPlaces = []string{
    "server_header", "powered_by", "generator", "mail_greeting",
    "browser_page", "nmap_sv", "protocol_banner",
}
```
Verify `POST /api/v1/unknown-names` accepts `nmap_sv` and `protocol_banner` and rejects unknown place strings.

---

## Verification Checklist (Phase 1B)
- [ ] `make check` (`gofmt`, `vet`, `staticcheck`, `sqlc diff`, Go tests, web check/tests) passes in `pulsarcatalog`.
- [ ] Run a local merge + snapshot build against `pc` dev DB and inspect the resulting `delivery` distribution across all ~7,893 living products:
  - Spot-check all 54 category-less products (`OpenSSH`, `Exim`, `Postfix`, `Dovecot`, `PowerDNS`, `Pure-FTPd`, `ISC BIND`, `HAProxy`, `Microsoft SQL Server`) → `self_hosted`.
  - Spot-check `amazon-elb` → `vendor = aws`, `delivery = managed_service`, `service = aws.elb (load_balancer)`, `dns_record` rule `elb.amazonaws.com`, `server_regex` rule `awselb`, `nmap_alias = "AWS Elastic Load Balancing"`.
  - Spot-check `sentry` → `web_tech`, `wordpress` → `hybrid`, `hsts` → `protocol`, `aws-certificate-manager` has no `awstats:awstats` CPE.
- [ ] Verify a Phase 1A `pulsarprotectmail` binary decodes and loads the newly published snapshot cleanly via `catalogstore.Load()` with zero errors.
