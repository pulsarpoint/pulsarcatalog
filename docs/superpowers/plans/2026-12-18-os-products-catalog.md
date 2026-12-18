# Operating Systems as Catalogue Products (PulsarCatalog) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A catalogue product can own an operating-system (or hardware) CPE name, from the import to the published catalogue, and the operating systems the catalogue lacks exist as definition files.

**Architecture:** A CPE name of a product gets a part (`a`, `o`, `h`) as a column and as a third key field (`cpe.ProductKey`). The part travels: source readers → merge → `product_cpes` → lists, security joins and the publisher, which always writes the real part (no switch: see Task 6).

**Tech Stack:** Go, PostgreSQL (golang-migrate, sqlc: `make gen`, `make sqlc-check`), SvelteKit in `web/` (`pnpm --dir web check`, `pnpm --dir web test`).

**Spec:** `docs/superpowers/specs/2026-12-18-operating-systems-as-products-design.md`

## Global Constraints

- `cpe.ApplicationKey`, `cpe.NewApplicationKey`, `cpe.ParseProductClaim` and `Name.ApplicationKey` keep their signatures and behaviour exactly: another repository builds against them.
- An `a:` name and an `o:` name with the same vendor and product are different names everywhere: duplicate checks, the contested-claim rule, every SQL join.
- A name whose part is not `a` is never written, shown or published as `a`.
- A catalogue whose products own only `a:` names is published byte for byte as today. The format stays `pulsarcatalog/v1`; no published object gets a new field. (Tasks 2's switch `PC_PUBLISH_OS_CPES` is removed again by Task 6, on the owner's decision.)
- Never edit a migration that exists (0001–0038). The new one is `0039_product_cpe_part` with an `.up.sql` and a `.down.sql`.
- Never edit `web/src/lib/secui/` or `testdata/published/`.
- The nmap import, the nmap mappings store and its page stay application-only: where their code compares a product's own pair with an application key, a pair whose part is not `a` is never equal to it and is never replaced or removed by them.
- Tests: run only the packages a task touches, one `go test` command at a time, always `-count=1 -timeout 15m`. Never `go test ./...`. The tests' database comes from `PC_TEST_DATABASE_URL`, which is set: never print it, never start, stop or restart a container, never connect to another database.
- Generated code (`internal/db/dbq`) is produced by `make gen`, never by hand; `make sqlc-check` and `make fmt-check` must pass at the end of every task that touches SQL or Go.
- Commits: conventional messages, on branch `os-products` only. Never push, never merge.

## Review Focus

1. A product whose own pair is `o:` meets the nmap mapping actions (map, unmap, create product): the `o:` pair must survive untouched and an added application name must go to `cpe_aliases`. Test in Task 3.
2. `a:v:p` on one product and `o:v:p` on another: both keep their name through merge, storage and the lists; neither is reported as contested. Tests in Tasks 2 and 3.
3. `o:` rows in the database: the published `"cpes"` holds the `o:` string and never an `a:` string made from an `o:` row. Test in Task 6.
4. A CVE match row of part `a` for `linux:linux_kernel` must not appear in the CVE list of the product that owns `o:linux:linux_kernel` (and the reverse). Test in Task 4.
5. A definition file with `cpe_part` but no pair, with an unknown part, or with the explicit clearing form (both `""`) together with `cpe_part`: refused with a message that names the field. Test in Task 3.

---

### Task 1: `cpe.ProductKey`

**Files:**
- Modify: `cpe/cpe.go`
- Test: `cpe/cpe_test.go` (or a new `cpe/productkey_test.go`)

**Interfaces — Produces:**

```go
// ProductKey is a comparable (part, vendor, product) identity; part is "a", "o" or "h".
type ProductKey struct{ /* part, vendor, product: unexported */ }

func NewProductKey(part, vendor, product string) (ProductKey, error) // part must be a|o|h; vendor and product as NewApplicationKey normalizes them
func (n Name) ProductKey() (ProductKey, bool)                        // part a|o|h literal, vendor and product concrete literals
func ParseProductKey(s string) (ProductKey, error)                   // "cpe:2.3:" form only; the eight other attributes must be ANY; same *Error kinds as ParseProductClaim
func (k ProductKey) Part() string
func (k ProductKey) Vendor() string
func (k ProductKey) Product() string
func (k ProductKey) IsZero() bool
func (k ProductKey) FormattedString() string                         // "cpe:2.3:<part>:<vendor>:<product>:*:*:*:*:*:*:*:*", "" for the zero value
func (k ProductKey) ApplicationKey() (ApplicationKey, bool)          // true only when part is "a"
func (k ApplicationKey) ProductKey() ProductKey                      // part "a"; the zero key gives the zero key
```

- [ ] **Step 1: Write the failing tests**, with these cases:
  - `ParseProductKey("cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*")` → part `o`, vendor `canonical`, product `ubuntu_linux`; `FormattedString()` gives the input back. The same for `h:hp:integrated_lights-out` and `a:f5:nginx` (escaping as `ApplicationKey.FormattedString` does it).
  - `ParseProductKey` refuses: `cpe:/o:canonical:ubuntu_linux` (not 2.3 form, `ErrSyntax`), a version set (`…:ubuntu_linux:22.04:*:…`, `ErrInvalidValue`, `Field == "version"`), vendor `*`, part `*`.
  - `NewProductKey("x", "v", "p")` is an error; `NewProductKey("O", …)` is an error (the part is not case-folded); `NewProductKey("o", "Canonical", "Ubuntu_Linux")` lowercases as `NewApplicationKey` does.
  - `NewProductKey("a","v","p") != NewProductKey("o","v","p")` and both work as map keys.
  - `ApplicationKey` ↔ `ProductKey` round trip for part `a`; `ProductKey{o}.ApplicationKey()` is `false`.
  - `ParseProductClaim("cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*")` is still an error (unchanged).
- [ ] **Step 2: Run** `go test -count=1 -timeout 15m ./cpe/` — the new tests fail to compile.
- [ ] **Step 3: Implement** in `cpe/cpe.go`, next to `ApplicationKey`. Update the package comment's list of types.
- [ ] **Step 4: Run** `go test -count=1 -timeout 15m ./cpe/` — PASS; `make fmt-check`.
- [ ] **Step 5: Commit** `feat(cpe): a product key that carries the part (a, o, h)`.

---

### Task 2: The part in the database, the store and the publisher

**Files:**
- Create: `internal/db/migrations/0039_product_cpe_part.up.sql`, `.down.sql`
- Modify: `internal/db/queries/merged.sql`, `publish.sql`, `lists.sql` (only `EntryCPEs`), then `make gen`
- Modify: `internal/merge/types.go` (`ProductCPE.Part`, `Product.CPEPart`), `internal/merge/merge.go` and `fields.go` (set both to `"a"` where a pair or a name is produced today — Task 3 makes them real)
- Modify: the store code that writes merged products and `product_cpes`, `internal/store/lists.go` (the entry's `CPEs`), `internal/store/publish.go`, `internal/publish/snapshot.go`, `internal/catalog/catalog.go` (the `PublishSnapshot` caller), `internal/config/config.go`, `cmd/pulsarcatalog/serve.go`
- Modify: `deploy/ansible/roles/pulsarcatalog/templates/env.j2`, the role's defaults or `group_vars`, `deploy/README.md`
- Test: beside each changed package

**Interfaces — Consumes:** `cpe.ProductKey`, `cpe.NewProductKey` (Task 1).

**Interfaces — Produces:**
- Migration `0039`: `product_cpes.cpe_part TEXT NOT NULL DEFAULT 'a' CHECK (cpe_part IN ('a','o','h'))`, primary key `(cpe_part, cpe_vendor, cpe_product)`, index `product_cpes_product_idx` on `(product_key, cpe_part, cpe_vendor, cpe_product)`; `products.cpe_part TEXT NOT NULL DEFAULT 'a' CHECK (cpe_part IN ('a','o','h'))` (it means something only when `cpe_vendor <> ''`); the views `sec_product_cves` and `sec_product_eol` recreated with `m.part = pc.cpe_part` / `e.part = pc.cpe_part` in place of `= 'a'`. The down migration deletes rows whose part is not `a`, sets `products.cpe_vendor`/`cpe_product` to what they hold for an absent pair where `products.cpe_part <> 'a'`, and restores the old key, index and views.
- `merge.ProductCPE{Part, Vendor, Product, Source string}`; `merge.Product.CPEPart string`.
- `publish.Options{NonApplicationCPEs bool}` and `publish.Build(ctx, q, sources, opts Options)`; `(*store.Store).PublishSnapshot(ctx, opts publish.Options)`.
- `config.Config.PublishOSCPEs bool`, read from `PC_PUBLISH_OS_CPES`: unset or `off` is false, `on` is true, anything else is the error `PC_PUBLISH_OS_CPES must be "on" or "off" (unset is "off")`.
- `PublishProductCPEs` returns `cpe_part` and orders by `product_key, cpe_part, cpe_vendor, cpe_product` (all `COLLATE "C"`); `EntryCPEs` returns `cpe_part`.

- [ ] **Step 1: Write the failing tests:**
  - Store: a merge result with product `p1` owning `{a, canonical, ubuntu_linux}` and product `p2` owning `{o, canonical, ubuntu_linux}` is saved; both rows exist with their part; `p2`'s entry detail lists `cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*` and `p1`'s the `a:` string.
  - Publisher, switch off (`Options{}`): `p1` publishes exactly its `a:` string; `p2` publishes no `"cpes"` entry (the key is absent or empty exactly as for a product without names today). Switch on: `p2` publishes its `o:` string. No product ever publishes an `a:` string for an `o:` row.
  - Publisher: for the package's existing snapshot tests nothing changes (they pass unmodified apart from the new `Options{}` argument).
  - Config: the four cases of `PC_PUBLISH_OS_CPES` above.
  - Migration: follow the package's existing migration-test pattern, if one exists, for up then down on rows of part `a`.
- [ ] **Step 2: Run** the tests of `./internal/db/...`, `./internal/store/`, `./internal/publish/`, `./internal/config/` one package at a time — the new ones fail.
- [ ] **Step 3: Write the migration and the SQL**, run `make gen`.
- [ ] **Step 4: Implement** the store, the publisher (build each string with `cpe.NewProductKey(part, vendor, product).FormattedString()`, skip a row whose part is not `a` when the option is off, keep the existing order rule of a product's strings), the config field and its wiring from `serve.go` through the catalogue service to `PublishSnapshot`. Every other caller of `Build`/`PublishSnapshot` (tests, the fixture builder) passes `publish.Options{}`.
- [ ] **Step 5: Deploy files:** `env.j2` gets `PC_PUBLISH_OS_CPES={{ 'on' if pulsarcatalog_publish_os_cpes | default(false) else 'off' }}`; `deploy/README.md` gets a short paragraph beside the other publishing settings: what the switch does, that it stays off until every reader of the catalogue accepts names other than `a` (an older PulsarProtect refuses the whole catalogue and keeps the version it had), and that turning it on makes the next publish a new version.
- [ ] **Step 6: Run** the same packages again, one at a time, plus `./internal/merge/` and `./internal/catalog/ -run 'Publish'`; `make sqlc-check`; `make fmt-check`; `go build ./...`; `go vet ./internal/... ./cmd/...`.
- [ ] **Step 7: Commit** `feat: a product's CPE name is stored with its part and published behind PC_PUBLISH_OS_CPES`.

---

### Task 3: The sources and the merge keep the part

**Files:**
- Modify: `internal/sources/wappalyzer/parse.go` (`Technology.CPEPart`, `parseCPE`)
- Modify: `internal/sources/local/read.go` (`Product.CPEPart`, `ProductCPEKeys`, `CheckProduct`, the duplicate check in `Read`), and check `internal/sources/local/write.go` keeps the field
- Modify: `internal/merge/fields.go`, `merge.go` (`candidateCPEs`, `suppressDuplicateProductCPEs`), `nmap.go` (`approvedCPE`)
- Modify (to keep compiling, application-only): `internal/store/nmap_entries.go`, `internal/store/proposals.go`, `internal/sources/local/nmap_ignores.go`
- Test: beside each

**Interfaces — Consumes:** Task 1's `cpe.ProductKey`; Task 2's `merge.ProductCPE.Part`, `merge.Product.CPEPart`.

**Interfaces — Produces:**
- `wappalyzer.Technology.CPEPart string` (`""` when the technology has no usable CPE, else `a`, `o` or `h`).
- `local.Product.CPEPart *string` with JSON name `cpe_part` (`omitempty`). Absent means `a`.
- `local.ProductCPEKeys(p Product) ([]cpe.ProductKey, error)`.

**Rules:**
- A definition file: `cpe_part` must be `a`, `o` or `h` (else `cpe_part: unknown value "<v>"`); `cpe_part` with an empty or cleared pair is `cpe_part is set but cpe_vendor and cpe_product are empty`. `cpe_aliases` entries are read with `cpe.ParseProductKey`.
- The merge's `cpe` field text: `vendor:product` when the part is `a` (unchanged), `<part>:vendor:product` otherwise. The explicit clear (both `""`) still clears.
- Contested names are found per (part, vendor, product); a collision is reported with `ProductKey.FormattedString()`.
- The vendor vote from a product's CPE vendor ignores the part (unchanged).
- nmap code: see Global Constraints.

- [ ] **Step 1: Write the failing tests:**
  - Wappalyzer: a technology with `"cpe": "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"` gives `CPEPart == "o"`, vendor `canonical`, product `ubuntu_linux`; one with the `h:hp:integrated_lights-out` name gives `h`; one with an `a:` name is as today.
  - Local: a file with `"cpe_part": "o", "cpe_vendor": "linux", "cpe_product": "linux_kernel"` gives the key `{o, linux, linux_kernel}`; without `cpe_part` the key is `{a, …}`; an `o:` string in `cpe_aliases` is accepted (replace the existing test at about `internal/sources/local/read_test.go:388` that asserts the refusal); the three refusals of Review Focus 5; two files claiming `a:v:p` and `o:v:p` read without error, two files claiming `o:v:p` fail with the existing "already claimed" message carrying the `o:` string. A product written by `write.go` and read back keeps `cpe_part`.
  - Merge: Wappalyzer `o:` name alone → `Product.CPEPart == "o"`, `CPEs == [{o, canonical, ubuntu_linux, wappalyzer}]`, field text `o:canonical:ubuntu_linux`; an `a:` product's field text is unchanged (`f5:nginx`); products `a:x:y` and `o:x:y` both keep their names and `Report.DuplicateProductCPEs` is empty; two products with `o:x:y` lose it and the report holds `cpe:2.3:o:x:y:*:*:*:*:*:*:*:*`; a local file's `cpe_part: "o"` pair wins over Wappalyzer's `a:` pair for the same product and the part follows the winning source.
  - nmap mappings (Review Focus 1): mapping an nmap CPE entry onto a product whose definition has an `o:` pair leaves the pair and `cpe_part` as they are and adds the application name to `cpe_aliases`; unmapping removes only that alias.
- [ ] **Step 2: Run** `./internal/sources/wappalyzer/`, `./internal/sources/local/`, `./internal/merge/`, then `./internal/store/ -run 'Nmap|Proposal'`, one at a time — the new tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same four commands — PASS; `make fmt-check`; `go build ./...`; `go vet ./internal/... ./cmd/...`.
- [ ] **Step 5: Commit** `feat: the Wappalyzer import, the definition files and the merge keep a CPE name's part`.

---

### Task 4: Lists, security joins and the pages match on the part

**Files:**
- Modify: `internal/db/queries/lists.sql`, `security.sql`, `security_names.sql`, then `make gen`
- Modify: `internal/store/lists.go` (and the API type of the entries list row if it has none for the part)
- Modify: `web/src/lib/components/CpeFilterSheet.svelte`, `web/src/lib/entries.ts`, `web/src/lib/types.ts`, `web/src/routes/+page.svelte`, `web/src/routes/entries/[key]/+page.svelte` — only where a CPE text is built or the part is assumed
- Test: `internal/store/*_test.go`, `web/src/lib/entries.test.ts`

**Interfaces — Consumes:** Task 2's `product_cpes.cpe_part`, `products.cpe_part`.

**Rules:**
- `lists.sql`: the search compares against `'cpe:2.3:' || pc.cpe_part || ':' || pc.cpe_vendor || ':' || pc.cpe_product`; the CPE filter is `(@cpe_part = '' OR pc.cpe_part = @cpe_part)` inside the `EXISTS` (no special case for `a`); the count of products per part replaces `CountProductsWithAppCPE` (one row per part that has products); `FilterCPEVendors` and `FilterCPEProducts` take the part (`''` is every part); the list row returns `p.cpe_part`.
- `CPEOptions`: real counts for `a`, `h` and `o`; vendors and products for whichever part is asked.
- `security.sql` (17 statements) and `security_names.sql` (4): every `lm.part = 'a'` / `m.part = 'a'` that stands beside a join to `product_cpes` becomes a join on `pc.cpe_part` equal to the match row's part. No statement keeps a literal `'a'` for a catalogue link. Statements that do not join `product_cpes` are not touched.
- Web: wherever a CPE text is built from vendor and product, the part comes from the API; no literal `a`. In the filter sheet the vendor and product pickers work for `o` and `h`. A page text that says "application CPE" where it now means any part says "CPE name". `web/src/lib/secui/` is not edited.

- [ ] **Step 1: Write the failing tests:**
  - Store, security (Review Focus 4): products `os` owning `{o, linux, linux_kernel}` and `app` owning `{a, linux, linux_kernel}`; CVE `A` with a match row of part `o` and CVE `B` with one of part `a` for that vendor and product. The CVE list and count of `os` hold only `A`, of `app` only `B`; the vulnerabilities list filtered to catalogue products holds both, and each CVE's linked products name the right one. A `sec_eol_cpes` row of part `o` gives `os` its end-of-life product and not `app`.
  - Store, lists: filter `cpe_part=o` returns `os` only; `cpe_part=o&cpe_vendor=linux` likewise; the search `cpe:2.3:o:linux` finds `os` and not `app`; `CPEOptions` gives count 1 for `o` and 1 for `a`, and the vendors of part `o`.
  - Web: `cpeFilterPreview` and any function in `entries.ts` that formats a CPE use the given part (cases for `o` and `h`).
- [ ] **Step 2: Run** `./internal/store/ -run 'CPE|Entries|List|Vuln|CVE|Eol|EOL'` and `pnpm --dir web test` — the new tests fail.
- [ ] **Step 3: Implement** the SQL (`make gen`), the store and the web changes.
- [ ] **Step 4: Run** `go test -count=1 -timeout 15m ./internal/store/` (the whole package once), `./internal/api/ -run 'Entr|CPE|Vuln|Eol'`, `make sqlc-check`, `make fmt-check`, `pnpm --dir web check`, `pnpm --dir web test`.
- [ ] **Step 5: Commit** `feat: lists, CVE links and end-of-life links match a product's CPE name with its part`.

---

### Task 5: The operating-system products

**Files:**
- Create: one file per row below in `definitions/products/`
- Create: `definitions/products_test.go`
- Modify: `README.md` where definition files are described (one sentence on `cpe_part`)

**Interfaces — Consumes:** Task 3's `cpe_part` and `local.ProductCPEKeys`.

Every file has exactly these fields, in this order: `name`, `delivery` (`"self_hosted"`), `cpe_part` (`"o"`), `cpe_vendor`, `cpe_product`, `cpe_aliases` (only when the row lists any, each as `cpe:2.3:o:<vendor>:<product>:*:*:*:*:*:*:*:*`), `categories` (`[28]`). The file name is the first column plus `.json`. The vendor and product are written as decoded literals exactly as in the table (`hp-ux`, `clear-linux-os`, `windows_8.1`). No description, website or icon is invented.

| file | name | cpe_vendor | cpe_product | aliases (vendor:product) |
| --- | --- | --- | --- | --- |
| windows | Windows | microsoft | windows | |
| windows-11 | Windows 11 | microsoft | windows_11 | |
| windows-10 | Windows 10 | microsoft | windows_10 | |
| windows-8-1 | Windows 8.1 | microsoft | windows_8.1 | |
| windows-8 | Windows 8 | microsoft | windows_8 | |
| windows-7 | Windows 7 | microsoft | windows_7 | |
| windows-vista | Windows Vista | microsoft | windows_vista | |
| windows-xp | Windows XP | microsoft | windows_xp | |
| windows-2000 | Windows 2000 | microsoft | windows_2000 | |
| windows-nt | Windows NT | microsoft | windows_nt | |
| windows-ce | Windows CE | microsoft | windows_ce | |
| windows-server | Windows Server | microsoft | windows_server | |
| windows-server-2003 | Windows Server 2003 | microsoft | windows_server_2003 | |
| windows-server-2008 | Windows Server 2008 | microsoft | windows_server_2008 | |
| windows-server-2012 | Windows Server 2012 | microsoft | windows_server_2012 | |
| windows-server-2016 | Windows Server 2016 | microsoft | windows_server_2016 | |
| windows-server-2019 | Windows Server 2019 | microsoft | windows_server_2019 | |
| windows-server-2022 | Windows Server 2022 | microsoft | windows_server_2022 | |
| windows-server-2025 | Windows Server 2025 | microsoft | windows_server_2025 | |
| linux-kernel | Linux kernel | linux | linux_kernel | |
| red-hat-enterprise-linux | Red Hat Enterprise Linux | redhat | enterprise_linux | |
| almalinux | AlmaLinux | almalinux | almalinux | |
| rocky-linux | Rocky Linux | rocky | rocky | |
| oracle-linux | Oracle Linux | oracle | linux | |
| amazon-linux | Amazon Linux | amazon | amazon_linux | amazon:linux |
| opensuse | openSUSE | opensuse | opensuse | opensuse:leap |
| suse-linux-enterprise-server | SUSE Linux Enterprise Server | suse | linux_enterprise_server | suse:sles, suse:suse_linux_enterprise_server |
| suse-linux-enterprise-micro | SUSE Linux Enterprise Micro | suse | linux_enterprise_micro | |
| slackware | Slackware | slackware | slackware_linux | |
| linux-mint | Linux Mint | linuxmint | linuxmint | |
| centos-stream | CentOS Stream | centos | stream | |
| mageia | Mageia | mageia | mageia | |
| nixos | NixOS | nixos | nixos | |
| antix | antiX | antixlinux | antix_linux | |
| eurolinux | EuroLinux | eurolinux | eurolinux | |
| clear-linux | Clear Linux | intel | clear-linux-os | |
| container-optimized-os | Container-Optimized OS | google | container-optimized_os | |
| photon-os | Photon OS | vmware | photon_os | |
| steamos | SteamOS | valvesoftware | steamos | |
| tails | Tails | tails_project | tails | |
| lineageos | LineageOS | lineageos | lineageos | |
| macos | macOS | apple | macos | apple:mac_os_x, apple:mac_os |
| ios | iOS | apple | iphone_os | |
| ipados | iPadOS | apple | ipados | |
| tvos | tvOS | apple | tvos | |
| watchos | watchOS | apple | watchos | apple:watch_os |
| visionos | visionOS | apple | visionos | |
| android | Android | google | android | |
| openbsd | OpenBSD | openbsd | openbsd | |
| netbsd | NetBSD | netbsd | netbsd | |
| solaris | Solaris | oracle | solaris | sun:solaris |
| aix | AIX | ibm | aix | |
| hp-ux | HP-UX | hp | hp-ux | |
| irix | IRIX | sgi | irix | |
| openvms | OpenVMS | hp | openvms | |
| digital-unix | Digital UNIX | dec | digital_unix | |
| sco-unix | SCO UNIX | sco | sco_unix | |
| plan-9 | Plan 9 | belllabs | plan_9 | |
| qnx | QNX | qnx | qnx | |
| os-2 | OS/2 | ibm | os2 | |
| ibm-i | IBM i | ibm | os_400 | ibm:i |
| netware | NetWare | novell | netware | |
| cisco-ios | Cisco IOS | cisco | ios | |
| cisco-asyncos | Cisco AsyncOS | cisco | asyncos | |
| fortios | FortiOS | fortinet | fortios | |
| routeros | RouterOS | mikrotik | routeros | |
| esxi | ESXi | vmware | esxi | |
| vxworks | VxWorks | windriver | vxworks | |
| hp-procurve-switch-software | HP ProCurve switch software | hp | procurve_switch_software | |
| blue-coat-sgos | Blue Coat SGOS | bluecoat | sgos | |
| amx-firmware | AMX firmware | harman | amx_firmware | |
| ubicom-ipos | Ubicom IPOS | ubicom | ipos | |

One more file differs: `sunos.json` is `{"name": "SunOS", "cpe_aliases": ["cpe:2.3:o:sun:sunos:*:*:*:*:*:*:*:*"]}` and nothing else (the Wappalyzer product of that name keeps its own pair `o:oracle:sunos` and its category; the file adds the name nmap and the CVE data use).

- [ ] **Step 1: Write the failing test** `definitions/products_test.go`: read the embedded definitions with `local.Read` (it must succeed) and assert from the product documents: 73 products have at least one name of part `o`; `linux-kernel` owns `{o, linux, linux_kernel}`; `macos` owns `{o, apple, macos}`, `{o, apple, mac_os_x}` and `{o, apple, mac_os}`; `hp-ux` owns `{o, hp, hp-ux}`; `sunos` owns `{o, sun, sunos}` only; `nginx` still owns `{a, f5, nginx}`; no name of part `o` is claimed twice.
- [ ] **Step 2: Run** `go test -count=1 -timeout 15m ./definitions/` — FAIL.
- [ ] **Step 3: Write the files** and the README sentence.
- [ ] **Step 4: Run** `./definitions/`, `./internal/sources/local/`, and every test outside those two packages that reads the real `definitions` package (find them with `grep -rln '"github.com/pulsarpoint/pulsarcatalog/definitions"' --include='*_test.go' internal cmd`; skip files with the build tags `fixtures` and `measure`), one command at a time. A test that fails because it counts the definitions' products is corrected to the new count; any other failure is reported, not worked around.
- [ ] **Step 5: Commit** `feat(definitions): 73 operating-system products with their CPE names`.

---

### Task 6: No publish switch

Added on 2026-12-18 after Task 2 was built: the owner decided against the switch. Operating-system and hardware names are always published.

**Files:**
- Modify: `internal/publish/snapshot.go`, `internal/store/publish.go`, `internal/catalog/catalog.go`, `internal/config/config.go`, `cmd/pulsarcatalog/` (where the option is passed), and every test and test helper that passes `publish.Options{}`
- Modify: `deploy/ansible/roles/pulsarcatalog/templates/env.j2`, `deploy/ansible/group_vars/pulsarcatalog_servers/main.yml`, `deploy/README.md`

**Interfaces — Produces:** `publish.Build(ctx, q, sources)` and `(*store.Store).PublishSnapshot(ctx)` with the signatures they had before Task 2. `publish.Options`, `catalog.WithPublishOptions`, `config.Config.PublishOSCPEs`, the env variable `PC_PUBLISH_OS_CPES` and the Ansible variable `pulsarcatalog_publish_os_cpes` no longer exist anywhere (`grep -rn 'PUBLISH_OS_CPES\|publish_os_cpes\|PublishOSCPEs\|NonApplicationCPEs\|WithPublishOptions' --include='*' . ` outside `docs/` and `.superpowers/` finds nothing).

- [ ] **Step 1: Change the publisher tests:** a product owning `{o, canonical, ubuntu_linux}` publishes `cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*`; a product owning `{a, canonical, ubuntu_linux}` publishes the `a:` string; no test mentions a switch. Remove the config tests of the variable.
- [ ] **Step 2: Remove** the option, its wiring, the config field, the env line and the Ansible variable.
- [ ] **Step 3: `deploy/README.md`:** replace the switch's paragraph with the deploy rule: this version publishes operating-system and hardware CPE names in `"cpes"`; a PulsarProtect that does not accept them refuses the whole catalogue and keeps the version it had; so upgrade every PulsarProtect installation first, then deploy this PulsarCatalog version; an installation not yet upgraded stays on its last catalogue until it is.
- [ ] **Step 4: Run** `./internal/publish/`, `./internal/config/`, `./internal/catalog/ -run 'Publish'`, `./internal/store/ -run 'Publish|CPE'`, one at a time; `make fmt-check`; `go build ./...`; `go vet ./internal/... ./cmd/...`; `go vet -tags fixtures ./internal/catalog/` and `go vet -tags measure ./internal/catalog/` if those tags exist there.
- [ ] **Step 5: Commit** `refactor: operating-system CPE names are always published (no PC_PUBLISH_OS_CPES)`.

