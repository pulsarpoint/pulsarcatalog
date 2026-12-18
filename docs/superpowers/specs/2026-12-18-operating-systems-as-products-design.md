# Operating systems as catalogue products (PulsarCatalog part)

Date: 2026-12-18. Approved by the owner in conversation the same day.

## Why

A product in the catalogue can own only *application* CPE names (part `a`). Every layer
assumes it, so an operating-system name (part `o`) is either refused or silently rewritten as
an application name:

- the Wappalyzer import drops the `o:` name of Alpine, CentOS, Debian, Fedora, FreeBSD, Gentoo,
  Hirschmann HiOS, Red Hat, SunOS, UNIX, Ubuntu and YunoHost (12 of the 20 products in
  category 28, "Operating systems"); the same for `h:` names (HP iLO);
- a definition file's `cpe_vendor`/`cpe_product` become `a:` whatever they are, and an `o:`
  entry in `cpe_aliases` fails the whole local source;
- `product_cpes` has no part, the publisher writes every name as `cpe:2.3:a:…`, and every
  security join (a product's CVEs, its end-of-life dates, "Of catalogue products") is fixed
  to part `a`.

The consumer (PulsarProtect) detects a machine's operating system as an `o:` CPE name and
cannot connect it to a catalogue product. The owner wants operating systems to be catalogue
products like any other software. This document is the PulsarCatalog half; PulsarProtect
follows in its own plan and needs this one merged and pushed first (it imports the `cpe`
package from this repository).

## Goals

1. A product's CPE name carries its part: `a` (application), `o` (operating system) or `h`
   (hardware), from the import to the published catalogue.
2. The operating systems the catalogue already has get their names back, and the ones it
   lacks are added as definition files.
3. The catalogue's own pages show an operating-system product's CVEs and end-of-life dates.
4. A catalogue whose products own only application names is published exactly as today.

## Not in this work

- The nmap import and the "nmap mappings" page stay application-only (operating-system names
  from nmap are the next step).
- The published format name stays `pulsarcatalog/v1`; no product gets a new field.
- `testdata/published/` is not rebuilt (the owner has uncommitted work in those files;
  `TestThePublishedFixtures` checks the committed files against themselves). The fixtures are
  rebuilt with the PulsarProtect part, which needs operating-system names in them.
- `web/src/lib/secui/` is not edited (it is the folder PulsarProtect copies).
- Release-specific Windows names (`windows_10_22h2`, `windows_11_24h2`, …) are owned by no
  product. They are versions written into a product name; how to treat them is decided with
  the PulsarProtect matching.

## Must never happen

- An application name and an operating-system name with the same vendor and product must
  never be treated as the same name (they are different CPE names): not in the duplicate
  check, not in the contested-claim rule, not in a security join.
- The published bytes of a catalogue whose products own only `a:` names are exactly what
  they are today.
- A name that is not `a` is never published as `a`.

## Design

**The name's key.** `cpe.ProductKey` is (part, vendor, product), part one of `a`, `o`, `h`,
with `cpe.ParseProductKey` for the curated `cpe:2.3:<part>:<vendor>:<product>:*:*:*:*:*:*:*:*`
form. `cpe.ApplicationKey` and `cpe.ParseProductClaim` stay exactly as they are: PulsarProtect
builds against them today.

**Storage.** `product_cpes` gains `cpe_part` (default `a`, CHECK `a|o|h`) and its primary key
becomes (cpe_part, cpe_vendor, cpe_product). `products` gains `cpe_part` beside its
`cpe_vendor`/`cpe_product` pair. The views `sec_product_cves` and `sec_product_eol` join on
the part. One migration, `0039`.

**Sources.** The Wappalyzer reader keeps the part of a technology's CPE. A definition file may
say `"cpe_part": "o"` (or `"h"`; absent means `a`) for its `cpe_vendor`/`cpe_product` pair, and
`cpe_aliases` accepts names of any of the three parts.

**Merge.** The winning pair carries its part; a product's names are keyed by (part, vendor,
product) everywhere, including "two living products claim the same name, so neither gets it".
The field text of `cpe` stays `vendor:product` for an application name, so no existing product
shows a changed field; another part is written `o:vendor:product`.

**Publishing.** The `"cpes"` array carries each name with its real part, always. There is
no switch (the owner's decision, 2026-12-18: a switch would only be one more setting to
remember and remove). What replaces it is a deploy rule, written in `deploy/README.md`:
today's PulsarProtect refuses a whole catalogue that holds one name that is not `a` and keeps
the version it had, so every PulsarProtect installation is upgraded to a version that accepts
the part before this PulsarCatalog version is deployed. An installation that is not yet
upgraded stays on its last catalogue until it is; nothing is lost.

**Telling an operating system.** A product is an operating system when it owns an `o:` name.
No new product field: today's reader refuses unknown fields.

**Lists and pages.** The entries list's CPE search and filter work for the three parts (the
filter sheet already offers them, with a count of 0 and a disabled vendor picker for `o` and
`h`). A product's page shows its names with the right part. The security lists' "Of catalogue
products" and a product's CVE list and end-of-life card match on the part.

**The products.** Definition files, each with `"categories": [28]`, `"delivery":
"self_hosted"`, `"cpe_part": "o"`. The rule for which: a name nmap's service probes report on
five or more lines, or one endoflife.date lists as an operating system, or a Windows edition's
base name — and only names found in the CVE data, the end-of-life data or nmap's file
(checked on 2026-12-18 against the development data; the table is in the plan). For a product
Wappalyzer already has without a CPE (AlmaLinux, Windows Server, Windows CE), the file joins
it by name and adds only the name.

## Approaches considered

1. **A part column and a three-part key** (chosen). The security tables already key by part,
   every lookup stays an equality join, and existing rows default to `a`.
2. **Store the full CPE string as the key.** One column, but every join to `sec_cpe_matches`
   and `sec_eol_cpes` (which hold part, vendor and product as columns) would have to parse or
   build a string.
3. **A product "kind" field and format `pulsarcatalog/v2`.** A clearer signal, but every
   reader must be changed before anything is published, and the part of the CPE name is
   needed anyway for matching.

## Left to the builder

- Names of helper functions inside a package, the shape of SQL where this document names only
  the result, test names.
- Where a caller in `internal/store` (nmap mappings, proposals) only needs to keep compiling,
  it stays application-only.

## Open after this work

- Operating-system names in the nmap mappings page; nmap's OS database as a source.
- Release-specific Windows names.
- PulsarProtect: accept the part, make a machine's operating system an inventory entry, match
  it under part `o`.
