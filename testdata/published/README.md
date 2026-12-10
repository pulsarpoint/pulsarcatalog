# Published fixtures

Real published output of this repository, for PulsarProtect's tests to copy: each `*.json.gz` is a
snapshot file as the publisher writes it (`v1/versions/1.json.gz`), each `*.latest.json` is the
pointer beside it (`v1/latest.json`), and `icons/<sha256>.<ext>` are the icon objects the two
snapshots list (`v1/icons/<sha256>.<ext>` in a target). Every pointer's `sha256` and `bytes` are
those of its snapshot file, and every listed icon's object is here with the listed `sha256` and
`bytes` (`internal/publish/fixtures_test.go` checks both, and that `small` holds a retired
product with a `replaced_by`).

Built again by `make fixtures` on 2026-12-10 when the source `companycollect` was renamed `custom`
(branch `imports-in-admin`, on main `5875527`): the source's key in `sources`, in each rule's
`source` and in the version (`testdata/custom` is a flat folder now) changed, nothing else. Do not edit them by hand; build them again:

    make fixtures BASELINE=/path/to/pulsarprotectmail/internal/provrecon/baseline/provider-recon-baseline.json.gz

The builder is `internal/catalog/fixtures_build_test.go` (build tag `fixtures`). For each
fixture it takes a throwaway database of the tests' Postgres (`make test-db`, dropped after),
imports and merges the inputs below in that order, applies `definitions/` and merges it as
`serve` does, and publishes once (version 1) into a `fileblob` bucket, whose two files and icon
objects it writes here. The clock is fixed at `2026-12-07T00:00:00.000Z`, so the same inputs
give the same bytes.

| fixture | built from | products | retired | rules | page technologies | icons |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `small` | `testdata/fork-mini` as the Wappalyzer fork (with its icon files `src/images/icons/`), first at commit `000...0` with one more technology (`Acme Legacy`), then at commit `aaa...a` without it; `testdata/registry/snapshot.json.gz`; `testdata/custom` (with its logo `logos/microsoft.svg`); `definitions/`; then `acme-legacy` (retired by the second fork import) replaced by `acme` | 320 | 1 | 510 | 8 | 4 |
| `baseline` | `BASELINE` (PulsarProtect's registry baseline) as the registry; `testdata/custom`; `definitions/` (no Wappalyzer) | 312 | 0 | 510 | 1 | 1 |

Counts are read from the decoded snapshot: products is `len(products)` (retired is how many of
them have `retired: true`; `small`'s one has `replaced_by: "acme"`), rules is `len(rules)` (the
Go-evaluated rules only; the page methods' rules are in `page_rules`), page technologies is
`len(page_rules.technologies)`, icons is `len(icons)`. The one page technology of `baseline` is
`Apache Tomcat`, from `definitions/`.

| fixture | version | file bytes | file sha256 |
| --- | ---: | ---: | --- |
| `small.json.gz` | 1 | 41,780 | `c966ce887f1c7132a325a0487198ced9115a2ef9ce04c1e9f6048bbaec28f706` |
| `baseline.json.gz` | 1 | 40,867 | `be6c218a5ebf0f1a9f68c4958d7caf409b5778f6b7e4665c728d2ddad549298e` |

## The icons (the contract)

The snapshot's last field is `icons`: a list, never `null` (`[]` when there is none), of every
icon file a product or a vendor of the snapshot names that PulsarCatalog holds. Each entry is

| JSON name | type | meaning |
| --- | --- | --- |
| `kind` | string | `"product"` (a product's `icon`) or `"vendor"` (a vendor's `icon`) |
| `name` | string | the file name, exactly as the product's or vendor's `icon` field names it (for example `Nginx.svg`, `adobe.svg`) |
| `sha256` | string | lowercase hex SHA-256 of the file's bytes |
| `bytes` | integer | the file's size in bytes (no size limit) |
| `content_type` | string | `"image/svg+xml"` (a name ending in `.svg`, any case) or `"image/png"` (`.png`) |

Order: by `kind`, then by `name`, comparing the UTF-8 bytes (Go's `strings.Compare`); each
`kind` and `name` pair is listed once. A reader joins a product to its icon by (`"product"`, the
product's `icon`) and a vendor by (`"vendor"`, the vendor's `icon`); a product or vendor whose
`icon` has no entry has no file. The list is part of `content_sha256`, so a changed icon makes a
new version. Every other field of the snapshot is written exactly as without the icons, in the
same order: `format`, `version`, `created_at`, `content_sha256`, `sources`, `vendors`,
`categories`, `products`, `services`, `network_services`, `rules`, `page_rules`, then `icons`.
Compared with the same fixtures built from main (`e6ae326`) without the icons, these differ only
by the `icons` list, by the inputs the icons need (fork-mini's `Beta` and `Cobalt` name an icon;
the custom source's version covers its logo) and so by `content_sha256`.

Each file is the object `v1/icons/<sha256>.svg` (for `image/svg+xml`) or
`v1/icons/<sha256>.png` (for `image/png`) beside `v1/versions/`, under the target's prefix when
it has one, stored with that content type. The same content named twice (two names, or a
product and a vendor) is one object. An object never changes, since its name is its content,
and a target holds every icon object of a version before its `latest.json` names that version.
A reader checks the sha256 and the size of what it fetched against the list. PulsarProtect
(changed 2026-12-09) keeps no copy: it fetches an object from the bucket when the icon is asked
for, by the loaded version's list, so an object once pushed is never deleted from a target.

| object (here: `icons/…`) | bytes | listed as |
| --- | ---: | --- |
| `2834ce54bf0586615b45d75773469ba895006094633a7510cf21d8416f8b6418.svg` | 109 | `small`: product `Acme.svg` and product `Cobalt.svg` (one content, two names) |
| `781e4adbd00d2c550f4ac62ca7510a0db78169ec2b5f5b84fa2502049f280dd4.png` | 69 | `small`: product `Beta.png` |
| `9492f269370e6b77ee36d694a341ee300500e5af3cfe1a925f7d63f4358a9bb4.svg` | 263 | `small` and `baseline`: vendor `microsoft.svg` (the vendor `microsoft`) |
