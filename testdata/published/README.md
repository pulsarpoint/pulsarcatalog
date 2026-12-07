# Published fixtures

Real published output of this repository, for PulsarProtect's stage 2b to copy: each
`*.json.gz` is a snapshot file as the publisher writes it (`v1/versions/1.json.gz`) and each
`*.latest.json` is the pointer beside it (`v1/latest.json`). Every pointer's `sha256` and
`bytes` are those of its snapshot file (`internal/publish/fixtures_test.go` checks it, and that
`small` holds a retired product with a `replaced_by`).

Built by `make fixtures` at commit `adeae87` (stage-2a, the commit before the one that adds
these files). Do not edit them by hand; build them again:

    make fixtures BASELINE=/path/to/pulsarprotectmail/internal/provrecon/baseline/provider-recon-baseline.json.gz

The builder is `internal/catalog/fixtures_build_test.go` (build tag `fixtures`). For each
fixture it takes a throwaway database of the tests' Postgres (`make test-db`, dropped after),
imports and merges the inputs below in that order, applies `definitions/` and merges it as
`serve` does, and publishes once (version 1) into a `fileblob` bucket, whose two files it writes
here. The clock is fixed at `2026-12-07T00:00:00.000Z`, so the same inputs give the same bytes.

| fixture | built from | products | retired | rules | page technologies |
| --- | --- | ---: | ---: | ---: | ---: |
| `small` | `testdata/fork-mini` as the Wappalyzer fork, first at commit `000...0` with one more technology (`Acme Legacy`), then at commit `aaa...a` without it; `testdata/registry/snapshot.json.gz`; `testdata/companycollect`; `definitions/`; then `acme-legacy` (retired by the second fork import) replaced by `acme` | 263 | 1 | 510 | 8 |
| `baseline` | `BASELINE` (PulsarProtect's registry baseline) as the registry; `testdata/companycollect`; `definitions/` (no Wappalyzer) | 255 | 0 | 510 | 1 |

Counts are read from the decoded snapshot: products is `len(products)` (retired is how many of
them have `retired: true`; `small`'s one has `replaced_by: "acme"`), rules is `len(rules)` (the
Go-evaluated rules only; the page methods' rules are in `page_rules`), page technologies is
`len(page_rules.technologies)`. The one page technology of `baseline` is `Apache Tomcat`, from
`definitions/`.

| fixture | version | file bytes | file sha256 |
| --- | ---: | ---: | --- |
| `small.json.gz` | 1 | 26,692 | `9fc38d98dcac49208325137d96b5d52891af545402a8bb2b4bcddecea4b2a87c` |
| `baseline.json.gz` | 1 | 25,990 | `54c643dfa29f0df4c40ccced3c689756b0b7b2f3cef538fb9d3926451fdc9a3c` |
