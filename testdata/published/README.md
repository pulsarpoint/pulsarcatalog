# Published fixtures

Real published output of this repository, for PulsarProtect's stage 2b to copy: each
`*.json.gz` is a snapshot file as the publisher writes it (`v1/versions/1.json.gz`) and each
`*.latest.json` is the pointer beside it (`v1/latest.json`). Every pointer's `sha256` and
`bytes` are those of its snapshot file.

Built from this repository at commit `c5e1c02` (stage-2a, before the commit that adds these
files), on 2026-12-07: a fresh test database per fixture, the imports and `definitions/` merged
as `serve` does, then one `Service.Publish` into a `fileblob` bucket (version 1 in each).
Do not edit them by hand; build them again and copy them out.

| fixture | built from | products | rules | page technologies |
| --- | --- | ---: | ---: | ---: |
| `small` | the stage 1 test fixtures (`testdata/fork-mini` as the Wappalyzer fork at commit `aaaa...aa`, `testdata/registry/snapshot.json.gz`, `testdata/companycollect`) and `definitions/` | 262 | 510 | 8 |
| `baseline` | `import registry -file` PulsarProtect's `internal/provrecon/baseline/provider-recon-baseline.json.gz`, `testdata/companycollect`, and `definitions/` (no Wappalyzer) | 255 | 510 | 1 |

Counts are read from the decoded snapshot: products is `len(products)` (none retired), rules is
`len(rules)` (the Go-evaluated rules only; the page methods' rules are in `page_rules`), page
technologies is `len(page_rules.technologies)`. The one page technology of `baseline` is
`Apache Tomcat`, from `definitions/`.

| fixture | version | file bytes | file sha256 |
| --- | ---: | ---: | --- |
| `small.json.gz` | 1 | 26,664 | `cba4d9d621dfec6a617de3d2f873a33ec2d883900215d1e2c94e39e22bd0f4f7` |
| `baseline.json.gz` | 1 | 25,991 | `043c5382933883e1a4b1c5020ff8e9a767b49ab26c519cdb972892ec4fe6955d` |
