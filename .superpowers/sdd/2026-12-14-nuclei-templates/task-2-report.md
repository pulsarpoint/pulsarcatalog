# Task 2 report: One template file, read

## Implemented
`internal/nuclei/template.go` (Template, Parse, ErrNotATemplate) with tests and five small testdata templates (http, code with `# digest:` line, workflow, requests+network, helper). No new dependency (yaml.v3 only).

Decisions:
- `IsTemplate` not written (per dispatch). `ErrNotATemplate`: empty file, non-map top level, or missing/null `id` or `info`, or `info` not a map.
- Two documents, non-string map key, NaN/Inf, or other values JSON cannot hold: Parse error. A non-string key inside `info` is an error too.
- NUL: `security.ExploitHasNUL` takes a security.Exploit and `security` imports `cpe`, so it does not fit; wrote a small walk in `internal/nuclei`. It checks the decoded `info` tree (keys and strings, so the YAML escape `\u0000` and the raw character both count; a single-quoted backslash-u0000 is six characters and passes, as in the helper) and helper paths. `id` is limited by its regex.
- `CVEs` are sorted as well as distinct. `Tags`/`Authors` keep order, are comma-split and trimmed, empties dropped (nil when none). A non-string `id` is a bad-id error naming it.
- `Body`: top-level map minus `info`, `json.Marshal`, sha256. `Helpers`: strings outside `info` with a helper-folder prefix (anywhere, nested).

## TDD
RED: `go test -count=1 ./internal/nuclei/` -> `undefined: Template`, `undefined: Parse`, `undefined: ErrNotATemplate` (build failed, as expected, nothing implemented).
GREEN: same command -> `ok  github.com/pulsarpoint/pulsarcatalog/internal/nuclei`; 18 tests pass (the 15 of the brief plus code-with-signature, JSON-cannot-hold, severity); also passes with `-race`. Alias bomb error confirmed to be yaml.v3's "document contains excessive aliasing".

## Files
internal/nuclei/template.go, template_test.go, testdata/{http,code,workflow,old-names,helper}.yaml

## Concerns
None. Full `make check` not run (task-scoped; gofmt and go vet clean on the package).
