# Shared Go CPE parsing and normalization

**Proposal for PulsarCatalog and PulsarProtect Mail**

Use one Go package to parse Common Platform Enumeration (CPE) names from detection tools and catalogue definitions. Return a normalized full CPE for evidence and a separate application key for catalogue lookup. The same input should produce the same result in both repositories, including when one detector reports a CPE URI and another reports a CPE 2.3 formatted string. [Nmap software design](2026-12-09-nmap-software-design.md)

## Why both representations matter

PulsarCatalog currently splits Wappalyzer's input on colons and takes two fields. That loses structure when a component contains an escaped colon and can accept an incomplete formatted string. PulsarProtect Mail retains Nmap's strings and deduplicates their original spellings. A shared parser gives both paths the same interpretation while preserving what the tool reported. [PulsarCatalog Wappalyzer parser](/Users/graovic/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer/parse.go:296) · [PulsarProtect Nmap parser](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/proberpc/portscan/nmap.go:228) · [Nmap CPE output](https://nmap.org/book/output-formats-cpe.html)

| Representation | Use | OpenSSH example |
| --- | --- | --- |
| Raw input | Local evidence with the detector and observation | `cpe:/a:OpenBSD:OpenSSH:9.6` |
| Normalized full CPE | Compare and deduplicate observations with all eleven attributes intact | `cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*` |
| Application key | Exact lookup of the product across versions | `{Vendor: "openbsd", Product: "openssh"}` |
| Published application claim | Stable spelling of that key in catalogue JSON | `cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*` |

A product key is catalogue identity. The observed version, update, edition, language, and platform still belong to the full CPE and its evidence. Two observations can point to the same catalogue product and carry different full CPEs.

## Accepted input and normalization

- **CPE URI binding (`cpe:/…`).** Parse the optional trailing components according to NISTIR 7695 §6.1. Missing or empty components become ANY and a hyphen by itself becomes NA where the binding permits it. Split the URI before decoding percent escapes. Unpack the legacy edition field when it starts with a structural tilde. Preserve the difference between pattern markers `%01` and `%02` and literal punctuation such as `%3f` and `%2a`. Support the backward-compatible URI spellings described in §6.1.1 that unbind to a valid name. [CPE Naming, §6.1](https://nvlpubs.nist.gov/nistpubs/legacy/ir/nistir7695.pdf#page=22)
- **CPE 2.3 formatted string (`cpe:2.3:…`).** Require exactly eleven attributes after the prefix. Locate separators with an escape-aware scan, then validate and decode each component. Keep ANY, NA, and literal text distinct. Preserve wildcard markers inside valid patterns separately from quoted literal characters in the same value. [CPE Naming, §6.2](https://nvlpubs.nist.gov/nistpubs/legacy/ir/nistir7695.pdf#page=37)
- **Canonical output.** Bind the parsed name to one complete formatted string. Lowercase ASCII letters in textual attributes to give case-equivalent names the same representation. Emit standard escapes once and preserve punctuation and qualifiers. Keep the raw scan text alongside the normalized result for local display and diagnosis. [CPE Name Matching, §6.2](https://nvlpubs.nist.gov/nistpubs/legacy/ir/nistir7696.pdf#page=17)
- **Application keys.** Derive a key only when part is `a` and the vendor and product are concrete literals. Versions and qualifiers can still be ANY, NA, or patterns. Valid OS, hardware, and indeterminate names can be normalized and retained as evidence without entering the application index. A quoted literal wildcard in a vendor or product remains part of that literal.
- **Invalid and tool-specific input.** A detector adapter may trim surrounding record whitespace and extract values from the tool's structured output. Keep the core parser strict. Return a classified error for invalid escapes, invalid fields, incomplete formatted strings, trailing fields, or unsupported syntax. Handle any confirmed tool-specific variant in that detector's adapter with a fixture. A raw Nmap probe template with captures, a truncated display label, or a plain `vendor:product` string has its own input context and does not go through the full-name parser as a CPE.

### Detector inputs

| Boundary | Input to the shared parser |
| --- | --- |
| Nmap | Each complete `<cpe>` value in the port fingerprint. Keep all values and the service detection's provenance. |
| Wappalyzer | Each technology definition's `cpe` field, replacing the colon split. Keep the technology and its other rules if the CPE is absent or unusable. |
| Additional tools | Each value from the tool's declared CPE field, for example a Syft package's CPE list. Preserve the difference between a declared or observed CPE and a tool-generated candidate in the surrounding evidence. |
| Catalogue definitions | Full aliases through the same parser. Read the existing `cpe_vendor` and `cpe_product` pair through a literal-only constructor for backward compatibility. |

Initial integration covers the Nmap and Wappalyzer paths in these repositories. New detector integrations add fixtures at their adapters and use the same normalization contract. [Nmap CPE output](https://nmap.org/book/output-formats-cpe.html) · [Syft package CPE model](https://pkg.go.dev/github.com/anchore/syft/syft/format/syftjson/model)

## Go package

Proposed home is `github.com/pulsarpoint/pulsarprotectcontracts/cpe`, a neutral module that both applications can import. The local contracts checkout has no configured remote or release tags. A versioned distribution reachable from both build environments is a prerequisite for adopting that path. Keep the parser pure Go and independent of storage, detector payloads, and outbound reporting. [Existing contracts module](/Users/graovic/pulsarpoint/ppoint/pulsarprotectcontracts/go.mod)

The proposed package exposes these operations.

```go
package cpe

type Name struct {
	// Internal representation of all eleven attributes.
}

func Parse(s string) (Name, error)
func (n Name) FormattedString() string
func (n Name) ApplicationKey() (ApplicationKey, bool)

type ApplicationKey struct {
	// Internal, validated vendor and product literals.
}

func NewApplicationKey(vendor, product string) (ApplicationKey, error)
func (k ApplicationKey) FormattedString() string
```

Use comparable, decoded, lowercase values inside `ApplicationKey` so it can serve as the map key. For `Name`, model logical states explicitly and retain the position of unescaped pattern markers. The key's `FormattedString` emits an application CPE with ANY in all eight non-identity attributes. Keep error classification separate from error text that might contain scan data.

### Implementation options

| Approach | Trade-off |
| --- | --- |
| **Recommended: one strict parser and formatter in the shared Go package** | Own the two binding grammars and a small typed model. Implement the NIST unbinding and formatted-string binding rules, and check the results against the NIST reference implementation. This keeps the contract testable and limits the code to the naming behavior these repositories need. |
| Wrap a Go CPE library behind the same package | `nvdtools/wfn` already exposes both unbinders and a formatter. Its upstream is archived. Use its behavior as a comparison during implementation and adopt it only if the pinned version passes the conformance corpus and the team is comfortable maintaining it. |
| Keep a parser in each repository | Avoids publishing a common module, with the cost of maintaining and releasing two parsers. A common fixture suite can catch discrepancies, while a shared implementation gives both applications identical behavior. |

The NIST Java implementation is a development-time reference for fixtures. Production parsing stays in Go. [NIST name unbinder](https://pages.nist.gov/cpe-reference-implementation/apidocs/gov/nist/secauto/cpe/naming/CPENameUnbinder.html) · [Go `wfn` API](https://pkg.go.dev/github.com/facebookincubator/nvdtools/wfn) · [Upstream archive status](https://github.com/facebookincubator/nvdtools)

## Catalogue and reader behavior

**PulsarCatalog.** Use the application key for Wappalyzer ingestion, local definitions, proposal acceptance, and the merged index. Preserve the existing two-field primary input and adapt it once at ingestion. For the new `cpe_aliases` and snapshot `products[].cpes`, I propose canonical product-level formatted strings in place of the draft's `vendor:product` shorthand. That keeps the existing array-of-strings shape and uses the CPE standard for escaping. Require curated aliases to be product-level names with ANY for all other attributes. Importers can explicitly project a complete detector name to its application key. Sort and deduplicate the canonical claims before publishing. Audit stored primary values and existing Wappalyzer-derived metadata before migrating so escape sequences already stored by the old splitter are not decoded twice. [Draft catalogue fields](2026-12-09-nmap-software-design.md#1-publish-cpes-on-products-and-allow-legacy-cpe-pairs)

**Conflicts.** Resolve keys to their living replacement before comparing ownership. Multiple claims for the same living product collapse. Refuse a local edit or proposal that introduces a second living owner, checking against the effective catalogue inside the catalogue write transaction. If imported or historical data already has two living owners, report both and omit the contested claim from the published matching list. Allow unrelated entries to publish. Rebuild the same ownership check on the reader so an older or malformed snapshot cannot assign a contested claim by row order. A retired claim without a living replacement provides no live match.

**PulsarProtect Mail.** Keep scan history and detector provenance. Parse each CPE independently so one malformed value does not discard its siblings or the finding. Store or derive normalized values alongside raw evidence, and deduplicate the full names separately from the product keys. Build the application lookup from the published matching claims. If several distinct products match one observation, send the candidates to the shared port-scan product resolver so it can use corroborating evidence or leave the product unresolved. Keep version text tied to the evidence that supplied it.

**Feedback.** Normalization does not establish which strings are safe to export. Apply reporting policy to the decoded attributes and other outgoing fields. If a CPE is eligible for curation, send only the approved product-level claim. Keep raw CPEs, versions, and parse diagnostics with local scan evidence. Aggregate parser failures by detector and error class.

### Rollout

1. Publish the shared module and run its corpus in both build environments. Audit Wappalyzer inputs, legacy pairs, and supported detector fixtures before enabling CPE-based resolution.
2. Deploy PulsarProtect Mail with a reader that accepts snapshots with or without `products[].cpes`. For a snapshot without the field, rebuild the index without CPE claims so stale mappings disappear.
3. Enable gated publication in PulsarCatalog. On rollback, publish a higher-numbered snapshot that omits the new fields. Historic scan strings can be normalized when read, so newly curated mappings can take effect without rescanning. [Companion rollout contract](2026-12-09-network-services-design.md#what-is-published)

## Acceptance fixtures

| Input or condition | Expected result |
| --- | --- |
| `cpe:/a:OpenBSD:OpenSSH:9.6` and `cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*` | Same full name and application key. |
| `cpe:/a:acme%3Aworks:widget%2A:1.0` and `cpe:2.3:a:acme\:works:widget\*:1.0:*:*:*:*:*:*:*` | Same full name and key, with a literal colon and literal asterisk. |
| `cpe:/a:acme:widget%02:1.0` | Formatted product field `widget*` with a wildcard. No application key. |
| `cpe:/a:acme:widget:1.0::~~pro~linux~x64~` | `cpe:2.3:a:acme:widget:1.0:*:*:*:pro:linux:x64:*` with packed fields preserved. |
| `cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*` | Version remains NA and the application key is valid. |
| `cpe:/o:linux:linux_kernel`, `cpe:/h:acme:router`, or `cpe:/` | Valid names that normalize without application keys. |
| Truncated 2.3 string, extra field, dangling escape, malformed percent triplet, or illegal wildcard position | Classified parse error. Other values from the same result survive. |
| Equivalent aliases for one product, then a claim for a different living product | First deduplicates. Second is refused for an edit or suppressed and reported for existing conflicting data. |

Add round-trip and idempotence tests for every fixture. Check that formatting a normalized name and parsing it again preserves logical values, escaped literals, patterns, and all qualifiers. Use Go fuzz tests for malformed input and escaped separators, and run an integration fixture that starts with a catalogue definition and ends with a lookup from Nmap and Wappalyzer spellings. Include the optional-field and forward-only rollback cases in both repositories' snapshot contract tests.
