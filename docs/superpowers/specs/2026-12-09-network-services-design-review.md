# Network services design review

## Re-review

The revised spec addresses all seven original requests. The follow-up findings below concern how the revised rules work with actual scan results. [Revised design](2026-12-09-network-services-design.md)

| Original comment | What changed |
| --- | --- |
| P1 · Port-table guesses | The probe retains Nmap's method and confidence. Table labels and historical results are marked unverified, with an open-port fixture required. |
| P1 · Historical scans | New scans retain the raw label. Historical enrichment is limited to surviving labels or the recoverable protocol family. |
| P2 · Rollback | Publishing is gated off by default. Rollback publishes a higher version with the field omitted. |
| P2 · CPE fallback | This release uses product names and aliases. CPE matching is scoped to the companion design. |
| P2 · Edit marks | Marks use `(kind, key)` across the workflow, with legacy migration and a same-key round-trip test. |
| P2 · Feedback reports | The spec defines the counting unit and data source, atomic list replacement, retry behavior, and the scope of Ignore. |
| P3 · Pseudo-service descriptions | The copy describes an early close or an unidentified service and asks the operator to verify what is listening. |

### [P2] Include the TLS tunnel when resolving raw labels

The existing fixture supplies `raw_service=http` with `tunnel=ssl`, and the probe normalizes it to `https`. A raw-label match succeeds on `http` before the proposed fallback can consider the normalized value. Give the observed HTTP tunnel precedence in the resolver, and add a case for HTTPS on a nonstandard port. [Revised spec, lines 204–205](2026-12-09-network-services-design.md#how-pulsarprotect-reads-it-and-what-pulsarprobe-retains) · [Existing XML fixture](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/proberpc/portscan/testdata/sv.xml:9)

### [P2] Handle pseudo-service names before applying the method rules

Nmap uses `probed` for soft matches and `tcpwrapped`. It can also emit `unknown` with `method=table` when no service name is available. The method-only rules can therefore send `unknown` through the port-table guess copy or treat `tcpwrapped` as a protocol match. Check these names first and reserve them from catalogue aliases. Describe concrete `probed` labels as Nmap detections, and test both pseudo-name and method combinations. [Revised spec, lines 186–196](2026-12-09-network-services-design.md#how-pulsarprotect-reads-it-and-what-pulsarprobe-retains) · [Nmap service result classification](https://github.com/nmap/nmap/blob/master/portlist.cc) · [Nmap XML serialization](https://github.com/nmap/nmap/blob/master/output.cc)

### [P2] Account for narrower or incomplete scans in feedback counts

A completed scan can cover a different set of ports, and an address result can have open ports with no fingerprints. Replacing an address's observations from just its latest scan can erase a valid unmapped observation because a later scan covered only another port or could not fingerprint it. If the count represents current inventory, update observations only for endpoints the new result actually assessed and define when older observations expire. If the intended count is latest-scan observations, label it that way. [Revised spec, lines 159–167](2026-12-09-network-services-design.md#admin-ui-in-pulsarcatalog) · [Profile-specific scan request](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/app/portscan.go:314) · [Open ports and fingerprint results](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/proberpc/portscan_rpc.go:375)

### [P2] Reconcile separate mail entries with the alias compatibility test

The exposure examples list `submission` and `imaps` as services, while the seed test requires every alias to keep its current canonical key. Today those aliases resolve to `smtp` and `imap`. If the variants get distinct catalogue entries, make their remapping an explicit exception for new fingerprints. If they stay within the existing entries, describe them as variants in the seed and exposure examples. [Revised spec, lines 286–287](2026-12-09-network-services-design.md#tests-that-must-exist) · [Current service aliases](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/proberpc/portscan/catalog.go:21)

## Initial review

Initial review of the design against PulsarCatalog and PulsarProtect. Line numbers below refer to the initial draft. [Network services design](2026-12-09-network-services-design.md)

### [P1] Distinguish detected services from port-table guesses

Nmap can emit a service name based solely on port and transport. The current XML parser discards the method and confidence, so an alias match can turn a port-table guess into a service badge and security guidance. Preserve the detection method for new results, treat missing provenance in older results as unverified, and test an open port with `method=table`. [Spec, lines 95–97](2026-12-09-network-services-design.md#shape-of-a-network-service) · [Nmap XML documentation](https://nmap.org/book/output-formats-xml-output.html)

### [P1] Define what historical scans can recover

The probe normalizes fingerprints before sending them. For example, `submission` and `smtps` become `smtp`, and a product hint can turn `unknown` into a known service key. Adding an alias later cannot recover those original observations. If the RPC stays as-is, limit enrichment to labels that survived normalization and keep historical SMTP enrichment at the protocol family level. If original labels are required, retain them in optional fields going forward. [Spec, lines 151–157](2026-12-09-network-services-design.md#how-pulsarprotect-reads-it-and-what-pulsarprobe-retains) · [Probe normalization](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/proberpc/portscan/catalog.go:64)

### [P2] Specify the catalogue rollback path

An old reader rejects the entire snapshot as soon as `network_services` appears, even as an empty array. The latest pointer only moves forward. Define how publishing stays gated until each target’s readers are ready, and how to publish a newer snapshot that omits the field if a reader must roll back. [Spec, lines 122–128](2026-12-09-network-services-design.md#what-is-published) · [Snapshot decoder](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/catalogfmt/catalogfmt.go:188) · [Publishing contract](/Users/graovic/pulsarpoint/pulsarcatalog/deploy/README.md:217)

### [P2] Give CPE fallback a product mapping

The published product schema carries names and aliases. CPE identifiers are absent, and the existing banner lookup uses product names. Specify where CPE-to-product mappings come from and how to handle a disagreement between CPE and product name, or scope the first release to product-name lookup. [Spec, lines 170–173](2026-12-09-network-services-design.md#when-nmap-reports-a-service-not-in-the-catalogue) · [Reader product schema](/Users/graovic/pulsarpoint/pulsarprotectmail/internal/catalogfmt/catalogfmt.go:109)

### [P2] Scope edit marks by definition kind

The current edit marks are keyed by product slug alone. A product and a network service can share a key such as `redis`. Specify how `ApplyLocal`, `export-local`, `write-local`, and `guard-prod` distinguish their marks. Add a round-trip test where both definitions share the same key. [Spec, lines 62–67](2026-12-09-network-services-design.md#definitions-and-storage-in-pulsarcatalog) · [Edit mark schema](/Users/graovic/pulsarpoint/pulsarcatalog/internal/db/migrations/0006_local_marks.up.sql:5)

### [P2] Define reporting and retry semantics

The admin ranking uses the reported count. Define what one count represents, the time window it covers, and whether each report replaces a client’s current aggregates or adds observations. Specify what happens on retry and whether **Ignore** applies to the service name across all ports or to one name, port, and transport tuple. [Spec, lines 186–188](2026-12-09-network-services-design.md#when-nmap-reports-a-service-not-in-the-catalogue)

### [P3] Keep pseudo-service explanations observational

For `tcpwrapped`, say the TCP connection closed early during detection. Its cause and protection status are unknown. For `unknown`, say Nmap could not identify the service. Both explanations should lead the operator to verify what is listening. [Spec, lines 174–180](2026-12-09-network-services-design.md#when-nmap-reports-a-service-not-in-the-catalogue) · [Nmap detection documentation](https://nmap.org/book/vscan-fileformat.html#tcpwrappedms)
