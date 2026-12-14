# Nuclei templates design review

Reviewed the [14 December design](2026-12-14-nuclei-templates-design.md) against PulsarCatalog `main` at `eb2c963`. Line references use the 405-line draft, Git blob `53fa55e`.

**Request changes before enabling publication.** Keep the admin-first split, exact source bytes, backed-up human decisions and the archive-before-pointer write order. The read-only import and review pages can proceed independently. The main gap is deciding exactly which files an approval covers and when that approval expires.

## P1 findings

### 1. Give an expired approval its own rule

[Rules 1–5](2026-12-14-nuclei-templates-design.md#L231-L249) and the [required tests](2026-12-14-nuclei-templates-design.md#L349-L353) disagree. An admin allows A. The next import replaces it with B under the same ID. When the fingerprint differs, rule 2 stops applying. The remaining rules give four outcomes for a previously allowed template.

| Source default | New check meets a hold rule | Result as written |
| --- | --- | --- |
| Publish | No | **Published by rule 4** |
| Publish | Yes | Held by rule 3 |
| Hold | No | Held as changed since allowed |
| Hold | Yes | Held by rule 3 |

Only one case produces the reason required by the tests. The [helper-change test](2026-12-14-nuclei-templates-design.md#L372-L373) has the same issue. Add a terminal “changed since allowed” state before applying source defaults. Show additional hold reasons alongside it. Only a fresh approval or “Back to the source’s rules” should clear that state. Test all four cases for both file and helper changes.

The [official default](2026-12-14-nuclei-templates-design.md#L172-L183) would also make [11,950 templates](2026-12-14-nuclei-templates-design.md#L109-L111) eligible on the first import. Importing and trusting future revisions are separate choices. Start both sources on hold until the owner explicitly selects the default, with a preview of the affected set. State whether adding a risk tag, moving into a held folder or newly appearing in the ignore list requires fresh review. Today rule 2 overrides all three even though the approval fingerprint excludes those inputs.

### 2. Bind confirmation to the files the admin reviewed

[Decision identity and bulk actions](2026-12-14-nuclei-templates-design.md#L243-L265) · [Duplicate-ID test](2026-12-14-nuclei-templates-design.md#L361)

A single `(source, id)` approval stores one fingerprint. It cannot match two different checks with the same ID, yet the test says one decision covers both. The [measured official set](2026-12-14-nuclei-templates-design.md#L79) already contains a duplicate. Keep disallows sticky by source and ID. For conflicting checks, show both paths and hold the group until an admin selects the reviewed file. Specify the result when the same ID is eligible from two sources.

A count also cannot identify a bulk selection. Between preview and confirmation, an import can replace one row with another and leave the count unchanged. A single open detail page can go stale too. Bind confirmation to the reviewed identities, fingerprints and decision revisions. Recheck them in the write transaction and reject stale submissions atomically, as [proposal acceptance](../../../internal/store/proposals.go#L328-L353) does. Test a same-count substitution and a concurrent disallow from another admin.

### 3. Close the gap between helper storage and publication

[Import classification](2026-12-14-nuclei-templates-design.md#L195-L215) · [Archive membership](2026-12-14-nuclei-templates-design.md#L283-L290)

Every regular file in a helper folder goes into the archive when even one template is eligible. YAML there skips template review. An unrelated file from a private repository can therefore reach every enabled target without ever appearing in the approval list. Conversely, the design allows workflows while their referenced templates may be held or missing.

Define the complete file list covered by each approval. Include only reviewed dependencies of eligible templates, exclude unrelated files and hold anything with unresolved or disallowed dependencies. Preserve a separate category for template files regardless of folder. Test that adding an unrelated file leaves the archive unchanged and that a missing dependency cannot pull in a disallowed template. If destinations have different readers, make the permitted audience explicit for each private source.

### 4. Keep the last good import on partial failure

[Replacement rule](2026-12-14-nuclei-templates-design.md#L202-L219) · [Empty source behavior](2026-12-14-nuclei-templates-design.md#L306-L312)

One surviving held template passes the nonempty check. If all previously published files failed to parse, the import commits and the source disappears from the pointer. This reproduces the [bad-import failure](2026-12-14-nuclei-templates-design.md#L61-L62) with a nonempty table.

Stage the candidate and retain the prior commit, rows, evidence and pointer on incomplete reads or structural errors. Require review for suspicious losses of previously valid files, with counts of removed, rejected and eligible files. Keep an intentional “disallow all” effective immediately. The [Wappalyzer poll](../../../internal/schedule/wappalyzer.go#L46-L55) already stops a partial automatic replacement. Test both paths starting from the same published set.

### 5. Preserve revocations across restore and concurrent pushes

[Push and restore](2026-12-14-nuclei-templates-design.md#L294-L325) · [Restore tests](2026-12-14-nuclei-templates-design.md#L366-L371)

Take a backup with A allowed, disallow A, publish, then restore the backup. Even if the source never changed, the next rebuild can put A back in `latest.json`. Keeping the prior archive protects an in-flight download. It does nothing to preserve the newer disallow.

Record a decision revision in the backup and pointer. If the target reflects decisions newer than the restored state, stop automatic replacement until the decisions are reconciled. A higher publication number alone cannot recover a lost disallow. Require the scheduled and manual pushes to share a per-target lock, recheck the revision before switching the pointer and prevent a superseded writer from deleting files. The catalogue already [checks for a target ahead of the database](../../../internal/catalog/push.go#L245-L251) and [checks lock ownership before writing](../../../internal/catalog/push.go#L292-L302).

Also test a restore with one unavailable private repository. The global freeze at lines 308–312 blocks disallows on every healthy source indefinitely, contradicting the five-minute promise at lines 314–315. Preserve the unavailable source’s last entry while allowing independent removals from healthy sources, or document the outage and provide an explicit emergency withdrawal. Show pending and confirmed delivery separately per target.

### 6. Make recovery independent of the moving branch

[Commit shortcut](2026-12-14-nuclei-templates-design.md#L190-L194) · [Backup contents](2026-12-14-nuclei-templates-design.md#L317-L325)

After a restore the saved commit may match the branch while the template and helper tables are empty. Applying the normal shortcut then prevents recovery. If the branch has advanced, importing its head can change the set even for a source with automatic updates disabled.

Back up the last successful commit and the settings used to interpret it. Restore that exact revision first, bypassing the shortcut when data is absent. If it cannot be recovered, show the blocked source and require a deliberate choice before advancing. In normal operation, changing the selected folder or helper folders must invalidate the shortcut even at the same commit. Test unchanged, advanced and unavailable revisions with automatic updates off.

### 7. Keep template coverage separate from a public exploit verdict

[Proposed level](2026-12-14-nuclei-templates-design.md#L327-L345) · [Acknowledged false positives](2026-12-14-nuclei-templates-design.md#L395-L398)

A version-only check without the `passive` tag would produce the [headline “Public exploit code exists”](../../../web/src/lib/exploits.ts#L38-L44) and raise the [public-exploit count](../../../internal/db/queries/security.sql#L726-L733) for an otherwise unscored CVE. A private source could do the same if its evidence switch is enabled. The [previous design](2026-12-13-exploit-evidence-design.md#L283-L287) also explicitly excludes WordPress, while this draft makes exclusion an editable default.

Use the proposed CVE card for coverage and leave the level unchanged unless independent evidence warrants it. Test an untagged version-only check, a private check and a WordPress check. All three should remain visible in the admin without changing the headline, filter or counts.

## P2 findings

### 8. Define evidence ownership if the level proposal survives

[Evidence storage](2026-12-14-nuclei-templates-design.md#L329-L341) · [Schema](../../../internal/db/migrations/0028_exploits.up.sql#L41-L51) · [Replacement transaction](../../../internal/store/security_exploits.go#L32-L83)

The schema and Go store currently accept three exploit sources. The [delete query](../../../internal/db/queries/security.sql#L65-L66) removes every row for one source. Reusing that path once per repository under the common name `nuclei` would erase the other repositories’ evidence. A template ID alone can also collide in the primary key.

If retained, define a stable repository and file identity for each row. Replace only that repository’s contribution or rebuild all Nuclei evidence together. Update levels atomically on import, source removal and evidence-setting changes, including changes with no new commit. Test two repositories contributing the same CVE and ID, then remove one. The [existing aggregation](../../../internal/db/queries/security.sql#L96-L107) already reads all source rows.

### 9. Specify archive retention and pointer-only changes

[Publishing rules](2026-12-14-nuclei-templates-design.md#L288-L305) · [Deployment permissions](../../../deploy/README.md#L107-L116)

Two quick publishes can remove the archive a slow reader still needs. A no-op push can also discard the previous distinct pointer’s protection if it rewrites the current pointer. Keep a time-based grace period based on the reader contract, or require a reader to restart from the latest pointer if a file disappears. Scope any delete permission to the archive prefix and report accumulated cleanup failures. The current deployment guide assumes the publisher never deletes objects.

Test two rapid changes and a reader still using the first pointer. Separately, change only a pointer field such as the display name. The pointer should refresh while the archive hash stays constant.

### 10. Label only what the admin can verify

The [detail page](2026-12-14-nuclei-templates-design.md#L261-L265) promises to say whether the template is signed, while the [scope](2026-12-14-nuclei-templates-design.md#L45-L47) only permits detecting a signature line. Use “Signature line present · unverified” or “No signature line”. Test a malformed line and make sure it never gets a verified badge.

Likewise, the rules establish eligibility. With two targets, one push can succeed while the other fails. Keep the [per-target opt-in](2026-12-14-nuclei-templates-design.md#L273-L275) and show which targets have confirmed the revision, which are pending and which failed. Test a disallow while one target is unavailable. The page should identify where the old revision may still be published.

## WordPress release condition

[Open question 5](2026-12-14-nuclei-templates-design.md#L401-L405) can be narrowed. [Wordfence Intelligence terms, section 3](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/) cover derivative works and distribution with copyright and licence conditions. The [feed documentation](https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/) shows record-specific notices, links and MITRE attribution. How they apply to these generated files still needs confirmation.

Holding by default allows a single or bulk approval to publish before that review. Use a separate source-wide distribution control that applies to every approval. Verify the required notices travel with each distributed copy, including an archive used without its pointer. Keep signed template bytes intact.
