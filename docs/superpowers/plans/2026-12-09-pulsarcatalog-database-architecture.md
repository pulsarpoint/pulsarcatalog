# PulsarCatalog Database Architecture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Enforce catalogue ownership, provenance, and lifecycle rules in PostgreSQL, and replace Go data reshaping with typed SQL operations where it simplifies the system.

**Architecture:** Go parses external data, computes canonical values, decides semantic identity and source precedence, and coordinates external I/O. PostgreSQL owns effective definitions, references, source generations, transactions, and read projections. Each phase leaves a deployable catalogue with a compatible snapshot and a verified upgrade path.

**Tech Stack:** Go 1.26, PostgreSQL 18, sqlc with `database/sql` and pgx, golang-migrate, SvelteKit and Vitest, Docker Compose and Ansible.

**Spec:** [Database architecture audit](../specs/2026-12-09-database-architecture-audit.md) · [Network services design](../specs/2026-12-09-network-services-design.md) · [Shared CPE parsing proposal](../specs/2026-12-09-shared-cpe-parsing-design.md)

## Baseline and delivery

The plan was prepared against network-services commit `669fc54`. That branch already has a unique alias child table, snapshot-consistent local export, a full merge on admin save, an optimistic edit revision, and an Ansible-managed publication gate. The core plan starts from an integrated revision containing that work. The `icons` branch also uses migration number 0017, so check its integration and deployment history before allocating migration numbers.

| Work package | Tasks | Independently deliverable outcome |
| --- | --- | --- |
| A. Migration and correctness | 1–4 | Safe upgrade, accurate snapshot provenance, atomic report replacement, exact provider ownership. |
| B. Catalogue data model | 5–8 | One service authoring model, stronger references, SQL batch reconciliation, indexed names and revision-aware curation. |
| C. Read models | 9–10 | Coherent admin responses, typed sqlc projections, shared statistics. |
| D. Operational state | 11–15 | Durable publication and scheduling, ordered delivery, safe restore, credential revision and role separation. |

Use independently reviewed and verified commits. Task 1 is the first release decision. Tasks 2–4 can proceed independently once the migration sequence is coordinated. Task 5 uses Task 2's merge head. Tasks 6 and 9 use Task 5's typed authoring tables. Task 7 uses the provenance from Tasks 2 and 4. Task 10 uses Task 4's occurrence links and Task 9's projection conventions. Task 11 uses Task 2's snapshot boundary. Confirm the writer and deployment topology before designing the cutovers in Tasks 12–14.

## Global Constraints

- Use stable existing public keys, API request and response shapes, and the `pulsarcatalog/v1` snapshot contract. Keep `network_services` gated until its readers are compatible. Preserve monotonic version numbers and forward-only rollback.
- Honour protected local edits during folder apply. Keep Git pull marks and optimistic edit revisions as distinct concepts. Omission from a local folder preserves its existing overlay semantics. Full upstream imports still replace their previous source data.
- Retain raw source facts and report unresolved or conflicting claims. Enforce uniqueness on approved ownership, with the domain's actual normalization and namespace. Keep product matching precedence and previously published keys stable.
- Stage new tables and constraints before removing superseded fields. Allocate unused migration numbers after integration, and preserve the meaning of any migration already deployed. Rehearse both the clean install and applicable real upgrade paths.
- Reuse sqlc projections at stable read boundaries. Preserve empty arrays, nullability, ordering, and the 50-row admin page size. Add small, scoped queries and type overrides before widening sqlc configuration.
- Verify migrations and concurrency against disposable PostgreSQL and fake or disposable storage targets. A production deployment, migration, or restore requires its own authorized rollout.

## Review Focus

1. A database at 0017 can have the original network-services schema, its normalized variant, or the independent icons schema. The new writer must recognize every supported deployed shape. Task 1.
2. An import's ID can be allocated in a different order from when its rows commit. A catalogue generation must identify the input actually materialized and stay coherent if a merge fails. Task 2.
3. Two transactions replacing an empty client's list must leave one whole list. Credential rotation must preserve report ownership and history. Task 3.
4. A duplicate provider-service occurrence can belong to the same product as the winner through a different service. The losing occurrence must stay visible without inheriting the winner's product link. Task 4.
5. A protected local edit can coexist with an incoming file that claims its alias. A successful alias transfer, a rejected conflict, and a stale form should each leave a coherent revision, export, and published result. Task 5.

## Baseline verification

- [ ] Confirm the starting commit, current schema branches, and migration IDs. Inspect where 0017 actually ran using authorized deployment records or a read-only schema inventory. If the deployed shape is unknown, test the known variants before approving the release.
- [ ] In the implementation checkout, run `make test-db` and `make check`. Save baseline fixture hashes, representative read query plans, and import/merge timings with the review. Use the repository's `-p 2` Go test setting.
- [ ] Before any schema cutover, keep a verified database backup, record the running application and snapshot versions, and define the compatible binary to use during recovery.

---

## A. Migration and correctness

### Task 1 — Reconcile migration 0017

**Files.** `internal/db/migrations/`, `internal/db/db_test.go`, `deploy/README.md`. Create an upgrade fixture or fixture schema under `internal/db/testdata/` only for the historical shapes that need to be supported.

**Interfaces.** Existing `db.Migrate(ctx, dsn)` is the entry point. The reconciled schema exposes `network_service_aliases(alias PRIMARY KEY, service_key FK)` and every other integrated 0017 feature. Decide its next migration number after checking both branches.

- [ ] Write `TestNetworkServicesUpgradeFrom0017` with an old array schema at migration version 0017. Seed a service with two aliases and an edit mark. Assert the new writer can read both aliases in order and the mark survives. Run the same assertions from the already-normalized schema. Add the icons-only fixture if that branch's 0017 reached a database. Assert a conflicting legacy alias produces a named preflight failure and retains the old data.
- [ ] Run `go test -count=1 -p 2 ./internal/db -run 'TestNetworkServicesUpgradeFrom0017'`. The old schema should expose the missing relation before the repair.
- [ ] Add a forward bridge when needed. Detect known shapes from the actual relations and columns, then add and validate the missing structure. Copy old aliases under their owning services and reconcile duplicate claims before activating new writers. Keep the legacy array until the supported writer and rollback path both use the child table. Leave environment-specific repair decisions in the deployment runbook.
- [ ] Re-run the upgrade matrix, run `make sqlc-check`, and commit the migration separately. A fresh database and each in-scope upgraded database must produce the same current shape.

### Task 2 — Record the exact source heads consumed by each merge

**Files.** `internal/db/migrations/`, new `internal/db/queries/catalogue_revisions.sql`, `internal/db/queries/imports.sql`, `internal/db/queries/publish.sql`, `internal/store/{imports,local,merged,publish}.go`, `internal/catalog/catalog.go`, `cmd/pulsarcatalog/serve.go`. Tests in `internal/store/merged_test.go` and `internal/catalog/catalog_test.go`.

**Interfaces.** Add `source_input_heads(source, import_id, generation)`, `merge_runs(id, …)`, `merge_run_sources(merge_id, source, import_id, generation)`, and a singleton `catalogue_head` referencing the current merge. Both source input tables reference `imports(source, id)` through a composite FK. Name the sqlc operations `AdvanceSourceInputHead`, `SourceInputsForMerge`, `RecordMergeRun`, `SetCatalogueHead`, and `PublishSourceVersions`.

- [ ] Add `TestMergePublishesExactSourceVersions` using a Wappalyzer import labelled `before`, then a stored but unmerged import labelled `after` containing a new product. Trigger the merge from a local import. Assert the new product and `sources.wappalyzer == "after"` appear together. Cover interleaved completion of two imports, a failed merge leaving the previous head intact, and a file edit that advances the local head.
- [ ] Run `go test -count=1 -p 2 ./internal/store ./internal/catalog -run 'TestMergePublishesExactSourceVersions'`. Expect the current merge to report stale provenance.
- [ ] Advance the input head in the transaction that stores source data. The generation follows committed input changes under the catalogue lock. Read all heads under that same lock when merging. Persist their vector, catalogue rows, and current head together on success. Publish and recover pending work from the vector. Keep the triggering import ID for the attempt and diagnostics, and derive which inputs were materialized from the captured heads.
- [ ] Establish a baseline by verifying legacy head candidates against stored import evidence and running a full merge before the first new publication. Re-import any source whose current input revision cannot be established. Leave previously published snapshot files and source labels intact.
- [ ] Re-run the focused tests and `make sqlc-check`. Verify a successful merge clears pending work for all inputs it consumed, and commit.

### Task 3 — Serialize complete client reports

**Files.** `internal/db/migrations/`, `internal/db/queries/{keys,unknown,proposals}.sql`, `internal/store/{keys,unknown,proposals}.go`, `internal/api/{keys,unknown,proposals}.go`. Tests in `internal/store/{unknown,keys,proposals}_test.go`.

**Interfaces.** Add `catalogue_principals(id, role, name)` with unique `(role, name)`. Reference the stable principal from revocable credentials, report rows, and resolved proposal-import provenance. Preserve route names, externally visible key names, and who can call each route. Name the report commands `LockReportClient`, `DeleteUnknownNames`, and `InsertUnknownNameBatch`.

- [ ] Add `TestConcurrentSameClientReportsReplaceWholeList`. Coordinate two submissions with disjoint reports starting from an empty set. Assert one complete list survives, another client's list stays intact, and an empty replacement clears only the sending client. Add `TestClientCredentialRotationKeepsReportOwnership` and a concurrent retry for the same external proposal ID.
- [ ] Run `go test -count=1 -p 2 ./internal/store -run 'TestConcurrentSameClientReports|TestClientCredentialRotation|TestConcurrentProposalImportRetry'`. The whole-list check should fail without serialization.
- [ ] Backfill principals from credential names, stored report owners, and imported proposal provenance. Preserve historical labels for rows whose creator is no longer active. In the replacement transaction acquire the principal row lock as a statement before the delete, then insert one typed batch. Enforce `first_seen <= last_seen` and the place vocabulary after auditing existing data. Use the same stable owner and a unique external ID for proposal-import idempotency.
- [ ] Re-run the store and API tests for keys, unknown names, and proposals. Verify the migration preserves existing observations and that a bad row rolls back the entire replacement. Commit.

### Task 4 — Persist the winning provider-service occurrence

**Files.** `internal/db/migrations/`, `internal/db/queries/{providers,merged,imports}.sql`, `internal/sources/registry/read.go`, `internal/merge/{merge,types,vendors}.go`, `internal/store/{imports,merged,providers}.go`. Tests in `internal/store/merged_test.go` and `internal/api/providers_test.go`.

**Interfaces.** Persist a registry service occurrence with an immutable provider-record revision and ordinal. Store its FK on the selected canonical `product_services` row. Persist the resolved provider-to-vendor map from the merge's existing decision.

- [ ] Add `TestProviderLinksOnlyWinningServiceOccurrence` with two providers advertising the same key and each contributing separate services for the same product. Assert both raw occurrences display and only the chosen occurrence links to the catalogue. Include duplicates in one provider, a changed upstream revision between import and merge, and stable sort order for identical keys and display names.
- [ ] Run `go test -count=1 -p 2 ./internal/store ./internal/api -run 'TestProviderLinksOnlyWinningServiceOccurrence'`. Expect the losing occurrence to have the incorrect link on the current branch.
- [ ] Capture occurrence IDs from the registry input and carry the winner through materialization. Join admin rows to that occurrence and to the exact vendor source relationship. Keep historical occurrence rows while a materialized result references them. Use ordinal as the last tiebreaker in browse queries.
- [ ] Run the focused test and `go test -count=1 -p 2 ./internal/store ./internal/api -run 'Provider|Range|Registry'`. Review deduplication and range pagination fixtures together. Commit.

## B. Catalogue data model

### Task 5 — Make typed network-service definitions authoritative

**Files.** `internal/db/migrations/`, `internal/db/queries/{local,network_services,merged}.sql`, `internal/store/{local,network_services,merged}.go`, `internal/merge/merge.go`, `internal/sources/local/{read,network_service,write}.go`, `internal/api/network_services.go`. Tests in `internal/store/{network_services,export_local}_test.go` and `internal/api/network_services_test.go`.

**Interfaces.** Keep `SaveNetworkService`, `ApplyLocal`, and `ExportLocal` as entry points. Authoring tables are `network_services`, `network_service_aliases`, `network_service_tls_names`, `network_service_ports`, and `network_service_product_claims`. Keep ordered display-only notes on the service. Use `network_service_notices(service_key, notice_id, published_at, …)` with a date and severity if the historical notice dates pass preflight. Derive resolved product links from the requested keys. Preserve the API's opaque `revision` field and separate Git marks.

- [ ] Write `TestEffectiveLocalAliasOwnership` with an unpulled admin claim, a conflicting folder alias, a valid alias transfer, and a direct local import path. Extend the current revision and export tests with a concurrent edit, a known and a missing product link, a TLS-only label, a duplicate `6379/tcp` port, and the same port on UDP. Assert a rejected overlay does not advance a revision or publish request.
- [ ] Run `go test -count=1 -p 2 ./internal/store ./internal/api -run 'EffectiveLocalAliasOwnership|NetworkService|ExportLocal'`. The direct write and database integrity cases should fail before the schema change.
- [ ] Backfill typed local state from the **effective** records, including protected edits. Apply typed service changes, revision comparison, edit marks, source-head advancement and catalogue publication visibility in one catalogue transaction. Use the same command for the admin and folder overlay. Canonical alias uniqueness and port checks belong in SQL. Delete old claims for all affected services before inserting the replacement claims. Route the generic local path through the same command or make the folder overlay its only supported entry point. Keep raw JSON exportable, with the sorted arrays and marks produced from the authoritative rows.
- [ ] Ensure a publisher using Task 2 cannot pair newly authored service rows with an older catalogue source vector. Verify on a fresh DB, an upgraded DB, and the existing rollback-gate test. Re-run the focused suite and `make sqlc-check`. Commit.

### Task 6 — Move batch reconciliation into SQL

**Files.** `internal/db/queries/{imports,local}.sql`, `internal/store/{imports,local}.go`, `internal/store/{imports,local}_test.go`. Use the existing transaction and JSON batch transport.

**Interfaces.** Name sqlc operations `ReconcileSourceRecords` for a full source replacement and `ApplyLocalOverlay` for local product/protocol definitions. Both return counts. Local overlay additionally returns the protected keys in deterministic order and invokes the typed service command from Task 5.

- [ ] Add `TestSourceReconciliationParity` with one added, changed, unchanged, and removed upstream row, then a local batch in which the omitted and unpulled rows survive. Assert unchanged records preserve existing hash and import provenance and a malformed or duplicated input rolls back.
- [ ] Run `go test -count=1 -p 2 ./internal/store -run 'TestSourceReconciliationParity|Import|ApplyLocal'` to establish behavior. Compare against the existing fixtures while changing the implementation.
- [ ] Use a typed SQL rowset for incoming keys and hashes, a join to classify existing rows, and an anti-join for upstream removals. Upsert changes only. Return SQL counts and protected keys. Keep Go's existing validation and byte-hash interpretation. Use staging or COPY only if the measured cost of the current transport calls for it.
- [ ] Compare representative import plans and timings to baseline. Re-run the parity tests and `make sqlc-check`, then commit.

### Task 7 — Add foreign keys and field ownership rules

**Files.** `internal/db/migrations/`, `internal/db/queries/{merged,lists,publish}.sql`, `internal/store/merged.go`, `internal/merge/types.go`, `internal/store/merged_test.go`, `internal/db/db_test.go`.

**Interfaces.** Add a composite FK for source/owning-import, an optional compound product/service FK for detections, and a uniqueness constraint for winning field values. Add FKs for resolved category and target links while retaining asserted inputs. Use immutable source revisions for provenance that survives current-record replacement.

- [ ] Add `TestCatalogueRelationalConstraints` for wrong-source imports, detections naming a service of another product, and two winners for one field. Test unresolved imported identifiers still appear in the merge report and valid service reassignment can commit.
- [ ] Run `go test -count=1 -p 2 ./internal/store ./internal/db -run 'TestCatalogueRelationalConstraints'`. Expect the database integrity cases to fail before the constraints.
- [ ] Backfill valid links and resolve or report exceptions before enforcement. Split product/vendor field ownership if both FK targets must be enforced. Convert optional service keys from empty sentinels internally, preserving the wire shape. Adjust the order of full-table writes or use deferred FKs for relationships whose final state is valid. Stage and validate constraints with a rehearsal against a representative upgraded database.
- [ ] Run the merge, migration, and publish tests plus `make sqlc-check`. Commit the safe constraint groups separately if their backfills differ.

### Task 8 — Index names and make curation transitions revision-aware

**Files.** `internal/db/migrations/`, `internal/db/queries/{proposals,replaced,merged}.sql`, `internal/store/{proposals,replaced,merged}.go`, `internal/names/names.go`, `internal/store/{proposals,replaced}_test.go`. Keep `internal/names.Normalize` as the normalizer.

**Interfaces.** Store a normalized lookup key with canonical names, declared names, and aliases. Name queries `FindLivingProductByNormalizedName` and `ProductHasNormalizedName`. Extend decision writes to compare a resolved definition revision. Add `SetReplacementWithAudit` and a set-based merge cleanup for reverted links.

- [ ] Add `TestIndexedProductNamesPreserveLookup` covering equivalent Unicode names, alias collisions and existing tie-breaks, and historical per-product lookup. Add `TestProposalRequiresCurrentDefinitionRevision` and `TestReplacementLifecycleConstraints` covering source retirement, later target retirement, and logged clear on revival.
- [ ] Run `go test -count=1 -p 2 ./internal/store -run 'TestIndexedProductNames|TestProposalRequiresCurrent|TestReplacementLifecycle'`. Expect new contract checks to fail where the current schema permits invalid state or has no revision projection.
- [ ] Populate normalized keys with Go's existing normalization and use SQL for lookup. Keep source claims and detector-specific aliases separate from approved single-owner mappings. Store typed resolved proposal references and revision tokens while retaining legacy history. Apply the retired-source check and make link transitions and audit writes atomic under the existing lock. Preserve target retirement behavior.
- [ ] Run the existing proposal import, name-collision, and replacement fixtures to confirm parity. Run `make sqlc-check` and commit.

Apply the same ownership pattern when the linked shared CPE proposal lands. Go supplies the canonical application vendor and product values. Store proposals and raw observations with their provenance. Enforce `PRIMARY KEY (vendor, product)` and a product FK on the approved mapping table. Test that equivalent URI and formatted-string claims deduplicate, a second live owner is refused, and an existing collision is reported and withheld from lookup until resolved. A product can retain multiple approved pairs.

## C. Read models

### Task 9 — Establish a typed, coherent sqlc read slice

**Files.** `internal/db/sqlc.yaml`, `internal/db/queries/network_services.sql`, `internal/store/network_services.go`, `internal/api/network_services.go`. Tests in `internal/api/network_services_test.go`.

**Interfaces.** Make `NetworkServiceDetail` use one SQL snapshot and return one typed projection with ordered aliases and ports, linked-product status, revision, and edit mark. Use a per-column override or native arrays where the current driver can scan them.

- [ ] Add `TestNetworkServiceReadProjectionContract` covering empty lists, missing and retired links, stable order, and revision consistency. Check total and page metadata on a page beyond the last match.
- [ ] Run `go test -count=1 -p 2 ./internal/api -run 'TestNetworkServiceReadProjectionContract'` against the existing shape before changing the projection. Capture the expected JSON.
- [ ] Shape independent child aggregates in SQL so joins do not multiply rows. Derive list totals and items from one filter. Reuse generated read structs and retain a boundary type only where the wire contract differs. Verify targeted overrides against the existing sqlc package.
- [ ] Re-run the API contract tests and `make sqlc-check`, then commit.

### Task 10 — Consolidate provider, product, and publication statistics

**Files.** `internal/db/queries/{providers,lists,publish,ranges}.sql`, `internal/store/{providers,lists,lists_more,merged,ranges}.go`, `internal/publish/snapshot.go`. Tests in `internal/api/providers_test.go`, `internal/store/{lists,ranges}_test.go`, `internal/publish/snapshot_test.go`.

**Interfaces.** Use the Task 4 occurrence model for provider statistics. Compute method counts, service counts, and disagreement counts from the rows that define them. Use coherent list/detail reads for entries and providers.

- [ ] Add `TestCatalogueReadModelParity` for browser-facing lists, counts, filters, empty pages, and providers with duplicate, removed, and unknown status evidence. Add snapshot parity over the same input generation and settings, including ordering and empty arrays.
- [ ] Run the existing browse and publish suites and record the API and snapshot baseline before changing query projections.
- [ ] Share SQL aggregates across provider lists and detail. Keep the existing distinction between stored active ranges and any legacy range summary until their contract is reconciled. Compute product counts in SQL, keeping a transactional summary only if measured reads justify it. Preserve dedicated CIDR queries and their GiST plans. Replace Go-by-field response copies one endpoint at a time.
- [ ] Re-run API, snapshot, and range-plan tests, and compare representative query plans. Keep the change only if parity holds and the query cost remains within the measured baseline's agreed bounds. Commit per endpoint group.

## D. Operational state

### Task 11 — Acknowledge durable publish generations

**Files.** `internal/db/migrations/`, `internal/db/queries/publish.sql`, `internal/store/publish.go`, `internal/catalog/catalog.go`. Tests in `internal/catalog/catalog_test.go` and `internal/store/publish_test.go`.

**Interfaces.** Replace the pending flag with `requested_generation` and `completed_generation`. Read the request in Task 2's coherent snapshot. Record file size and checksum once in published version metadata and resolve it from the retained-file reference.

- [ ] Add `TestPublishAcknowledgesOnlyCapturedGeneration` for a newer change arriving during encoding, an unchanged content hash, and interruption before publish acknowledgement. Assert the newest version and immutable bytes still agree, including an older database with metadata only.
- [ ] Run `go test -count=1 -p 2 ./internal/catalog ./internal/store -run 'TestPublishAcknowledgesOnlyCapturedGeneration'` to pin the existing failure mode.
- [ ] Increment requests inside the relevant write transactions. Record the version, retained bytes, and acknowledgement together under the existing publisher lock. Acknowledge unchanged content in a short transaction. Remove the boolean after all writers use generations.
- [ ] Re-run publisher tests for failed make, retry, unchanged hash, and forward-only rollback. Run `make sqlc-check` and commit.

### Task 12 — Fence target delivery by revision and attempt

**Files.** `internal/db/migrations/`, `internal/db/queries/targets.sql`, `internal/store/targets.go`, `internal/catalog/{push,targets}.go`, `internal/publish/publish.go`. Tests in `internal/store/targets_test.go` and `internal/catalog/push_test.go`.

**Interfaces.** Add target `config_revision` and a current attempt identifier. Name queries `TargetsBehind`, `BeginTargetPush`, and `CompleteTargetPush`. A completion must match revision and attempt and may advance only the delivery version for that revision.

- [ ] Add `TestPushCompletionIgnoresStaleAttempt` with a target edited away and back, reversed completion order, and a target already current. Exercise failure between immutable object write and latest-pointer update using the fake bucket.
- [ ] Run `go test -count=1 -p 2 ./internal/catalog ./internal/store -run 'TestPushCompletionIgnoresStaleAttempt'`. Expect the stale-completion check to fail before the conditional write.
- [ ] Select eligible targets in one SQL query. Fence DB acknowledgements and retain the immutable version-object write guard. Maintain one active pointer writer per target in the current topology. Require a conditional object-store pointer update before allowing independent writers to the same target.
- [ ] Re-run target-ledger and object-write tests with gate-on and gate-off snapshots. Commit.

### Task 13 — Fence restore cutover

**Files.** `internal/schedule/restore.go`, `internal/schedule/restore_test.go`, `internal/store/backups.go`, `cmd/pulsarcatalog/serve.go`, `deploy/README.md`.

**Interfaces.** The existing restore path stages and validates a scratch DB, then enters a cutover interval that fences catalogue writers, captures the final publication floor, swaps the DB, and restarts. Retain the floor across the restored state. For the current single-instance deployment, require the service and cooperating CLI writers to honour the same maintenance gate.

- [ ] Add `TestRestorePreservesLastPublicationBeforeCutover` with a writer paused around the final watermark read. Assert publication cannot slip between the final capture and the swap, the next version advances beyond the known floor, and a failed swap can recover the old DB.
- [ ] Run `go test -count=1 -p 2 ./internal/schedule -run 'TestRestorePreservesLastPublicationBeforeCutover'` with disposable databases only.
- [ ] Fence writes before final capture and swap, and validate the scratch DB with the current schema and grants. If the required version guarantee spans restores over every known live DB or disabled target, retain a watermark in durable state outside the restored DB before enabling that guarantee.
- [ ] Re-run restore and backup tests and rehearse from an older dump. Record the rollback steps and commit.

### Task 14 — Add run ownership and scoped database roles

**Files.** `internal/db/migrations/`, `internal/db/queries/{schedule,imports,backups,targets}.sql`, `internal/store/{schedule,backups,targets}.go`, `internal/schedule/{schedule,backup,restore}.go`, `cmd/pulsarcatalog/serve.go`, `deploy/compose.yml`, `deploy/ansible/`, `deploy/README.md`. Tests in `internal/schedule/{schedule,restore}_test.go`, `internal/store/backups_test.go`, and `cmd/pulsarcatalog/{serve,tick}_test.go`.

**Interfaces.** Claim a named operation with a run ID. Progress and finish compare that run ID. Backup and restore share the same operation claim. Runtime, migration, and restore use separately scoped roles. Query backup bucket conflicts by the canonical endpoint and bucket identity.

- [ ] Add `TestStaleRunCannotFinishNewerRun` and a restore-role rehearsal. Assert that overlapping backup/restore operations are refused, startup recovers only an abandoned run, the runtime role lacks DDL, and restore reestablishes ownership and grants.
- [ ] Run `go test -count=1 -p 2 ./internal/schedule ./internal/store ./cmd/pulsarcatalog -run 'TestStaleRunCannotFinishNewerRun|Restore'` against test roles and disposable DBs.
- [ ] Introduce guarded run commands and backfill incomplete legacy runs as interrupted. Keep existing advisory locks and external I/O in Go. Use short DB transactions and one worker under the current deployment. Add renewable leases or additional job history only when deployment or audit requirements justify them. Introduce restrictive grants with the restore rehearsal and deployment playbook. Keep backup credentials in the configured storage boundary.
- [ ] Run the schedule, import, backup and restore suites, and verify each role with the documented deployment configuration. Commit run ownership and role changes as separate deployable slices.

### Task 15 — Bind session validity to credential revision

**Files.** `internal/db/migrations/`, `internal/db/queries/users.sql`, `internal/store/users.go`, `internal/api/auth.go`, `internal/api/auth_test.go`, `cmd/pulsarcatalog/users_test.go`.

**Interfaces.** Maintain a credential revision on the user and bind stored sessions to the revision verified by the application. SQL issuance and lookup use that revision and expiry. Keep password hashing, token generation, and HTTP behavior in Go.

- [ ] Add `TestSessionRequiresCurrentCredentialRevision` covering issuance with a stale revision, normal sign-in after rotation, existing-session invalidation, and exact expiry. Include upgrade behavior for existing valid sessions.
- [ ] Run `go test -count=1 -p 2 ./internal/api ./cmd/pulsarcatalog -run 'TestSessionRequiresCurrentCredentialRevision'`. Expect the stale-revision check to fail on the current model.
- [ ] Backfill existing users and sessions, advance the user's credential revision atomically with a password change, and include the verified revision in issuance and validity predicates. Retain normal error handling and the existing SQL rate limit. Batch-delete expired sessions if retention needs it.
- [ ] Re-run the authentication and CLI user suites and commit.

## Cutover and completion

- [ ] For each package, review backward compatibility of the schema, admin API, and snapshot reader. Re-run `make check` from the integrated head. Keep before/after query plans and diagnostic counts for data-model changes.
- [ ] Rehearse fresh install and the supported forward upgrades with disposable Postgres. Validate record counts and FK integrity, exact catalogue source vectors, export and guard round-trips, and legacy/current reader decoding under the gate.
- [ ] Rehearse interrupted import, interrupted publish, and interrupted restore paths. Confirm the recovery point, current version and readable backup at each step.
- [ ] Use an authorized deployment window to apply the additive changes, backfill and validate, then cut over writers. Retire legacy fields in a later compatible release after confirming the backfill and rollback path. If a reader needs rollback, publish a higher compatible snapshot with gated fields omitted.
- [ ] Close the package only when its invariants hold in direct database tests and its integration path passes. Record any remaining topology-dependent work separately.
