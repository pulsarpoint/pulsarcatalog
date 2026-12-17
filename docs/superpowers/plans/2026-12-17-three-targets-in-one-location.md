# Publishing: one location, three targets shown — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On the Publishing page one stored location shows as three targets — Catalogue, Nuclei templates, Security data — each switched, shown and pushed by itself.

**Architecture:** A location stays one row of `publish_targets` with its three switches (`enabled`, now the catalogue's; `nuclei`; `security`). The pushes of the templates and of the security data stop looking at `enabled`. A switch becomes a request of its own; the location's sheet no longer carries switches. The page draws a block per location with three rows.

**Tech Stack:** Go, PostgreSQL through database/sql and sqlc (`make gen`, `make sqlc-check`), SvelteKit + vitest.

**Spec:** `docs/superpowers/specs/2026-12-17-three-targets-in-one-location-design.md`

## Global Constraints

- One location is one row of `publish_targets`; its name and its place (endpoint, bucket, prefix) stay unique as today.
- The three switches are independent: the catalogue is pushed where `enabled`, the templates where `nuclei`, the security data where `security`.
- Still by `enabled` alone: the catalogue's pushes and the first make's wait for a target's check. Still by the location, whatever its switches: the refusal of a backup into a publish target's bucket, "enter the keys again", removal.
- The upgrade starts no push: migration `0033` sets `nuclei` and `security` off where `enabled` is off.
- A new location has all three off. Saving a location never changes a switch.
- Switching off deletes nothing in a bucket and clears no state column.
- The kinds' names in the API are `catalogue`, `nuclei`, `security`; on the page **Catalogue**, **Nuclei templates**, **Security data**, in this order.
- No secret on a page, in an answer or in a log; an error names a target by its name only (as today).
- The tests' Postgres is the one of `make test-db` (port 55444). The development database (port 55443) and the containers `pulsarcatalog-dev-*` are never touched. No network.
- Commit messages follow the repository's: `Publishing: <what is true now>`.
- Before a commit: `make fmt-check`, `make sqlc-check`, `go vet ./...`, `staticcheck ./...` and the tests of the packages touched; the whole `go test -count=1 -p 2 ./...` once per Go task, never two at a time; `pnpm --dir web check` and `pnpm --dir web test` for a web task.

## Review Focus

1. **A location that is off today with a box ticked** must not start pushing after the upgrade. Test in Task 1: `TestTheUpgradeSwitchesOffWhatWasNotPushed`.
2. **Templates or security data on, catalogue off**: they are pushed at a tick and by their buttons; the catalogue is not, and the first make does not wait for this location. Tests in Task 1: `TestTheSecurityDataIsPushedWhileTheCatalogueIsOff`, `TestTheTemplatesArePushedWhileTheCatalogueIsOff`.
3. **Saving a location's keys or name** changes no switch, also when the body comes from a page made before this change and still carries `enabled`. Test in Task 1: `TestASaveNeverChangesASwitch`.
4. **Two people switching different kinds of one location at once**: neither switch is lost (each switch is one statement on its own column). Test in Task 1: `TestSwitchesOfDifferentKindsDoNotOverwriteEachOther`.
5. **A kind that is off but was pushed before**: the page says what the location still holds of it. Test in Task 2: the cases of `securityTargetLine` and `stateLine` for a kind that is off.

## File Structure

- `internal/db/migrations/0033_target_switches.{up,down}.sql` — the upgrade.
- `internal/db/queries/targets.sql` (+ generated) — insert and update without switches; the switch statements; the two lists of targets by their own switch.
- `internal/store/targets.go` — `SwitchPublishTarget`.
- `internal/catalog/targets.go`, `nuclei_push.go`, `security_push.go`, `security_set.go` — `SwitchTarget`; pushes by their own switch.
- `internal/api/targets.go`, `server.go` — the switch route; the save's body; the refusals.
- `web/src/lib/publishing.ts`, `api.ts`, `types.ts`, `web/src/routes/publishing/+page.svelte` — the page.
- `deploy/README.md`, three older designs — texts.

---

### Task 1: The switches (Go)

**Files:**
- Create: `internal/db/migrations/0033_target_switches.up.sql`, `0033_target_switches.down.sql`
- Modify: `internal/db/queries/targets.sql`; `make gen`
- Modify: `internal/store/targets.go`, `internal/catalog/targets.go`, `internal/catalog/nuclei_push.go`, `internal/catalog/security_push.go`, `internal/catalog/security_set.go`, `internal/api/targets.go`, `internal/api/server.go`
- Test: the tests of `internal/store`, `internal/catalog`, `internal/api`, `cmd/pulsarcatalog` that pin the master switch (listed in Step 1)

**Interfaces:**
- Produces:
  - `store.TargetKind` (`string`) with `store.KindCatalogue = "catalogue"`, `store.KindNuclei = "nuclei"`, `store.KindSecurity = "security"`.
  - `func (s *Store) SwitchPublishTarget(ctx context.Context, id int32, kind TargetKind, on bool, by string, now time.Time) (was bool, err error)` — one UPDATE of that kind's column (and `updated_by`, `updated_at`), returning the value before; `store.ErrNotFound` when there is no such target; an error for a kind that is none of the three.
  - `catalog.TargetInput` without `Enabled`, `Nuclei`, `Security`.
  - `func (s *Service) SwitchTarget(ctx context.Context, id int32, kind store.TargetKind, on bool, by string) error` — switching on without the machine's secret key is `ErrNoSecretKey`; switching off always works. From off to on it starts that kind's push in the background (`StartPush`, `StartNucleiPush`, `StartSecurityPush`). The catalogue switched off: `s.checked(id)`.
  - Route `PUT /api/publish-targets/{id}/switches/{kind}` with body `{"on": true|false}`: 200 `{"ok": true}`; an unknown kind or target is 404 `not_found`; a body that is not `{"on": <boolean>}` is 400 `bad_request` "the body must be {on}"; `ErrNoSecretKey` is 409 as for a save.
  - The body of `POST /api/publish-targets` and `PUT /api/publish-targets/{id}` is `{name, endpoint, region, bucket, prefix, access_key, secret_key}`. The keys `enabled`, `nuclei` and `security` of a page made before are ignored. The 400's text names the new body.
  - Refusals of the per-target push routes (409 `conflict`), each by its own switch only:
    - `/push`: "The catalogue is switched off for this target: switch it on to push it."
    - `/nuclei/push`: "The Nuclei templates are switched off for this target: switch them on to publish them."
    - `/security/push`: "The security data is switched off for this target: switch it on to publish it."
  - The JSON of a target in the list does not change (`enabled`, `nuclei.on`, `security.on`).

- [ ] **Step 1: Write the failing tests**

New:
- `internal/db` or `internal/store` (where the repository tests a migration's data change): `TestTheUpgradeSwitchesOffWhatWasNotPushed` — at 0032 three rows: (`enabled` f, `nuclei` t, `security` t), (t, t, f), (f, f, f); after 0033: (f, f, f), (t, t, f), (f, f, f).
- `internal/store`: `TestATargetSwitchIsOneColumn` — `SwitchPublishTarget` for each kind turns that column only, returns the value before, stamps `updated_by` and `updated_at`, gives `ErrNotFound` for no such id. `TestSwitchesOfDifferentKindsDoNotOverwriteEachOther` — two goroutines switch `nuclei` on and `security` on for the same id many times with the other's value never touched; at the end both are on.
- `internal/catalog`: `TestTheSecurityDataIsPushedWhileTheCatalogueIsOff` (a location with `enabled` off, `security` on: the security push ends `Pushed`, and the catalogue's push ends `Off`); `TestTheTemplatesArePushedWhileTheCatalogueIsOff` (the same for the templates); `TestSwitchingAKindOnStartsItsPush` (each kind: from off to on its push runs; from on to on, and to off, none); `TestANewLocationPushesNothing` (`AddTarget` leaves all three off and starts no push); `TestTheFirstMakeDoesNotWaitForALocationWhoseCatalogueIsOff`.
- `internal/api`: `TestTheSwitchRoute` (200 for each kind both ways; 404 for kind `icons` and for an unknown id; 400 for `{}`, `{"on":"yes"}`; 409 without the machine's key when switching on, 200 when switching off); `TestASaveNeverChangesASwitch` (a target with the three switches t, f, t; a PUT whose body also carries `"enabled":false,"nuclei":true,"security":false` leaves them t, f, t); `TestThePushRoutesRefuseByTheirOwnSwitch` (the three texts above; `/security/push` is 202 for a location with `enabled` off and `security` on).

Changed to the new rule (they pin the master switch or the old body today): `internal/catalog` `TestATargetWithoutTheSwitchGetsNothing`, `TestATargetThatDoesNotTakeSecurityDataIsOff`, `TestPushAllPushesEveryTargetThatTakesIt`, `TestDeliverySaysWhatWaits`, `TestTheSecuritySwitchThroughTheForm`, `TestATargetAddedLaterOrSwitchedOnGetsTheNewest`, `TestAFirstCheckThatHangsHoldsTheFirstMakeUntilTheTargetIsOff`; `internal/store` `TestTheTargetsThatTakeSecurityDataAndTheirLock`, `TestTheSecuritySwitchIsSaved`, `TestPublishTargetsAreAddedEditedAndRemoved`; `internal/api` `TestNucleiPushRoutes`, `TestTheFormKeepsTheTemplatesSwitch`, `TestPublishSecurityNow`, `TestSwitchingSecurityOnStartsAPush`, `TestATargetSavesItsSecuritySwitch`; the set-up lines of `cmd/pulsarcatalog/tick_test.go` and `tick_security_test.go`. A test whose whole point was the master switch is rewritten to pin the opposite (the kind is pushed while the catalogue is off), not deleted.

- [ ] **Step 2: Run them and see them fail**

Run: `go test -count=1 -p 2 ./internal/store/ ./internal/catalog/ ./internal/api/ -run 'Switch|Upgrade|WhileTheCatalogueIsOff|NewLocation|NeverChanges|RefuseByTheirOwn|FirstMakeDoesNotWait'`
Expected: FAIL (does not compile: `SwitchPublishTarget`, `SwitchTarget` are not defined).

- [ ] **Step 3: The migration**

```sql
-- 0033 up: a target's three kinds are switched each by itself from here on. A target that is off
-- pushed nothing, whatever its other two boxes said: they go off with it, so nothing starts being
-- pushed because of this upgrade.
UPDATE publish_targets SET nuclei = false, security = false WHERE NOT enabled;
```

The down migration changes nothing (a comment says why: which boxes were ticked on a target that was off is not kept).

- [ ] **Step 4: The queries and the store**

- `InsertPublishTarget` inserts the three switches false (its three arguments go).
- `UpdatePublishTarget` no longer sets `enabled`, `nuclei`, `security`.
- A switch statement per kind (`SwitchTargetCatalogue`, `SwitchTargetNuclei`, `SwitchTargetSecurity`), each one UPDATE returning the value before.
- `EnabledNucleiTargets` becomes `NucleiTargets` (`WHERE nuclei`), `EnabledSecurityTargets` becomes `SecurityTargets` (`WHERE security`); `EnabledPublishTargets` stays. Their comments say what they are now.
- `make gen`; `SwitchPublishTarget` in `internal/store/targets.go`.

- [ ] **Step 5: The service and the pushes**

- `TargetInput` loses the three switches. `AddTarget` starts no push. `EditTarget` keeps the three as stored and, after the save, starts a push of each kind that is on; with the catalogue off it calls `s.checked(id)`, as today for a target that is off.
- `SwitchTarget` as the Interfaces block says.
- `nuclei_push.go`: off only by `!t.Nuclei`. `security_push.go`: off only by `!t.Security`. `security_set.go` (`SecurityDelivery`): pending by `t.Security`. The texts "switched off or takes no templates" and "switched off or takes no security data" say only what is still true.
- Every comment that says "every target that is on" for the templates or the security data says "that takes them" (`targets.go`, `api/targets.go`, `cmd/pulsarcatalog/serve.go`, `store/targets.go`).

- [ ] **Step 6: The API**: the route, the body of a save, the three refusals, as the Interfaces block says.

- [ ] **Step 7: Run the packages**

Run: `go test -count=1 -p 2 ./internal/db/... ./internal/store/ ./internal/catalog/ ./internal/api/ ./cmd/pulsarcatalog/`
Expected: PASS.

- [ ] **Step 8: The whole check and commit**

Run: `make fmt-check && make sqlc-check && go vet ./... && staticcheck ./... && go test -count=1 -p 2 ./...`

```bash
git add -A internal cmd
git commit -m "Publishing: a location's catalogue, templates and security data are each switched by themselves"
```

---

### Task 2: The page

**Files:**
- Modify: `web/src/lib/publishing.ts`, `web/src/lib/publishing.test.ts`, `web/src/lib/api.ts`, `web/src/lib/api.test.ts`, `web/src/lib/types.ts` (only if a type must change)
- Modify: `web/src/routes/publishing/+page.svelte`

**Interfaces:**
- Consumes: `PUT /api/publish-targets/{id}/switches/{kind}` `{"on": boolean}`; `POST /api/publish-targets/security/push` (exists); the save's body without switches (Task 1).
- Produces, in `web/src/lib/publishing.ts`:
  - `export const TARGET_KINDS = ['catalogue', 'nuclei', 'security'] as const; export type TargetKind = (typeof TARGET_KINDS)[number];`
  - `kindLabel(kind: TargetKind): string` → `Catalogue`, `Nuclei templates`, `Security data`.
  - `kindOn(t: PublishTarget, kind: TargetKind): boolean` → `t.enabled`, `t.nuclei.on`, `t.security.on`.
  - `anyOn(v: PublishTargetsView, kind: TargetKind): boolean`.
  - `switchOnNote(kind: TargetKind): string` → `''` for the catalogue, today's `NUCLEI_SHEET_NOTE` for the templates, today's `SECURITY_NOTE` for the security data (the two constants stay, exported, with their exact texts).
  - `TargetForm` = `{name, endpoint, region, bucket, prefix, access_key, secret_key}`; `emptyForm`, `targetForm`, `targetBody` follow.
- In `web/src/lib/api.ts`: `switchPublishTarget(id: number, kind: TargetKind, on: boolean)`, `pushSecurityAll()`.

- [ ] **Step 1: Write the failing tests** (`publishing.test.ts`, `api.test.ts`)

- "the target form": the form, its body and `emptyForm` have no `enabled`, `nuclei`, `security`.
- `kindLabel`, `kindOn`, `anyOn`, `switchOnNote` as above.
- `stateLine` with the catalogue off: `Off. The target still holds version 7; newer versions do not reach it.` when `pushed_version` is 7, and `Off` when nothing was pushed (today: "Switched off; holds version N." / "Switched off; nothing pushed.").
- `nucleiTargetLine`: off by `!t.nuclei.on` alone — with `enabled` false and `nuclei.on` true it says what a target that takes the templates says.
- `securityTargetLine`: never `''`; with `security.on` false it is `Security data: off` (never pushed), `Security data: off. The target still holds what was pushed <when>; newer sets do not reach it.` or `Security data: off. The target still holds the set of <when> (<parts>, <bytes>), pushed <when>; newer sets do not reach it.` — the three texts it has today for a target that is off; with `enabled` false and `security.on` true it says what a target that takes the security data says.
- `securityErrorLine`: by `security.on` alone.
- `waitingLine`: ends "Switch its catalogue off or remove it to go on without its check." where it says "Switch it off or remove it to go on without its check." today.
- `REMOVE_TARGET_TEXT` names `v1/security/` beside `v1/latest.json` and `v1/nuclei/`: "…every file it holds, v1/latest.json, the templates under v1/nuclei/ and the security data under v1/security/ among them: readers of that bucket keep reading the last version, the last templates and the last security data pushed there until the files are deleted in the store itself."
- `api.test.ts`: `switchPublishTarget(3, 'security', true)` sends `PUT /api/publish-targets/3/switches/security` with `{"on":true}`; `pushSecurityAll()` sends `POST /api/publish-targets/security/push`.

- [ ] **Step 2: Run them and see them fail**: `pnpm --dir web test` (after `pnpm --dir web install --frozen-lockfile --offline` when `web/node_modules` is missing).

- [ ] **Step 3: The helpers and the API calls**, then the tests pass.

- [ ] **Step 4: The page** (`+page.svelte`)

- The Targets card lists a block per location: its name, the place (endpoint; bucket and prefix; region), the badge "Enter the keys again" and the credentials line when the keys do not open, and the buttons Edit and Remove…. Under it three rows, always all three, in the order of `TARGET_KINDS`.
- A row: the kind's label; a badge On or Off; a button "Switch on" or "Switch off"; the kind's state lines (catalogue: `stateLine`, `iconsLine`, the last push's error; templates: `nucleiTargetLine`; security data: `securityTargetLine`, `securityErrorLine`), an error in red only while the kind is on; and the kind's push button only while the kind is on ("Push now"; "Publish templates now" or "Publish anyway…"; "Publish security data now"), disabled while that kind's push runs.
- "Switch on" of the templates and of the security data opens a `ConfirmDialog` titled `Switch on <label> for <name>`, its text `switchOnNote(kind)`, its action "Switch on". The catalogue's "Switch on" and every "Switch off" send the request at once. After a switch the page reloads its data and follows a push as after a push button (`pollsLeft`).
- The sheet has the name, the endpoint, the bucket, the region, the prefix and the two keys with their paragraph, and no checkbox.
- On top: "Push to all" (disabled unless `anyOn(v, 'catalogue')`), "Publish templates to all" (`anyOn(v, 'nuclei')`), "Publish security data to all" (`anyOn(v, 'security')`, calls `pushSecurityAll`), "Add target".
- The empty state and the paging stay.

- [ ] **Step 5: The checks and commit**

Run: `pnpm --dir web check && pnpm --dir web test`
Expected: PASS.

```bash
git add web/src
git commit -m "Publishing: the page shows a location's three targets, each with its switch, state and push"
```

---

### Task 3: The texts

**Files:**
- Modify: `deploy/README.md`
- Modify: `docs/superpowers/specs/2026-12-08-publish-targets-design.md`, `docs/superpowers/specs/2026-12-14-nuclei-templates-design.md`, `docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md` (one line each)

- [ ] **Step 1:** `deploy/README.md`: the passages on a target being on or off and on the two boxes (search for "switched off", "is on", "box") say what is true now: a location has three targets, each with its own switch on the Publishing page; a new location starts with all three off; switching one off stops its pushes and deletes nothing; the first make waits only for locations whose catalogue is on; a backup is refused into a location's bucket whatever its switches. A short paragraph "The upgrade to three switches (migration 0033)": a location that was off has its templates and security data switched off; switch on what it should take.
- [ ] **Step 2:** Each of the three older designs gets one line under its title: how a target is switched and shown is changed by `2026-12-17-three-targets-in-one-location-design.md`.
- [ ] **Step 3: Commit**

```bash
git add deploy/README.md docs/superpowers/specs
git commit -m "Publishing: the operator's notes say three targets in a location"
```

---

### Task 4 (the controller's): the page in a browser

- [ ] A throwaway database in the tests' Postgres, this branch's binary on a free port with a development secret key of its own and `PC_SECURITY_SCHEDULE=off`, never the development container or its database. Add a location (the bucket need not exist: its pushes fail, and the page must say so per kind), switch each kind on and off, look at the confirmation of the two notes, the block's layout at a narrow and a wide window, and the three buttons on top. Screenshots at absolute paths in the scratchpad. Stop the binary and drop the database.
