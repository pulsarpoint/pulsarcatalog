# secui: the security pages' UI, shared by two applications

This folder holds the views of the security pages (the Vulnerabilities list, a CVE's page, the End of
life list and an End of life product's page, the index of the security lists and one table for each of
them, described by data in `lists.ts`; the toolbar and the faceted filter are shared by the End of life
list and those tables) with their parts, helpers, types and unit tests. Its files are byte-identical in
PulsarCatalog (`web/src/lib/secui/`) and PulsarProtect (`admin/web/src/lib/secui/`).

PulsarCatalog is the source; in PulsarProtect this folder is a copy: never edit it there.

## What an app gives it

- The alias `$ui` for the shadcn primitives (PulsarCatalog: `alias` in `web/vite.config.ts`, pointing at `src/lib/components/ui`).
- A `SecuiHost` (`types.ts`): the app's paths, the three API calls, `reloadMe` and `errorText`. Every view takes it as the prop `host`.
- The data: each app's own `+page.ts` loads it with its own API client and hands it to the view as props.

## The import rule

A file here may import only `svelte` (and sub-paths), `$app/navigation`, `$app/state`, `@lucide/svelte/...`,
`$ui/<component>` and relative paths inside the folder. Nothing from the app (no `#lib`, no API client, no
app types or stores). `imports.test.ts` fails on any other import (a test file may also import `vitest` and `node:`).

## The manifest

`MANIFEST.sha256` lists every file but itself as `<sha256>  <path>`, sorted. After a change in
PulsarCatalog run `pnpm secui:manifest` (web/scripts/secui-manifest.mjs). `manifest.test.ts` fails when
the folder and the manifest differ, in either app.

## Making the copy

From PulsarCatalog: `rsync -a --delete web/src/lib/secui/ <PulsarProtect>/admin/web/src/lib/secui/`,
then run that app's tests (the manifest test proves the copy is exact).

## What differs by backend

A field one backend does not send is optional in `types.ts`, and a view shows its element only when the field is there. Missing, pending or unreadable applicability data is never shown as unrestricted.

| Field or value | Sent by | What the view does |
| --- | --- | --- |
| `nvd_pending` (CVE) | PulsarProtect only | With `record_pending`, the note "Applicability data pending reimport: ..." in the "Affected, by CPE" card (`cpePendingNote`); it replaces "No CPE data." when there are no rows; the NVD score line says "Pending reimport" in place of "No score" (`nvdScoreMissingText`) |
| match `version` `"?"` | PulsarProtect | "Version not readable", never "All versions" (`versionRange`); a condition name with it makes the condition unclear (`conditionText`) |
| `platforms` `['unknown']` | PulsarProtect | "Platforms not readable", never "no restriction" (`platformsText`) |
| `supported`, `next_eol` (End of life product) | PulsarCatalog only | The Supported and Next end of life columns, their sorts and the Status filter exist only when some product has `supported` (`eolHasSupport`); a product without it has the status `unknown`, never "all releases end of life" |
| `page`, `page_size`, `has_more` (End of life list) | PulsarProtect (paged) | Not read: the view takes every product at once; the app's loader must fetch them all |
| `nuclei` (CVE) | PulsarCatalog only | The Nuclei card, through the `extra` snippet |
| `host.paths.product` | PulsarCatalog only | Product names are links; without it plain text |
| `host.notLoaded` | PulsarProtect | Its words ("No security data is loaded yet.") for a list with nothing loaded, in place of "The CVE list has not been imported yet." |
| pinned sort (`prefs.vuln_sort`) | both | `readPinnedSort` keeps only a sort the list takes; anything else is no pinned sort |
