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
