<script lang="ts">
	import { onMount } from 'svelte';
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import NucleiSourceSheet from '#lib/components/NucleiSourceSheet.svelte';
	import NucleiStopped from '#lib/components/NucleiStopped.svelte';
	import { Alert, AlertDescription } from '#lib/components/ui/alert';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { importLine, looksAgain, nucleiHref, nucleiFiltersFromURL, removeLine, waitingLine } from '#lib/nuclei.js';
	import type { NucleiSource, NucleiSources } from '#lib/types.js';

	let { data } = $props();

	// what the page polled while an import runs; a load starts afresh
	let polled = $state<NucleiSources | null>(null);
	const v = $derived(polled ?? data.view);
	$effect(() => {
		void data.view;
		polled = null;
	});
	const running = $derived(v.sources.some((s) => s.run?.running));
	let looks = $state(0); // a few looks after an import was asked for, before it shows as running
	const num = (n: number) => n.toLocaleString('en-US');
	const listHref = (slug: string, state: string) => nucleiHref({ ...nucleiFiltersFromURL(new URL('http://x/')), source: slug, state }, 1);

	let message = $state('');
	let actionError = $state('');

	async function reload() {
		await invalidateAll();
	}

	// the sheet: a new source (editing null) or an existing one
	let sheetOpen = $state(false);
	let editing = $state<NucleiSource | null>(null);
	// what the sheet opened with: the polls replace v, never these
	let editRevision = $state(0);
	function openSheet(s: NucleiSource | null) {
		editing = s ? ($state.snapshot(s) as NucleiSource) : null;
		editRevision = v.revision;
		sheetOpen = true;
	}

	// one request at a time per source: a double click sends one
	let inflight = $state<Record<number, boolean>>({});
	async function startImport(s: NucleiSource, body: { confirm_commit?: string; newest?: boolean } = {}) {
		if (inflight[s.id]) return;
		inflight[s.id] = true;
		actionError = '';
		message = '';
		try {
			await api.importNucleiSource(s.id, body);
			looks = 5;
			await reload();
		} catch (e) {
			actionError = e instanceof ApiError ? e.message : 'The import could not be started.';
			if (e instanceof ApiError && e.status === 409) await reload();
		} finally {
			inflight[s.id] = false;
		}
	}

	// the removal, behind a confirmation
	let removing = $state<NucleiSource | null>(null);
	let removeBusy = $state(false);
	let removeError = $state('');
	async function remove() {
		if (!removing) return;
		removeBusy = true;
		removeError = '';
		try {
			await api.removeNucleiSource(removing.id);
			removing = null;
			await reload();
		} catch (e) {
			removeError = e instanceof ApiError ? e.message : 'The source could not be removed.';
			if (e instanceof ApiError && looksAgain(e)) await reload();
		} finally {
			removeBusy = false;
		}
	}

	onMount(() => {
		const t = setInterval(async () => {
			if (!running && looks <= 0) return;
			if (!running) looks--;
			try {
				polled = await api.nucleiSources();
			} catch (e) {
				if (e instanceof ApiError && e.status === 401) await goto('/login');
			}
		}, 3000);
		return () => clearInterval(t);
	});
</script>

<svelte:head><title>Nuclei sources - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">Nuclei sources</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Each source is a GitHub repository whose templates are read and stored here. PulsarCatalog never runs a template.
			</p>
		</div>
		<Button onclick={() => openSheet(null)}>Add source</Button>
	</div>

	{#if message}<p class="text-sm text-destructive" role="alert">{message}</p>{/if}
	{#if actionError}<p class="text-sm text-destructive" role="alert">{actionError}</p>{/if}
	{#if !v.machine_key}
		<Alert><AlertDescription>PC_SECRET_KEY is not set on this server, so a GitHub token cannot be stored.</AlertDescription></Alert>
	{/if}

	{#each v.sources as s (s.id)}
		<Card>
			<CardHeader>
				<CardTitle class="flex flex-wrap items-center gap-2">
					{s.name}
					<Badge variant={s.auto_import ? 'secondary' : 'outline'}>{s.auto_import ? 'Imports by itself' : 'Import off'}</Badge>
					<Badge variant={s.publishing ? 'secondary' : 'outline'}>{s.publishing ? 'Publishing' : 'Not publishing'}</Badge>
					<Badge variant="outline">{s.default_publish ? 'Publishes by default' : 'Holds by default'}</Badge>
				</CardTitle>
				<p class="font-mono text-xs break-all text-muted-foreground">{s.repository} @ {s.branch}{s.folder ? ' / ' + s.folder : ''}</p>
			</CardHeader>
			<CardContent class="space-y-3 text-sm">
				<p>{importLine(s)}</p>
				{#if waitingLine(s)}<p class="text-muted-foreground">{waitingLine(s)}</p>{/if}
				<p>
					<a class="text-primary hover:underline" href={listHref(s.slug, 'published')}>{num(s.counts.published ?? 0)} published</a>,
					<a class="text-primary hover:underline" href={listHref(s.slug, 'held')}>{num(s.counts.held ?? 0)} held</a>,
					<a class="text-primary hover:underline" href={listHref(s.slug, 'disallowed')}>{num(s.counts.disallowed ?? 0)} disallowed</a>,
					<a class="text-primary hover:underline" href={listHref(s.slug, 'workflow')}>{num(s.counts.workflow ?? 0)} workflows</a>
				</p>
				{#if s.stopped}
					<NucleiStopped stopped={s.stopped} busy={!!s.run?.running || !!inflight[s.id]} error={actionError} onapply={(commit) => startImport(s, { confirm_commit: commit })} />
				{/if}
				<div class="flex flex-wrap gap-2">
					<Button variant="outline" size="sm" disabled={!!s.run?.running || !!inflight[s.id]} onclick={() => startImport(s)}>Import now</Button>
					{#if s.waiting}
						<Button variant="outline" size="sm" disabled={!!s.run?.running || !!inflight[s.id]} onclick={() => startImport(s, { newest: true })}>Import the newest instead</Button>
					{/if}
					<Button variant="outline" size="sm" onclick={() => openSheet(s)}>Edit</Button>
					<Button
						variant="outline"
						size="sm"
						onclick={() => {
							removeError = '';
							removing = $state.snapshot(s) as NucleiSource;
						}}>Remove…</Button
					>
				</div>
			</CardContent>
		</Card>
	{/each}
	{#if v.sources.length === 0}
		<p class="text-sm text-muted-foreground">No source yet.</p>
	{/if}
</div>

<NucleiSourceSheet
	open={sheetOpen}
	source={editing}
	revision={editRevision}
	machineKey={v.machine_key}
	onclose={() => (sheetOpen = false)}
	onsaved={async () => {
		sheetOpen = false;
		message = '';
		await reload();
	}}
	onconflict={async (m) => {
		sheetOpen = false;
		message = m;
		await reload();
	}}
/>

<ConfirmDialog
	open={removing !== null}
	title={'Remove ' + (removing?.name ?? '')}
	action="Remove"
	busy={removeBusy}
	error={removeError}
	onconfirm={remove}
	onclose={() => (removing = null)}
>
	<p>{removeLine(removing?.publishing ?? false, removing?.counts.published ?? 0)}</p>
	<p>Every decision made for this source is removed with it and does not come back if the source is added again.</p>
</ConfirmDialog>
