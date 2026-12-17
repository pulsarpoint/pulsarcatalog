<script lang="ts">
	import WappalyzerSettings from '#lib/components/WappalyzerSettings.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { sourceLabel } from '#lib/entries.js';
	import { onMount } from 'svelte';
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { iconCountsLine } from '#lib/icons.js';
	import { formatBytes, importCounts, importFailed, importStatusLabel } from '#lib/lists.js';
	import { feedCards, namesCard, securityScheduleLine } from '#lib/security.js';
	import type { SecurityFeedName } from '#lib/types.js';
	import { REGISTRY_POLL, anyRunning, importCards, mergeAction, mergeLine, newestMerge, registryCheckLine, type ImportAction } from '#lib/imports.js';

	let { data } = $props();
	const list = $derived(data.list);
	const versions = $derived(data.versions);
	const looking = $derived(anyRunning(list) || data.wappalyzer.check?.running);
	const cards = $derived(importCards(list));
	const feeds = $derived(feedCards(list, when));
	const names = $derived(namesCard(list, when));
	const merge = $derived(mergeAction(list));
	const lastMerge = $derived(newestMerge(list));

	// the action being started, and the refusal of the last start (by action)
	let starting = $state<ImportAction | SecurityFeedName | 'names' | ''>('');
	let startErrors = $state<Record<string, string>>({});
	const starts: Record<ImportAction, () => Promise<unknown>> = {
		wappalyzer: () => api.startWappalyzer(''),
		nmap: () => api.startNmap(''),
		registry: () => api.startRegistry(),
		merge: () => api.startMerge()
	};
	async function start(action: ImportAction | SecurityFeedName | 'names') {
		starting = action;
		startErrors = { ...startErrors, [action]: '' };
		try {
			if (action === 'names') await api.startSecurityNames();
			else await (action in starts ? starts[action as ImportAction]() : api.startSecurity(action as SecurityFeedName));
			await invalidateAll();
		} catch (e) {
			startErrors = { ...startErrors, [action]: e instanceof ApiError ? e.message : 'It could not be started.' };
		} finally {
			starting = '';
		}
	}

	// while an import, a merge, the registry check, a security list or the names build runs, the page looks again every few seconds
	onMount(() => {
		const t = setInterval(() => {
			if (looking) void invalidateAll();
		}, 3000);
		return () => clearInterval(t);
	});

	function sourceName(s: string): string {
		return s === 'merge' ? 'Merge' : sourceLabel(s);
	}
	function when(t: string | null): string {
		return t ? new Date(t).toLocaleString() : '—';
	}
	const wappalyzer = $derived(data.wappalyzer.commit);
	// the history and the published versions page on their own, each keeping the other's place
	function href(page: number, vpage: number): string {
		const q = new URLSearchParams();
		if (page > 1) q.set('page', String(page));
		if (vpage > 1) q.set('vpage', String(vpage));
		const t = q.toString();
		return '/imports' + (t ? '?' + t : '');
	}
</script>

<svelte:head><title>Imports - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="text-xl font-semibold">Imports</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Each source is imported from its card. The Wappalyzer rules shown are those of the imported commit{#if wappalyzer}:
					<code class="font-mono">{wappalyzer}</code>{:else}; none is imported yet{/if}.
			</p>
		</div>
		<div class="max-w-sm space-y-1 text-sm">
			<Button size="sm" variant="secondary" onclick={() => start(merge.action)} disabled={starting !== '' || merge.disabled !== ''}>
				{starting === merge.action ? 'Starting...' : merge.label}
			</Button>
			<p class={lastMerge && importFailed(lastMerge.status) ? 'text-destructive' : 'text-muted-foreground'}>
				{mergeLine(lastMerge, when)}
				{#if lastMerge}<a class="text-primary hover:underline" href={'/imports/' + lastMerge.id}>Merge {lastMerge.id}</a>{/if}
			</p>
			{#if startErrors[merge.action]}<p class="text-destructive" role="alert">{startErrors[merge.action]}</p>{/if}
		</div>
	</div>

	<div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
		{#each cards as c (c.source)}
			<Card>
				<CardHeader><CardTitle>{c.title}</CardTitle></CardHeader>
				<CardContent class="space-y-2 text-sm">
					{#if c.source === 'wappalyzer'}
						<WappalyzerSettings settings={data.wappalyzer} />
					{/if}
					{#if c.import}
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant={importFailed(c.import.status) ? 'destructive' : 'secondary'}>{importStatusLabel(c.import.status)}</Badge>
							<a class="text-primary hover:underline" href={'/imports/' + c.import.id}>Import {c.import.id}</a>
						</div>
						{#if c.import.version}<div class="break-all">Version <code class="font-mono text-xs">{c.import.version}</code></div>{/if}
						<div>Started {when(c.import.started_at)} by {c.import.imported_by}</div>
						{#each importCounts(c.import.counts) as line (line)}<div class="text-muted-foreground">{line}</div>{/each}
					{:else}
						<p class="text-muted-foreground">Never imported.</p>
					{/if}
					{#if c.source === 'registry'}
						<p class="text-muted-foreground">{registryCheckLine(list.registry.check, when)} {REGISTRY_POLL}</p>
					{/if}
					<div class="border-t pt-3">
						<Button size="sm" variant="secondary" onclick={() => start(c.action.action)} disabled={starting !== '' || c.action.disabled !== '' || (c.source === 'wappalyzer' && !!data.wappalyzer.check?.running)}>
							{starting === c.action.action ? 'Starting...' : c.action.label}
						</Button>
						{#if c.action.disabled}<p class="mt-2 text-muted-foreground">{c.action.disabled}</p>{/if}
						{#if startErrors[c.action.action]}<p class="mt-2 text-destructive" role="alert">{startErrors[c.action.action]}</p>{/if}
					</div>
				</CardContent>
			</Card>
		{/each}
	</div>

	<div class="space-y-3">
		<div>
			<h2 id="security-lists" class="text-lg font-semibold">Security lists</h2>
			{#if feeds.length > 0}<p class="mt-1 text-sm text-muted-foreground">{securityScheduleLine(list)}</p>{/if}
		</div>
		{#if feeds.length > 0}
			<div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
				{#each feeds as f (f.feed)}
					<Card>
						<CardHeader><CardTitle>{f.title}</CardTitle></CardHeader>
						<CardContent class="space-y-2 text-sm">
							<p class="text-muted-foreground">{f.from}</p>
							<p class={f.failed ? 'text-destructive' : ''}>{f.line}</p>
							<div class="border-t pt-3">
								<Button size="sm" variant="secondary" onclick={() => start(f.feed)} disabled={starting !== '' || f.disabled !== ''}>
									{starting === f.feed ? 'Starting...' : 'Import now'}
								</Button>
								{#if f.disabled}<p class="mt-2 text-muted-foreground">{f.disabled}</p>{/if}
								{#if startErrors[f.feed]}<p class="mt-2 text-destructive" role="alert">{startErrors[f.feed]}</p>{/if}
							</div>
						</CardContent>
					</Card>
				{/each}
			</div>
		{/if}
		<!-- the names the Vulnerabilities page searches; built from the lists already imported, so shown with or without their sources -->
		<div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
			<Card>
				<CardHeader><CardTitle>{names.title}</CardTitle></CardHeader>
				<CardContent class="space-y-2 text-sm">
					<p class="text-muted-foreground">{names.from}</p>
					<p class={names.failed ? 'text-destructive' : ''}>{names.line}</p>
					<div class="border-t pt-3">
						<Button size="sm" variant="secondary" onclick={() => start('names')} disabled={starting !== '' || names.disabled !== ''}>
							{starting === 'names' ? 'Starting...' : 'Build now'}
						</Button>
						{#if names.disabled}<p class="mt-2 text-muted-foreground">{names.disabled}</p>{/if}
						{#if startErrors.names}<p class="mt-2 text-destructive" role="alert">{startErrors.names}</p>{/if}
					</div>
				</CardContent>
			</Card>
		</div>
	</div>

	<Card class="p-0">
		<CardHeader><CardTitle>History</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if list.items.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">Nothing imported yet.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Import</Table.Head>
							<Table.Head>Source</Table.Head>
							<Table.Head>Version</Table.Head>
							<Table.Head>Started</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head>By</Table.Head>
							<Table.Head>Counts</Table.Head>
							<Table.Head>Warnings</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each list.items as i (i.id)}
							<Table.Row>
								<Table.Cell><a class="text-primary hover:underline" href={'/imports/' + i.id}>{i.id}</a></Table.Cell>
								<Table.Cell>{sourceName(i.source)}</Table.Cell>
								<Table.Cell class="max-w-xs whitespace-normal break-all font-mono text-xs">{i.version}</Table.Cell>
								<Table.Cell>{when(i.started_at)}</Table.Cell>
								<Table.Cell>
									<Badge variant={importFailed(i.status) ? 'destructive' : 'secondary'}>{importStatusLabel(i.status)}</Badge>
								</Table.Cell>
								<Table.Cell>{i.imported_by}</Table.Cell>
								<Table.Cell class="whitespace-normal">
									{#each importCounts(i.counts) as line (line)}<div>{line}</div>{:else}—{/each}
								</Table.Cell>
								<Table.Cell class="tabular">{i.warning_count || '—'}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={href(list.page - 1, versions.page)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={href(list.page + 1, versions.page)}>Next</Button>
	</div>

	<Card class="p-0">
		<CardHeader><CardTitle>Published versions</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if versions.items.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">Nothing published yet.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Version</Table.Head>
							<Table.Head>Published</Table.Head>
							<Table.Head>Size</Table.Head>
							<Table.Head>Rules left out</Table.Head>
							<Table.Head>Icons</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each versions.items as v (v.version)}
							<Table.Row>
								<Table.Cell class="tabular">{v.version}</Table.Cell>
								<Table.Cell>{when(v.created_at)}</Table.Cell>
								<Table.Cell class="tabular">{formatBytes(v.bytes)}</Table.Cell>
								<Table.Cell class="tabular">{v.left_out || '—'}</Table.Cell>
								<Table.Cell class="whitespace-normal">{iconCountsLine(v.icons)}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={versions.page <= 1} href={href(list.page, versions.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Versions page {versions.page}</span>
		<Button variant="outline" disabled={!versions.has_more} href={href(list.page, versions.page + 1)}>Next</Button>
	</div>
</div>
