<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { sourceLabel } from '#lib/entries.js';
	import { onMount } from 'svelte';
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { IMPORT_COMMANDS, formatBytes, importCounts, importFailed, importStatusLabel, runningImport } from '#lib/lists.js';

	let { data } = $props();
	const list = $derived(data.list);
	const versions = $derived(data.versions);
	const running = $derived(runningImport(list.sources, 'wappalyzer'));
	const runningNmap = $derived(runningImport(list.sources, 'nmap'));

	let starting = $state(false);
	let startingNmap = $state(false);
	let startError = $state('');
	async function startWappalyzer() {
		starting = true;
		startError = '';
		try {
			await api.startWappalyzer('');
			await invalidateAll();
		} catch (e) {
			startError = e instanceof ApiError ? e.message : 'The import could not be started.';
		} finally {
			starting = false;
		}
	}
	async function startNmap() {
		startingNmap = true;
		startError = '';
		try {
			await api.startNmap('');
			await invalidateAll();
		} catch (e) {
			startError = e instanceof ApiError ? e.message : 'The Nmap import could not be started.';
		} finally {
			startingNmap = false;
		}
	}

	// while an import runs, the page looks again every few seconds
	onMount(() => {
		const t = setInterval(() => {
			if (running || runningNmap) void invalidateAll();
		}, 3000);
		return () => clearInterval(t);
	});

	function sourceName(s: string): string {
		return s === 'merge' ? 'Merge' : sourceLabel(s);
	}
	function when(t: string | null): string {
		return t ? new Date(t).toLocaleString() : '—';
	}
	const wappalyzer = $derived(list.sources.find((s) => s.source === 'wappalyzer')?.import ?? null);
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
	<div>
		<h1 class="text-xl font-semibold">Imports</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			The Wappalyzer rules shown are those of the imported commit{#if wappalyzer}:
				<code class="font-mono">{wappalyzer.version}</code>{:else}; none is imported yet{/if}.
		</p>
		<div class="mt-3 flex flex-wrap items-center gap-3">
			<Button onclick={startWappalyzer} disabled={starting || running !== null}>
				{running ? 'Importing Wappalyzer...' : 'Import Wappalyzer (newest commit)'}
			</Button>
			<Button variant="secondary" onclick={startNmap} disabled={startingNmap || runningNmap !== null}>
				{runningNmap ? 'Importing Nmap...' : 'Import Nmap (newest commit)'}
			</Button>
			{#if running}
				<span class="text-sm text-muted-foreground">
					Wappalyzer <a class="text-primary hover:underline" href={'/imports/' + running.id}>Import {running.id}</a> is running since {when(running.started_at)}.
				</span>
			{/if}
			{#if runningNmap}
				<span class="text-sm text-muted-foreground">
					Nmap <a class="text-primary hover:underline" href={'/imports/' + runningNmap.id}>Import {runningNmap.id}</a> is running since {when(runningNmap.started_at)}.
				</span>
			{/if}
			{#if startError}<span class="text-sm text-destructive" role="alert">{startError}</span>{/if}
		</div>
	</div>

	<div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
		{#each list.sources as s (s.source)}
			<Card>
				<CardHeader><CardTitle>{sourceName(s.source)}</CardTitle></CardHeader>
				<CardContent class="space-y-2 text-sm">
					{#if s.import}
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant={importFailed(s.import.status) ? 'destructive' : 'secondary'}>{importStatusLabel(s.import.status)}</Badge>
							<a class="text-primary hover:underline" href={'/imports/' + s.import.id}>Import {s.import.id}</a>
						</div>
						<div class="break-all">Version <code class="font-mono text-xs">{s.import.version}</code></div>
						<div>Started {when(s.import.started_at)}</div>
						{#each importCounts(s.import.counts) as line (line)}<div class="text-muted-foreground">{line}</div>{/each}
					{:else}
						<p class="text-muted-foreground">{s.source === 'merge' ? 'Never run on its own.' : 'Never imported.'}</p>
					{/if}
					<pre class="overflow-x-auto rounded-md bg-muted/60 p-2 text-xs whitespace-pre-wrap">{IMPORT_COMMANDS[s.source] ?? ''}</pre>
				</CardContent>
			</Card>
		{/each}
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
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each versions.items as v (v.version)}
							<Table.Row>
								<Table.Cell class="tabular">{v.version}</Table.Cell>
								<Table.Cell>{when(v.created_at)}</Table.Cell>
								<Table.Cell class="tabular">{formatBytes(v.bytes)}</Table.Cell>
								<Table.Cell class="tabular">{v.left_out || '—'}</Table.Cell>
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
