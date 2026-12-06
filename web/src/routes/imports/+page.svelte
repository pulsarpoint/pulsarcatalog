<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { sourceLabel } from '#lib/entries.js';
	import { IMPORT_COMMANDS, importCounts, importStatusLabel } from '#lib/lists.js';

	let { data } = $props();
	const list = $derived(data.list);

	function sourceName(s: string): string {
		return s === 'merge' ? 'Merge' : sourceLabel(s);
	}
	function when(t: string | null): string {
		return t ? new Date(t).toLocaleString() : '—';
	}
	const wappalyzer = $derived(list.sources.find((s) => s.source === 'wappalyzer')?.import ?? null);
	const page = (n: number) => (n > 1 ? '/imports?page=' + n : '/imports');
</script>

<svelte:head><title>Imports - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<h1 class="text-xl font-semibold">Imports</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			The Wappalyzer rules shown are those of the imported commit{#if wappalyzer}:
				<code class="font-mono">{wappalyzer.version}</code>{:else}; none is imported yet{/if}.
		</p>
	</div>

	<div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
		{#each list.sources as s (s.source)}
			<Card>
				<CardHeader><CardTitle>{sourceName(s.source)}</CardTitle></CardHeader>
				<CardContent class="space-y-2 text-sm">
					{#if s.import}
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant={s.import.status === 'merge_failed' ? 'destructive' : 'secondary'}>{importStatusLabel(s.import.status)}</Badge>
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
									<Badge variant={i.status === 'merge_failed' ? 'destructive' : 'secondary'}>{importStatusLabel(i.status)}</Badge>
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
		<Button variant="outline" disabled={list.page <= 1} href={page(list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={page(list.page + 1)}>Next</Button>
	</div>
</div>
