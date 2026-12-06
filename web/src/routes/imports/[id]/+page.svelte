<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { sourceLabel } from '#lib/entries.js';
	import { importStatusLabel, reportSections } from '#lib/lists.js';

	let { data } = $props();
	const i = $derived(data.item);
	const sections = $derived(reportSections(i.report));
	const reportCounts = $derived(Object.entries((i.report?.counts ?? {}) as Record<string, number>));

	function when(t: string | null): string {
		return t ? new Date(t).toLocaleString() : '—';
	}
</script>

<svelte:head><title>Import {i.id} - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<a href="/imports" class="text-sm text-muted-foreground hover:underline">Imports</a>
		<h1 class="mt-1 text-2xl font-semibold">Import {i.id}: {i.source === 'merge' ? 'Merge' : sourceLabel(i.source)}</h1>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<Badge variant={i.status === 'merge_failed' ? 'destructive' : 'secondary'}>{importStatusLabel(i.status)}</Badge>
			<code class="font-mono break-all">{i.version}</code>
			<span class="text-muted-foreground">by {i.imported_by}</span>
		</div>
		<p class="mt-1 text-sm text-muted-foreground">Started {when(i.started_at)}, finished {when(i.finished_at)}</p>
	</div>

	{#if i.error}
		<Card>
			<CardHeader><CardTitle>Error</CardTitle></CardHeader>
			<CardContent><pre class="text-sm break-all whitespace-pre-wrap">{i.error}</pre></CardContent>
		</Card>
	{/if}

	{#if i.warnings?.length}
		<Card>
			<CardHeader><CardTitle>Warnings ({i.warnings.length})</CardTitle></CardHeader>
			<CardContent>
				<ul class="space-y-1 text-sm">
					{#each i.warnings as w, n (n)}<li class="break-words">{w}</li>{/each}
				</ul>
			</CardContent>
		</Card>
	{/if}

	<Card>
		<CardHeader><CardTitle>Counts</CardTitle></CardHeader>
		<CardContent class="space-y-2 text-sm">
			<div class="flex flex-wrap gap-x-6 gap-y-1">
				{#each Object.entries(i.counts ?? {}) as [k, v] (k)}<span>{k} <b class="tabular">{v}</b></span>{:else}<span class="text-muted-foreground">No counts.</span>{/each}
			</div>
			{#if reportCounts.length}
				<div class="flex flex-wrap gap-x-6 gap-y-1 text-muted-foreground">
					{#each reportCounts as [k, v] (k)}<span>{k} <b class="tabular">{v}</b></span>{/each}
				</div>
			{/if}
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Report</CardTitle></CardHeader>
		<CardContent class="space-y-6">
			{#each sections as s (s.title)}
				<section>
					<h2 class="text-sm font-semibold">{s.title} <span class="font-normal text-muted-foreground">({s.count})</span></h2>
					<ul class="mt-2 space-y-1 text-sm">
						{#each s.lines as l, n (n)}<li class="break-words">{l}</li>{/each}
					</ul>
					{#if s.more > 0}
						<!-- 100 lines is a display choice, not a data limit: the whole report is in the database. -->
						<p class="mt-1 text-sm text-muted-foreground">and {s.more} more</p>
					{/if}
				</section>
			{:else}
				<p class="text-sm text-muted-foreground">The report has nothing to say.</p>
			{/each}
		</CardContent>
	</Card>
</div>
