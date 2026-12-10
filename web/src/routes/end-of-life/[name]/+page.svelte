<script lang="ts">
	import EolReleases from '#lib/components/EolReleases.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { safeLink } from '#lib/entries.js';

	let { data } = $props();
	const p = $derived(data.detail.product);
	const releases = $derived(data.detail.releases);
	const link = $derived(safeLink(p.link) ? p.link : '');
</script>

<svelte:head><title>{p.label} end of life - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="space-y-1">
		<h1 class="text-xl font-semibold">{p.label}</h1>
		<p class="text-sm text-muted-foreground">
			{p.category || 'No category'}
			{#if link} · <a class="text-primary hover:underline" href={link} rel="noreferrer noopener" target="_blank">endoflife.date</a>{/if}
		</p>
	</div>

	<Card>
		<CardContent class="space-y-3 text-sm">
			<div class="flex flex-wrap items-center gap-2">
				<span class="text-muted-foreground">CPE names</span>
				{#each p.cpes ?? [] as c (c)}<Badge variant="outline" class="font-mono text-xs">{c}</Badge>{:else}—{/each}
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<span class="text-muted-foreground">Catalogue products</span>
				{#each p.products ?? [] as c (c.key)}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(c.key)}>{c.name}</a>{:else}—{/each}
			</div>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Releases</CardTitle></CardHeader>
		<CardContent><EolReleases {releases} /></CardContent>
	</Card>
</div>
