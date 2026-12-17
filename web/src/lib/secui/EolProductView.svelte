<script lang="ts">
	import EolReleases from './EolReleases.svelte';
	import { Badge } from '$ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '$ui/card';
	import { eolLink } from './eol';
	import type { EolDetail, SecuiHost } from './types';

	let { detail, host }: { detail: EolDetail; host: SecuiHost } = $props();
	const p = $derived(detail.product);
	const releases = $derived(detail.releases);
	const link = $derived(eolLink(p.link));
</script>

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
				{#each p.products ?? [] as c (c.key)}{#if host.paths.product}<a class="text-primary hover:underline" href={host.paths.product(c.key)}>{c.name}</a>{:else}<span>{c.name}</span>{/if}{:else}—{/each}
			</div>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Releases</CardTitle></CardHeader>
		<CardContent><EolReleases {releases} /></CardContent>
	</Card>
</div>
