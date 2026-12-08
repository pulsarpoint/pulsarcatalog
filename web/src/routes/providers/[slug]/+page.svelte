<script lang="ts">
	import { emptyRangeFilters, providerRangesHref, sourceLine } from '#lib/providers.js';
	import { Badge } from '#lib/components/ui/badge';
	import Overview from './Overview.svelte';
	import Ranges from './Ranges.svelte';

	let { data } = $props();
	const name = $derived(data.view === 'ranges' ? data.ranges.provider.name : data.provider.display_name);
	const src = $derived(data.view === 'ranges' ? data.ranges.source : data.provider.source);
	const tabClass = (on: boolean) =>
		'rounded-md px-3 py-1.5 text-sm ' + (on ? 'bg-background font-medium shadow-xs' : 'text-muted-foreground hover:text-foreground');
	const overviewHref = $derived('/providers/' + encodeURIComponent(data.slug));
</script>

<svelte:head><title>{name || data.slug} - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<a href="/providers" class="text-sm text-muted-foreground hover:underline">Providers</a>
		<h1 class="mt-1 text-2xl font-semibold">{name || data.slug}</h1>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<code class="font-mono text-muted-foreground">{data.slug}</code>
			{#if data.view === 'overview'}
				{@const p = data.provider}
				{#if p.category}<Badge variant="secondary">{p.category}</Badge>{/if}
				{#if p.vendor_key}<a class="text-primary hover:underline" href={'/vendors/' + encodeURIComponent(p.vendor_key)}>Vendor page</a>{/if}
			{/if}
		</div>
		<p class="mt-2 text-sm text-muted-foreground">{sourceLine(src)}</p>
	</div>

	<nav class="inline-flex gap-1 rounded-lg bg-muted p-1" aria-label="Views">
		<a href={overviewHref} class={tabClass(data.view === 'overview')} aria-current={data.view === 'overview' ? 'page' : undefined}>Overview</a>
		<a
			href={providerRangesHref(data.slug, emptyRangeFilters, 1)}
			class={tabClass(data.view === 'ranges')}
			aria-current={data.view === 'ranges' ? 'page' : undefined}>Address ranges</a
		>
	</nav>

	{#if data.view === 'ranges'}
		<Ranges slug={data.slug} list={data.ranges} filters={data.rangeFilters} />
	{:else}
		<Overview p={data.provider} />
	{/if}
</div>
