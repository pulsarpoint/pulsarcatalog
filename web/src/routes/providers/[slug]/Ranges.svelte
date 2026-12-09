<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import RangesTable from '#lib/components/RangesTable.svelte';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import {
		emptyRangeFilters, providerRangesHref, RANGE_SORTS, RANGE_STATUSES, rangeCountsLine, rangeQueryLine, type ProviderRangeList,
		type RangeFilters
	} from '#lib/providers.js';

	// A provider's address ranges: the search, the filters, one page of the table.
	let { slug, list, filters }: { slug: string; list: ProviderRangeList; filters: RangeFilters } = $props();

	let q = $state('');
	$effect(() => {
		q = filters.q;
	});
	const go = (next: Partial<RangeFilters>, page = 1) => void goto(providerRangesHref(slug, { ...filters, ...next }, page));
	const filtered = $derived(providerRangesHref(slug, filters, 1) !== providerRangesHref(slug, emptyRangeFilters, 1));
	const num = (n: number) => n.toLocaleString('en-US');
	const queryLine = $derived(rangeQueryLine(list.query, filters.q));
	const stored = $derived(list.totals.active + list.totals.missing + list.totals.removed + list.totals.other);
</script>

<div class="space-y-4">
	<p class="text-sm">
		<span class="tabular">{rangeCountsLine(list.totals)}</span>
		{#if list.import.skipped > 0}
			<span class="text-muted-foreground"
				>· {num(list.import.skipped)} {list.import.skipped === 1 ? 'range' : 'ranges'} of the document skipped (the CIDR does not parse)</span
			>
		{/if}
		{#if list.import.dates_unreadable > 0}
			<span class="text-muted-foreground">· {num(list.import.dates_unreadable)} unreadable {list.import.dates_unreadable === 1 ? 'date' : 'dates'} left empty</span>
		{/if}
		{#if list.import.masked > 0}
			<span class="text-muted-foreground">· {num(list.import.masked)} {list.import.masked === 1 ? 'CIDR' : 'CIDRs'} with host bits set, kept as the block</span>
		{/if}
	</p>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-md font-mono" placeholder="An address or a range, or a region or feed tag" aria-label="Search the ranges" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Service"
				value={filters.service}
				options={[{ value: '', label: 'Any service' }, ...list.filters.services.map((s) => ({ value: s, label: s }))]}
				onchange={(v) => go({ service: v })}
			/>
			<FilterSelect label="Status" value={filters.status} options={RANGE_STATUSES} onchange={(v) => go({ status: v })} />
			<FilterSelect
				label="Source"
				value={filters.source}
				options={[{ value: '', label: 'Any source' }, ...list.filters.sources.map((s) => ({ value: s, label: s }))]}
				onchange={(v) => go({ source: v })}
			/>
			<FilterSelect label="Sort by" value={filters.sort} options={RANGE_SORTS} onchange={(v) => go({ sort: v })} />
		</div>
	</Card>

	<div class="text-sm text-muted-foreground">
		{num(list.total)}
		{list.total === 1 ? 'range' : 'ranges'}{#if queryLine}
			· {queryLine}{/if}
	</div>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				{#if stored === 0}
					<p>This provider has no address range.</p>
				{:else}
					<p>No range matches.</p>
					{#if filtered}<a class="text-primary underline underline-offset-2" href={providerRangesHref(slug, emptyRangeFilters, 1)}
							>Clear the search and the filters</a
						>{/if}
				{/if}
			</div>
		{:else}
			<RangesTable rows={list.items} />
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={providerRangesHref(slug, filters, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={providerRangesHref(slug, filters, list.page + 1)}>Next</Button>
	</div>
</div>
