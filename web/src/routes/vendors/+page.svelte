<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { safeLink, sourceLabel } from '#lib/entries.js';
	import { emptyVendorFilters, vendorsHref, type VendorFilters } from '#lib/lists.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	// only these two sources give vendors
	const sources = ['registry', 'companycollect'];
	const sorts = [
		{ value: '', label: 'Name' },
		{ value: 'products', label: 'Number of products' }
	];

	function go(next: Partial<VendorFilters>, page = 1) {
		void goto(vendorsHref({ ...f, ...next }, page));
	}
	const filtered = $derived(vendorsHref(f, 1) !== '/vendors');
</script>

<svelte:head><title>Vendors - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Vendors</h1>
		<p class="text-sm text-muted-foreground">{list.total} {list.total === 1 ? 'vendor' : 'vendors'}</p>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="Search name, key, alias or country" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Source"
				value={f.source}
				options={[{ value: '', label: 'Any source' }, ...sources.map((s) => ({ value: s, label: sourceLabel(s) }))]}
				onchange={(v) => go({ source: v })}
			/>
			<FilterSelect label="Sort by" value={f.sort} options={sorts} onchange={(v) => go({ sort: v })} />
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-retired" checked={f.retired} onCheckedChange={(v) => go({ retired: v === true })} />
				<Label for="flag-retired">Retired</Label>
			</div>
		</div>
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>No vendor matches.</p>
				{#if filtered}<a class="text-primary underline underline-offset-2" href={vendorsHref(emptyVendorFilters, 1)}>Clear the filters</a>{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Vendor</Table.Head>
						<Table.Head>Website</Table.Head>
						<Table.Head>Country</Table.Head>
						<Table.Head>Sources</Table.Head>
						<Table.Head class="text-right">Products</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as v (v.key)}
						<Table.Row>
							<Table.Cell>
								<a class="font-medium text-primary hover:underline" href={'/vendors/' + encodeURIComponent(v.key)}>{v.name}</a>
								{#if v.retired}<Badge class="ml-2" variant="destructive">Retired</Badge>{/if}
							</Table.Cell>
							<Table.Cell class="whitespace-normal break-all">
								{#if v.website && safeLink(v.website)}
									<a class="text-primary hover:underline" href={v.website} rel="noopener noreferrer" target="_blank">{v.website}</a>
								{:else}{v.website || '—'}{/if}
							</Table.Cell>
							<Table.Cell>{v.country || '—'}</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap gap-1">
									{#each v.sources as s (s)}<Badge variant="secondary">{sourceLabel(s)}</Badge>{/each}
								</div>
							</Table.Cell>
							<Table.Cell class="text-right tabular">{v.product_count}</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={vendorsHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={vendorsHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
