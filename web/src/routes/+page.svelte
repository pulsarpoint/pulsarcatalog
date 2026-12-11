<script lang="ts">
	import { goto } from '$app/navigation';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import IconImage from '#lib/components/IconImage.svelte';
	import { ICON_FILTERS } from '#lib/icons.js';
	import CpeFilterSheet from '#lib/components/CpeFilterSheet.svelte';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import {
		cpeFilterPreview,
		deliveryLabel,
		emptyFilters,
		entriesHref,
		hasCpeFilter,
		methodLabel,
		sourceLabels,
		sourceOptions,
		ynLabel,
		type EntryFilters
	} from '#lib/entries.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	let cpeSheetOpen = $state(false);
	$effect(() => {
		q = data.filters.q;
	});
	const cpeActive = $derived(hasCpeFilter(f));

	const flags: { key: 'has_service' | 'no_vendor' | 'no_detection' | 'disagree' | 'protocol' | 'retired'; label: string }[] = [
		{ key: 'has_service', label: 'Run by the vendor' },
		{ key: 'no_vendor', label: 'No vendor' },
		{ key: 'no_detection', label: 'No evaluated detection' },
		{ key: 'disagree', label: 'Sources disagree' },
		{ key: 'protocol', label: 'Plain protocol' },
		{ key: 'retired', label: 'Retired' }
	];
	const sorts = [
		{ value: '', label: 'Name' },
		{ value: 'vendor', label: 'Vendor' },
		{ value: 'detections', label: 'Number of detections' }
	];

	// Every control changes the address; the list loads from it.
	function go(next: Partial<EntryFilters>, page = 1) {
		void goto(entriesHref({ ...f, ...next }, page));
	}
	const filtered = $derived(entriesHref(f, 1) !== '/');
</script>

<svelte:head><title>Entries - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Entries</h1>
		<p class="text-sm text-muted-foreground">{list.total} {list.total === 1 ? 'entry' : 'entries'}</p>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="Search name, key, alias, vendor or CPE" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
			<Button type="button" variant={cpeActive ? 'secondary' : 'outline'} onclick={() => (cpeSheetOpen = true)}>
				{cpeActive ? 'CPE filter (active)' : 'Filter by CPE'}
			</Button>
		</form>

		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Source"
				value={f.source}
				options={sourceOptions(list.filters.sources)}
				onchange={(v) => go({ source: v })}
			/>
			<FilterSelect
				label="Detection method"
				value={f.method}
				options={[{ value: '', label: 'Any method' }, ...list.filters.methods.map((m) => ({ value: m, label: methodLabel(m) }))]}
				onchange={(v) => go({ method: v })}
			/>
			<FilterSelect
				label="Category"
				value={f.category}
				options={[{ value: '', label: 'Any category' }, ...list.filters.categories.map((c) => ({ value: String(c.id), label: c.name }))]}
				onchange={(v) => go({ category: v })}
			/>
			<FilterSelect label="Icon" value={f.icon} options={ICON_FILTERS} onchange={(v) => go({ icon: v })} />
			<FilterSelect label="Sort by" value={f.sort} options={sorts} onchange={(v) => go({ sort: v })} />
		</div>

		<div class="flex flex-wrap gap-x-6 gap-y-2">
			{#each flags as fl (fl.key)}
				<div class="flex items-center gap-2">
					<Checkbox id={'flag-' + fl.key} checked={f[fl.key]} onCheckedChange={(v) => go({ [fl.key]: v === true })} />
					<Label for={'flag-' + fl.key}>{fl.label}</Label>
				</div>
			{/each}
		</div>
		{#if f.vendor}
			<p class="text-sm">
				Vendor filter: <code class="font-mono">{f.vendor}</code>
				<button class="ml-2 text-primary underline underline-offset-2" onclick={() => go({ vendor: '' })}>Remove</button>
			</p>
		{/if}
		{#if cpeActive}
			<p class="flex flex-wrap items-center gap-2 text-sm">
				<span>CPE filter:</span>
				<code class="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{cpeFilterPreview(f.cpe_part, f.cpe_vendor, f.cpe_product)}</code>
				<button class="text-primary underline underline-offset-2" onclick={() => (cpeSheetOpen = true)}>Edit</button>
				<button class="text-primary underline underline-offset-2" onclick={() => go({ cpe_part: '', cpe_vendor: '', cpe_product: '' })}>Remove</button>
			</p>
		{/if}
	</Card>

	<CpeFilterSheet
		open={cpeSheetOpen}
		part={f.cpe_part}
		vendor={f.cpe_vendor}
		product={f.cpe_product}
		retired={f.retired}
		onapply={(next) => go(next)}
		onclose={() => (cpeSheetOpen = false)}
	/>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>No entry matches.</p>
				{#if filtered}<a class="text-primary underline underline-offset-2" href={entriesHref(emptyFilters, 1)}>Clear the filters</a>{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Vendor</Table.Head>
						<Table.Head>Product</Table.Head>
						<Table.Head>Delivery</Table.Head>
						<Table.Head>Categories</Table.Head>
						<Table.Head>SaaS</Table.Head>
						<Table.Head>Open source</Table.Head>
						<Table.Head>Sources</Table.Head>
						<Table.Head>Detection methods</Table.Head>
						<Table.Head class="text-right">Services</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as e (e.key)}
						<Table.Row>
							<Table.Cell>
								{#if e.vendor}
									<a class="text-primary hover:underline" href={'/vendors/' + encodeURIComponent(e.vendor.key)}>{e.vendor.name}</a>
								{:else}
									<span class="text-muted-foreground">—</span>
								{/if}
							</Table.Cell>
							<Table.Cell>
								<div class="flex items-center gap-2">
									<IconImage sha256={e.icon_sha256} label="Icon of {e.name}" />
									<a class="font-medium text-primary hover:underline" href={'/entries/' + encodeURIComponent(e.key)}>{e.name}</a>
								</div>
								<div class="mt-1 flex flex-wrap gap-1">
									{#if e.protocol}<Badge variant="outline">Protocol</Badge>{/if}
									{#if e.name_from === 'service'}<Badge variant="outline">Named by its service</Badge>{/if}
									{#if e.retired}<Badge variant="destructive">Retired</Badge>{/if}
									{#if e.disagreement_count > 0}<Badge variant="secondary">Sources disagree</Badge>{/if}
								</div>
							</Table.Cell>
							<Table.Cell>
								{#if e.delivery}<Badge variant="outline">{deliveryLabel(e.delivery)}</Badge>{:else}<span class="text-muted-foreground">—</span>{/if}
							</Table.Cell>
							<Table.Cell class="whitespace-normal">{e.categories.join(', ')}</Table.Cell>
							<Table.Cell>{ynLabel(e.saas)}</Table.Cell>
							<Table.Cell>{ynLabel(e.oss)}</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap gap-1">
									{#each sourceLabels(e.sources) as s (s)}<Badge variant="secondary">{s}</Badge>{/each}
								</div>
							</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap gap-1">
									{#each Object.entries(e.methods) as [m, n] (m)}
										<Badge variant="outline">{methodLabel(m)} {n}</Badge>
									{:else}
										<span class="text-muted-foreground">No detection</span>
									{/each}
								</div>
							</Table.Cell>
							<Table.Cell class="text-right tabular">{e.service_count}</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={entriesHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={entriesHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
