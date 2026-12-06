<script lang="ts">
	import { goto } from '$app/navigation';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { emptyFilters, entriesHref, methodLabel, sourceLabel, ynLabel, type EntryFilters } from '#lib/entries.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	const selectClass =
		'h-9 rounded-md border border-input bg-transparent px-2 text-sm shadow-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 outline-none dark:bg-input/30';

	const flags: { key: 'has_service' | 'no_vendor' | 'no_detection' | 'disagree' | 'protocol' | 'retired'; label: string }[] = [
		{ key: 'has_service', label: 'Run by the vendor' },
		{ key: 'no_vendor', label: 'No vendor' },
		{ key: 'no_detection', label: 'No detection' },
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
	function chosen(e: Event): string {
		return (e.currentTarget as HTMLSelectElement).value;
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
			<Input class="max-w-sm" placeholder="Search name, key, alias or vendor" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>

		<div class="flex flex-wrap items-end gap-4">
			<label class="space-y-1 text-sm">
				<span class="block text-muted-foreground">Source</span>
				<select class={selectClass} value={f.source} onchange={(e) => go({ source: chosen(e) })}>
					<option value="">Any source</option>
					{#each list.filters.sources as s (s)}<option value={s}>{sourceLabel(s)}</option>{/each}
				</select>
			</label>
			<label class="space-y-1 text-sm">
				<span class="block text-muted-foreground">Detection method</span>
				<select class={selectClass} value={f.method} onchange={(e) => go({ method: chosen(e) })}>
					<option value="">Any method</option>
					{#each list.filters.methods as m (m)}<option value={m}>{methodLabel(m)}</option>{/each}
				</select>
			</label>
			<label class="space-y-1 text-sm">
				<span class="block text-muted-foreground">Category</span>
				<select class={selectClass} value={f.category} onchange={(e) => go({ category: chosen(e) })}>
					<option value="">Any category</option>
					{#each list.filters.categories as c (c.id)}<option value={String(c.id)}>{c.name}</option>{/each}
				</select>
			</label>
			<label class="space-y-1 text-sm">
				<span class="block text-muted-foreground">Sort by</span>
				<select class={selectClass} value={f.sort} onchange={(e) => go({ sort: chosen(e) })}>
					{#each sorts as s (s.value)}<option value={s.value}>{s.label}</option>{/each}
				</select>
			</label>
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
	</Card>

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
								<a class="font-medium text-primary hover:underline" href={'/entries/' + encodeURIComponent(e.key)}>{e.name}</a>
								<div class="mt-1 flex flex-wrap gap-1">
									{#if e.protocol}<Badge variant="outline">Protocol</Badge>{/if}
									{#if e.name_from === 'service'}<Badge variant="outline">Named by its service</Badge>{/if}
									{#if e.retired}<Badge variant="destructive">Retired</Badge>{/if}
									{#if e.disagreement_count > 0}<Badge variant="secondary">Sources disagree</Badge>{/if}
								</div>
							</Table.Cell>
							<Table.Cell class="whitespace-normal">{e.categories.join(', ')}</Table.Cell>
							<Table.Cell>{ynLabel(e.saas)}</Table.Cell>
							<Table.Cell>{ynLabel(e.oss)}</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap gap-1">
									{#each e.sources as s (s)}<Badge variant="secondary">{sourceLabel(s)}</Badge>{/each}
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
		<Button variant="outline" disabled={data.pageNo <= 1} href={entriesHref(f, data.pageNo - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {data.pageNo}</span>
		<Button variant="outline" disabled={!list.has_more} href={entriesHref(f, data.pageNo + 1)}>Next</Button>
	</div>
</div>
