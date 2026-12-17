<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/secui/FilterSelect.svelte';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import { eolHref, type EolFilters } from '#lib/secui/eol.js';
	import { emptyNote } from '#lib/secui/vulns.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	const linkedOptions = [
		{ value: '', label: 'All' },
		{ value: 'yes', label: 'To a catalogue product' },
		{ value: 'no', label: 'To none' }
	];

	function go(next: Partial<EolFilters>, page = 1) {
		void goto(eolHref({ ...f, ...next }, page));
	}
	const filtered = $derived(eolHref(f, 1) !== '/end-of-life');
</script>

<svelte:head><title>End of life - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">End of life</h1>
		<p class="text-sm text-muted-foreground">{list.total.toLocaleString('en-US')} {list.total === 1 ? 'product' : 'products'}</p>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="nginx" aria-label="Product name" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<FilterSelect label="Linked" value={f.linked} options={linkedOptions} onchange={(v) => go({ linked: v as EolFilters['linked'] })} />
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			{@const note = emptyNote('eol', list.total, filtered, eolHref(f, 1), eolHref({ q: '', linked: '' }, 1))}
			<div class="p-6 text-sm">
				<p class="text-muted-foreground">
					{note.text} <a class="text-primary underline underline-offset-2" href={note.href}>{note.label}</a>
				</p>
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Product</Table.Head>
						<Table.Head>Category</Table.Head>
						<Table.Head>Releases</Table.Head>
						<Table.Head>CPE names</Table.Head>
						<Table.Head>Catalogue product</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as p (p.name)}
						<Table.Row>
							<Table.Cell class="align-top"><a class="font-medium text-primary hover:underline" href={'/end-of-life/' + encodeURIComponent(p.name)}>{p.label}</a></Table.Cell>
							<Table.Cell class="align-top">{p.category || '—'}</Table.Cell>
							<Table.Cell class="align-top tabular">{p.releases}</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								{#if p.cpes?.length}<div class="flex flex-wrap gap-x-2 font-mono text-xs">{#each p.cpes as c (c)}<span>{c}</span>{/each}</div>{:else}—{/if}
							</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								{#if p.products?.length}
									<div class="flex flex-wrap gap-x-2">
										{#each p.products as c (c.key)}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(c.key)}>{c.name}</a>{/each}
									</div>
								{:else}—{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={eolHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={eolHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
