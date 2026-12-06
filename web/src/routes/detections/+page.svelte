<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import { methodLabel, sourceLabel } from '#lib/entries.js';
	import { detectionsHref, detectionsTotal, emptyDetectionFilters, type DetectionFilters } from '#lib/lists.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	const evaluatedOptions = [
		{ value: '', label: 'Both' },
		{ value: '1', label: 'Evaluated' },
		{ value: '0', label: 'Not evaluated' }
	];

	function go(next: Partial<DetectionFilters>, page = 1) {
		void goto(detectionsHref({ ...f, ...next }, page));
	}
	const filtered = $derived(detectionsHref(f, 1) !== '/detections');
</script>

<svelte:head><title>Detections - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Detections</h1>
		<p class="text-sm text-muted-foreground">{detectionsTotal(list.total, list.not_evaluated)}</p>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="Search subject and pattern" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Method"
				value={f.method}
				options={[{ value: '', label: 'Any method' }, ...list.filters.methods.map((m) => ({ value: m, label: methodLabel(m) }))]}
				onchange={(v) => go({ method: v })}
			/>
			<FilterSelect
				label="Source"
				value={f.source}
				options={[{ value: '', label: 'Any source' }, ...list.filters.sources.map((s) => ({ value: s, label: sourceLabel(s) }))]}
				onchange={(v) => go({ source: v })}
			/>
			<FilterSelect
				label="Evaluated by a scanner"
				value={f.evaluated}
				options={evaluatedOptions}
				onchange={(v) => go({ evaluated: v === '1' || v === '0' ? v : '' })}
			/>
		</div>
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>No detection matches.</p>
				{#if filtered}<a class="text-primary underline underline-offset-2" href={detectionsHref(emptyDetectionFilters, 1)}>Clear the filters</a>{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Product</Table.Head>
						<Table.Head>Method</Table.Head>
						<Table.Head>Subject</Table.Head>
						<Table.Head>Pattern</Table.Head>
						<Table.Head>Matcher</Table.Head>
						<Table.Head>Confidence</Table.Head>
						<Table.Head>Source</Table.Head>
						<Table.Head>Service</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as r (r.fingerprint + r.product.key)}
						<Table.Row>
							<Table.Cell class="whitespace-normal">
								<a class="font-medium text-primary hover:underline" href={'/entries/' + encodeURIComponent(r.product.key)}>{r.product.name}</a>
								{#if !r.evaluated}<Badge class="ml-1" variant="outline">Not evaluated</Badge>{/if}
							</Table.Cell>
							<Table.Cell>{methodLabel(r.method)}</Table.Cell>
							<Table.Cell class="whitespace-normal [overflow-wrap:anywhere]">
								<span class={r.subject.length <= 32 ? 'whitespace-nowrap' : ''}>{r.subject || '—'}</span>
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal">
								<code class="block font-mono text-xs break-all">{r.pattern}</code>
							</Table.Cell>
							<Table.Cell class="whitespace-normal">{r.matcher_type || '—'}</Table.Cell>
							<Table.Cell class="tabular">{r.confidence ?? '—'}</Table.Cell>
							<Table.Cell><Badge variant="secondary">{sourceLabel(r.source)}</Badge></Table.Cell>
							<Table.Cell class="whitespace-normal break-all">{r.service_key || '—'}</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={detectionsHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={detectionsHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
