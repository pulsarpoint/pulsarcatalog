<script lang="ts">
	import { goto } from '$app/navigation';
	import { api } from '#lib/api.js';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import { emptyUnknownFilters, placeLabel, UNKNOWN_PLACES, UNKNOWN_SORTS, unknownHref, type UnknownFilters } from '#lib/lists.js';
	import type { UnknownDetail } from '#lib/types.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	let open = $state<string | null>(null);
	let detail = $state<UnknownDetail | null>(null);
	let failed = $state(false);

	async function toggle(normalized: string) {
		if (open === normalized) {
			open = null;
			detail = null;
			return;
		}
		open = normalized;
		detail = null;
		failed = false;
		try {
			const d = await api.unknownName(normalized);
			if (open === normalized) detail = d;
		} catch {
			if (open === normalized) failed = true;
		}
	}

	function go(next: Partial<UnknownFilters>, page = 1) {
		void goto(unknownHref({ ...f, ...next }, page));
	}
	const filtered = $derived(unknownHref(f, 1) !== '/unknown');
	const day = (s: string) => s.slice(0, 10);
</script>

<svelte:head><title>Unknown names - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Unknown names</h1>
		<p class="text-sm text-muted-foreground">{list.total} {list.total === 1 ? 'name' : 'names'}</p>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="Search a name" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Place"
				value={f.place}
				options={[{ value: '', label: 'Any place' }, ...UNKNOWN_PLACES]}
				onchange={(v) => go({ place: v })}
			/>
			<FilterSelect label="Sort by" value={f.sort} options={UNKNOWN_SORTS} onchange={(v) => go({ sort: v })} />
		</div>
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>No unknown name matches.</p>
				{#if filtered}<a class="text-primary underline underline-offset-2" href={unknownHref(emptyUnknownFilters, 1)}>Clear the filters</a>{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Places</Table.Head>
						<Table.Head>Clients</Table.Head>
						<Table.Head class="text-right">Domains</Table.Head>
						<Table.Head>Last seen</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as n (n.normalized)}
						<Table.Row>
							<Table.Cell>
								<button
									type="button"
									class="font-medium text-primary hover:underline"
									aria-expanded={open === n.normalized}
									onclick={() => toggle(n.normalized)}>{n.name}</button
								>
							</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap gap-1">
									{#each n.places as p (p)}<Badge variant="secondary">{placeLabel(p)}</Badge>{/each}
								</div>
							</Table.Cell>
							<Table.Cell>{n.clients.join(', ')}</Table.Cell>
							<Table.Cell class="text-right tabular">{n.domains}</Table.Cell>
							<Table.Cell>{day(n.last_seen)}</Table.Cell>
						</Table.Row>
						{#if open === n.normalized}
							<Table.Row>
								<Table.Cell colspan={5} class="whitespace-normal bg-muted/40">
									{#if failed}
										<p class="text-sm">The name could not be read.</p>
									{:else if !detail}
										<p class="text-sm text-muted-foreground">Loading…</p>
									{:else}
										<div class="space-y-3 py-2">
											{#each detail.clients as c (c.client)}
												<div class="space-y-1 text-sm">
													<p>
														<span class="font-medium">{c.client}</span>
														<span class="text-muted-foreground">
															wrote it "{c.name}", {c.domains}
															{c.domains === 1 ? 'domain' : 'domains'}, {day(c.first_seen)} to {day(c.last_seen)}</span
														>
														{#each c.places as p (p)}<Badge class="ml-1" variant="secondary">{placeLabel(p)}</Badge>{/each}
													</p>
													<pre class="overflow-x-auto whitespace-pre-wrap break-all rounded-md border bg-background p-2 text-xs">{c.sample || '(no sample)'}</pre>
												</div>
											{/each}
										</div>
									{/if}
								</Table.Cell>
							</Table.Row>
						{/if}
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={unknownHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={unknownHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
