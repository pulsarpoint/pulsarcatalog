<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import { emptyProposalFilters, PROPOSAL_STATES, proposalsHref, stateLabel, type ProposalFilters } from '#lib/proposals.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	function go(next: Partial<ProposalFilters>, page = 1) {
		void goto(proposalsHref({ ...f, ...next }, page));
	}
	const filtered = $derived(proposalsHref(f, 1) !== '/proposals');
	const minute = (s: string) => s.slice(0, 16).replace('T', ' ');
	const stateVariant = (s: string) => (s === 'open' ? 'default' : s === 'rejected' ? 'destructive' : 'secondary');
</script>

<svelte:head><title>Proposals - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Proposals</h1>
		<p class="text-sm text-muted-foreground">{list.total} {list.total === 1 ? 'proposal' : 'proposals'}</p>
	</div>
	<p class="text-sm text-muted-foreground">
		What an agent proposed: a product's definition, or the entry that replaced a retired one. Nothing is in the catalogue until you
		accept it. A rejected proposal keeps your reason; the agent reads it before it proposes that product again.
	</p>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="Search a key, a name or an agent" aria-label="Search" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<FilterSelect label="State" value={f.state} options={PROPOSAL_STATES} onchange={(v) => go({ state: v })} />
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>{filtered ? 'No proposal matches.' : 'No agent has proposed anything yet.'}</p>
				{#if filtered}<a class="text-primary underline underline-offset-2" href={proposalsHref(emptyProposalFilters, 1)}>Clear the filters</a>{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Product</Table.Head>
						<Table.Head>State</Table.Head>
						<Table.Head>Reason</Table.Head>
						<Table.Head>Proposed by</Table.Head>
						<Table.Head>Proposed</Table.Head>
						<Table.Head>Decided</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as p (p.id)}
						<Table.Row>
							<Table.Cell>
								<a class="font-medium text-primary hover:underline" href={'/proposals/' + p.id}>
									{p.kind === 'replacement' ? p.product_key : p.name}
								</a>
								<div class="text-xs text-muted-foreground">
									{#if p.kind === 'replacement'}
										replaced by <code class="font-mono">{p.replaced_by}</code>
									{:else if p.product_key}
										<code class="font-mono">{p.product_key}</code>
									{:else}
										new product
									{/if}
								</div>
							</Table.Cell>
							<Table.Cell><Badge variant={stateVariant(p.state)}>{stateLabel(p.state)}</Badge></Table.Cell>
							<Table.Cell class="max-w-96 whitespace-normal break-words"><span class="line-clamp-2">{p.reason}</span></Table.Cell>
							<Table.Cell>
								<code class="font-mono text-xs">{p.proposed_by}</code>
								{#if p.imported_from}<div class="text-xs text-muted-foreground">sent by {p.imported_from}</div>{/if}
							</Table.Cell>
							<Table.Cell>{minute(p.created_at)}</Table.Cell>
							<Table.Cell class="max-w-72 whitespace-normal break-words">
								{#if p.decided_at}
									{minute(p.decided_at)} by {p.decided_by}
									{#if p.reject_reason}<div class="line-clamp-2 text-xs text-muted-foreground">{p.reject_reason}</div>{/if}
								{:else}
									—
								{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={proposalsHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={proposalsHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
