<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import * as Table from '#lib/components/ui/table';
	import { rangeDetails, statusKind, type RangeRow } from '#lib/providers.js';

	// The address ranges of one provider, or of several (withProvider: a column linking to each one's page). Each row opens to the
	// fields the columns leave out.
	let { rows, withProvider = false }: { rows: RangeRow[]; withProvider?: boolean } = $props();

	let open = $state<Record<number, boolean>>({});
	$effect(() => {
		void rows;
		open = {};
	});
	const statusVariant = (s: string) => {
		const k = statusKind(s);
		return k === 'removed' ? 'destructive' : k === 'missing' ? 'secondary' : 'outline';
	};
	const providerHref = (slug: string) => '/providers/' + encodeURIComponent(slug);
	const columns = $derived(withProvider ? 11 : 10);
</script>

<Table.Root>
	<Table.Header>
		<Table.Row>
			<Table.Head>CIDR</Table.Head>
			{#if withProvider}<Table.Head>Provider</Table.Head>{/if}
			<Table.Head>Service</Table.Head>
			<Table.Head>Region</Table.Head>
			<Table.Head>Feed tag</Table.Head>
			<Table.Head>Source</Table.Head>
			<Table.Head>Status</Table.Head>
			<Table.Head>First seen</Table.Head>
			<Table.Head>Last seen</Table.Head>
			<Table.Head>Removed</Table.Head>
			<Table.Head><span class="sr-only">Details</span></Table.Head>
		</Table.Row>
	</Table.Header>
	<Table.Body>
		{#each rows as r, i (i + ':' + (r.provider?.slug ?? '') + '/' + r.cidr)}
			<Table.Row class={r.status === 'removed' ? 'text-muted-foreground' : ''}>
				<Table.Cell><code class="font-mono text-xs">{r.cidr}</code></Table.Cell>
				{#if withProvider}
					<Table.Cell class="whitespace-normal">
						{#if r.provider}<a class="text-primary hover:underline" href={providerHref(r.provider.slug)}>{r.provider.name || r.provider.slug}</a>{/if}
					</Table.Cell>
				{/if}
				<Table.Cell class="font-mono text-xs">{r.service_key}</Table.Cell>
				<Table.Cell>{r.region || '—'}</Table.Cell>
				<Table.Cell>{r.feed_tag || '—'}</Table.Cell>
				<Table.Cell class="whitespace-normal text-xs">
					{r.source || '—'}{#if r.collector}<span class="text-muted-foreground"> · {r.collector}</span>{/if}
				</Table.Cell>
				<Table.Cell>
					{#if r.status}<Badge variant={statusVariant(r.status)}>{r.status}</Badge>{:else}—{/if}
				</Table.Cell>
				<Table.Cell class="tabular">{r.first_seen || '—'}</Table.Cell>
				<Table.Cell class="tabular">{r.last_seen || '—'}</Table.Cell>
				<Table.Cell class="tabular">{r.removed_at || '—'}</Table.Cell>
				<Table.Cell>
					<Button variant="ghost" size="sm" aria-expanded={!!open[i]} onclick={() => (open = { ...open, [i]: !open[i] })}
						>{open[i] ? 'Hide' : 'Details'}</Button
					>
				</Table.Cell>
			</Table.Row>
			{#if open[i]}
				<Table.Row class="bg-muted/40 hover:bg-muted/40">
					<Table.Cell colspan={columns} class="whitespace-normal">
						<dl class="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[9rem_1fr]">
							{#each rangeDetails(r) as d (d.label)}
								<dt class="text-muted-foreground">{d.label}</dt>
								<dd class="break-all">
									{#if d.link}<a class="text-primary hover:underline" href={d.value} rel="noopener noreferrer" target="_blank">{d.value}</a
										>{:else}{d.value}{/if}
								</dd>
							{/each}
						</dl>
					</Table.Cell>
				</Table.Row>
			{/if}
		{/each}
	</Table.Body>
</Table.Root>
