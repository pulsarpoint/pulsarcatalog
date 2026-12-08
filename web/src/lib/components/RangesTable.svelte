<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import * as Table from '#lib/components/ui/table';
	import type { RangeRow } from '#lib/providers.js';

	// The address ranges of one provider, or of several (withProvider: a column linking to each one's page).
	let { rows, withProvider = false }: { rows: RangeRow[]; withProvider?: boolean } = $props();

	const statusVariant = (s: string) => (s === 'removed' ? 'destructive' : s === 'active' ? 'outline' : 'secondary');
	const providerHref = (slug: string) => '/providers/' + encodeURIComponent(slug);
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
					{#if r.missing_since}<div class="text-xs text-muted-foreground">since {r.missing_since}</div>{/if}
				</Table.Cell>
				<Table.Cell class="tabular">{r.first_seen || '—'}</Table.Cell>
				<Table.Cell class="tabular">{r.last_seen || '—'}</Table.Cell>
				<Table.Cell class="tabular">
					{r.removed_at || '—'}{#if r.removal_action}<div class="text-xs text-muted-foreground">{r.removal_action}</div>{/if}
				</Table.Cell>
			</Table.Row>
		{/each}
	</Table.Body>
</Table.Root>
