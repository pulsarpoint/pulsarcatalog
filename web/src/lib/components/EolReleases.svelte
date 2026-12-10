<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import * as Table from '#lib/components/ui/table';
	import { releaseState } from '#lib/security.js';
	import type { EolRelease } from '#lib/types.js';

	let { releases }: { releases: EolRelease[] } = $props();
	// The current day in UTC; the state function itself never reads the clock.
	const today = new Date().toISOString().slice(0, 10);
	const dash = (d: string | null) => d ?? '—';
</script>

<Table.Root>
	<Table.Header>
		<Table.Row>
			<Table.Head>Release</Table.Head>
			<Table.Head>Released</Table.Head>
			<Table.Head>End of life</Table.Head>
			<Table.Head>State</Table.Head>
			<Table.Head>Latest version</Table.Head>
		</Table.Row>
	</Table.Header>
	<Table.Body>
		{#each releases as r (r.cycle)}
			{@const state = releaseState(r, today)}
			<Table.Row>
				<Table.Cell class="font-medium">{r.label || r.cycle}{#if r.is_lts}<Badge variant="outline" class="ml-2">LTS</Badge>{/if}</Table.Cell>
				<Table.Cell class="tabular">{dash(r.release_date)}</Table.Cell>
				<Table.Cell class="tabular">{dash(r.eol_from)}</Table.Cell>
				<Table.Cell><Badge variant={state === 'End of life' ? 'destructive' : 'secondary'}>{state}</Badge></Table.Cell>
				<Table.Cell>{r.latest || '—'}{#if r.latest_date}<span class="ml-2 text-xs text-muted-foreground tabular">{r.latest_date}</span>{/if}</Table.Cell>
			</Table.Row>
		{/each}
	</Table.Body>
</Table.Root>
