<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import * as Table from '#lib/components/ui/table';
	import { sourceLabel } from '#lib/entries.js';
	import type { Rule } from '#lib/types.js';

	let { rules }: { rules: Rule[] } = $props();
</script>

<Table.Root>
	<Table.Header>
		<Table.Row>
			<Table.Head>Subject</Table.Head>
			<Table.Head>Pattern</Table.Head>
			<Table.Head>Confidence</Table.Head>
			<Table.Head>Version capture</Table.Head>
			<Table.Head>Source</Table.Head>
			<Table.Head>Service</Table.Head>
		</Table.Row>
	</Table.Header>
	<Table.Body>
		{#each rules as r (r.fingerprint)}
			<Table.Row>
				<Table.Cell class="whitespace-normal [overflow-wrap:anywhere]">
					<span class={r.subject.length <= 32 ? 'whitespace-nowrap' : ''}>{r.subject || '—'}</span>
				</Table.Cell>
				<Table.Cell class="max-w-xl whitespace-normal">
					<code class="block font-mono text-xs break-all">{r.pattern}</code>
					{#if r.matcher_type}<span class="text-xs text-muted-foreground">{r.matcher_type}</span>{/if}
				</Table.Cell>
				<Table.Cell class="tabular">{r.confidence ?? '—'}</Table.Cell>
				<Table.Cell class="whitespace-normal"
					>{#if r.version_capture}<code class="font-mono text-xs break-all">{r.version_capture}</code>{:else}—{/if}</Table.Cell
				>
				<Table.Cell><Badge variant="secondary">{sourceLabel(r.source)}</Badge></Table.Cell>
				<Table.Cell class="whitespace-normal break-all">{r.service_key || '—'}</Table.Cell>
			</Table.Row>
		{/each}
	</Table.Body>
</Table.Root>
