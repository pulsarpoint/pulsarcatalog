<script lang="ts">
	import ExploitBadge from './ExploitBadge.svelte';
	import { Badge } from '$ui/badge';
	import * as Table from '$ui/table';
	import { epssPercent, scoreSourceLabel, severityLabel } from './vulns';
	import type { CveRow, SecuiHost } from './types';

	let { c, host }: { c: CveRow; host: SecuiHost } = $props();
	const when = (t: string | null) => (t ? new Date(t).toLocaleString() : '—');
</script>

<!-- The six cells a CVE's row shares between the Vulnerabilities list and an entry's Security section. -->
<Table.Cell class="align-top"><a class="font-medium text-primary hover:underline" href={host.paths.cve(c.id)}>{c.id}</a></Table.Cell>
<Table.Cell class="align-top">{when(c.published_at)}</Table.Cell>
<Table.Cell class="align-top">
	<div class="flex flex-col gap-0.5">
		<span>
			<Badge variant={c.severity === 'critical' || c.severity === 'high' ? 'destructive' : 'secondary'}>{severityLabel(c.severity)}</Badge>
			{#if c.score !== null}<span class="tabular">{c.score.toFixed(1)}</span>{/if}
		</span>
		{#if c.score_source}<span class="text-xs text-muted-foreground">{scoreSourceLabel(c.score_source)}</span>{/if}
	</div>
</Table.Cell>
<Table.Cell class="align-top">{#if c.kev}<Badge variant="destructive">KEV</Badge>{/if}</Table.Cell>
<Table.Cell class="align-top"><ExploitBadge level={c.exploit_level} /></Table.Cell>
<Table.Cell class="align-top tabular">{epssPercent(c.epss)}</Table.Cell>
