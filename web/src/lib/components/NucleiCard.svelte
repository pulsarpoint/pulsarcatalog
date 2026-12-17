<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { CVE_TEMPLATES_NOTE, cveTemplateBadges, stateLabel, templateHref } from '#lib/nuclei.js';
	import { cveHref, subPageLine } from '#lib/secui/vulns.js';
	import type { CveDetailNuclei } from '#lib/types.js';

	/** gpage is the GitHub list's page from the address, kept by this card's links. */
	let { c, gpage }: { c: CveDetailNuclei; gpage: number } = $props();

	const n = $derived(c.nuclei);
	const href = (page: number) => cveHref(c.id, c.matches.page, c.affected.page, gpage, page);
</script>

{#if n.total > 0}
	<Card>
		<CardHeader><CardTitle>Nuclei templates</CardTitle></CardHeader>
		<CardContent class="space-y-3 text-sm">
			<p>{CVE_TEMPLATES_NOTE}</p>
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Source</Table.Head>
						<Table.Head>Template</Table.Head>
						<Table.Head>Name</Table.Head>
						<Table.Head>State</Table.Head>
						<Table.Head>Notes</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each n.items as t (t.source_id + '/' + t.path)}
						<Table.Row>
							<Table.Cell>{t.source_name}</Table.Cell>
							<Table.Cell><a class="font-mono text-xs text-primary hover:underline" href={templateHref(t.slug, t.path)}>{t.id}</a></Table.Cell>
							<Table.Cell>{t.name}</Table.Cell>
							<Table.Cell>{stateLabel(t.state, t.publishing)}</Table.Cell>
							<Table.Cell class="space-x-1">
								{#each cveTemplateBadges(t) as b (b)}<Badge variant="secondary">{b}</Badge>{/each}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
			<div class="flex items-center justify-between">
				<Button variant="outline" disabled={n.page <= 1} href={href(n.page - 1)}>Previous</Button>
				<span class="text-muted-foreground">{subPageLine(n.page, n.total, 'template', 'templates')}</span>
				<Button variant="outline" disabled={!n.has_more} href={href(n.page + 1)}>Next</Button>
			</div>
		</CardContent>
	</Card>
{/if}
