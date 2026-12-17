<script lang="ts">
	import type { Snippet } from 'svelte';
	import ExploitBadge from './ExploitBadge.svelte';
	import ExploitsCard from './ExploitsCard.svelte';
	import { Badge } from '$ui/badge';
	import { Button } from '$ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '$ui/card';
	import * as Table from '$ui/table';
	import { affectedFrom, affectedPendingNote, affectedRange, conditionText, cpePendingNote, cveQuery, epssPercent, matchVersions, nameHrefs, nvdScoreMissingText, partLabel, platformsText, refusedParts, scoreSourceLabel, severityLabel, subPageLine } from './vulns';
	import type { CveDetail, CvssView, SecuiHost } from './types';

	// gpage is the GitHub list's page from the address, kept by the other lists' links; extra is what only one
	// app has (PulsarCatalog's Nuclei card), shown under the exploits
	let { c, gpage, host, extra }: { c: CveDetail; gpage: number; host: SecuiHost; extra?: Snippet } = $props();
	const gp = $derived(gpage);
	const cpeNote = $derived(cpePendingNote(c));
	const cveTo = (mpage: number, apage: number) => host.paths.cve(c.id) + cveQuery(mpage, apage, gp, c.nuclei?.page ?? 1);

	const when = (t: string | null) => (t ? new Date(t).toLocaleString() : '—');
	const day = (t: string | null) => (t ? t.slice(0, 10) : '—');

	// once above the affected table, when the record was not read since the last upgrade (with or without rows)
	const affectedNote = $derived(affectedPendingNote(c.record_pending));
	// the CPE names that could not be read, under the CPE table (also when it has no rows)
	const refused = $derived(refusedParts(c.refused.items, c.refused.total));

	const scores = $derived([
		{ who: c.record ? scoreSourceLabel(c.record.source) : 'Publisher', v: c.record, missing: 'No score' },
		{ who: 'NVD', v: c.nvd, missing: nvdScoreMissingText(c) }
	]);
</script>

<!-- a name linked to the list filtered by it; plain text when it has no key (href ""). The list is
     loaded on a press, not on hover: two a row, 50 rows a table, each link a list with its count and summary. -->
{#snippet nameLink(text: string, href: string)}
	{#if href}<a class="text-primary hover:underline" {href} data-sveltekit-preload-data="tap">{text}</a>{:else}{text}{/if}
{/snippet}

{#snippet score(v: CvssView | null, missing: string)}
	{#if v}
		<span class="tabular">{v.score.toFixed(1)}</span> <Badge variant={v.severity === 'critical' || v.severity === 'high' ? 'destructive' : 'secondary'}>{severityLabel(v.severity)}</Badge>
		<span class="text-muted-foreground">CVSS {v.version}</span>
		<code class="block break-all font-mono text-xs text-muted-foreground">{v.vector}</code>
	{:else}<span class="text-muted-foreground">{missing}</span>{/if}
{/snippet}

<div class="space-y-6">
	<div>
		<a href={host.paths.vulns} class="text-sm text-muted-foreground hover:underline">Vulnerabilities</a>
		<div class="mt-1 flex flex-wrap items-center gap-3">
			<h1 class="text-2xl font-semibold">{c.id}</h1>
			{#if c.state === 'rejected'}<Badge variant="destructive">Rejected</Badge>{/if}
			{#if c.kev}<Badge variant="destructive">KEV</Badge>{/if}
			<ExploitBadge level={c.exploit_level} />
		</div>
		{#if c.title}<p class="mt-1 text-sm">{c.title}</p>{/if}
		<div class="mt-2 flex gap-3 text-sm">
			<a class="text-primary hover:underline" href={'https://www.cve.org/CVERecord?id=' + encodeURIComponent(c.id)} rel="noopener noreferrer" target="_blank">cve.org</a>
			<a class="text-primary hover:underline" href={'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c.id)} rel="noopener noreferrer" target="_blank">NVD</a>
		</div>
	</div>

	<ExploitsCard {c} gpage={gp} {when} {host} />

	{@render extra?.()}

	{#if c.summary}<p class="max-w-4xl whitespace-pre-line text-sm">{c.summary}</p>{/if}

	<dl class="grid gap-x-8 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
		<div><dt class="text-muted-foreground">Published</dt><dd>{when(c.published_at)}</dd></div>
		<div><dt class="text-muted-foreground">Updated</dt><dd>{when(c.updated_at)}</dd></div>
		<div><dt class="text-muted-foreground">Publisher</dt><dd>{c.assigner || '—'}</dd></div>
		<div><dt class="text-muted-foreground">CWE</dt><dd>{c.cwes?.length ? c.cwes.join(', ') : '—'}</dd></div>
	</dl>

	<Card>
		<CardHeader><CardTitle>Scores</CardTitle></CardHeader>
		<CardContent class="space-y-3 text-sm">
			{#each scores as s (s.who)}
				<div><span class="font-medium">{s.who}</span> {@render score(s.v, s.missing)}</div>
			{/each}
			{#if c.nvd_status}<p class="text-muted-foreground">NVD status: {c.nvd_status}{c.nvd_modified_at ? ', changed ' + when(c.nvd_modified_at) : ''}</p>{/if}
		</CardContent>
	</Card>

	{#if c.kev_entry}
		{@const k = c.kev_entry}
		<Card>
			<CardHeader><CardTitle>CISA KEV</CardTitle></CardHeader>
			<CardContent class="space-y-1 text-sm">
				<p class="font-medium">{k.name}</p>
				<p>Added {day(k.date_added)}, due {day(k.due_date)}</p>
				<p>Use in ransomware: {k.ransomware ? 'known' : 'unknown'}</p>
				{#if k.required_action}<p>Required action: {k.required_action}</p>{/if}
			</CardContent>
		</Card>
	{/if}

	<Card>
		<CardHeader><CardTitle>EPSS</CardTitle></CardHeader>
		<CardContent class="text-sm">
			Score {epssPercent(c.epss)}, percentile {epssPercent(c.epss_percentile)}
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Affected, by the publisher</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if affectedNote}<p class="px-6 pb-3 text-sm text-muted-foreground">{affectedNote}</p>{/if}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Vendor</Table.Head>
						<Table.Head>Product</Table.Head>
						<Table.Head>Versions</Table.Head>
						<Table.Head>Platforms</Table.Head>
						<Table.Head>Status</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each c.affected.items as a, i (i)}
						{@const links = nameHrefs(a, host.paths.vulns)}
						{@const from = affectedFrom(a)}
						<Table.Row>
							<Table.Cell>{@render nameLink(a.vendor || '—', links.vendor)}</Table.Cell>
							<Table.Cell>
								{@render nameLink(a.product || '—', links.product)}
								{#if from}<div class="max-w-xl whitespace-normal break-words text-xs text-muted-foreground">{from}</div>{/if}
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words">{affectedRange(a)}</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words">{platformsText(a.platforms)}</Table.Cell>
							<Table.Cell>{a.status || a.default_status || '—'}</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row><Table.Cell colspan={5} class="text-muted-foreground">The publisher names no products.</Table.Cell></Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</CardContent>
	</Card>
	{#if c.affected.total > 0}
		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={c.affected.page <= 1} href={cveTo(c.matches.page, c.affected.page - 1)}>Previous</Button>
			<span class="text-muted-foreground">{subPageLine(c.affected.page, c.affected.total, 'statement', 'statements')}</span>
			<Button variant="outline" disabled={!c.affected.has_more} href={cveTo(c.matches.page, c.affected.page + 1)}>Next</Button>
		</div>
	{/if}

	<Card>
		<CardHeader><CardTitle>Affected, by CPE</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if cpeNote && c.matches.items.length > 0}<p class="px-6 pb-3 text-sm text-muted-foreground">{cpeNote}</p>{/if}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Source</Table.Head>
						<Table.Head>Part</Table.Head>
						<Table.Head>Vendor</Table.Head>
						<Table.Head>Product</Table.Head>
						<Table.Head>Versions</Table.Head>
						<Table.Head>Other</Table.Head>
						<Table.Head>Catalogue product</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each c.matches.items as m, i (i)}
						{@const links = nameHrefs(m, host.paths.vulns)}
						{@const condition = m.pending ? '' : conditionText(m.condition) /* a row not read since the upgrade shows no condition */}
						<Table.Row>
							<Table.Cell>{scoreSourceLabel(m.source)}</Table.Cell>
							<Table.Cell>{partLabel(m.part)}</Table.Cell>
							<Table.Cell>{@render nameLink(m.vendor, links.vendor)}</Table.Cell>
							<Table.Cell>
								{@render nameLink(m.product, links.product)}
								{#if condition}<div class="max-w-xl whitespace-normal break-words text-xs text-muted-foreground">{condition}</div>{/if}
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words">{matchVersions(m)}</Table.Cell>
							<Table.Cell class="font-mono text-xs">{m.rest || '—'}</Table.Cell>
							<Table.Cell>
								{#if m.owner}{#if host.paths.product}<a class="text-primary hover:underline" href={host.paths.product(m.owner.key)}>{m.owner.name}</a>{:else}{m.owner.name}{/if}{:else}—{/if}
							</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row><Table.Cell colspan={7} class="text-muted-foreground">{cpeNote || 'No CPE data.'}</Table.Cell></Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
			{#if refused}
				<!-- each name in its own code element, as text, so a name cannot pass for the page's own words;
				     isolated left to right from its neighbours, and broken inside only when it does not fit a line -->
				<p class="max-w-4xl whitespace-normal break-words px-6 pt-3 text-sm text-muted-foreground">
					{refused.lead}{#each refused.names as n, i}{i > 0 ? ', ' : ' '}<bdi dir="ltr"><code class="[overflow-wrap:anywhere]">{n.text}</code></bdi>{n.requirement ? ' (a requirement)' : ''}{/each}{refused.more > 0 ? ` and ${refused.more} more` : ''}
				</p>
			{/if}
		</CardContent>
	</Card>
	{#if c.matches.total > 0}
		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={c.matches.page <= 1} href={cveTo(c.matches.page - 1, c.affected.page)}>Previous</Button>
			<span class="text-muted-foreground">{subPageLine(c.matches.page, c.matches.total, 'row', 'rows')}</span>
			<Button variant="outline" disabled={!c.matches.has_more} href={cveTo(c.matches.page + 1, c.affected.page)}>Next</Button>
		</div>
	{/if}
</div>
