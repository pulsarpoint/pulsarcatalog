<script lang="ts">
	import RuleTable from '#lib/components/RuleTable.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { methodLabel, safeLink, sourceLabel, ynLabel } from '#lib/entries.js';
	import type { FieldValue } from '#lib/types.js';

	let { data } = $props();
	const e = $derived(data.entry);

	// One row per field: the winning value with its source, then the other sources' values
	// that differ from it.
	const fields = $derived.by(() => {
		const byField = new Map<string, FieldValue[]>();
		for (const v of e.fields) byField.set(v.field, [...(byField.get(v.field) ?? []), v]);
		return [...byField].map(([field, values]) => {
			const win = values.find((v) => v.wins);
			return { field, win, others: values.filter((v) => v !== win && (!win || v.value !== win.value)) };
		});
	});

	function helpURL(g: Record<string, unknown> | null): string {
		const u = g?.help_url;
		return typeof u === 'string' ? u : '';
	}
	function pretty(v: unknown): string {
		return JSON.stringify(v, null, 2);
	}
</script>

<svelte:head><title>{e.name} - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<a href="/" class="text-sm text-muted-foreground hover:underline">Entries</a>
		<h1 class="mt-1 text-2xl font-semibold">{e.name}</h1>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<code class="font-mono text-muted-foreground">{e.key}</code>
			{#if e.vendor}
				<span>by <a class="text-primary hover:underline" href={'/vendors/' + encodeURIComponent(e.vendor.key)}>{e.vendor.name}</a></span>
			{:else}
				<span class="text-muted-foreground">No vendor</span>
			{/if}
			{#if e.protocol}<Badge variant="outline">Protocol</Badge>{/if}
			{#if e.name_from === 'service'}<Badge variant="outline">Named by its service</Badge>{/if}
			{#if e.retired}<Badge variant="destructive">Retired</Badge>{/if}
			{#if e.disagreement_count > 0}<Badge variant="secondary">Sources disagree</Badge>{/if}
			{#each e.sources as s (s)}<Badge variant="secondary">{sourceLabel(s)}</Badge>{/each}
		</div>
	</div>

	<Card>
		<CardHeader><CardTitle>Fields</CardTitle></CardHeader>
		<CardContent class="p-0">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Field</Table.Head>
						<Table.Head>Value</Table.Head>
						<Table.Head>Source</Table.Head>
						<Table.Head>Other sources</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each fields as row (row.field)}
						<Table.Row>
							<Table.Cell class="align-top font-medium">{row.field}</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#if row.win}
									{#if row.field === 'website' && safeLink(row.win.value)}
										<a class="text-primary hover:underline" href={row.win.value} rel="noopener noreferrer" target="_blank">{row.win.value}</a>
									{:else}{row.win.value}{/if}
								{:else}<span class="text-muted-foreground">—</span>{/if}
							</Table.Cell>
							<Table.Cell class="align-top">
								{#if row.win}<Badge variant="secondary">{sourceLabel(row.win.source)}</Badge>{/if}
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#each row.others as o (o.source + o.value)}
									<div><Badge variant="outline">{sourceLabel(o.source)}</Badge> {o.value}</div>
								{/each}
							</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row><Table.Cell colspan={4} class="text-muted-foreground">No fields.</Table.Cell></Table.Row>
					{/each}
					<Table.Row>
						<Table.Cell class="font-medium">Categories</Table.Cell>
						<Table.Cell colspan={3} class="whitespace-normal">{e.categories.map((c) => c.name).join(', ') || '—'}</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="font-medium">SaaS / open source</Table.Cell>
						<Table.Cell colspan={3}>SaaS: {ynLabel(e.saas)}, open source: {ynLabel(e.oss)}</Table.Cell>
					</Table.Row>
					{#if e.website}
						<Table.Row>
							<Table.Cell class="font-medium">Website</Table.Cell>
							<Table.Cell colspan={3} class="break-all">
								{#if safeLink(e.website)}
									<a class="text-primary hover:underline" href={e.website} rel="noopener noreferrer" target="_blank">{e.website}</a>
								{:else}{e.website}{/if}
							</Table.Cell>
						</Table.Row>
					{/if}
					{#if e.aliases.length}
						<Table.Row>
							<Table.Cell class="align-top font-medium">Aliases</Table.Cell>
							<Table.Cell colspan={3} class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each e.aliases as a (a.alias + a.source)}<Badge variant="outline">{a.alias} ({sourceLabel(a.source)})</Badge>{/each}
								</div>
							</Table.Cell>
						</Table.Row>
					{/if}
				</Table.Body>
			</Table.Root>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Services</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if e.services.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">No service run by the vendor.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Key</Table.Head>
							<Table.Head>Display name</Table.Head>
							<Table.Head>Types</Table.Head>
							<Table.Head>Traits</Table.Head>
							<Table.Head>Help</Table.Head>
							<Table.Head>Address ranges</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each e.services as s (s.key)}
							{@const help = helpURL(s.guidance)}
							<Table.Row>
								<Table.Cell class="font-mono text-xs">{s.key}</Table.Cell>
								<Table.Cell class="whitespace-normal">{s.display_name}</Table.Cell>
								<Table.Cell class="whitespace-normal">{s.service_types.join(', ') || '—'}</Table.Cell>
								<Table.Cell class="whitespace-normal">{s.traits.join(', ') || '—'}</Table.Cell>
								<Table.Cell class="break-all whitespace-normal">
									{#if help && safeLink(help)}
										<a class="text-primary hover:underline" href={help} rel="noopener noreferrer" target="_blank">{help}</a>
									{:else}{help || '—'}{/if}
								</Table.Cell>
								<Table.Cell class="whitespace-normal">
									{#if s.range_count > 0}{s.range_count} from {s.range_feeds.join(', ')}{:else}—{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Detections</CardTitle></CardHeader>
		<CardContent class="space-y-6 p-0">
			{#each e.detections.evaluated as g (g.method)}
				<section>
					<h3 class="px-6 pb-2 text-sm font-medium">{methodLabel(g.method)} <span class="text-muted-foreground">({g.rules.length})</span></h3>
					<RuleTable rules={g.rules} />
				</section>
			{:else}
				<p class="px-6 pb-2 text-sm text-muted-foreground">No detection.</p>
			{/each}
			{#if e.detections.not_evaluated.length}
				<div class="border-t pt-4">
					<h2 class="px-6 pb-2 text-sm font-semibold">Not evaluated by any scanner</h2>
					{#each e.detections.not_evaluated as g (g.method)}
						<section class="pb-4">
							<h3 class="px-6 pb-2 text-sm font-medium">{methodLabel(g.method)} <span class="text-muted-foreground">({g.rules.length})</span></h3>
							<RuleTable rules={g.rules} />
						</section>
					{/each}
				</div>
			{/if}
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Relations</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if e.relations.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">No relations.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Kind</Table.Head>
							<Table.Head>Product</Table.Head>
							<Table.Head>Confidence</Table.Head>
							<Table.Head>Version</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each e.relations as r (r.kind + r.target + r.version)}
							<Table.Row>
								<Table.Cell>{r.kind}</Table.Cell>
								<Table.Cell><a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(r.target)}>{r.target}</a></Table.Cell>
								<Table.Cell class="tabular">{r.confidence ?? '—'}</Table.Cell>
								<Table.Cell>{r.version || '—'}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Source records</CardTitle></CardHeader>
		<CardContent class="space-y-2">
			{#each e.records as r (r.source + r.kind + r.key)}
				<details class="rounded-md border">
					<summary class="cursor-pointer px-3 py-2 text-sm">
						{sourceLabel(r.source)} <span class="text-muted-foreground">{r.kind}</span> <code class="font-mono text-xs">{r.key}</code>
					</summary>
					<pre class="overflow-x-auto border-t bg-muted/60 p-3 text-xs break-all whitespace-pre-wrap">{pretty(r.document)}</pre>
				</details>
			{:else}
				<p class="text-sm text-muted-foreground">No source record.</p>
			{/each}
		</CardContent>
	</Card>
</div>
