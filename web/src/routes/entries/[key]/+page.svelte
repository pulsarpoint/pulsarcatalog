<script lang="ts">
	import CveCells from '#lib/secui/CveCells.svelte';
	import { host } from '#lib/secuiHost.js';
	import EolReleases from '#lib/secui/EolReleases.svelte';
	import RuleTable from '#lib/components/RuleTable.svelte';
	import IconImage from '#lib/components/IconImage.svelte';
	import { iconNameLine } from '#lib/icons.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Button } from '#lib/components/ui/button';
	import { Input } from '#lib/components/ui/input';
	import {
		deliveryLabel, fieldLabel, fieldValueText, methodLabel, relationTarget, replacementChoices, replacementSearch, safeLink, sourceLabel, sourceLabels
	} from '#lib/entries.js';
	import { emptyVulnFilters, vulnsHref } from '#lib/secui/vulns.js';
	import { resolutionLabel, resolutionVariant } from '#lib/nmapMappings.js';
	import type { EntryRow, FieldValue } from '#lib/types.js';

	let { data } = $props();
	const e = $derived(data.entry);
	const sec = $derived(data.security);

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

	// The replacement control of a retired entry: a server-side search of the living entries.
	let search = $state('');
	let found = $state<EntryRow[]>([]);
	let busy = $state(false);
	let failure = $state('');

	async function find() {
		failure = '';
		const params = replacementSearch(search);
		if (!params) {
			found = [];
			return;
		}
		try {
			found = replacementChoices((await api.entries(params)).items, e.key);
		} catch (err) {
			failure = err instanceof ApiError ? err.message : 'The search failed.';
		}
	}
	async function replace(target: string) {
		busy = true;
		failure = '';
		try {
			await api.setReplacedBy(e.key, target);
			search = '';
			found = [];
			await invalidateAll();
		} catch (err) {
			failure = err instanceof ApiError ? err.message : 'The change failed.';
		} finally {
			busy = false;
		}
	}

	let nmapBusy = $state(false);
	let nmapError = $state('');

	async function unmapNmap(kind: string, key: string) {
		nmapBusy = true;
		nmapError = '';
		try {
			await api.unmapNmapEntry(kind, key);
			await invalidateAll();
		} catch (err) {
			nmapError = err instanceof ApiError ? err.message : 'Unmapping failed.';
		} finally {
			nmapBusy = false;
		}
	}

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
		<div class="mt-1 flex items-center gap-3">
			<IconImage sha256={e.icon_sha256} label="Icon of {e.name}" size="lg" />
			<h1 class="text-2xl font-semibold">{e.name}</h1>
		</div>
		<p class="mt-1 text-sm text-muted-foreground">{iconNameLine('icon', e.icon, e.icon_sha256)}</p>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<code class="font-mono text-muted-foreground">{e.key}</code>
			{#if e.vendor}
				<span>by <a class="text-primary hover:underline" href={'/vendors/' + encodeURIComponent(e.vendor.key)}>{e.vendor.name}</a></span>
			{:else}
				<span class="text-muted-foreground">No vendor</span>
			{/if}
			{#if e.delivery}<Badge variant="outline">{deliveryLabel(e.delivery)}</Badge>{/if}
			{#if e.protocol}<Badge variant="outline">Protocol</Badge>{/if}
			{#if e.name_from === 'service'}<Badge variant="outline">Named by its service</Badge>{/if}
			{#if e.retired}<Badge variant="destructive">Retired</Badge>{/if}
			{#if e.disagreement_count > 0}<Badge variant="secondary">Sources disagree</Badge>{/if}
			{#each sourceLabels(e.sources) as s (s)}<Badge variant="secondary">{s}</Badge>{/each}
			{#if e.nmap_entries?.some((n) => n.approved_product_key === e.key)}<Badge variant="secondary">Nmap</Badge>{/if}
		</div>
	</div>

	{#if e.retired}
		<Card>
			<CardHeader><CardTitle>Replaced by</CardTitle></CardHeader>
			<CardContent class="space-y-3">
				{#if e.replaced_by}
					<div class="flex flex-wrap items-center gap-2 text-sm">
						<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(e.replaced_by.key)}>{e.replaced_by.name}</a>
						<Button variant="outline" size="sm" disabled={busy} onclick={() => replace('')}>Clear</Button>
					</div>
				{:else}
					<p class="text-sm text-muted-foreground">No living product is named as its replacement.</p>
				{/if}
				<form
					class="flex flex-wrap gap-2"
					onsubmit={(ev) => {
						ev.preventDefault();
						void find();
					}}
				>
					<Input class="max-w-sm" placeholder="Search the living entries" aria-label="Search a replacement" bind:value={search} />
					<Button type="submit" variant="secondary">Search</Button>
				</form>
				{#if found.length}
					<ul class="space-y-1 text-sm">
						{#each found as r (r.key)}
							<li class="flex items-center gap-2">
								<span>{r.name}</span> <code class="font-mono text-xs text-muted-foreground">{r.key}</code>
								<Button size="sm" disabled={busy} onclick={() => replace(r.key)}>Use</Button>
							</li>
						{/each}
					</ul>
				{/if}
				{#if failure}<p class="text-sm text-destructive" role="alert">{failure}</p>{/if}
				{#if e.replaced_by_log.length}
					<details class="text-sm">
						<summary class="cursor-pointer text-muted-foreground">History ({e.replaced_by_log.length})</summary>
						<ul class="mt-2 space-y-1">
							{#each e.replaced_by_log as l (l.at + (l.target?.key ?? ''))}
								<li>{l.at.slice(0, 16).replace('T', ' ')} {l.by}: {l.target ? 'replaced by ' + l.target.name : 'cleared'}</li>
							{/each}
						</ul>
					</details>
				{/if}
			</CardContent>
		</Card>
	{/if}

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
							<Table.Cell class="align-top font-medium">{fieldLabel(row.field)}</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#if row.win}
									{#if row.field === 'website' && safeLink(row.win.value)}
										<a class="text-primary hover:underline" href={row.win.value} rel="noopener noreferrer" target="_blank">{row.win.value}</a>
									{:else}{fieldValueText(row.field, row.win.value, e.category_names)}{/if}
								{:else}<span class="text-muted-foreground">—</span>{/if}
							</Table.Cell>
							<Table.Cell class="align-top">
								{#if row.win}<Badge variant="secondary">{sourceLabel(row.win.source)}</Badge>{/if}
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#each row.others as o (o.source + o.value)}
									<div><Badge variant="outline">{sourceLabel(o.source)}</Badge> {fieldValueText(row.field, o.value, e.category_names)}</div>
								{/each}
							</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row><Table.Cell colspan={4} class="text-muted-foreground">No fields.</Table.Cell></Table.Row>
					{/each}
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
					{#if e.cpes?.length}
						<Table.Row>
							<Table.Cell class="align-top font-medium">CPEs</Table.Cell>
							<Table.Cell colspan={3} class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each e.cpes as c (c)}<Badge variant="outline" class="font-mono text-xs">{c}</Badge>{/each}
								</div>
							</Table.Cell>
						</Table.Row>
					{/if}
					{#if e.nmap_aliases?.length}
						<Table.Row>
							<Table.Cell class="align-top font-medium">Nmap aliases</Table.Cell>
							<Table.Cell colspan={3} class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each e.nmap_aliases as a (a)}<Badge variant="outline" class="font-mono text-xs">{a}</Badge>{/each}
								</div>
							</Table.Cell>
						</Table.Row>
					{/if}
				</Table.Body>
			</Table.Root>
		</CardContent>
	</Card>

	{#if e.nmap_entries?.length}
		<Card>
			<CardHeader class="flex flex-row items-center justify-between">
				<CardTitle>Nmap mappings ({e.nmap_entries.length})</CardTitle>
				<Button variant="outline" size="sm" href={'/nmap-mappings?q=' + encodeURIComponent(e.key) + '&ignored=all'}>
					Manage in Nmap mappings
				</Button>
			</CardHeader>
			<CardContent class="p-0">
				{#if nmapError}
					<p class="px-6 pt-3 text-sm text-destructive" role="alert">{nmapError}</p>
				{/if}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Raw Nmap entry</Table.Head>
							<Table.Head>Services</Table.Head>
							<Table.Head>Matches</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head class="text-right">Actions</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each e.nmap_entries as n (n.kind + ':' + n.key)}
							<Table.Row>
								<Table.Cell class="whitespace-normal align-top">
									<div class="flex flex-wrap items-center gap-1.5">
										<Badge variant="outline" class="text-[10px] uppercase">{n.kind === 'cpe' ? 'CPE' : 'Name'}</Badge>
										<span class="font-medium">{n.display_name}</span>
									</div>
									<div class="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">{n.key}</div>
								</Table.Cell>
								<Table.Cell class="whitespace-normal align-top">
									<div class="flex flex-wrap gap-1">
										{#each n.services as svc (svc)}<Badge variant="secondary" class="text-[10px]">{svc}</Badge>{/each}
									</div>
								</Table.Cell>
								<Table.Cell class="align-top text-sm">
									{n.match_count}{#if n.softmatch_count > 0} <span class="text-xs text-muted-foreground">(+{n.softmatch_count} soft)</span>{/if}
								</Table.Cell>
								<Table.Cell class="align-top text-sm">
									<div class="flex flex-wrap items-center gap-1.5">
										<Badge variant={resolutionVariant(n.resolution)}>{resolutionLabel(n.resolution)}</Badge>
										{#if n.approved_via}<span class="text-xs text-muted-foreground">via {n.approved_via}</span>{/if}
										{#if n.ignored}<Badge variant="outline">Ignored: {n.ignore_reason}</Badge>{/if}
									</div>
								</Table.Cell>
								<Table.Cell class="text-right align-top">
									{#if n.approved_product_key === e.key}
										<Button size="sm" variant="ghost" disabled={nmapBusy} onclick={() => unmapNmap(n.kind, n.key)}>Unmap</Button>
									{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</CardContent>
		</Card>
	{/if}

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
							{@const t = relationTarget(r)}
							<Table.Row>
								<Table.Cell>{r.kind}</Table.Cell>
								<Table.Cell>
									{#if t.href}<a class="text-primary hover:underline" href={t.href}>{t.text}</a>{:else}{t.text}{/if}
								</Table.Cell>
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

	<Card>
		<CardHeader><CardTitle>Security</CardTitle></CardHeader>
		<CardContent class="space-y-6">
			{#if !sec}
				<p class="text-sm text-muted-foreground">The security data could not be read.</p>
			{:else}
				<div class="space-y-3">
					<div class="flex flex-wrap items-baseline justify-between gap-2 text-sm">
						<p>{sec.cves.toLocaleString('en-US')} known {sec.cves === 1 ? 'CVE' : 'CVEs'}, {sec.kev.toLocaleString('en-US')} in CISA KEV,
							{#if sec.exploits > 0}
								<a class="text-primary hover:underline" href={vulnsHref({ ...emptyVulnFilters, product: e.key, exploit: '2' }, 1)}>{sec.exploits.toLocaleString('en-US')} with a public exploit</a>
							{:else}0 with a public exploit{/if}
						</p>
						{#if sec.cves > 0}
							<a class="text-primary hover:underline" href={vulnsHref({ ...emptyVulnFilters, product: e.key }, 1)}>See all</a>
						{/if}
					</div>
					{#if sec.newest.length === 0}
						<p class="text-sm text-muted-foreground">
							{e.cpes?.length ? "No CVE is known for this product's CPE." : 'This product has no CPE, so no CVE can be linked to it yet.'}
						</p>
					{:else}
						<Table.Root>
							<Table.Header>
								<Table.Row>
									<Table.Head>CVE</Table.Head>
									<Table.Head>Published</Table.Head>
									<Table.Head>Severity</Table.Head>
									<Table.Head>KEV</Table.Head>
									<Table.Head>Exploit</Table.Head>
									<Table.Head>EPSS</Table.Head>
								</Table.Row>
							</Table.Header>
							<Table.Body>
								{#each sec.newest as c (c.id)}
									<Table.Row><CveCells {c} {host} /></Table.Row>
								{/each}
							</Table.Body>
						</Table.Root>
					{/if}
				</div>
				{#each sec.eol as p (p.name)}
					<div class="space-y-2">
						<h3 class="text-sm font-medium">
							End of life: <a class="text-primary hover:underline" href={'/end-of-life/' + encodeURIComponent(p.name)}>{p.label}</a>
						</h3>
						<EolReleases releases={p.releases} />
					</div>
				{/each}
			{/if}
		</CardContent>
	</Card>
</div>
