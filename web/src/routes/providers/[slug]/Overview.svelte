<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { safeLink } from '#lib/entries.js';
	import {
		emptyRangeFilters, providerRangesHref, RULE_KINDS, rangeCountsLine, ruleCells, ruleSectionCount, rulesTotal, serviceAnchors,
		type ProviderDetail
	} from '#lib/providers.js';

	// A provider's page: its header facts, its services and each service's rules.
	let { p }: { p: ProviderDetail } = $props();

	// one anchor per service, unique even when the document lists a key twice; also the loops' keys
	const anchors = $derived(serviceAnchors(p.services.map((s) => s.service_key)));
	const text = (v: unknown) => (v === undefined || v === null || v === '' ? '' : String(v));
	const statusVariant = (s: string) => (s === 'removed' ? 'destructive' : s === 'active' ? 'outline' : 'secondary');
	const rangesHref = (service: string) => providerRangesHref(p.slug, { ...emptyRangeFilters, service }, 1);
</script>

<div class="space-y-6">
	<Card>
		<CardHeader><CardTitle>Provider</CardTitle></CardHeader>
		<CardContent class="p-0">
			<Table.Root>
				<Table.Body>
					<Table.Row>
						<Table.Cell class="w-48 align-top font-medium">Website</Table.Cell>
						<Table.Cell class="whitespace-normal break-all">
							{#if p.website && safeLink(p.website)}
								<a class="text-primary hover:underline" href={p.website} rel="noopener noreferrer" target="_blank">{p.website}</a>
							{:else}{p.website || '—'}{/if}
						</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">Country</Table.Cell>
						<Table.Cell>{p.country || '—'}</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">Aliases</Table.Cell>
						<Table.Cell class="whitespace-normal">
							<div class="flex flex-wrap gap-1">{#each p.aliases as a (a)}<Badge variant="outline">{a}</Badge>{:else}—{/each}</div>
						</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">Provider keys</Table.Cell>
						<Table.Cell class="whitespace-normal">
							<div class="flex flex-wrap gap-1">
								{#each p.provider_keys as k (k)}<Badge variant="outline" class="font-mono">{k}</Badge>{:else}—{/each}
							</div>
						</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">Totals</Table.Cell>
						<Table.Cell class="tabular">
							{p.service_count}
							{p.service_count === 1 ? 'service' : 'services'}, {rulesTotal(p.rule_count, p.removed_rule_count)}; address ranges: {rangeCountsLine(
								p.ranges
							)}
						</Table.Cell>
					</Table.Row>
				</Table.Body>
			</Table.Root>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Services ({p.services.length})</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if p.services.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">This provider lists no service.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Service</Table.Head>
							<Table.Head>Types</Table.Head>
							<Table.Head class="text-right">Active rules</Table.Head>
							<Table.Head class="text-right">Active ranges</Table.Head>
							<Table.Head>Catalogue entry</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each p.services as s, i (anchors[i])}
							<Table.Row>
								<Table.Cell class="whitespace-normal">
									<a class="font-medium text-primary hover:underline" href={'#' + anchors[i]}>{s.display_name || s.service_key}</a>
									{#if s.removed_at}<Badge class="ml-2" variant="destructive">Removed</Badge>{/if}
									<div class="font-mono text-xs text-muted-foreground">{s.service_key}</div>
								</Table.Cell>
								<Table.Cell class="whitespace-normal">
									<div class="flex flex-wrap gap-1">{#each s.service_types as t (t)}<Badge variant="secondary">{t}</Badge>{:else}—{/each}</div>
								</Table.Cell>
								<Table.Cell class="text-right tabular">{s.rule_count}</Table.Cell>
								<Table.Cell class="text-right whitespace-normal">
									<span class="tabular">{s.active_ranges || '—'}</span>
									{#if s.ranges && s.ranges.missing > 0}<div class="text-xs text-muted-foreground">{s.ranges.missing} missing</div>{/if}
									{#if s.ranges}<div><a class="text-xs text-primary hover:underline" href={rangesHref(s.service_key)}>Address ranges</a></div>{/if}
								</Table.Cell>
								<Table.Cell class="whitespace-normal">
									{#if s.entry}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(s.entry.key)}>{s.entry.name}</a>{:else}—{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	{#each p.services as s, i (anchors[i])}
		{@const kinds = RULE_KINDS.filter((k) => (s.rules[k.key] ?? []).length > 0)}
		<Card id={anchors[i]} class="scroll-mt-4">
			<CardHeader>
				<CardTitle class="flex flex-wrap items-center gap-2">
					{s.display_name || s.service_key}
					{#if s.removed_at}<Badge variant="destructive">Removed {s.removed_at}</Badge>{/if}
				</CardTitle>
				<code class="font-mono text-xs text-muted-foreground">{s.service_key}</code>
			</CardHeader>
			<CardContent class="space-y-4">
				<dl class="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
					<dt class="text-muted-foreground">Types</dt>
					<dd class="flex flex-wrap gap-1">{#each s.service_types as t (t)}<Badge variant="secondary">{t}</Badge>{:else}—{/each}</dd>
					<dt class="text-muted-foreground">Traits</dt>
					<dd class="flex flex-wrap gap-1">{#each s.traits as t (t)}<Badge variant="outline">{t}</Badge>{:else}—{/each}</dd>
					<dt class="text-muted-foreground">Technology</dt>
					<dd>{s.technology || '—'}</dd>
					<dt class="text-muted-foreground">Catalogue entry</dt>
					<dd>
						{#if s.entry}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(s.entry.key)}>{s.entry.name}</a>
							<span class="font-mono text-xs text-muted-foreground">{s.entry.key}</span>{:else}—{/if}
					</dd>
					<dt class="text-muted-foreground">Address ranges</dt>
					<dd>
						{#if s.ranges}
							<span class="tabular">{rangeCountsLine(s.ranges)}</span>{#if s.feeds.length}<span class="text-muted-foreground">, from {s.feeds.join(', ')}</span>{/if}
							· <a class="text-primary hover:underline" href={rangesHref(s.service_key)}>Address ranges</a>
						{:else}—{/if}
					</dd>
					{#if s.legacy_keys.length}
						<dt class="text-muted-foreground">Legacy keys</dt>
						<dd class="flex flex-wrap gap-1">{#each s.legacy_keys as k (k)}<Badge variant="outline" class="font-mono">{k}</Badge>{/each}</dd>
					{/if}
					{#if s.guidance?.help_url}
						<dt class="text-muted-foreground">Setup help</dt>
						<dd class="break-all">
							{#if safeLink(s.guidance.help_url)}
								<a class="text-primary hover:underline" href={s.guidance.help_url} rel="noopener noreferrer" target="_blank">{s.guidance.help_url}</a>
							{:else}{s.guidance.help_url}{/if}
						</dd>
					{/if}
					{#if s.guidance?.host_hint}
						<dt class="text-muted-foreground">Host names</dt>
						<dd>{s.guidance.host_hint}</dd>
					{/if}
					{#if s.guidance?.spf_include}
						<dt class="text-muted-foreground">SPF include</dt>
						<dd><code class="font-mono text-xs">{s.guidance.spf_include}</code></dd>
					{/if}
					{#if s.guidance?.fix_text}
						<dt class="text-muted-foreground">Setup advice</dt>
						<dd class="whitespace-pre-line">{s.guidance.fix_text}</dd>
					{/if}
				</dl>

				{#each kinds as k (k.key)}
					{@const rules = s.rules[k.key]}
					<section class="space-y-2">
						<h3 class="text-sm font-medium">{k.label} <span class="text-muted-foreground">{ruleSectionCount(rules)}</span></h3>
						<div class="rounded-md border">
							<Table.Root>
								<Table.Header>
									<Table.Row>
										{#each k.columns as c (c.field)}<Table.Head>{c.label}</Table.Head>{/each}
										<Table.Head>Status</Table.Head>
										<Table.Head>Source</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each rules as r, i (i)}
										{@const cells = ruleCells(k, r)}
										<Table.Row class={r.status === 'removed' ? 'text-muted-foreground' : ''}>
											{#each k.columns as c, j (c.field)}
												<Table.Cell class="max-w-md whitespace-normal [overflow-wrap:anywhere]">
													{#if c.mono && cells[j] !== '—'}<code class="font-mono text-xs">{cells[j]}</code>{:else}{cells[j]}{/if}
												</Table.Cell>
											{/each}
											<Table.Cell>
												{#if text(r.status)}<Badge variant={statusVariant(text(r.status))}>{text(r.status)}</Badge>{:else}—{/if}
											</Table.Cell>
											<Table.Cell class="whitespace-normal text-xs">
												{text(r.source) || '—'}{#if text(r.collector)}<span class="text-muted-foreground"> · {text(r.collector)}</span>{/if}
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						</div>
					</section>
				{:else}
					<p class="text-sm text-muted-foreground">No rule.</p>
				{/each}
			</CardContent>
		</Card>
	{/each}
</div>
