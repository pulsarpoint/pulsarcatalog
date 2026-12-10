<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { emptyVulnFilters, epssPercent, scoreSourceLabel, severityLabel, vulnsHref, type VulnFilters } from '#lib/security.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	const sum = $derived(data.list.summary);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	const num = (n: number) => n.toLocaleString('en-US');
	const when = (t: string | null) => (t ? new Date(t).toLocaleString() : '—');

	const severities = [
		{ value: '', label: 'Any' },
		{ value: 'critical', label: 'Critical' },
		{ value: 'high', label: 'High' },
		{ value: 'medium', label: 'Medium' },
		{ value: 'low', label: 'Low' },
		{ value: 'none', label: 'None (0.0)' },
		{ value: 'unscored', label: 'Not scored' }
	];
	const sorts = [
		{ value: '', label: 'Newest' },
		{ value: 'epss', label: 'Highest EPSS' }
	];

	function go(next: Partial<VulnFilters>, page = 1) {
		void goto(vulnsHref({ ...f, ...next }, page));
	}
	const filtered = $derived(vulnsHref(f, 1) !== '/vulnerabilities');
	const cpeChip = $derived(f.cpe_vendor ? `${f.cpe_vendor} ${f.cpe_product}` : '');
</script>

<svelte:head><title>Vulnerabilities - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Vulnerabilities</h1>
		<p class="text-sm text-muted-foreground">{num(list.total)} {list.total === 1 ? 'CVE' : 'CVEs'}</p>
	</div>

	<div class="grid grid-cols-2 gap-3 sm:max-w-3xl sm:grid-cols-4">
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Published</span>
			<span class="text-2xl font-semibold tabular">{num(sum.published)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">With CPE data in NVD</span>
			<span class="text-2xl font-semibold tabular">{num(sum.with_cpe)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">In CISA KEV</span>
			<span class="text-2xl font-semibold tabular">{num(sum.in_kev)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Of catalogue products</span>
			<span class="text-2xl font-semibold tabular">{num(sum.linked)}</span>
		</Card>
	</div>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input class="max-w-sm" placeholder="CVE-2024-6387" aria-label="CVE id" bind:value={q} />
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect label="Severity" value={f.severity} options={severities} onchange={(v) => go({ severity: v })} />
			<FilterSelect label="Sort by" value={f.sort} options={sorts} onchange={(v) => go({ sort: v })} />
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-kev" checked={f.kev} onCheckedChange={(v) => go({ kev: v === true })} />
				<Label for="flag-kev">In CISA KEV</Label>
			</div>
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-linked" checked={f.linked} onCheckedChange={(v) => go({ linked: v === true })} />
				<Label for="flag-linked">Of catalogue products</Label>
			</div>
		</div>
		{#if f.product || cpeChip}
			<div class="flex flex-wrap gap-2 text-sm">
				{#if f.product}
					<Badge variant="secondary">
						Product {f.product}
						<a class="ml-1 hover:underline" href={vulnsHref({ ...f, product: '' }, 1)} aria-label="Remove the product filter">Remove</a>
					</Badge>
				{/if}
				{#if cpeChip}
					<Badge variant="secondary">
						CPE {cpeChip}
						<a class="ml-1 hover:underline" href={vulnsHref({ ...f, cpe_part: '', cpe_vendor: '', cpe_product: '' }, 1)} aria-label="Remove the CPE filter">Remove</a>
					</Badge>
				{/if}
			</div>
		{/if}
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				<p>No CVE matches.</p>
				{#if sum.published === 0}
					<p class="text-muted-foreground">
						The CVE list has not been imported yet. <a class="text-primary underline underline-offset-2" href="/imports">Go to Imports</a>
					</p>
				{:else if filtered}
					<a class="text-primary underline underline-offset-2" href={vulnsHref(emptyVulnFilters, 1)}>Clear the filters</a>
				{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>CVE</Table.Head>
						<Table.Head>Published</Table.Head>
						<Table.Head>Severity</Table.Head>
						<Table.Head>KEV</Table.Head>
						<Table.Head>EPSS</Table.Head>
						<Table.Head>Products</Table.Head>
						<Table.Head>Title</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as c (c.id)}
						<Table.Row>
							<Table.Cell class="align-top"><a class="font-medium text-primary hover:underline" href={'/vulnerabilities/' + encodeURIComponent(c.id)}>{c.id}</a></Table.Cell>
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
							<Table.Cell class="align-top tabular">{epssPercent(c.epss)}</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								<div class="flex flex-wrap gap-x-2">
									{#each c.products ?? [] as p (p.key)}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(p.key)}>{p.name}</a>{/each}
								</div>
							</Table.Cell>
							<Table.Cell class="max-w-md whitespace-normal align-top">
								<span class="line-clamp-2">{c.title || c.summary}</span>
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={vulnsHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={vulnsHref(f, list.page + 1)}>Next</Button>
	</div>
</div>
