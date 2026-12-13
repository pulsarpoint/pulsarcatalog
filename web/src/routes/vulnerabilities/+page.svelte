<script lang="ts">
	import { goto } from '$app/navigation';
	import CveCells from '#lib/components/CveCells.svelte';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import NameSearch from '#lib/components/NameSearch.svelte';
	import SortHead from '#lib/components/SortHead.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { EXPLOIT_CHOICES } from '#lib/exploits.js';
	import { NAMES_NOT_BUILT, emptyNote, emptyVulnFilters, nameChips, namesNotBuilt, sortHead, vulnsHref, type VulnFilters } from '#lib/security.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	const sum = $derived(data.list.summary);
	let q = $state('');
	let nameRow = $state<HTMLElement | null>(null);
	$effect(() => {
		q = data.filters.q;
	});

	const num = (n: number) => n.toLocaleString('en-US');

	const severities = [
		{ value: '', label: 'Any' },
		{ value: 'critical', label: 'Critical' },
		{ value: 'high', label: 'High' },
		{ value: 'medium', label: 'Medium' },
		{ value: 'low', label: 'Low' },
		{ value: 'none', label: 'None (0.0)' },
		{ value: 'unscored', label: 'Not scored' }
	];
	function go(next: Partial<VulnFilters>, page = 1) {
		void goto(vulnsHref({ ...f, ...next }, page));
	}
	// the order is no filter
	const filtered = $derived(vulnsHref({ ...f, sort: '', dir: '' }, 1) !== '/vulnerabilities');
	const chips = $derived(nameChips(f, data.list.names));
</script>

<svelte:head><title>Vulnerabilities - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Vulnerabilities</h1>
		<p class="text-sm text-muted-foreground">{num(list.total)} {list.total === 1 ? 'CVE' : 'CVEs'}</p>
	</div>

	<div class="grid grid-cols-2 gap-3 sm:max-w-4xl sm:grid-cols-5">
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
			<span class="text-xs text-muted-foreground">With a public exploit</span>
			<span class="text-2xl font-semibold tabular">{num(sum.with_exploit)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Of catalogue products</span>
			<span class="text-2xl font-semibold tabular">{num(sum.linked)}</span>
		</Card>
	</div>

	<!-- overflow-visible: the vendor-or-product suggestions hang below the card -->
	<Card class="gap-4 overflow-visible p-4">
		<!-- the two text fields on one row (wrapped on a narrow screen); the name field is outside the
		     CVE id form, so Enter in it submits nothing. The row is the width its suggestions may take. -->
		<div class="flex flex-wrap items-end gap-x-6 gap-y-3" bind:this={nameRow}>
			<form
				class="flex w-full items-end gap-2 sm:w-auto"
				onsubmit={(e) => {
					e.preventDefault();
					go({ q: q.trim() });
				}}
			>
				<label class="block min-w-0 flex-1 space-y-1 text-sm sm:w-56 sm:flex-none">
					<span class="block text-muted-foreground">CVE id</span>
					<Input placeholder="CVE-2024-6387" bind:value={q} />
				</label>
				<Button type="submit">Search</Button>
			</form>
			<NameSearch filters={f} within={nameRow} />
		</div>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect label="Severity" value={f.severity} options={severities} onchange={(v) => go({ severity: v })} />
			<FilterSelect label="Exploit evidence" value={f.exploit} options={EXPLOIT_CHOICES} onchange={(v) => go({ exploit: v })} />
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-kev" checked={f.kev} onCheckedChange={(v) => go({ kev: v === true })} />
				<Label for="flag-kev">In CISA KEV</Label>
			</div>
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-linked" checked={f.linked} onCheckedChange={(v) => go({ linked: v === true })} />
				<Label for="flag-linked">Of catalogue products</Label>
			</div>
		</div>
		{#if f.product || chips.length > 0}
			<div class="flex flex-wrap gap-2 text-sm">
				{#if f.product}
					<Badge variant="secondary">
						Product {f.product}
						<a class="ml-1 hover:underline" href={vulnsHref({ ...f, product: '' }, 1)} aria-label="Remove the product filter">Remove</a>
					</Badge>
				{/if}
				{#each chips as c (vulnsHref(c.remove, 1))}
					<Badge variant="secondary">
						{c.label}
						<!-- the list is loaded on a press, not on hover (as the name links of a CVE's page) -->
						<a class="ml-1 hover:underline" href={vulnsHref(c.remove, 1)} aria-label={'Remove ' + c.label} data-sveltekit-preload-data="tap">Remove</a>
					</Badge>
				{/each}
			</div>
		{/if}
	</Card>

	{#if namesNotBuilt(f, list.names)}
		<p class="text-sm text-muted-foreground">
			{NAMES_NOT_BUILT} <a class="text-primary underline underline-offset-2" href="/imports">Imports</a>
		</p>
	{/if}

	<Card class="p-0">
		{#if list.items.length === 0}
			{@const note = emptyNote('cve', list.total, filtered, vulnsHref(f, 1), vulnsHref(emptyVulnFilters, 1))}
			<div class="p-6 text-sm">
				<p class="text-muted-foreground">
					{note.text} <a class="text-primary underline underline-offset-2" href={note.href}>{note.label}</a>
				</p>
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<SortHead label="CVE" head={sortHead(f, 'cve')} />
						<SortHead label="Published" head={sortHead(f, 'published')} />
						<SortHead label="Severity" head={sortHead(f, 'severity')} />
						<Table.Head>KEV</Table.Head>
						<Table.Head>Exploit</Table.Head>
						<SortHead label="EPSS" head={sortHead(f, 'epss')} />
						<Table.Head>Products</Table.Head>
						<Table.Head>Title</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as c (c.id)}
						<Table.Row>
							<CveCells {c} />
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
