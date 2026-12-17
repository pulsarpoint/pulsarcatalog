<script lang="ts">
	import { goto } from '$app/navigation';
	import X from '@lucide/svelte/icons/x';
	import CveCells from './CveCells.svelte';
	import FilterSelect from './FilterSelect.svelte';
	import SortMenuHead from './SortMenuHead.svelte';
	import VulnSearch from './VulnSearch.svelte';
	import { Badge } from '$ui/badge';
	import { Button } from '$ui/button';
	import { Card } from '$ui/card';
	import { Checkbox } from '$ui/checkbox';
	import { Label } from '$ui/label';
	import * as Table from '$ui/table';
	import { EXPLOIT_CHOICES } from './exploits';
	import { NAMES_NOT_BUILT, emptyNote, emptyVulnFilters, isPinned, nameChips, namesNotBuilt, shownSort, vulnsHref, withSort, type VulnFilters } from './vulns';
	import type { CveList, SecuiHost, VulnSort } from './types';

	let { list, filters, pinned, host }: { list: CveList; filters: VulnFilters; pinned: VulnSort | null; host: SecuiHost } = $props();

	const f = $derived(filters);
	const sum = $derived(list.summary);
	const base = $derived(host.paths.vulns);
	const href = (x: VulnFilters, page: number) => vulnsHref(x, page, base);
	// the sort shown: the address's, else the pinned one, else the newest first
	const shown = $derived(shownSort(filters, pinned));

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
		void goto(href({ ...f, ...next }, page));
	}
	// a sort press writes the sort into the address (also the built-in one); the focus stays on the control
	function sortTo(next: VulnSort) {
		void goto(href(withSort(f, next), 1), { reset: false });
	}

	// the pin: pins the sort shown, or unpins it when it is the pinned one; then the signed-in user
	// (and its preferences) is loaded again, which loads the list again
	let pinBusy = $state(false);
	let pinError = $state('');
	async function togglePin() {
		const unpin = isPinned(shown, pinned);
		pinBusy = true;
		pinError = '';
		try {
			if (unpin) await host.api.unpinVulnSort();
			else await host.api.pinVulnSort(shown);
			await host.reloadMe();
		} catch (e) {
			pinError = host.errorText(e) || (unpin ? 'The sort could not be unpinned.' : 'The sort could not be pinned.');
		} finally {
			pinBusy = false;
		}
	}

	// the order is no filter
	const filtered = $derived(href({ ...f, sort: '', dir: '', then: '', thendir: '' }, 1) !== base);
	const chips = $derived(nameChips(f, list.names));
	const pinnedNow = $derived(isPinned(shown, pinned));
</script>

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

	<!-- overflow-visible: the suggestions of the search box hang below the card -->
	<Card class="gap-4 overflow-visible p-4">
		<VulnSearch filters={f} {host} />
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
		{#if f.product || chips.length}
			<div class="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
				{#if f.product}
					<Badge variant="secondary">
						Product {f.product}
						<a class="ml-1 hover:text-foreground" href={href({ ...f, product: '' }, 1)} aria-label="Remove the product filter"><X class="size-3.5" aria-hidden="true" /></a>
					</Badge>
				{/if}
				{#each chips as c (href(c.remove, 1))}
					<Badge variant="secondary">
						{c.label}
						<!-- the list is loaded on a press, not on hover (as the name links of a CVE's page) -->
						<a class="ml-1 hover:text-foreground" href={href(c.remove, 1)} aria-label={'Remove ' + c.label} data-sveltekit-preload-data="tap"><X class="size-3.5" aria-hidden="true" /></a>
					</Badge>
				{/each}
			</div>
		{/if}
	</Card>

	{#if namesNotBuilt(f, list.names)}
		<p class="text-sm text-muted-foreground">
			{NAMES_NOT_BUILT} <a class="text-primary underline underline-offset-2" href={host.paths.lists}>{host.paths.listsLabel}</a>
		</p>
	{/if}

	{#if pinError}<p class="text-sm text-destructive" role="alert">{pinError}</p>{/if}

	<Card class="p-0">
		{#if list.items.length === 0}
			{@const note = emptyNote('cve', list.total, filtered, href(f, 1), href(emptyVulnFilters, 1), host.paths.lists, host.paths.listsLabel)}
			<div class="p-6 text-sm">
				<p class="text-muted-foreground">
					{note.text} <a class="text-primary underline underline-offset-2" href={note.href}>{note.label}</a>
				</p>
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<SortMenuHead label="CVE" col="cve" sort={shown} pinned={pinnedNow} busy={pinBusy} onchange={sortTo} onpin={togglePin} />
						<SortMenuHead label="Published" col="published" sort={shown} pinned={pinnedNow} busy={pinBusy} onchange={sortTo} onpin={togglePin} />
						<SortMenuHead label="Severity" col="severity" sort={shown} pinned={pinnedNow} busy={pinBusy} onchange={sortTo} onpin={togglePin} />
						<Table.Head>KEV</Table.Head>
						<Table.Head>Exploit</Table.Head>
						<SortMenuHead label="EPSS" col="epss" sort={shown} pinned={pinnedNow} busy={pinBusy} onchange={sortTo} onpin={togglePin} />
						<Table.Head>Products</Table.Head>
						<Table.Head>Title</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as c (c.id)}
						<Table.Row>
							<CveCells {c} {host} />
							<Table.Cell class="align-top whitespace-normal">
								<div class="flex flex-wrap gap-x-2">
									{#each c.products ?? [] as p (p.key)}{#if host.paths.product}<a class="text-primary hover:underline" href={host.paths.product(p.key)}>{p.name}</a>{:else}<span>{p.name}</span>{/if}{/each}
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
		<Button variant="outline" disabled={list.page <= 1} href={href(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={href(f, list.page + 1)}>Next</Button>
	</div>
</div>
