<script lang="ts">
	import { goto } from '$app/navigation';
	import { untrack } from 'svelte';
	import X from '@lucide/svelte/icons/x';
	import CveCells from './CveCells.svelte';
	import FacetFilter from './FacetFilter.svelte';
	import TableToolbar from './TableToolbar.svelte';
	import SortMenuHead from './SortMenuHead.svelte';
	import VulnSearch from './VulnSearch.svelte';
	import { Badge } from '$ui/badge';
	import { Button } from '$ui/button';
	import { Card } from '$ui/card';
	import * as Table from '$ui/table';
	import { EXPLOIT_CHOICES } from './exploits';
	import { countText, vulnsFiltered, vulnsReset } from './toolbar';
	import { NAMES_NOT_BUILT, asking, emptyNote, emptyVulnFilters, headState, isPinned, menuItems, nameChips, namesNotBuilt, navigateFrom, newestFilters, settled, shownSort, sortWords, vulnsHref, withSort, type PendingNav, type VulnFilters } from './vulns';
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
		{ value: 'critical', label: 'Critical' },
		{ value: 'high', label: 'High' },
		{ value: 'medium', label: 'Medium' },
		{ value: 'low', label: 'Low' },
		{ value: 'none', label: 'None (0.0)' },
		{ value: 'unscored', label: 'Not scored' }
	];
	let toolbar = $state<HTMLElement | null>(null);

	// One pending state: every navigation of the list is built from the newest state asked for (the last
	// address this list asked for, or the loaded one when nothing is pending) plus what the field holds, so
	// a facet pressed while an id is typed keeps the id, and the id's navigation keeps the facet. Any
	// navigation cancels the typing delay of the field (it carries the field's id itself).
	let text = $state(untrack(() => filters.q));
	let field = $state<{ navigated: () => void; clear: () => void } | null>(null);
	let pending = $state<PendingNav | null>(null);
	const newest = $derived(newestFilters(f, pending));
	const loadedHref = $derived(href(f, 1));
	$effect(() => {
		const loaded = loadedHref;
		untrack(() => {
			pending = settled(pending, loaded, pending ? href(pending.filters, 1) : '');
		});
	});
	function nav(act: (x: VulnFilters) => VulnFilters, options: { replace?: boolean; reset?: boolean } = {}) {
		const next = navigateFrom(f, pending, text, act);
		const to = href(next, 1);
		field?.navigated();
		pending = asking(pending, next, to);
		void goto(to, options);
	}
	function go(next: Partial<VulnFilters>) {
		nav((x) => ({ ...x, ...next }));
	}
	// a sort press writes the sort into the address (also the built-in one); the focus stays on the control
	function sortTo(next: VulnSort) {
		nav((x) => withSort(x, next), { reset: false });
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
	const filtered = $derived(vulnsFiltered(f));
	function reset() {
		field?.clear();
		text = '';
		nav((x) => vulnsReset(x));
	}
	const chips = $derived(nameChips(f, list.names));
	const pinnedNow = $derived(isPinned(shown, pinned));
</script>

{#snippet head(label: string, col: string, note = '')}
	<SortMenuHead {label} {note} state={headState(shown, col)} items={menuItems(shown, col)} words={sortWords(shown)} pinned={pinnedNow} busy={pinBusy} onchange={sortTo} onpin={togglePin} />
{/snippet}

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Vulnerabilities</h1>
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

	<!-- the same toolbar as the other tables; the names search keeps its suggestions panel below its field -->
	<div bind:this={toolbar} class="space-y-3">
		<TableToolbar {filtered} count={countText(list.total, list.total, 'CVE', 'CVEs', false)} onreset={reset}>
			{#snippet search()}<VulnSearch bind:this={field} bind:text filters={f} current={newest} {host} within={toolbar} onnavigate={(replace) => nav((x) => x, { replace, reset: false })} />{/snippet}
			<FacetFilter title="Severity" single options={severities} selected={f.severity ? [f.severity] : []} onchange={(v) => go({ severity: v[0] ?? '' })} />
			<FacetFilter title="Exploit evidence" single options={EXPLOIT_CHOICES.filter((c) => c.value !== '')} selected={f.exploit ? [f.exploit] : []} onchange={(v) => go({ exploit: v[0] ?? '' })} />
			<FacetFilter title="KEV" single options={[{ value: '1', label: 'In CISA KEV' }]} selected={f.kev ? ['1'] : []} onchange={(v) => go({ kev: v.length > 0 })} />
			<FacetFilter title="Catalogue" single options={[{ value: '1', label: 'Of catalogue products' }]} selected={f.linked ? ['1'] : []} onchange={(v) => go({ linked: v.length > 0 })} />
		</TableToolbar>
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
	</div>

	{#if namesNotBuilt(f, list.names)}
		<p class="text-sm text-muted-foreground">
			{NAMES_NOT_BUILT} <a class="text-primary underline underline-offset-2" href={host.paths.lists}>{host.paths.listsLabel}</a>
		</p>
	{/if}

	{#if pinError}<p class="text-sm text-destructive" role="alert">{pinError}</p>{/if}

	<Card class="p-0">
		<Table.Root>
			<Table.Header>
				<Table.Row>
					{@render head('CVE', 'cve')}
					{@render head('Published', 'published')}
					{@render head('Severity', 'severity', 'CVEs without a score come last, in either direction.')}
					<Table.Head>KEV</Table.Head>
					<Table.Head>Exploit</Table.Head>
					{@render head('EPSS', 'epss', 'CVEs without an EPSS score come last, in either direction.')}
					<Table.Head>Products</Table.Head>
					<Table.Head>Title</Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#if list.items.length === 0}
					{@const note = emptyNote('cve', list.total, filtered, href(f, 1), href(emptyVulnFilters, 1), host.paths.lists, host.paths.listsLabel, host.notLoaded)}
					<Table.Row>
						<Table.Cell colspan={8} class="p-6 whitespace-normal text-muted-foreground">
							{note.text} <a class="text-primary underline underline-offset-2" href={note.href}>{note.label}</a>
						</Table.Cell>
					</Table.Row>
				{/if}
				{#each list.items as c (c.id)}
					<Table.Row>
						<CveCells {c} {host} />
						<Table.Cell class="align-top whitespace-normal">
							<div class="flex flex-wrap gap-x-2">
								{#each c.products ?? [] as p (p.key)}{#if host.paths.product}<a class="text-primary hover:underline" href={host.paths.product(p.key)}>{p.name}</a>{:else}<span>{p.name}</span>{/if}{/each}
							</div>
						</Table.Cell>
						<Table.Cell class="min-w-96 whitespace-normal align-top">
							<span class="line-clamp-2" title={c.title || c.summary}>{c.title || c.summary}</span>
						</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={href(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={href(f, list.page + 1)}>Next</Button>
	</div>
</div>
