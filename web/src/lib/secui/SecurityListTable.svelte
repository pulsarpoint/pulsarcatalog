<script lang="ts">
	// One security list as a data table, described by its definition (lists.ts) and answered by the
	// server: search, faceted filters, sortable headers, paging. The server searches, filters, sorts
	// and pages; the address keeps the state (the route's load reads it into `state`), so a view can
	// be linked. Typing replaces the address 300 ms after the last key (at once on Enter); a facet, a
	// sort or a page pushes a new one. Display only.
	import { goto } from '$app/navigation';
	import { onDestroy, untrack } from 'svelte';
	import ExploitBadge from './ExploitBadge.svelte';
	import FacetFilter from './FacetFilter.svelte';
	import SortMenuHead from './SortMenuHead.svelte';
	import TableToolbar from './TableToolbar.svelte';
	import { addressChange } from './toolbar';
	import { Badge } from '$ui/badge';
	import { Button } from '$ui/button';
	import { Card } from '$ui/card';
	import * as Table from '$ui/table';
	import { exploitLink } from './exploits';
	import { facetOptions, isFiltered, listHeadState, listHref, listMenuItems, listReset, listSortWords, rowsText, sortNote, type ListColumn, type ListDef, type ListSort, type ListState } from './lists';
	import type { ListPage, ListRow, SecuiHost } from './types';
	import { epssPercent, severityLabel } from './vulns';

	// the prop is called state; the local name keeps clear of the $state rune
	let { def, data, state: address, host }: { def: ListDef; data: ListPage; state: ListState; host: SecuiHost } = $props();

	const base = $derived(host.paths.securityList(def.key));

	// The field holds what is typed; the address follows 300 ms after the last key. Any change of the
	// address that the table did not make itself (a link, a header sort, the back button, another list)
	// cancels the pending typing and shows the address's q.
	const WRITE_DELAY_MS = 300;
	let text = $state(untrack(() => address.q));
	let written = untrack(() => address.q);
	let timer: ReturnType<typeof setTimeout> | undefined;
	let own: string | undefined;
	const here = $derived(listHref(def, address, base));
	$effect(() => {
		const href = here;
		const q = address.q;
		untrack(() => {
			const r = addressChange(href, own, q, written, timer !== undefined);
			own = r.own;
			if (r.cancel) {
				clearTimeout(timer);
				timer = undefined;
			}
			if (r.text !== null) {
				written = r.text;
				text = r.text;
			}
		});
	});
	onDestroy(() => clearTimeout(timer));

	const view = $derived<ListState>({ ...address, q: text });
	const filtered = $derived(isFiltered(view));
	// nothing is imported: the LOADED answer (the address's own search and facets, never the typed text) has no
	// filter and no row, so clearing the field after a search with no row keeps the toolbar and its focus
	const empty = $derived(data.total === 0 && !isFiltered(address));

	function nav(href: string, replace = false) {
		own = href;
		void goto(href, { replace, reset: false });
	}
	function type(replace = true) {
		clearTimeout(timer);
		timer = setTimeout(() => {
			timer = undefined;
			written = text;
			nav(listHref(def, { ...view, page: 1 }, base), replace);
		}, WRITE_DELAY_MS);
	}
	function enter() {
		clearTimeout(timer);
		timer = undefined;
		written = text;
		nav(listHref(def, { ...view, page: 1 }, base), true);
	}
	// a facet or a sort: pushes the address, with the text as it is now
	function go(next: Partial<ListState>, page = 1) {
		clearTimeout(timer);
		timer = undefined;
		written = text;
		nav(listHref(def, { ...view, ...next, page }, base));
	}
	function sortTo(sort: ListSort) {
		go({ sort });
	}
	// no search, no facet, the first page; the order stays
	function reset() {
		clearTimeout(timer);
		timer = undefined;
		text = '';
		written = '';
		nav(listHref(def, listReset(view), base));
	}

	const str = (v: ListRow[string] | undefined) => (typeof v === 'string' && v !== '' ? v : null);
</script>

{#snippet head(col: ListColumn)}
	{@const note = sortNote(col)}
	{#if col.sort}
		<SortMenuHead
			label={col.label}
			{note}
			state={listHeadState(def, view.sort, col.sort)}
			items={listMenuItems(def, view.sort, col.sort)}
			words={listSortWords(def, view.sort)}
			canPin={false}
			onchange={sortTo}
		/>
	{:else}
		<Table.Head>{col.label}</Table.Head>
	{/if}
{/snippet}

{#snippet cell(col: ListColumn, row: ListRow)}
	{@const v = row[col.key]}
	{#if col.kind === 'cve'}
		<a class="font-medium text-primary hover:underline" href={host.paths.cve(String(v))}>{v}</a>
	{:else if col.kind === 'time'}
		{#if str(v)}{new Date(String(v)).toLocaleString()}{:else}—{/if}
	{:else if col.kind === 'severity'}
		{@const sev = str(row.severity)}
		{@const score = typeof row.score === 'number' ? row.score : null}
		{#if sev || score !== null}
			<span class="whitespace-nowrap">
				<Badge variant={sev === 'critical' || sev === 'high' ? 'destructive' : 'secondary'}>{severityLabel(sev ?? '')}</Badge>
				{#if score !== null}<span class="tabular">{score.toFixed(1)}</span>{/if}
			</span>
		{:else}—{/if}
	{:else if col.kind === 'percent'}
		<span class="tabular">{epssPercent(typeof v === 'number' ? v : null)}</span>
	{:else if col.kind === 'level'}
		<ExploitBadge level={typeof v === 'number' ? v : 0} />
	{:else if col.kind === 'link'}
		{@const link = exploitLink(str(v) ?? '')}
		{#if link}<a class="text-primary hover:underline" href={link} target="_blank" rel="noopener noreferrer">Open</a>{:else}—{/if}
	{:else if col.kind === 'ransomware'}
		{#if v === true}<Badge variant="destructive">Known</Badge>{:else}Unknown{/if}
	{:else if col.long}
		{#if str(v)}<span class="line-clamp-2 min-w-96 whitespace-normal" title={String(v)}>{v}</span>{:else}—{/if}
	{:else}
		{str(v) ?? '—'}
	{/if}
{/snippet}

<div class="space-y-4">
	<h1 class="text-xl font-semibold">{def.title}</h1>

	{#if empty}
		<Card class="p-0">
			<div class="p-6 text-sm">
				<p class="text-muted-foreground">
					{host.notLoaded || 'Nothing is imported for this list yet.'} <a class="text-primary underline underline-offset-2" href={host.paths.lists}>Go to {host.paths.listsLabel}</a>
				</p>
			</div>
		</Card>
	{:else}
		<TableToolbar bind:text placeholder={def.placeholder} label={def.searchLabel} {filtered} count={rowsText(data.total)} oninput={() => type()} onenter={enter} onreset={reset}>
			{#each def.facets as f (f.key)}
				<FacetFilter title={f.title} options={facetOptions(f, data.facets[f.key])} selected={view.facets[f.key] ?? []} onchange={(next) => go({ facets: { ...view.facets, [f.key]: next } })} />
			{/each}
		</TableToolbar>

		<Card class="p-0">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						{#each def.columns as col (col.key)}
							{@render head(col)}
						{/each}
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#if data.items.length === 0}
						<Table.Row>
							<Table.Cell colspan={def.columns.length} class="p-6 whitespace-normal text-muted-foreground">
								{#if data.total === 0}
									No row matches these filters. <button type="button" class="text-primary underline underline-offset-2" onclick={reset}>Reset</button>
								{:else}
									This page is past the last one. <a class="text-primary underline underline-offset-2" href={listHref(def, { ...view, page: 1 }, base)}>Go to the first page</a>
								{/if}
							</Table.Cell>
						</Table.Row>
					{/if}
					{#each data.items as row (row.id + '/' + (row.source_id ?? ''))}
						<Table.Row>
							{#each def.columns as col (col.key)}
								<Table.Cell class="align-top">{@render cell(col, row)}</Table.Cell>
							{/each}
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</Card>

		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={data.page <= 1} href={listHref(def, { ...view, page: data.page - 1 }, base)}>Previous</Button>
			<span class="text-muted-foreground">Page {data.page}</span>
			<Button variant="outline" disabled={!data.has_more} href={listHref(def, { ...view, page: data.page + 1 }, base)}>Next</Button>
		</div>
	{/if}
</div>
