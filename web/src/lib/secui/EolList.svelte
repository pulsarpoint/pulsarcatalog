<script lang="ts">
	// The End of life list: a data table over the whole list (about 500 products, loaded at once) that
	// the browser searches, filters, sorts and pages. The address keeps the state (eolViewFromURL), so a
	// view can be linked: typing replaces the address, a filter, a sort or a page pushes a new one.
	import { goto } from '$app/navigation';
	import { page as route } from '$app/state';
	import { onDestroy, untrack } from 'svelte';
	import FacetFilter from './FacetFilter.svelte';
	import SortMenuHead from './SortMenuHead.svelte';
	import { addressChange, countText } from './toolbar';
	import TableToolbar from './TableToolbar.svelte';
	import { Button } from '$ui/button';
	import { Card } from '$ui/card';
	import * as Table from '$ui/table';
	import { eolHasSupport, eolHeadState, eolHref, eolMenuItems, eolReset, eolSortWords, eolViewFromURL, facetCounts, filterItems, pageOf, sortItems, type EolSort, type EolView } from './eol';
	import { EMPTY_LAST } from './lists';
	import { emptyNote } from './vulns';
	import type { EolProduct, SecuiHost } from './types';

	let { items, host }: { items: EolProduct[]; host: SecuiHost } = $props();

	const base = $derived(host.paths.eol);
	const fromURL = $derived(eolViewFromURL(route.url));

	// The field holds what is typed, and the table follows it at once; the address follows 250 ms
	// after the last key (replaced, not pushed). Any change of the address that the table did not make
	// itself (a link, a header sort, the back button) cancels the pending typing and shows its q.
	const WRITE_DELAY_MS = 250;
	let text = $state(untrack(() => fromURL.q));
	let written = untrack(() => fromURL.q);
	let timer: ReturnType<typeof setTimeout> | undefined;
	let own: string | undefined;
	const here = $derived(eolHref(fromURL, base));
	$effect(() => {
		const href = here;
		const q = fromURL.q;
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

	const view = $derived<EolView>({ ...fromURL, q: text });
	const facets = $derived(facetCounts(items));
	// a backend that does not count the supported releases has no such columns and no status to filter by
	const counted = $derived(eolHasSupport(items));
	const matching = $derived(filterItems(items, view));
	const sorted = $derived(sortItems(matching, view.sort));
	const shown = $derived(pageOf(sorted, view.page));
	const num = (n: number) => n.toLocaleString('en-US');
	const filtered = $derived(view.q.trim() !== '' || view.category.length > 0 || view.status.length > 0 || view.linked !== '');

	function nav(href: string, replace = false) {
		own = href;
		void goto(href, { replace, reset: false });
	}
	function type() {
		clearTimeout(timer);
		timer = setTimeout(() => {
			timer = undefined;
			written = text;
			nav(eolHref({ ...view, page: 1 }, base), true);
		}, WRITE_DELAY_MS);
	}
	// a filter, a sort or a page: pushes the address, with the text as it is now
	function go(next: Partial<EolView>, page = 1) {
		clearTimeout(timer);
		timer = undefined;
		written = text;
		nav(eolHref({ ...view, ...next, page }, base));
	}
	function sortTo(sort: EolSort) {
		go({ sort });
	}
	// no search, no filter, the first page; the order stays
	function reset() {
		clearTimeout(timer);
		timer = undefined;
		text = '';
		written = '';
		nav(eolHref(eolReset(view), base));
	}
	const none = $derived(emptyNote('eol', 0, false, base, base, host.paths.lists, host.paths.listsLabel, host.notLoaded));
</script>

{#snippet head(label: string, col: string, note = '')}
	<SortMenuHead {label} {note} state={eolHeadState(view.sort, col)} items={eolMenuItems(view.sort, col)} words={eolSortWords(view.sort)} canPin={false} onchange={sortTo} />
{/snippet}

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">End of life</h1>
	</div>

	{#if items.length === 0}
		<Card class="p-0">
			<div class="p-6 text-sm">
				<p class="text-muted-foreground">
					{none.text} <a class="text-primary underline underline-offset-2" href={none.href}>{none.label}</a>
				</p>
			</div>
		</Card>
	{:else}
		<TableToolbar bind:text placeholder="Filter products…" label="Filter products" {filtered} count={countText(sorted.length, items.length, 'product', 'products')} oninput={type} onreset={reset}>
			<FacetFilter title="Category" options={facets.category} selected={view.category} onchange={(category) => go({ category })} />
			{#if counted}<FacetFilter title="Status" options={facets.status} selected={view.status} onchange={(status) => go({ status: status as EolView['status'] })} />{/if}
			<FacetFilter title="Catalogue" options={facets.linked} selected={view.linked ? [view.linked] : []} onchange={(v) => go({ linked: (v.find((x) => x !== view.linked) ?? '') as EolView['linked'] })} />
		</TableToolbar>

		<Card class="p-0">
				<Table.Root>
					<Table.Header>
						<Table.Row>
							{@render head('Product', 'product')}
							{@render head('Category', 'category')}
							{@render head('Releases', 'releases')}
							{#if counted}
								{@render head('Supported', 'supported')}
								{@render head('Next end of life', 'next_eol', EMPTY_LAST)}
							{/if}
							<Table.Head>CPE names</Table.Head>
							<Table.Head>Catalogue product</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#if sorted.length === 0}
							<Table.Row>
								<Table.Cell colspan={counted ? 7 : 5} class="p-6 whitespace-normal text-muted-foreground">
									No product matches these filters. <button type="button" class="text-primary underline underline-offset-2" onclick={reset}>Reset</button>
								</Table.Cell>
							</Table.Row>
						{/if}
						{#each shown.rows as p (p.name)}
							<Table.Row>
								<Table.Cell class="align-top"><a class="font-medium text-primary hover:underline" href={host.paths.eolProduct(p.name)}>{p.label}</a></Table.Cell>
								<Table.Cell class="align-top">{p.category || '—'}</Table.Cell>
								<Table.Cell class="align-top tabular">{p.releases}</Table.Cell>
								{#if counted}
									<Table.Cell class="align-top tabular">{p.supported ?? '—'}{#if p.unknown}<span class="ml-1 text-xs text-muted-foreground">+{p.unknown} unknown</span>{/if}</Table.Cell>
									<Table.Cell class="align-top tabular">{p.next_eol ?? '—'}</Table.Cell>
								{/if}
								<Table.Cell class="align-top whitespace-normal">
									{#if p.cpes?.length}<div class="flex flex-wrap gap-x-2 font-mono text-xs">{#each p.cpes as c (c)}<span>{c}</span>{/each}</div>{:else}—{/if}
								</Table.Cell>
								<Table.Cell class="align-top whitespace-normal">
									{#if p.products?.length}
										<div class="flex flex-wrap gap-x-2">
											{#each p.products as c (c.key)}{#if host.paths.product}<a class="text-primary hover:underline" href={host.paths.product(c.key)}>{c.name}</a>{:else}<span>{c.name}</span>{/if}{/each}
										</div>
									{:else}—{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
		</Card>

		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={shown.page <= 1} href={eolHref({ ...view, page: shown.page - 1 }, base)}>Previous</Button>
			<span class="text-muted-foreground">Page {shown.page} of {shown.pages}</span>
			<Button variant="outline" disabled={shown.page >= shown.pages} href={eolHref({ ...view, page: shown.page + 1 }, base)}>Next</Button>
		</div>
	{/if}
</div>
