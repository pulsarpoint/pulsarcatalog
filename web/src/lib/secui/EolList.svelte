<script lang="ts">
	// The End of life list: a data table over the whole list (about 500 products, loaded at once) that
	// the browser searches, filters, sorts and pages. The address keeps the state (eolViewFromURL), so a
	// view can be linked: typing replaces the address, a filter, a sort or a page pushes a new one.
	import { goto } from '$app/navigation';
	import { page as route } from '$app/state';
	import Search from '@lucide/svelte/icons/search';
	import X from '@lucide/svelte/icons/x';
	import { onDestroy, untrack } from 'svelte';
	import EolFacet from './EolFacet.svelte';
	import SortMenuHead from './SortMenuHead.svelte';
	import { Button } from '$ui/button';
	import { Card } from '$ui/card';
	import { Input } from '$ui/input';
	import * as Table from '$ui/table';
	import { eolHeadState, eolHref, eolMenuItems, eolSortWords, eolViewFromURL, facetCounts, filterItems, pageOf, sortItems, type EolSort, type EolView } from './eol';
	import { emptyNote } from './vulns';
	import type { EolProduct, SecuiHost } from './types';

	let { items, host }: { items: EolProduct[]; host: SecuiHost } = $props();

	const base = $derived(host.paths.eol);
	const fromURL = $derived(eolViewFromURL(route.url));

	// The field holds what is typed, and the table follows it at once; the address follows 250 ms
	// after the last key (replaced, not pushed). The address's q is shown when something else
	// changes it (a link, the back button).
	const WRITE_DELAY_MS = 250;
	let text = $state(untrack(() => fromURL.q));
	let written = untrack(() => fromURL.q);
	let timer: ReturnType<typeof setTimeout> | undefined;
	$effect(() => {
		const q = fromURL.q;
		if (q === written || timer !== undefined) return;
		written = q;
		text = q;
	});
	onDestroy(() => clearTimeout(timer));

	const view = $derived<EolView>({ ...fromURL, q: text });
	const facets = $derived(facetCounts(items));
	const matching = $derived(filterItems(items, view));
	const sorted = $derived(sortItems(matching, view.sort));
	const shown = $derived(pageOf(sorted, view.page));
	const num = (n: number) => n.toLocaleString('en-US');
	const filtered = $derived(view.q.trim() !== '' || view.category.length > 0 || view.status.length > 0 || view.linked !== '');

	function type() {
		clearTimeout(timer);
		timer = setTimeout(() => {
			timer = undefined;
			written = text;
			void goto(eolHref({ ...view, page: 1 }, base), { replace: true, reset: false });
		}, WRITE_DELAY_MS);
	}
	// a filter, a sort or a page: pushes the address, with the text as it is now
	function go(next: Partial<EolView>, page = 1) {
		clearTimeout(timer);
		timer = undefined;
		written = text;
		void goto(eolHref({ ...view, ...next, page }, base), { reset: false });
	}
	function sortTo(sort: EolSort) {
		go({ sort });
	}
	function reset() {
		clearTimeout(timer);
		timer = undefined;
		text = '';
		written = '';
		void goto(base, { reset: false });
	}
	const none = $derived(emptyNote('eol', 0, false, base, base, host.paths.lists, host.paths.listsLabel));
</script>

{#snippet head(label: string, col: string)}
	<SortMenuHead {label} state={eolHeadState(view.sort, col)} items={eolMenuItems(view.sort, col)} words={eolSortWords(view.sort)} canPin={false} onchange={sortTo} />
{/snippet}

<div class="space-y-4">
	<div class="flex items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">End of life</h1>
		<p class="text-sm text-muted-foreground">{num(items.length)} {items.length === 1 ? 'product' : 'products'}</p>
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
		<div class="flex flex-wrap items-center gap-2">
			<div class="relative w-full sm:w-64">
				<Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
				<Input class="h-8 pl-8" type="search" placeholder="Filter products…" aria-label="Filter products" autocomplete="off" bind:value={text} oninput={type} />
			</div>
			<EolFacet title="Category" options={facets.category} selected={view.category} onchange={(category) => go({ category })} />
			<EolFacet title="Status" options={facets.status} selected={view.status} onchange={(status) => go({ status: status as EolView['status'] })} />
			<EolFacet title="Catalogue" options={facets.linked} selected={view.linked ? [view.linked] : []} onchange={(v) => go({ linked: (v.find((x) => x !== view.linked) ?? '') as EolView['linked'] })} />
			{#if filtered}
				<Button variant="ghost" size="sm" class="h-8 px-2 lg:px-3" onclick={reset}>
					Reset
					<X aria-hidden="true" />
				</Button>
			{/if}
			<p class="text-sm text-muted-foreground sm:ml-auto" aria-live="polite">{num(sorted.length)} of {num(items.length)} products</p>
		</div>

		<Card class="p-0">
			{#if sorted.length === 0}
				<div class="p-6 text-sm">
					<p class="text-muted-foreground">
						No product matches these filters. <button type="button" class="text-primary underline underline-offset-2" onclick={reset}>Reset</button>
					</p>
				</div>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							{@render head('Product', 'product')}
							{@render head('Category', 'category')}
							{@render head('Releases', 'releases')}
							{@render head('Supported', 'supported')}
							{@render head('Next end of life', 'next_eol')}
							<Table.Head>CPE names</Table.Head>
							<Table.Head>Catalogue product</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each shown.rows as p (p.name)}
							<Table.Row>
								<Table.Cell class="align-top"><a class="font-medium text-primary hover:underline" href={host.paths.eolProduct(p.name)}>{p.label}</a></Table.Cell>
								<Table.Cell class="align-top">{p.category || '—'}</Table.Cell>
								<Table.Cell class="align-top tabular">{p.releases}</Table.Cell>
								<Table.Cell class="align-top tabular">{p.supported}</Table.Cell>
								<Table.Cell class="align-top tabular">{p.next_eol ?? '—'}</Table.Cell>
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
			{/if}
		</Card>

		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={shown.page <= 1} href={eolHref({ ...view, page: shown.page - 1 }, base)}>Previous</Button>
			<span class="text-muted-foreground">Page {shown.page} of {shown.pages}</span>
			<Button variant="outline" disabled={shown.page >= shown.pages} href={eolHref({ ...view, page: shown.page + 1 }, base)}>Next</Button>
		</div>
	{/if}
</div>
