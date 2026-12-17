<script lang="ts">
	// The one search box of the Vulnerabilities page. What is typed is an id (searchKind 'cve':
	// the list is filtered by it, 300 ms after the last key and at once on Enter, the address
	// replaced while typing) or a name: then vendors and products whose names match drop below the
	// field and each row is a link to the list with that name filter added; q is not touched.
	// Emptying the field removes the id filter. within is the element whose width the panel may
	// take: never more, so it stays in the card and in the window (the field itself when null).
		import Search from '@lucide/svelte/icons/search';
	import { Input } from '$ui/input';
	import { NAMES_NOT_BUILT, focusReopens, nextRow, panelBox, panelColumns, panelFit, pickProduct, pickVendor, plainClick, productLabel, searchKind, searchQuery, vulnsHref, type VulnFilters } from './vulns';
	import { onDestroy, tick, untrack } from 'svelte';
	import type { NameSuggestions, SecuiHost } from './types';

	// filters: the loaded ones (the field follows their q); current: the newest requested state, which the
	// links of the suggestions are built from; text: what the field holds, shared with the list, which builds
	// every navigation from it (an id's too: onnavigate says "go to the address of the typed id")
	let { filters, current = filters, text = $bindable(''), host, within = null, onnavigate }: { filters: VulnFilters; current?: VulnFilters; text?: string; host: SecuiHost; within?: HTMLElement | null; onnavigate: (replace: boolean) => void } = $props();
	const vulns = $derived(host.paths.vulns);

	const PLACEHOLDER = 'Search a CVE id, vendor or product';
	// the id filter follows the typing after this long
	const CVE_DELAY_MS = 300;

	const num = (n: number) => n.toLocaleString('en-US');

	let open = $state(false);
	let searching = $state(false);
	let failed = $state(false);
	let found = $state<NameSuggestions | null>(null);
	let root = $state<HTMLElement | null>(null);
	let input = $state<HTMLInputElement | null>(null);
	let panel = $state<HTMLElement | null>(null);
	let maxHeight = $state(0);
	let box = $state({ offset: 0, width: 0 });
	const columns = $derived(panelColumns(box.width));

	// The field shows the address's q when the address changes it (a link, the back button); what
	// is typed that asks for the same q (or for none: a name) is left as it is.
	let shownQ = untrack(() => filters.q);
	$effect(() => {
		const q = filters.q;
		if (q === shownQ) return;
		shownQ = q;
		if (searchQuery(text) !== q) {
			text = q;
			closePanel();
		}
	});

	// only the newest request's answer is shown
	let seq = 0;
	let timer: ReturnType<typeof setTimeout> | undefined;
	// 150 ms, the delay of the entries' CPE filter (CpeFilterSheet). Measured on the built tables
	// (2026-12-11, Task 7): for one or two letters the vendors answer in 16.5 ms and the products in
	// about 150 ms; through the API, both together, 165 ms.
	const DELAY_MS = 150;

	// the request on its way: aborted when a new one starts and when the field is gone
	let controller: AbortController | undefined;
	async function search(q: string) {
		const s = ++seq;
		controller?.abort();
		controller = new AbortController();
		searching = true;
		try {
			const res = await host.api.vulnNames(q, controller.signal);
			if (s !== seq) return;
			found = res;
			failed = false;
		} catch {
			if (s !== seq) return;
			found = null;
			failed = true;
		} finally {
			if (s === seq) searching = false;
		}
	}

	function closePanel() {
		// an answer still on its way is dropped
		clearTimeout(timer);
		controller?.abort();
		seq++;
		searching = false;
		failed = false;
		found = null;
		open = false;
	}

	// the list filtered by the id typed (or by none); the address is replaced while typing, pushed on
	// Enter, and focus and scroll are left alone (reset: false)
	let queryTimer: ReturnType<typeof setTimeout> | undefined;
	function applyQuery(replace: boolean) {
		clearTimeout(queryTimer);
		const q = searchQuery(text);
		if (q === shownQ) return;
		shownQ = q;
		onnavigate(replace);
	}

	/** Any navigation of the list (a facet, a sort, Reset, an id): the typing delay is over, the address carries the field's id. */
	export function navigated() {
		clearTimeout(queryTimer);
		if (searchKind(text) !== 'name') shownQ = searchQuery(text);
	}

	/** Reset empties the field. */
	export function clear() {
		clearTimeout(queryTimer);
		text = '';
		shownQ = '';
		closePanel();
	}

	function oninput(e: Event) {
		// read from the event: the order of this handler and bind:value's own is not ours to rely on
		text = (e.target as HTMLInputElement).value;
		clearTimeout(timer);
		clearTimeout(queryTimer);
		const kind = searchKind(text);
		if (kind !== 'name') {
			// an id or nothing: no suggestions; a blank field removes the id filter at once
			closePanel();
			if (kind === '') applyQuery(true);
			else queryTimer = setTimeout(() => applyQuery(true), CVE_DELAY_MS);
			return;
		}
		open = true;
		failed = false;
		const q = text.trim();
		timer = setTimeout(() => void search(q), DELAY_MS);
	}

	// after a pick: the page component stays when only the address's query changes, so the field
	// is emptied here, and the focus goes back to it (the rows are gone). The links say
	// data-sveltekit-reset="false" (SvelteKit 3's keepfocus), so the navigation leaves the focus
	// there and the page where it is. Deferred to the next task so the picked link is still in the
	// page while the router reads the click. A click that opens the address in another tab or
	// window keeps it.
	let pickTimer: ReturnType<typeof setTimeout> | undefined;
	function picked(e: MouseEvent) {
		if (!plainClick(e)) return;
		clearTimeout(pickTimer);
		pickTimer = setTimeout(() => {
			text = '';
			closePanel();
			input?.focus();
		});
	}

	// leaving the page: the typing delay's request is not sent, and an answer still on its way is
	// dropped (its seq is no longer the newest), so nothing of a gone field changes
	onDestroy(() => {
		clearTimeout(timer);
		clearTimeout(pickTimer);
		clearTimeout(queryTimer);
		controller?.abort();
		seq++;
	});

	// Layout choices, not limits: 16 px is the page's side gutter; 160 px shows a group's title
	// and about four rows (a row is 32 px); the suggestions want 56rem, so the two columns
	// (panelColumns) seldom cut "vendor · product", and take less when the filter row is narrower.
	// A single line (not built, or the search failed) keeps the field's width.
	const PANEL_MARGIN = 16;
	const PANEL_MIN = 160;
	const PANEL_WIDE = 896;

	// the panel ends at the bottom of the window and scrolls inside, and is as wide as the row
	// allows; recomputed when it opens, when its content changes and on a resize while it is open
	function fit() {
		if (!panel || !root) return;
		const field = root.getBoundingClientRect();
		const bound = (within ?? root).getBoundingClientRect();
		const oneLine = failed || (found !== null && !found.built);
		box = panelBox(field.left, bound.left, bound.right, oneLine ? field.width : PANEL_WIDE);
		const f = panelFit(panel.getBoundingClientRect().top, window.innerHeight, PANEL_MARGIN, PANEL_MIN);
		maxHeight = f.maxHeight;
		if (f.intoView) panel.scrollIntoView({ block: 'nearest' });
	}
	$effect(() => {
		void [found, failed, searching];
		fit();
	});

	// with a name in the field, a click on it or ArrowDown opens the panel again (after Escape)
	function reopen() {
		if (searchKind(text) === 'name') open = true;
	}

	// so does a focus from outside, but not one that comes back from a row: Escape on a row
	// returns the focus to the field and must leave the panel closed
	function onfocus(e: FocusEvent) {
		if (searchKind(text) === 'name' && focusReopens(text, !!root && root.contains(e.relatedTarget as Node | null))) open = true;
	}

	// ArrowDown and ArrowUp move between the field and the rows (vendors, then products: the
	// order of the page); ArrowUp in the field is left to the field. Escape closes the panel and
	// returns to the field.
	async function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Enter' && e.target === input) {
			// an id is searched at once; a name has its suggestions
			if (searchKind(text) !== 'name') applyQuery(false);
			return;
		}
		if (e.key === 'Escape' && open) {
			// the focus first, while the row is still in the page: the field's focus event then
			// says it came from inside (from a row; none when the field had it)
			input?.focus();
			open = false;
			return;
		}
		if ((e.key !== 'ArrowDown' && e.key !== 'ArrowUp') || searchKind(text) !== 'name') return;
		if (e.key === 'ArrowUp' && e.target === input) return;
		e.preventDefault();
		if (!open) {
			open = true;
			await tick();
		}
		const rows = panel ? [...panel.querySelectorAll('a')] : [];
		const next = nextRow(rows.indexOf(document.activeElement as HTMLAnchorElement), rows.length, e.key);
		(next < 0 ? input : rows[next])?.focus();
	}

	function onpointerdown(e: PointerEvent) {
		if (open && root && !root.contains(e.target as Node)) open = false;
	}

	// Tab past the last row (or back before the field) closes the panel; moving between the field
	// and the rows does not. relatedTarget is null when focus goes nowhere (the window loses it).
	function onfocusout(e: FocusEvent) {
		if (open && root && !root.contains(e.relatedTarget as Node | null)) open = false;
	}
</script>

<svelte:window
	{onpointerdown}
	onresize={() => {
		if (open) fit();
	}}
/>

<!-- Escape in the field or on a row closes the panel, and so does focus leaving both -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="relative w-full" bind:this={root} {onkeydown} {onfocusout}>
	<div class="relative">
		<Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
		<Input
			bind:ref={input}
			bind:value={text}
			type="text"
			class="h-8 pl-9"
			placeholder={PLACEHOLDER}
			aria-label={PLACEHOLDER}
			autocomplete="off"
			{oninput}
			{onfocus}
			onclick={reopen}
		/>
	</div>
	{#if open}
		<!-- A mouse press in the panel keeps the focus in the field: a browser that does not focus a
		     link on a press (Safari) would otherwise move focus out, close the panel and drop the click.
		     As wide as the filter row allows (fit; the field's width until it is measured); its rows
		     scroll inside it. z-[5]: above the results below it, under the sticky header (z-10).
		     No preloading on hover (the body says "hover"): each row is a filtered list whose load runs
		     the list, its count, the summary and the names, so moving the pointer over the rows would
		     load one list per row. "false" is the value SvelteKit 3.5 takes for off. -->
		<!-- svelte-ignore a11y_no_static_element_interactions -->
		<div
			bind:this={panel}
			class="absolute top-full left-0 z-[5] mt-1 w-full space-y-3 overflow-y-auto rounded-md border bg-popover p-2 text-sm text-popover-foreground shadow-md"
			style:left={box.width ? box.offset + 'px' : undefined}
			style:width={box.width ? box.width + 'px' : undefined}
			style:max-height={maxHeight ? maxHeight + 'px' : undefined}
			onmousedown={(e) => e.preventDefault()}
			data-sveltekit-preload-data="false"
		>
			{#if failed}
				<p class="px-2 py-1 text-destructive" role="alert">The names could not be searched.</p>
			{:else if !found}
				<!-- the first answer for this text is on its way (or waits for the delay) -->
				<p class="px-2 py-1 text-muted-foreground">Searching…</p>
			{:else if !found.built}
				<!-- before the first build (or after a restore) every group would be empty: say why -->
				<p class="px-2 py-1 text-muted-foreground">
					{NAMES_NOT_BUILT} <a class="text-primary underline underline-offset-2" href={host.paths.lists}>{host.paths.listsLabel}</a>
				</p>
			{:else}
				<!-- in a panel of 640 px or more two columns, Vendors and Products (the longer labels get
				     two thirds; a cut label shows whole on hover); in a narrower one they stack -->
				<div class={['grid', columns === 2 ? 'grid-cols-[minmax(0,1fr)_minmax(0,2fr)] gap-4' : 'grid-cols-1 gap-3']}>
					<div>
						<p class="px-2 pb-1 text-xs font-medium text-muted-foreground">Vendors</p>
						{#each found.vendors as v (v.key)}
							<a class="flex items-center justify-between gap-3 rounded px-2 py-1.5 hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:outline-none" href={vulnsHref(pickVendor(current, v.key), 1, vulns)} data-sveltekit-reset="false" onclick={picked}>
								<span class="min-w-0 truncate" title={v.name}>{v.name}</span>
								<span class="shrink-0 text-xs text-muted-foreground tabular">{num(v.cves)}</span>
							</a>
						{:else}
							<p class="px-2 py-1 text-muted-foreground">No vendor matches.</p>
						{/each}
					</div>
					<div>
						<p class="px-2 pb-1 text-xs font-medium text-muted-foreground">Products</p>
						{#each found.products as p (p.vendor_key + '\u0000' + p.product_key)}
							<a class="flex items-center justify-between gap-3 rounded px-2 py-1.5 hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:outline-none" href={vulnsHref(pickProduct(current, p.vendor_key, p.product_key), 1, vulns)} data-sveltekit-reset="false" onclick={picked}>
								<span class="min-w-0 truncate" title={productLabel(p)}>{productLabel(p)}</span>
								<span class="shrink-0 text-xs text-muted-foreground tabular">{num(p.cves)}</span>
							</a>
						{:else}
							<p class="px-2 py-1 text-muted-foreground">No product matches.</p>
						{/each}
					</div>
				</div>
				{#if searching}<p class="px-2 text-xs text-muted-foreground">Searching…</p>{/if}
			{/if}
		</div>
	{/if}
</div>
