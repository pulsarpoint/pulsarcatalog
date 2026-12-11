<script lang="ts">
	// The "Vendor or product" field of the Vulnerabilities page: typing shows vendors and products
	// whose names match; each row is a link to the list with that name filter added. within is the
	// element whose width the panel may take (the page's filter row): never more, so it stays in
	// the card and in the window.
	import { api } from '#lib/api.js';
	import { Input } from '#lib/components/ui/input';
	import { NAMES_NOT_BUILT, focusReopens, nextRow, panelBox, panelColumns, panelFit, pickProduct, pickVendor, plainClick, productLabel, vulnsHref, type VulnFilters } from '#lib/security.js';
	import { onDestroy, tick } from 'svelte';
	import type { NameSuggestions } from '#lib/types.js';

	let { filters, within = null }: { filters: VulnFilters; within?: HTMLElement | null } = $props();

	const num = (n: number) => n.toLocaleString('en-US');

	let text = $state('');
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

	// only the newest request's answer is shown
	let seq = 0;
	let timer: ReturnType<typeof setTimeout> | undefined;
	// 150 ms, the delay of the entries' CPE filter (CpeFilterSheet). Measured on the built tables
	// (2026-12-11, Task 7): for one or two letters the vendors answer in 16.5 ms and the products in
	// about 150 ms; through the API, both together, 165 ms.
	const DELAY_MS = 150;

	async function search(q: string) {
		const s = ++seq;
		searching = true;
		try {
			const res = await api.vulnerabilityNames(q);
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

	function oninput(e: Event) {
		// read from the event: the order of this handler and bind:value's own is not ours to rely on
		text = (e.target as HTMLInputElement).value;
		clearTimeout(timer);
		const q = text.trim();
		if (!q) {
			// nothing is asked for a blank field, and an answer still on its way is dropped
			seq++;
			searching = false;
			failed = false;
			found = null;
			open = false;
			return;
		}
		open = true;
		failed = false;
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
			clearTimeout(timer);
			seq++;
			text = '';
			searching = false;
			failed = false;
			found = null;
			open = false;
			input?.focus();
		});
	}

	// leaving the page: the typing delay's request is not sent, and an answer still on its way is
	// dropped (its seq is no longer the newest), so nothing of a gone field changes
	onDestroy(() => {
		clearTimeout(timer);
		clearTimeout(pickTimer);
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

	// with text in the field, a click on it or ArrowDown opens the panel again (after Escape)
	function reopen() {
		if (text.trim()) open = true;
	}

	// so does a focus from outside (Tab from the CVE id field), but not one that comes back from a
	// row: Escape on a row returns the focus to the field and must leave the panel closed
	function onfocus(e: FocusEvent) {
		if (focusReopens(text, !!root && root.contains(e.relatedTarget as Node | null))) open = true;
	}

	// ArrowDown and ArrowUp move between the field and the rows (vendors, then products: the
	// order of the page); ArrowUp in the field is left to the field. Escape closes the panel and
	// returns to the field.
	async function onkeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && open) {
			// the focus first, while the row is still in the page: the field's focus event then
			// says it came from inside (from a row; none when the field had it)
			input?.focus();
			open = false;
			return;
		}
		if ((e.key !== 'ArrowDown' && e.key !== 'ArrowUp') || !text.trim()) return;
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
<div class="relative w-full sm:w-80" bind:this={root} {onkeydown} {onfocusout}>
	<label class="block space-y-1 text-sm">
		<span class="block text-muted-foreground">Vendor or product</span>
		<Input
			bind:ref={input}
			bind:value={text}
			placeholder="e.g. fortinet, openssh"
			autocomplete="off"
			{oninput}
			{onfocus}
			onclick={reopen}
		/>
	</label>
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
					{NAMES_NOT_BUILT} <a class="text-primary underline underline-offset-2" href="/imports">Imports</a>
				</p>
			{:else}
				<!-- in a panel of 640 px or more two columns, Vendors and Products (the longer labels get
				     two thirds; a cut label shows whole on hover); in a narrower one they stack -->
				<div class={['grid', columns === 2 ? 'grid-cols-[minmax(0,1fr)_minmax(0,2fr)] gap-4' : 'grid-cols-1 gap-3']}>
					<div>
						<p class="px-2 pb-1 text-xs font-medium text-muted-foreground">Vendors</p>
						{#each found.vendors as v (v.key)}
							<a class="flex items-center justify-between gap-3 rounded px-2 py-1.5 hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:outline-none" href={vulnsHref(pickVendor(filters, v.key), 1)} data-sveltekit-reset="false" onclick={picked}>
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
							<a class="flex items-center justify-between gap-3 rounded px-2 py-1.5 hover:bg-accent hover:text-accent-foreground focus-visible:bg-accent focus-visible:outline-none" href={vulnsHref(pickProduct(filters, p.vendor_key, p.product_key), 1)} data-sveltekit-reset="false" onclick={picked}>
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
