<script lang="ts">
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import ArrowUpDown from '@lucide/svelte/icons/arrow-up-down';
	import * as Table from '#lib/components/ui/table';
	import type { SortOrder } from '#lib/security.js';

	// head is security.ts' sortHead: the column's order now, where a press goes and what it does, and
	// whether the column is the sort's second level (a small 2 beside its label)
	let { label, head }: { label: string; head: { order: SortOrder; href: string; hint: string; second?: boolean } } = $props();
</script>

<!--
	A column header that orders the list: a link, so the order is in the address. The list is
	loaded on a press, not on hover (a hover over the header row would load a whole list per
	column); after a press the focus stays on the header and the page is not scrolled
	(data-sveltekit-reset="false", SvelteKit 3's keepfocus and noscroll). Only the
	column the list is ordered by says so (aria-sort); the tooltip says what a press does.
-->
<Table.Head aria-sort={head.order === 'none' ? undefined : head.order}>
	<a
		class="-mx-1 inline-flex items-center gap-1 rounded px-1 hover:underline"
		href={head.href}
		title={head.hint}
		data-sveltekit-preload-data="tap"
		data-sveltekit-reset="false"
	>
		{label}
		{#if head.second}<span class="text-xs text-muted-foreground" title="The second level of the sort">2</span>{/if}
		{#if head.order === 'descending'}
			<ArrowDown class="size-3.5" aria-hidden="true" />
		{:else if head.order === 'ascending'}
			<ArrowUp class="size-3.5" aria-hidden="true" />
		{:else}
			<ArrowUpDown class="size-3.5 text-muted-foreground/60" aria-hidden="true" />
		{/if}
	</a>
</Table.Head>
