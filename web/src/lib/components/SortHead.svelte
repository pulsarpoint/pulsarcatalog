<script lang="ts">
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import ArrowUpDown from '@lucide/svelte/icons/arrow-up-down';
	import * as Table from '#lib/components/ui/table';
	import type { SortOrder } from '#lib/security.js';

	// head is security.ts' sortHead: the column's order now, where a press goes and what it does
	let { label, head }: { label: string; head: { order: SortOrder; href: string; hint: string } } = $props();
</script>

<!--
	A column header that orders the list: a link, so the order is in the address. The list is
	loaded on a press, not on hover (a hover over the header row would load a whole list per column).
-->
<Table.Head aria-sort={head.order}>
	<a class="-mx-1 inline-flex items-center gap-1 rounded px-1 hover:underline" href={head.href} title={head.hint} data-sveltekit-preload-data="tap">
		{label}
		{#if head.order === 'descending'}
			<ArrowDown class="size-3.5" aria-hidden="true" />
		{:else if head.order === 'ascending'}
			<ArrowUp class="size-3.5" aria-hidden="true" />
		{:else}
			<ArrowUpDown class="size-3.5 text-muted-foreground/60" aria-hidden="true" />
		{/if}
		<span class="sr-only">: order by this column. {head.hint}</span>
	</a>
</Table.Head>
