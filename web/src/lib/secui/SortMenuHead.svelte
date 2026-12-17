<script lang="ts" generics="S">
	// A sortable column's header with a menu (the shadcn column-header pattern): the button shows the
	// column's label and where it stands in the sort; the menu sets its direction, adds it as the
	// second level or removes it, and (canPin) pins the sort. It holds no state of its own and knows
	// no list: the caller gives the column's state, the sort each item leads to (items, S is the
	// caller's sort) and the sort in words, and optionally a note under it (where rows without a value go); props in, callbacks out.
	// Shift+click does "Then by this column" at once.
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import Check from '@lucide/svelte/icons/check';
	import ChevronsUpDown from '@lucide/svelte/icons/chevrons-up-down';
	import Pin from '@lucide/svelte/icons/pin';
	import PinOff from '@lucide/svelte/icons/pin-off';
	import { Button } from '$ui/button';
	import * as DropdownMenu from '$ui/dropdown-menu';
	import * as Table from '$ui/table';
	import { headLabel, type HeadState, type SortItems } from './sortmenu';

	let {
		label,
		state,
		items,
		words,
		pinned = false,
		canPin = true,
		busy = false,
		note = '',
		onchange,
		onpin
	}: { label: string; state: HeadState; items: SortItems<S>; words: string; pinned?: boolean; canPin?: boolean; busy?: boolean; note?: string; onchange: (next: S) => void; onpin?: () => void } = $props();
</script>

<Table.Head aria-sort={state.level === 1 ? (state.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
	<DropdownMenu.Root>
		<DropdownMenu.Trigger
			onpointerdown={(e: PointerEvent) => {
				if (e.shiftKey && items.thenBy) e.preventDefault();
			}}
		>
			{#snippet child({ props })}
				<Button
					{...props}
					variant="ghost"
					size="sm"
					class="-ml-2.5 h-8 gap-1 px-2.5 data-[state=open]:bg-accent"
					aria-label={headLabel(label, state, canPin && pinned)}
					onclick={(e: MouseEvent) => {
						if (e.shiftKey && items.thenBy) {
							e.preventDefault();
							onchange(items.thenBy);
						}
					}}
				>
					{label}
					{#if state.level === 2}<span class="text-xs text-muted-foreground" aria-hidden="true">2</span>{/if}
					{#if state.level === 0}
						<ChevronsUpDown class="size-3.5 text-muted-foreground/60" aria-hidden="true" />
					{:else if state.dir === 'asc'}
						<ArrowUp class="size-3.5" aria-hidden="true" />
					{:else}
						<ArrowDown class="size-3.5" aria-hidden="true" />
					{/if}
					{#if canPin && state.level === 1 && pinned}<Pin class="size-3 text-muted-foreground" aria-hidden="true" />{/if}
				</Button>
			{/snippet}
		</DropdownMenu.Trigger>
		<DropdownMenu.Content align="start" class="min-w-64">
			<DropdownMenu.Label class="font-normal text-muted-foreground">{words}</DropdownMenu.Label>
			{#if note}<DropdownMenu.Label class="pt-0 text-xs font-normal text-muted-foreground">{note}</DropdownMenu.Label>{/if}
			<DropdownMenu.Separator />
			<DropdownMenu.Item onSelect={() => onchange(items.asc)}>
				<ArrowUp aria-hidden="true" /> Ascending
				{#if state.dir === 'asc'}<Check class="ml-auto" aria-hidden="true" />{/if}
			</DropdownMenu.Item>
			<DropdownMenu.Item onSelect={() => onchange(items.desc)}>
				<ArrowDown aria-hidden="true" /> Descending
				{#if state.dir === 'desc'}<Check class="ml-auto" aria-hidden="true" />{/if}
			</DropdownMenu.Item>
			{#if items.thenBy || items.remove}
				<DropdownMenu.Separator />
				{#if items.thenBy}
					{@const next = items.thenBy}
					<DropdownMenu.Item onSelect={() => onchange(next)}>Then by this column</DropdownMenu.Item>
				{/if}
				{#if items.remove}
					{@const next = items.remove}
					<DropdownMenu.Item onSelect={() => onchange(next)}>Remove from sort</DropdownMenu.Item>
				{/if}
			{/if}
			{#if canPin}
				<DropdownMenu.Separator />
				<DropdownMenu.Item disabled={busy} onSelect={() => onpin?.()}>
					{#if pinned}<PinOff aria-hidden="true" /> Unpin this sort{:else}<Pin aria-hidden="true" /> Pin this sort as my default{/if}
				</DropdownMenu.Item>
			{/if}
		</DropdownMenu.Content>
	</DropdownMenu.Root>
</Table.Head>
