<script lang="ts">
	// A faceted filter of a data table's toolbar (the shadcn data table's): an outline button with a
	// dashed border that opens a menu of checkbox items, each with how many rows it holds (when the options have a count). With `single` one value at most is chosen:
	// a pick replaces the choice, a pick of the chosen one clears it. What
	// is chosen shows as badges inside the button (more than two: "3 selected"). It holds no state:
	// props in, onchange out with the new choice.
	import CirclePlus from '@lucide/svelte/icons/circle-plus';
	import { Badge } from '$ui/badge';
	import { Button } from '$ui/button';
	import * as DropdownMenu from '$ui/dropdown-menu';
	import { facetChoice } from './toolbar';
	import type { Facet } from './types';

	let { title, options, selected, single = false, onchange }: { title: string; options: Facet[]; selected: string[]; single?: boolean; onchange: (next: string[]) => void } = $props();

	const chosen = $derived(options.filter((o) => selected.includes(o.value)));

	function toggle(value: string, on: boolean) {
		onchange(facetChoice(options, selected, value, on, single));
	}
</script>

<DropdownMenu.Root>
	<DropdownMenu.Trigger>
		{#snippet child({ props })}
			<Button {...props} variant="outline" size="sm" class="h-8 border-dashed">
				<CirclePlus aria-hidden="true" />
				{title}
				{#if chosen.length}
					<span class="mx-0.5 h-4 w-px bg-border" aria-hidden="true"></span>
					{#if chosen.length > 2}
						<Badge variant="secondary" class="rounded-sm px-1 font-normal">{chosen.length} selected</Badge>
					{:else}
						{#each chosen as c (c.value)}<Badge variant="secondary" class="rounded-sm px-1 font-normal">{c.label}</Badge>{/each}
					{/if}
				{/if}
			</Button>
		{/snippet}
	</DropdownMenu.Trigger>
	<DropdownMenu.Content align="start" class="min-w-56">
		<DropdownMenu.Label class="font-normal text-muted-foreground">{title}</DropdownMenu.Label>
		<DropdownMenu.Separator />
		{#each options as o (o.value)}
			<DropdownMenu.CheckboxItem checked={selected.includes(o.value)} onCheckedChange={(on) => toggle(o.value, on)}>
				<span>{o.label}</span>
				{#if o.count !== undefined}<span class="ml-auto pr-2 text-xs text-muted-foreground tabular-nums">{o.count.toLocaleString('en-US')}</span>{/if}
			</DropdownMenu.CheckboxItem>
		{/each}
		{#if selected.length}
			<DropdownMenu.Separator />
			<DropdownMenu.Item onSelect={() => onchange([])} class="justify-center">Clear filter</DropdownMenu.Item>
		{/if}
	</DropdownMenu.Content>
</DropdownMenu.Root>
