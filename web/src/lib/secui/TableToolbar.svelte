<script lang="ts">
	// The toolbar of a data table (the shadcn Data Table's), one row that wraps: a text field with a
	// search icon (or the caller's `search` snippet in its place), the faceted filters (the children), a ghost Reset button while something is set,
	// and at the right the count line. It holds no state of its own: the text is bound, everything
	// else comes in as props and goes out as callbacks. Used by the End of life list and by every
	// security list's table.
	import Search from '@lucide/svelte/icons/search';
	import X from '@lucide/svelte/icons/x';
	import type { Snippet } from 'svelte';
	import { Button } from '$ui/button';
	import { Input } from '$ui/input';

	let {
		text = $bindable(''),
		placeholder,
		label,
		filtered,
		count,
		oninput,
		onenter,
		onreset,
		search,
		children
	}: {
		text?: string;
		placeholder: string;
		label: string;
		filtered: boolean;
		count: string;
		oninput: () => void;
		onenter?: () => void;
		onreset: () => void;
		search?: Snippet;
		children?: Snippet;
	} = $props();
</script>

<div class="flex flex-wrap items-center gap-2">
	{#if search}
		<!-- the caller's own search element (with a panel that hangs below it) in place of the text field -->
		<div class="w-full sm:w-80 sm:flex-1 sm:max-w-md">{@render search()}</div>
	{:else}
	<div class="relative w-full sm:w-64">
		<Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
		<Input
			class="h-8 pl-8"
			type="search"
			{placeholder}
			aria-label={label}
			autocomplete="off"
			bind:value={text}
			{oninput}
			onkeydown={(e: KeyboardEvent) => {
				if (e.key === 'Enter') onenter?.();
			}}
		/>
	</div>
	{/if}
	{@render children?.()}
	{#if filtered}
		<Button variant="ghost" size="sm" class="h-8 px-2 lg:px-3" onclick={onreset}>
			Reset
			<X aria-hidden="true" />
		</Button>
	{/if}
	<p class="text-sm text-muted-foreground sm:ml-auto" aria-live="polite">{count}</p>
</div>
