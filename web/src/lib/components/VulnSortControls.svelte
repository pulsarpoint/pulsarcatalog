<script lang="ts">
	// The sort control of the Vulnerabilities filter card: the first level (a column and a
	// direction), the second level ("then"; off when the first is the id) and the pin button.
	// It holds no state of its own: it says what is shown and reports what was pressed.
	import ArrowDown from '@lucide/svelte/icons/arrow-down';
	import ArrowUp from '@lucide/svelte/icons/arrow-up';
	import Pin from '@lucide/svelte/icons/pin';
	import { Button } from '#lib/components/ui/button';
	import { SORT_CHOICES, chooseFirst, chooseThen, flipFirst, flipThen, pinButton, sortWords, thenChoices, type VulnSort } from '#lib/security.js';

	let {
		shown,
		pinned,
		busy = false,
		error = '',
		onchange,
		onpin
	}: { shown: VulnSort; pinned: VulnSort | null; busy?: boolean; error?: string; onchange: (next: VulnSort) => void; onpin: () => void } = $props();

	const pin = $derived(pinButton(shown, pinned));
	const idFirst = $derived(shown.sort === 'cve');

	const selectClass =
		'h-9 rounded-md border border-input bg-transparent px-2 text-sm shadow-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 outline-none disabled:opacity-50 dark:bg-input/30';
	const dirDesc = (d: string) => (d === 'asc' ? 'ascending' : 'descending');
</script>

<div class="flex flex-wrap items-center gap-2 text-sm" role="group" aria-label={sortWords(shown)}>
	<span class="text-muted-foreground">Sort</span>
	<select class={selectClass} aria-label="Sort by" value={shown.sort} onchange={(e) => onchange(chooseFirst(shown, e.currentTarget.value))}>
		{#each SORT_CHOICES as c (c.value)}<option value={c.value}>{c.label}</option>{/each}
	</select>
	<Button variant="outline" size="icon" aria-label={'Sort direction: ' + dirDesc(shown.dir)} onclick={() => onchange(flipFirst(shown))}>
		{#if shown.dir === 'asc'}<ArrowUp aria-hidden="true" />{:else}<ArrowDown aria-hidden="true" />{/if}
	</Button>
	{#if shown.sort === 'published' && shown.then}<span class="text-muted-foreground">by day</span>{/if}
	<span class="text-muted-foreground">then</span>
	<select class={selectClass} aria-label="Then by" value={shown.then} disabled={idFirst} onchange={(e) => onchange(chooseThen(shown, e.currentTarget.value))}>
		{#each thenChoices(shown.sort) as c (c.value)}<option value={c.value}>{c.label}</option>{/each}
	</select>
	{#if shown.then}
		<Button variant="outline" size="icon" aria-label={'Then direction: ' + dirDesc(shown.thendir)} onclick={() => onchange(flipThen(shown))}>
			{#if shown.thendir === 'asc'}<ArrowUp aria-hidden="true" />{:else}<ArrowDown aria-hidden="true" />{/if}
		</Button>
	{/if}
	<Button
		variant={pin.pinned ? 'default' : 'outline'}
		size="icon"
		aria-label={pin.label}
		title={pin.label}
		aria-pressed={pin.pinned}
		disabled={busy}
		onclick={onpin}
	>
		<Pin aria-hidden="true" class={pin.pinned ? 'fill-current' : ''} />
	</Button>
	{#if error}<span class="text-destructive" role="alert">{error}</span>{/if}
</div>
