<script lang="ts">
	type Option = { value: string; label: string };
	let {
		label,
		value,
		options,
		onchange
	}: { label: string; value: string; options: Option[]; onchange: (value: string) => void } = $props();

	// A value from the address that is not among the options is shown as one, so the filter in force is visible.
	const known = $derived(options.some((o) => o.value === value));

	const selectClass =
		'h-9 rounded-md border border-input bg-transparent px-2 text-sm shadow-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 outline-none dark:bg-input/30';
</script>

<label class="space-y-1 text-sm">
	<span class="block text-muted-foreground">{label}</span>
	<select class={selectClass} {value} onchange={(e) => onchange((e.currentTarget as HTMLSelectElement).value)}>
		{#each options as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
		{#if !known}<option {value}>{value}</option>{/if}
	</select>
</label>
