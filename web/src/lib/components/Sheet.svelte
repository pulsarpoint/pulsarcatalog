<script lang="ts">
	// A panel from the right edge, on a native modal dialog: open while open is true. Its
	// content is a form with an explicit Save; closing it (Cancel, Escape) drops what was typed.
	import type { Snippet } from 'svelte';

	let { open, title, children, onclose }: { open: boolean; title: string; children: Snippet; onclose: () => void } = $props();

	const uid = $props.id();
	let dialog: HTMLDialogElement | undefined = $state();

	$effect(() => {
		if (!dialog) return;
		if (open && !dialog.open) dialog.showModal();
		else if (!open && dialog.open) dialog.close();
	});
</script>

<dialog
	bind:this={dialog}
	{onclose}
	class="m-0 ml-auto h-full max-h-none w-full max-w-md border-l bg-card p-0 text-card-foreground shadow-lg backdrop:bg-black/50"
	aria-labelledby={uid + '-title'}
>
	<div class="space-y-4 p-6">
		<h2 id={uid + '-title'} class="text-lg font-semibold">{title}</h2>
		{@render children()}
	</div>
</dialog>
