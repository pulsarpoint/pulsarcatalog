<script lang="ts">
	// A dialog that asks for a confirmation before a step (the removal of a publish target, switching
	// a kind on, publishing anyway). It is open while open is true; variant is the action button's:
	// destructive (the default) for a step that cannot be taken back, default for one that can.
	import type { Snippet } from 'svelte';
	import { Button } from '#lib/components/ui/button';

	let {
		open,
		title,
		action,
		busy = false,
		variant = 'destructive',
		error = '',
		children,
		onconfirm,
		onclose
	}: {
		open: boolean;
		title: string;
		action: string;
		busy?: boolean;
		variant?: 'destructive' | 'default';
		error?: string;
		children: Snippet;
		onconfirm: () => void;
		onclose: () => void;
	} = $props();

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
	class="m-auto w-full max-w-lg rounded-lg border bg-card p-0 text-card-foreground shadow-lg backdrop:bg-black/50"
	aria-labelledby={uid + '-title'}
>
	<div class="space-y-4 p-6 text-sm">
		<h2 id={uid + '-title'} class="text-lg font-semibold">{title}</h2>
		<div class="space-y-2 text-muted-foreground">{@render children()}</div>
		{#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => dialog?.close()}>Cancel</Button>
			<Button type="button" {variant} disabled={busy} onclick={onconfirm}>{action}</Button>
		</div>
	</div>
</dialog>
