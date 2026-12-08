<script lang="ts">
	// A dialog that asks for a name typed in before a step that cannot be undone from the page
	// (a restore, the delete of an old database). It is open while name is not "".
	import type { Snippet } from 'svelte';
	import { Button } from '#lib/components/ui/button';
	import { Input } from '#lib/components/ui/input';
	import { confirmError } from '#lib/backups.js';

	let {
		name,
		title,
		action,
		busy = false,
		error = '',
		children,
		onconfirm,
		onclose
	}: {
		name: string;
		title: string;
		action: string;
		busy?: boolean;
		error?: string;
		children: Snippet;
		onconfirm: (typed: string) => void;
		onclose: () => void;
	} = $props();

	const uid = $props.id(); // the page has two of these dialogs
	let dialog: HTMLDialogElement | undefined = $state();
	let typed = $state('');
	const typedError = $derived(confirmError(typed, name));

	$effect(() => {
		if (!dialog) return;
		if (name && !dialog.open) {
			typed = '';
			dialog.showModal();
		} else if (!name && dialog.open) {
			dialog.close();
		}
	});

	function submit(ev: SubmitEvent) {
		ev.preventDefault();
		if (busy || typedError) return;
		onconfirm(typed);
	}
</script>

<dialog
	bind:this={dialog}
	onclose={onclose}
	class="m-auto w-full max-w-lg rounded-lg border bg-card p-0 text-card-foreground shadow-lg backdrop:bg-black/50"
	aria-labelledby={uid + '-title'}
>
	<form class="space-y-4 p-6 text-sm" onsubmit={submit}>
		<h2 id={uid + '-title'} class="text-lg font-semibold">{title}</h2>
		<div class="space-y-2 text-muted-foreground">{@render children()}</div>
		<label class="block space-y-1">
			<span class="block">Type <code class="font-mono break-all text-foreground">{name}</code> to confirm</span>
			<Input bind:value={typed} autocomplete="off" spellcheck={false} aria-invalid={typed !== '' && !!typedError} />
		</label>
		{#if typed && typedError}<p class="text-destructive">{typedError}</p>{/if}
		{#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => dialog?.close()}>Cancel</Button>
			<Button type="submit" variant="destructive" disabled={busy || !!typedError}>{action}</Button>
		</div>
	</form>
</dialog>
