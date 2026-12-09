<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { EMPTY_LINES, ONCE, ROLES, emptyKeyForm, keyBody, keyFormError, makeKey, removeLines, roleLabel, type KeyForm } from '#lib/keys.js';
	import type { ApiKey, NewKey } from '#lib/types.js';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import Sheet from '#lib/components/Sheet.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';

	let { data } = $props();
	const v = $derived(data.view);
	const when = (t: string) => new Date(t).toLocaleString();

	// the sheet: Add key; sent only with Make key
	let sheetOpen = $state(false);
	let form = $state<KeyForm>(emptyKeyForm());
	let tried = $state(false);
	let saving = $state(false);
	let saveError = $state('');
	const error = $derived(keyFormError(form));

	function openAdd() {
		form = emptyKeyForm();
		tried = false;
		saveError = '';
		sheetOpen = true;
	}
	async function save(ev: SubmitEvent) {
		ev.preventDefault();
		tried = true;
		if (saving || error) return;
		saving = true;
		saveError = '';
		const body = keyBody(form);
		const r = await makeKey(() => api.addKey(body), invalidateAll);
		saving = false;
		saveError = r.saveError;
		reloadError = r.reloadError;
		if (r.made) {
			made = r.made;
			copied = '';
			sheetOpen = false;
			form = emptyKeyForm();
		}
	}
	// the key was made but the list could not be read again
	let reloadError = $state('');

	// the key just made, shown once; closing its dialog drops it from the page
	let made = $state<NewKey | null>(null);
	let copied = $state('');
	let keyDialog: HTMLDialogElement | undefined = $state();
	$effect(() => {
		if (!keyDialog) return;
		if (made && !keyDialog.open) keyDialog.showModal();
		else if (!made && keyDialog.open) keyDialog.close();
	});
	async function copy() {
		if (!made) return;
		try {
			await navigator.clipboard.writeText(made.key);
			copied = 'Copied.';
		} catch {
			copied = 'This browser does not allow copying here: select the key and copy it.';
		}
	}

	// the removal, behind a confirmation
	let removing = $state<ApiKey | null>(null);
	let removeBusy = $state(false);
	let removeError = $state('');
	async function remove() {
		if (!removing) return;
		removeBusy = true;
		removeError = '';
		try {
			await api.removeKey(removing.name);
			removing = null;
			await invalidateAll();
		} catch (e) {
			removeError = e instanceof ApiError ? e.message : 'The key could not be removed.';
		} finally {
			removeBusy = false;
		}
	}
</script>

<svelte:head><title>Keys - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">Keys</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				The API keys of clients and agents. A key is shown once, when it is made; only its hash is stored.
			</p>
		</div>
		<Button onclick={openAdd}>Add key</Button>
	</div>
	{#if reloadError}<p class="text-sm text-destructive" role="alert">{reloadError}</p>{/if}

	<Card class="p-0">
		<CardHeader><CardTitle>Keys</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if v.items.length === 0}
				<div class="space-y-2 px-6 pb-6 text-sm text-muted-foreground">
					{#each EMPTY_LINES as line (line)}<p>{line}</p>{/each}
				</div>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Name</Table.Head>
							<Table.Head>Role</Table.Head>
							<Table.Head>Created</Table.Head>
							<Table.Head></Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each v.items as k (k.name)}
							<Table.Row>
								<Table.Cell class="font-mono">{k.name}</Table.Cell>
								<Table.Cell><Badge variant={k.role === 'agent' ? 'outline' : 'secondary'}>{roleLabel(k.role)}</Badge></Table.Cell>
								<Table.Cell class="text-sm">{when(k.created_at)}</Table.Cell>
								<Table.Cell class="text-right">
									<Button
										variant="outline"
										size="sm"
										onclick={() => {
											removeError = '';
											removing = k;
										}}>Remove…</Button
									>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>
</div>

<Sheet
	open={sheetOpen}
	title="Add a key"
	onclose={() => {
		sheetOpen = false;
		form = emptyKeyForm();
	}}
>
	<form class="space-y-4 text-sm" onsubmit={save} autocomplete="off">
		<label class="block space-y-1">
			<span>Name (the program that uses it, such as pp-prod)</span>
			<Input bind:value={form.name} spellcheck={false} />
		</label>
		<fieldset class="space-y-2">
			<legend class="mb-1">Role</legend>
			{#each ROLES as r (r.value)}
				<label class="flex items-start gap-2 rounded-md border p-3">
					<input type="radio" name="role" value={r.value} bind:group={form.role} class="mt-0.5" />
					<span>
						<span class="font-medium">{r.label}</span>
						<span class="block text-muted-foreground">{r.description}</span>
					</span>
				</label>
			{/each}
		</fieldset>
		{#if tried && error}<p class="text-destructive">{error}</p>{/if}
		{#if saveError}<p class="text-destructive" role="alert">{saveError}</p>{/if}
		<div class="flex justify-end gap-2">
			<Button
				type="button"
				variant="outline"
				onclick={() => {
					sheetOpen = false;
					form = emptyKeyForm();
				}}>Cancel</Button
			>
			<Button type="submit" disabled={saving || (tried && !!error)}>Make key</Button>
		</div>
	</form>
</Sheet>

<dialog
	bind:this={keyDialog}
	onclose={() => {
		made = null;
		copied = '';
	}}
	class="m-auto w-full max-w-lg rounded-lg border bg-card p-0 text-card-foreground shadow-lg backdrop:bg-black/50"
	aria-labelledby="new-key-title"
>
	{#if made}
		<div class="space-y-4 p-6 text-sm">
			<h2 id="new-key-title" class="text-lg font-semibold">Key {made.name} made</h2>
			<p class="text-muted-foreground">{ONCE}</p>
			<div class="flex gap-2">
				<Input readonly value={made.key} class="font-mono" spellcheck={false} onfocus={(e) => e.currentTarget.select()} aria-label="The key" />
				<Button type="button" variant="outline" onclick={copy}>Copy</Button>
			</div>
			{#if copied}<p class="text-muted-foreground" role="status">{copied}</p>{/if}
			<div class="flex justify-end">
				<Button type="button" onclick={() => keyDialog?.close()}>Done</Button>
			</div>
		</div>
	{/if}
</dialog>

<ConfirmDialog
	open={removing !== null}
	title={'Remove ' + (removing?.name ?? '')}
	action="Remove"
	busy={removeBusy}
	error={removeError}
	onconfirm={remove}
	onclose={() => (removing = null)}
>
	{#if removing}
		{#each removeLines(removing) as line (line)}<p>{line}</p>{/each}
	{/if}
</ConfirmDialog>
