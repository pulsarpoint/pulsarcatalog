<script lang="ts">
	// The settings of a Nuclei source in a sheet with an explicit Save. A new source is added at once; for an
	// existing one a preview of what the new rules do to what is published is asked for first, and the Save
	// is confirmed with it. The token is typed in a password field and never read back.
	import { untrack } from 'svelte';
	import { api, ApiError } from '#lib/api.js';
	import Sheet from '#lib/components/Sheet.svelte';
	import { Button } from '#lib/components/ui/button';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import { looksAgain, previewLine, sourceBody, sourceForm, sourceFormError, type SourceForm } from '#lib/nuclei.js';
	import type { NucleiSource } from '#lib/types.js';

	let {
		open,
		source,
		revision,
		machineKey,
		onclose,
		onsaved,
		onconflict
	}: {
		open: boolean;
		/** The source to edit, or null for a new one. */
		source: NucleiSource | null;
		/** The sources answer's revision a save is bound to. */
		revision: number;
		machineKey: boolean;
		onclose: () => void;
		/** The change was made: the page loads its data again. */
		onsaved: () => void;
		/** The answer was a 409 that is not an import being written: the sheet closes, the page shows the text and loads its data again. (While an import is written the sheet stays open with the text, to be saved again.) */
		onconflict: (message: string) => void;
	} = $props();

	const KINDS = ['http', 'dns', 'file', 'tcp', 'headless', 'ssl', 'websocket', 'whois', 'code', 'javascript', 'workflows'];

	let form = $state<SourceForm>(sourceForm());
	let tried = $state(false);
	let busy = $state(false);
	let error = $state('');
	// after the preview of a save: the line to confirm with ('' when nothing changes in what is published)
	let confirming = $state<string | null>(null);
	// what the sheet opened with, taken in the statement that copies the form: the source, the revision a save is
	// bound to and the token state. Nothing the sheet sends or shows reads the props after that, so a poll or a
	// reload of the page cannot rebind a save to a newer revision than the form was made from.
	let opened = $state<{ source: NucleiSource | null; revision: number } | null>(null);
	let wasOpen = false;
	$effect(() => {
		if (open && !wasOpen) {
			const snap = untrack(() => ({ source: source ? ($state.snapshot(source) as NucleiSource) : null, revision }));
			opened = snap;
			form = sourceForm(snap.source ?? undefined); // never filled with a token
			tried = false;
			error = '';
			confirming = null;
		}
		if (!open && wasOpen) clear();
		wasOpen = open;
	});
	// a token typed does not stay in the page's state once the sheet is closed or saved
	function clear() {
		form = sourceForm();
		opened = null;
		confirming = null;
	}

	const formError = $derived(sourceFormError(form));
	const token = $derived(opened?.source?.token ?? 'none');

	function fail(e: unknown, fallback: string) {
		if (e instanceof ApiError && looksAgain(e)) {
			clear();
			onconflict(e.message);
			return;
		}
		error = e instanceof ApiError ? e.message : fallback;
	}

	async function save(ev: SubmitEvent) {
		ev.preventDefault();
		tried = true;
		if (busy || formError) return;
		busy = true;
		error = '';
		try {
			const at = opened;
			if (!at) return;
			if (!at.source) {
				await api.addNucleiSource(sourceBody(form));
				clear();
				onsaved();
			} else {
				const p = await api.previewNucleiSource(at.source.id, sourceBody(form, at.revision));
				confirming = p.published_now === p.published_then ? '' : previewLine(p.published_now, p.published_then);
			}
		} catch (e) {
			fail(e, 'The source could not be saved.');
		} finally {
			busy = false;
		}
	}

	async function confirm() {
		const at = opened;
		if (busy || !at?.source) return;
		busy = true;
		error = '';
		try {
			await api.saveNucleiSource(at.source.id, sourceBody(form, at.revision));
			clear();
			onsaved();
		} catch (e) {
			confirming = null;
			fail(e, 'The source could not be saved.');
		} finally {
			busy = false;
		}
	}

	function toggleKind(k: string, on: boolean) {
		form.runs = on ? [...form.runs.filter((x) => x !== k), k] : form.runs.filter((x) => x !== k);
	}
</script>

<Sheet {open} title={opened?.source ? 'Edit ' + opened.source.name : 'Add a source'} {onclose}>
	{#if confirming !== null && opened?.source}
		<div class="space-y-4 text-sm">
			<p>Save the settings of {opened.source.name}?</p>
			<p class="text-muted-foreground">{confirming || 'Nothing changes in what is published.'}</p>
			{#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" disabled={busy} onclick={() => (confirming = null)}>Back</Button>
				<Button type="button" disabled={busy} onclick={confirm}>Confirm Save</Button>
			</div>
		</div>
	{:else}
		<form class="space-y-4 text-sm" onsubmit={save} autocomplete="off">
			<label class="block space-y-1"><span>Name</span><Input bind:value={form.name} /></label>
			{#if form.isNew}
				<label class="block space-y-1">
					<span>Slug (fixed once the source is added)</span>
					<Input bind:value={form.slug} spellcheck={false} />
				</label>
			{/if}
			<label class="block space-y-1"><span>Repository (owner/name on GitHub)</span><Input bind:value={form.repository} spellcheck={false} /></label>
			<div class="grid grid-cols-2 gap-3">
				<label class="block space-y-1"><span>Branch</span><Input bind:value={form.branch} spellcheck={false} /></label>
				<label class="block space-y-1"><span>Folder (optional)</span><Input bind:value={form.folder} placeholder="nuclei-templates/" spellcheck={false} /></label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="src-auto" checked={form.auto_import} onCheckedChange={(c) => (form.auto_import = c === true)} />
				<Label for="src-auto">Import by itself</Label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="src-publishing" checked={form.publishing} onCheckedChange={(c) => (form.publishing = c === true)} />
				<Label for="src-publishing">Publishing: the templates marked published go into the archive</Label>
			</div>
			<div class="flex items-center gap-2">
				<Checkbox id="src-default" checked={form.default_publish} onCheckedChange={(c) => (form.default_publish = c === true)} />
				<Label for="src-default">Publish what nobody decided on (otherwise it is held as new)</Label>
			</div>
			<label class="block space-y-1">
				<span>What a template runs</span>
				<select
					class="h-9 w-full rounded-md border border-input bg-transparent px-2 text-sm"
					value={form.runs_mode}
					onchange={(e) => (form.runs_mode = (e.currentTarget as HTMLSelectElement).value)}
				>
					<option value="hold_unlisted">Hold a template that runs anything not listed</option>
					<option value="hold_listed">Hold a template that runs anything listed</option>
				</select>
			</label>
			<div class="grid grid-cols-3 gap-2">
				{#each KINDS as k (k)}
					<div class="flex items-center gap-2">
						<Checkbox id={'src-runs-' + k} checked={form.runs.includes(k)} onCheckedChange={(c) => toggleKind(k, c === true)} />
						<Label for={'src-runs-' + k}>{k}</Label>
					</div>
				{/each}
			</div>
			<label class="block space-y-1"><span>Tags to hold (commas or spaces)</span><Input bind:value={form.hold_tags} spellcheck={false} /></label>
			<label class="block space-y-1">
				<span>Folders to hold (one per line)</span>
				<textarea class="min-h-16 w-full rounded-md border border-input bg-transparent px-2 py-1 font-mono text-xs" bind:value={form.hold_folders} spellcheck="false"></textarea>
			</label>
			<label class="block space-y-1">
				<span>Helper folders (one per line)</span>
				<textarea class="min-h-16 w-full rounded-md border border-input bg-transparent px-2 py-1 font-mono text-xs" bind:value={form.helper_folders} spellcheck="false"></textarea>
			</label>
			<label class="block space-y-1"><span>Licence note</span><Input bind:value={form.licence_note} /></label>
			<div class="space-y-1">
				<Label for="src-token">GitHub token</Label>
				<Input id="src-token" type="password" autocomplete="new-password" spellcheck={false} disabled={!machineKey || form.remove_token} bind:value={form.github_token} />
				{#if token === 'set'}
					<p class="text-muted-foreground">A token is set</p>
				{:else if token === 'unreadable'}
					<p class="text-destructive">The saved token cannot be read with this machine's key</p>
				{/if}
				{#if !machineKey}<p class="text-muted-foreground">A token can be stored only when PC_SECRET_KEY is set on the server.</p>{/if}
				{#if token !== 'none'}
					<div class="flex items-center gap-2">
						<Checkbox
							id="src-remove-token"
							checked={form.remove_token}
							onCheckedChange={(c) => {
								form.remove_token = c === true;
								if (form.remove_token) form.github_token = '';
							}}
						/>
						<Label for="src-remove-token">Remove the token</Label>
					</div>
				{/if}
			</div>
			{#if tried && formError}<p class="text-destructive">{formError}</p>{/if}
			{#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={onclose}>Cancel</Button>
				<Button type="submit" disabled={busy || (tried && !!formError)}>Save</Button>
			</div>
		</form>
	{/if}
</Sheet>
