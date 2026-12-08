<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import {
		NOT_CONFIGURED, anyRunning, backupsHref, kindLabel, lastRestoreLine, reseedSettings, runLine, settingsBody, settingsError, settingsForm
	} from '#lib/backups.js';
	import { formatBytes } from '#lib/lists.js';
	import type { BackupsView } from '#lib/types.js';
	import TypedNameDialog from '#lib/components/TypedNameDialog.svelte';
	import { Alert, AlertDescription } from '#lib/components/ui/alert';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';

	let { data } = $props();

	// what the page polled while a backup or a restore runs; a load (a navigation, a Save) starts afresh
	let polled = $state<BackupsView | null>(null);
	const v = $derived(polled ?? data.view);
	$effect(() => {
		void data.view;
		polled = null;
	});
	const running = $derived(anyRunning(v));
	// the service does not answer: after a restore it stops and is started again
	let restarting = $state(false);

	const when = (t: string) => new Date(t).toLocaleString();

	// settings, saved only with Save; when the server's settings change (a Save, another admin,
	// a restore) the form follows them unless something was typed
	let seededFrom = $state(untrack(() => data.view.settings));
	let form = $state(settingsForm(untrack(() => data.view.settings)));
	$effect(() => {
		const next = v.settings;
		untrack(() => {
			if (JSON.stringify(next) === JSON.stringify(seededFrom)) return;
			form = reseedSettings(form, seededFrom, next);
			seededFrom = next;
		});
	});
	const formError = $derived(settingsError(form));
	let saving = $state(false);
	let saveMessage = $state('');
	let saveError = $state('');
	async function save(ev: SubmitEvent) {
		ev.preventDefault();
		if (saving || formError) return;
		saving = true;
		saveMessage = saveError = '';
		try {
			await api.saveBackupSettings(settingsBody(form));
			saveMessage = 'Saved.';
			await invalidateAll();
		} catch (e) {
			saveError = e instanceof ApiError ? e.message : 'The settings could not be saved.';
		} finally {
			saving = false;
		}
	}

	let starting = $state(false);
	let startError = $state('');
	async function backUpNow() {
		starting = true;
		startError = '';
		try {
			await api.backUpNow();
			await invalidateAll();
		} catch (e) {
			startError = e instanceof ApiError ? e.message : 'The backup could not be started.';
		} finally {
			starting = false;
		}
	}

	// the restore dialog: open while restoreName is set
	let restoreName = $state('');
	let restoreBusy = $state(false);
	let restoreError = $state('');
	async function restore(typed: string) {
		restoreBusy = true;
		restoreError = '';
		try {
			await api.restore(restoreName, typed);
			restoreName = '';
			await invalidateAll();
		} catch (e) {
			restoreError = e instanceof ApiError ? e.message : 'The restore could not be started.';
		} finally {
			restoreBusy = false;
		}
	}

	// the delete dialog of an old database
	let deleteName = $state('');
	let deleteBusy = $state(false);
	let deleteError = $state('');
	async function deleteOld(typed: string) {
		deleteBusy = true;
		deleteError = '';
		try {
			await api.deleteOldDatabase(deleteName, typed);
			deleteName = '';
			await invalidateAll();
		} catch (e) {
			deleteError = e instanceof ApiError ? e.message : 'The database could not be deleted.';
		} finally {
			deleteBusy = false;
		}
	}

	// while a backup or a restore runs (or the service is starting again), the page looks again
	// every few seconds; a 401 is the sign-out a restore brings
	onMount(() => {
		const t = setInterval(async () => {
			if (!running && !restarting) return;
			try {
				polled = await api.backups(data.opage);
				restarting = false;
			} catch (e) {
				if (e instanceof ApiError && e.status === 401) {
					await goto('/login');
					return;
				}
				restarting = true;
			}
		}, 3000);
		return () => clearInterval(t);
	});
</script>

<svelte:head><title>Backups - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<h1 class="text-xl font-semibold">Backups</h1>
		<p class="mt-1 text-sm text-muted-foreground">
			Dumps of this service's database in the backup bucket: the product keys, what people decided, the users and keys, and the
			definitions edited here.
		</p>
	</div>

	{#if !v.configured}
		<Alert><AlertDescription>{NOT_CONFIGURED}</AlertDescription></Alert>
	{:else if v.blocked}
		<Alert variant="destructive"><AlertDescription>{v.blocked}</AlertDescription></Alert>
	{/if}
	{#if restarting}
		<Alert><AlertDescription>The service does not answer: it is starting again. This page looks again every few seconds.</AlertDescription></Alert>
	{/if}

	<div class="grid gap-4 lg:grid-cols-2">
		<Card>
			<CardHeader><CardTitle>Settings</CardTitle></CardHeader>
			<CardContent>
				<form class="space-y-4 text-sm" onsubmit={save}>
					<div class="flex items-center gap-2">
						<Checkbox id="backup-enabled" checked={form.enabled} onCheckedChange={(c) => (form.enabled = c === true)} />
						<Label for="backup-enabled">Take backups on schedule</Label>
					</div>
					<label class="flex flex-wrap items-center gap-2">
						<span>Every</span>
						<Input class="w-24" inputmode="numeric" bind:value={form.every_hours} aria-label="Every how many hours" />
						<span>hours after the last backup started</span>
					</label>
					<label class="flex flex-wrap items-center gap-2">
						<span>Keep the newest</span>
						<Input class="w-24" inputmode="numeric" bind:value={form.keep} aria-label="How many dumps to keep" />
						<span>dumps (all kinds count)</span>
					</label>
					{#if formError}<p class="text-destructive">{formError}</p>{/if}
					<div class="flex flex-wrap items-center gap-3">
						<Button type="submit" disabled={saving || !!formError}>Save</Button>
						{#if saveMessage}<span role="status">{saveMessage}</span>{/if}
						{#if saveError}<span class="text-destructive" role="alert">{saveError}</span>{/if}
					</div>
					{#if v.settings.updated_at}
						<p class="text-muted-foreground">Last saved by {v.settings.updated_by}, {when(v.settings.updated_at)}.</p>
					{/if}
				</form>
			</CardContent>
		</Card>

		<Card>
			<CardHeader><CardTitle>Last backup and restore</CardTitle></CardHeader>
			<CardContent class="space-y-3 text-sm">
				<p>
					<span class="font-medium">Backup:</span>
					{runLine(v.last_run, when)}
				</p>
				<div class="flex flex-wrap items-center gap-3">
					<Button onclick={backUpNow} disabled={!v.configured || !!v.blocked || starting || running}>
						{v.last_run?.running ? 'Backing up...' : 'Back up now'}
					</Button>
					{#if startError}<span class="text-destructive" role="alert">{startError}</span>{/if}
				</div>
				{#if v.restore.run}
					<p>
						<span class="font-medium">Restore:</span>
						{runLine(v.restore.run, when)}
					</p>
				{/if}
				{#if v.restore.last}
					<p class="text-muted-foreground">{lastRestoreLine(v.restore.last, when)}</p>
				{/if}
			</CardContent>
		</Card>
	</div>

	<Card class="p-0">
		<CardHeader><CardTitle>Dumps</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if v.items_error}
				<p class="px-6 pb-6 text-sm text-destructive" role="alert">The dumps cannot be listed: {v.items_error}</p>
			{:else if v.items.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">{v.configured ? 'No dump yet.' : 'No backup bucket.'}</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Dump</Table.Head>
							<Table.Head>Kind</Table.Head>
							<Table.Head>Taken</Table.Head>
							<Table.Head>Size</Table.Head>
							<Table.Head></Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each v.items as d (d.name)}
							<Table.Row>
								<Table.Cell class="font-mono text-xs">{d.name}</Table.Cell>
								<Table.Cell><Badge variant="secondary">{kindLabel(d.kind)}</Badge></Table.Cell>
								<Table.Cell>{when(d.at)}</Table.Cell>
								<Table.Cell class="tabular">{formatBytes(d.bytes)}</Table.Cell>
								<Table.Cell class="text-right">
									<Button
										variant="outline"
										size="sm"
										disabled={running}
										onclick={() => {
											restoreError = '';
											restoreName = d.name;
										}}>Restore…</Button
									>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	<Card class="p-0">
		<CardHeader><CardTitle>Databases replaced by a restore</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if v.old_databases.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">None.</p>
			{:else}
				<p class="px-6 pb-3 text-sm text-muted-foreground">Kept until deleted here; each holds the data as it was before its restore.</p>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Database</Table.Head>
							<Table.Head>Size</Table.Head>
							<Table.Head></Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each v.old_databases as o (o.name)}
							<Table.Row>
								<Table.Cell class="font-mono text-xs">{o.name}</Table.Cell>
								<Table.Cell class="tabular">{formatBytes(o.bytes)}</Table.Cell>
								<Table.Cell class="text-right">
									<Button
										variant="outline"
										size="sm"
										onclick={() => {
											deleteError = '';
											deleteName = o.name;
										}}>Delete…</Button
									>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>
	{#if data.opage > 1 || v.old_databases_more}
		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={data.opage <= 1} href={backupsHref(data.opage - 1)}>Previous</Button>
			<span class="text-muted-foreground">Page {data.opage}</span>
			<Button variant="outline" disabled={!v.old_databases_more} href={backupsHref(data.opage + 1)}>Next</Button>
		</div>
	{/if}
</div>

<TypedNameDialog
	name={restoreName}
	title="Restore this dump"
	action="Restore"
	busy={restoreBusy}
	error={restoreError}
	onconfirm={restore}
	onclose={() => (restoreName = '')}
>
	<p>What happens, in this order:</p>
	<ul class="list-disc space-y-1 pl-5">
		<li>A backup of the database as it is now is taken first (kind "Before a restore"), so this restore can be undone.</li>
		<li>The dump is restored beside the live database and checked. If anything fails, the live database stays as it is.</li>
		<li>The live database is kept under a dated name (listed below, until you delete it) and the restored one takes its place.</li>
		<li>The service then starts again: the page is away for a moment, and everybody is signed out.</li>
		<li>Users and keys made after the dump are gone, as is every other change after it.</li>
		<li>
			Changes made while the restore runs (after its first backup, before the swap) are only in the replaced database: delete that one only when
			they are no longer needed.
		</li>
	</ul>
</TypedNameDialog>

<TypedNameDialog
	name={deleteName}
	title="Delete this database"
	action="Delete"
	busy={deleteBusy}
	error={deleteError}
	onconfirm={deleteOld}
	onclose={() => (deleteName = '')}
>
	<p>
		The database a restore replaced is dropped for good, with the data it held before that restore, including changes made while that restore ran
		(after its first backup), which no dump has. Nothing else uses it.
	</p>
</TypedNameDialog>
