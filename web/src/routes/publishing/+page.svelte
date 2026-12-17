<script lang="ts">
	import { iconCountsLine } from '#lib/icons.js';
	import { onMount } from 'svelte';
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import {
		EMPTY_TARGETS, INTRO_NOTE, NO_SECRET_KEY, NUCLEI_LAYOUT_NOTE, POLLS_AFTER_PUSH, REMOVE_TARGET_TEXT, SECURITY_NOTE, TARGET_KEY_NOTE, TARGET_KINDS, kindLabel,
		publishLabel, pushedAtOf, securityLeftOut, securitySetLine, publishAnywayText, publishAnywayTitle, anyCheckRunning, canAdd, keepLooking, credentialsLine,
		checkedLine, emptyForm, feedLines, feedsSummary, formError, hereLine, keyLabel, lastTaskLine, makeOf, nextPoll, onS3Line, publishingHref, reasonLine, rowHeadline,
		stateTone, targetBody, targetForm, taskRunning, waitingLine, type TargetForm
	} from '#lib/publishing.js';
	import { tasksHref } from '#lib/tasks.js';
	import { formatBytes } from '#lib/lists.js';
	import type { PublishTarget, PublishTargetsView, SetFeed } from '#lib/types.js';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import Sheet from '#lib/components/Sheet.svelte';
	import { Alert, AlertDescription } from '#lib/components/ui/alert';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';

	let { data } = $props();

	// what the page polled while a push runs; a load (a navigation, a Save) starts afresh
	let polled = $state<PublishTargetsView | null>(null);
	const v = $derived(polled ?? data.view);
	$effect(() => {
		void data.view;
		polled = null;
	});
	const HISTORY_KIND = { catalogue: 'publish-catalogue', nuclei: 'publish-templates', security: 'publish-security' } as const;
	const TONES = { ok: 'default', warn: 'secondary', bad: 'destructive', muted: 'outline' } as const;
	const when = (t: string) => new Date(t).toLocaleString();

	// the sheet: Add (editing null) or Edit (editing the target); saved only with Save
	let sheetOpen = $state(false);
	let editing = $state<PublishTarget | null>(null);
	let form = $state<TargetForm>(emptyForm());
	let tried = $state(false);
	let saving = $state(false);
	let saveError = $state('');
	const error = $derived(formError(form, editing === null, editing?.credentials === 'unreadable'));

	function openAdd() {
		editing = null;
		form = emptyForm();
		tried = false;
		saveError = '';
		sheetOpen = true;
	}
	function openEdit(t: PublishTarget) {
		editing = t;
		form = targetForm(t); // the keys are never filled in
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
		try {
			if (editing) await api.savePublishTarget(editing.id, targetBody(form));
			else {
				await api.addPublishTarget(targetBody(form));
				pollsLeft = POLLS_AFTER_PUSH; // the three pushes of the new location start at once
			}
			sheetOpen = false;
			form = emptyForm(); // the keys typed leave the page
			await invalidateAll();
		} catch (e) {
			saveError = e instanceof ApiError ? e.message : 'The target could not be saved.';
		} finally {
			saving = false;
		}
	}

	// the buttons that push: the push runs in the background and the page follows it, a few
	// looks even before it shows as running
	let pushError = $state('');
	let pollsLeft = $state(0);
	async function push(run: () => Promise<unknown>) {
		pushError = '';
		try {
			await run();
			pollsLeft = POLLS_AFTER_PUSH;
			await invalidateAll();
		} catch (e) {
			pushError = e instanceof ApiError ? e.message : 'The publish could not be started.';
		}
	}

	// "Check": reads what the location's bucket holds, in the background
	const check = (t: PublishTarget) => push(() => api.checkPublishTarget(t.id));

	// "Publish all": the three kinds go to every location, each as its own request; the first failure is the one shown
	async function publishAll() {
		const results = await Promise.allSettled([api.pushAllPublishTargets(), api.pushNucleiAll(), api.pushSecurityAll()]);
		const failed = results.find((r) => r.status === 'rejected');
		// follow the runs that did start, whatever the others answered
		if (results.some((r) => r.status === 'fulfilled')) {
			pollsLeft = POLLS_AFTER_PUSH;
			await invalidateAll();
		}
		if (failed) throw failed.reason;
	}

	// the removal, behind a confirmation
	let removing = $state<PublishTarget | null>(null);
	let removeBusy = $state(false);
	let removeError = $state('');
	async function remove() {
		if (!removing) return;
		removeBusy = true;
		removeError = '';
		try {
			await api.removePublishTarget(removing.id);
			removing = null;
			await invalidateAll();
		} catch (e) {
			removeError = e instanceof ApiError ? e.message : 'The target could not be removed.';
		} finally {
			removeBusy = false;
		}
	}

	// "Publish anyway" on a target that holds newer decisions, behind a confirmation
	let anyway = $state<PublishTarget | null>(null);
	let anywayBusy = $state(false);
	let anywayError = $state('');
	async function publishAnyway() {
		if (!anyway) return;
		anywayBusy = true;
		anywayError = '';
		try {
			await api.publishNucleiAnyway(anyway.id);
			anyway = null;
			pollsLeft = POLLS_AFTER_PUSH;
			await invalidateAll();
		} catch (e) {
			anywayError = e instanceof ApiError ? e.message : 'The templates could not be published.';
		} finally {
			anywayBusy = false;
		}
	}

	// while a task runs, the first make waits for a check, or just after a publish was started, the
	// page looks again every 2 seconds
	onMount(() => {
		const t = setInterval(async () => {
			const next = nextPoll(keepLooking(v), pollsLeft);
			pollsLeft = next.left;
			if (!next.poll) return;
			try {
				polled = await api.publishTargets(data.page);
			} catch (e) {
				if (e instanceof ApiError && e.status === 401) await goto('/login');
			}
		}, 2000);
		return () => clearInterval(t);
	});
</script>

{#snippet feedsDetails(feeds: SetFeed[])}
	<details class="text-muted-foreground">
		<summary class="cursor-pointer">{feedsSummary(feeds)}</summary>
		<div class="mt-1 space-y-0.5 pl-4">
			{#each feedLines(feeds, when) as line (line)}<p>{line}</p>{/each}
			<a class="text-primary hover:underline" href="/imports#security-lists">Security lists</a>
		</div>
	</details>
{/snippet}

<svelte:head><title>Publishing - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">Publishing</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				{INTRO_NOTE}
			</p>
			<p class="mt-1 text-sm text-muted-foreground">{NUCLEI_LAYOUT_NOTE}</p>
			<p class="mt-1 text-sm text-muted-foreground">{SECURITY_NOTE}</p>
			<p class="mt-1 text-sm break-words [overflow-wrap:anywhere] text-muted-foreground">{securitySetLine(v.security_set, when)}
				<a class="text-primary hover:underline" href="/imports#security-lists">Security lists</a></p>
			{#if securityLeftOut(v.security_set)}<p class="mt-1 text-sm text-muted-foreground">{securityLeftOut(v.security_set)}</p>{/if}
		</div>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" disabled={v.total === 0 || !canAdd(v) || anyCheckRunning(v)} onclick={() => push(publishAll)}>Publish all</Button>
			{#if canAdd(v)}<Button onclick={openAdd}>Add target</Button>{/if}
		</div>
	</div>

	{#if !canAdd(v)}
		<Alert><AlertDescription>{NO_SECRET_KEY}</AlertDescription></Alert>
	{/if}
	{#if waitingLine(v.waiting_for)}
		<Alert><AlertDescription>{waitingLine(v.waiting_for)}</AlertDescription></Alert>
	{/if}
	{#if pushError}<p class="text-sm text-destructive" role="alert">{pushError}</p>{/if}

	<Card>
		<CardHeader><CardTitle>Newest version</CardTitle></CardHeader>
		<CardContent class="text-sm">
			{#if v.newest}
				<p>
					Version <span class="font-medium">{v.newest.version}</span>, made {when(v.newest.created_at)}, {formatBytes(v.newest.bytes)},
					{iconCountsLine(v.newest.icons)}.
				</p>
				<p class="mt-1 font-mono text-xs break-all text-muted-foreground">sha256 {v.newest.sha256}</p>
			{:else}
				<p class="text-muted-foreground">No version is made yet: the first import or merge makes one.</p>
			{/if}
		</CardContent>
	</Card>

	<Card class="pb-0">
		<CardHeader><CardTitle>Targets</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if v.items.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">{EMPTY_TARGETS}</p>
			{:else}
				<ul class="divide-y">
					{#each v.items as t (t.id)}
						<li class="space-y-3 px-6 py-4">
							<div class="flex flex-wrap items-start justify-between gap-3">
								<div class="min-w-0 space-y-1">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-medium">{t.name}</span>
										{#if t.credentials === 'unreadable'}<Badge variant="destructive">Enter the keys again</Badge>{/if}
									</div>
									<div class="text-xs">
										<div class="font-mono break-all">{t.endpoint}</div>
										<div class="font-mono break-all">{t.bucket}{t.prefix ? '/' + t.prefix : ''}</div>
										{#if t.region}<div class="text-muted-foreground">region {t.region}</div>{/if}
									</div>
									{#if t.credentials === 'unreadable'}<p class="text-sm text-destructive">{credentialsLine(t)}</p>{/if}
								</div>
								<div class="flex flex-wrap items-center justify-end gap-2">
									<span class="text-xs text-muted-foreground">{checkedLine(t, when)}</span>
									<Button
										variant="outline"
										size="sm"
										aria-label={'Check against S3: ' + t.name}
										disabled={taskRunning(t.check_task) || !canAdd(v)}
										onclick={() => check(t)}>Check</Button
									>
									<Button variant="outline" size="sm" disabled={!canAdd(v)} onclick={() => openEdit(t)}>Edit</Button>
									<Button
										variant="outline"
										size="sm"
										onclick={() => {
											removeError = '';
											removing = t;
										}}>Remove…</Button
									>
								</div>
							</div>
							<ul class="divide-y rounded-md border">
								{#each TARGET_KINDS as kind (kind)}
									{@const k = t[kind]}
									{@const reason = reasonLine(k)}
									{@const last = lastTaskLine(k, when)}
									{@const checking = taskRunning(t.check_task)}
									{@const hereFeeds = kind === 'security' && k?.state !== 'in_sync' && hereLine(kind, k, v, when) ? (v.security_set?.feeds ?? []) : []}
									<li class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-3 py-2 text-sm">
										<div class="min-w-0 flex-1 basis-64 space-y-1">
											<div class="flex items-center gap-2">
												<span class="font-medium">{kindLabel(kind)}</span>
											</div>
											<Badge variant={TONES[stateTone(k?.state)]}>{rowHeadline(k, makeOf(kind, v.makes), checking)}</Badge>
											{#if onS3Line(kind, k, when, pushedAtOf(kind, t))}<p class="text-muted-foreground">{onS3Line(kind, k, when, pushedAtOf(kind, t))}</p>{/if}
											{#if kind === 'security' && k?.remote && 'feeds' in k.remote && k.remote.feeds?.length}
												{@render feedsDetails(k.remote.feeds)}
											{/if}
											{#if hereLine(kind, k, v, when)}<p class="text-muted-foreground">{hereLine(kind, k, v, when)}</p>{/if}
											{#if hereFeeds.length}{@render feedsDetails(hereFeeds)}{/if}
											{#if reason && !last.includes(reason)}
												<p class="break-words [overflow-wrap:anywhere] {stateTone(k?.state) === 'bad' ? 'text-destructive' : 'text-muted-foreground'}">{reason}</p>
											{/if}
											{#if last}
												<p class="break-words [overflow-wrap:anywhere] text-muted-foreground">
													{last}
													<a class="text-primary hover:underline" href={tasksHref({ target: t.id, kind: HISTORY_KIND[kind] })}>History</a>
												</p>
											{/if}
										</div>
										<div class="flex flex-wrap gap-2">
											{#if kind === 'catalogue'}
												<Button
													variant="outline"
													size="sm"
													aria-label={publishLabel(kind, t.name)}
													disabled={!canAdd(v) || checking || t.running || taskRunning(t.catalogue?.task)}
													onclick={() => push(() => api.pushPublishTarget(t.id))}>Publish</Button
												>
											{:else if kind === 'nuclei'}
												{#if t.nuclei.ahead}
													<Button
														variant="outline"
														size="sm"
														aria-label={'Publish anyway… the templates to ' + t.name}
														disabled={!canAdd(v) || t.nuclei.running}
														onclick={() => {
															anywayError = '';
															anyway = t;
														}}>Publish anyway…</Button
													>
												{:else}
													<Button
														variant="outline"
														size="sm"
														aria-label={publishLabel(kind, t.name)}
														disabled={!canAdd(v) || checking || t.nuclei.running || taskRunning(t.nuclei.task)}
														onclick={() => push(() => api.pushNucleiTarget(t.id))}>Publish</Button
													>
												{/if}
											{:else}
												<Button
													variant="outline"
													size="sm"
													aria-label={publishLabel(kind, t.name)}
													disabled={!canAdd(v) || checking || t.security.running || taskRunning(t.security.task)}
													onclick={() => push(() => api.pushSecurityTarget(t.id))}>Publish</Button
												>
											{/if}
										</div>
									</li>
								{/each}
							</ul>
						</li>
					{/each}
				</ul>
			{/if}
		</CardContent>
	</Card>
	{#if data.page > 1 || v.has_more}
		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={data.page <= 1} href={publishingHref(data.page - 1)}>Previous</Button>
			<span class="text-muted-foreground">Page {data.page}</span>
			<Button variant="outline" disabled={!v.has_more} href={publishingHref(data.page + 1)}>Next</Button>
		</div>
	{/if}
</div>

<Sheet
	open={sheetOpen}
	title={editing ? 'Edit ' + editing.name : 'Add a target'}
	onclose={() => {
		sheetOpen = false;
		form = emptyForm();
	}}
>
	<form class="space-y-4 text-sm" onsubmit={save} autocomplete="off">
		<label class="block space-y-1">
			<span>Name (logs and errors name the target by it)</span>
			<Input bind:value={form.name} />
		</label>
		<label class="block space-y-1">
			<span>Endpoint</span>
			<Input bind:value={form.endpoint} placeholder="https://<account>.r2.cloudflarestorage.com" spellcheck={false} />
		</label>
		<div class="grid grid-cols-2 gap-3">
			<label class="block space-y-1">
				<span>Bucket</span>
				<Input bind:value={form.bucket} spellcheck={false} />
			</label>
			<label class="block space-y-1">
				<span>Region</span>
				<Input bind:value={form.region} placeholder="auto" spellcheck={false} />
			</label>
		</div>
		<label class="block space-y-1">
			<span>Prefix (optional: the files go under it)</span>
			<Input bind:value={form.prefix} spellcheck={false} />
		</label>
		<label class="block space-y-1">
			<span>Access key {keyLabel(editing)}</span>
			<Input type="password" bind:value={form.access_key} autocomplete="new-password" spellcheck={false} />
		</label>
		<label class="block space-y-1">
			<span>Secret key {keyLabel(editing)}</span>
			<Input type="password" bind:value={form.secret_key} autocomplete="new-password" spellcheck={false} />
		</label>
		<p class="text-muted-foreground">
			The keys are stored encrypted with this machine's key and never shown again. Readers get a read-only key of their own.
		</p>
		<p class="text-muted-foreground">{TARGET_KEY_NOTE}</p>
		{#if tried && error}<p class="text-destructive">{error}</p>{/if}
		{#if saveError}<p class="text-destructive" role="alert">{saveError}</p>{/if}
		<div class="flex justify-end gap-2">
			<Button
				type="button"
				variant="outline"
				onclick={() => {
					sheetOpen = false;
					form = emptyForm();
				}}>Cancel</Button
			>
			<Button type="submit" disabled={saving || (tried && !!error)}>Save</Button>
		</div>
	</form>
</Sheet>

<ConfirmDialog
	open={removing !== null}
	title={'Remove ' + (removing?.name ?? '')}
	action="Remove"
	busy={removeBusy}
	error={removeError}
	onconfirm={remove}
	onclose={() => (removing = null)}
>
	<p>{REMOVE_TARGET_TEXT}</p>
</ConfirmDialog>

<ConfirmDialog
	open={anyway !== null}
	title={anyway ? publishAnywayTitle(anyway) : ''}
	action="Publish anyway"
	busy={anywayBusy}
	error={anywayError}
	onconfirm={publishAnyway}
	onclose={() => (anyway = null)}
>
	{#if anyway}
		{#each publishAnywayText(anyway, v.nuclei_revision) as paragraph, i (i)}
			<p class={i > 0 ? 'mt-2' : ''}>{paragraph}</p>
		{/each}
	{/if}
</ConfirmDialog>
