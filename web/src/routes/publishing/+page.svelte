<script lang="ts">
	import { iconCountsLine } from '#lib/icons.js';
	import { onMount } from 'svelte';
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import {
		NO_SECRET_KEY, NUCLEI_LAYOUT_NOTE, POLLS_AFTER_PUSH, REMOVE_TARGET_TEXT, TARGET_KINDS, anyOn, anyRunning, kindLabel, kindOn, switchOnNote, securityErrorLine, securityLeftOut,
		securitySetLine, securityTargetLine, publishAnywayText, publishAnywayTitle, canAdd, keepLooking, credentialsLine, emptyForm, formError, iconsLine, keyLabel, nextPoll,
		nucleiTargetLine, publishingHref, stateLine, targetBody, targetForm, waitingLine, type TargetForm, type TargetKind
	} from '#lib/publishing.js';
	import { formatBytes } from '#lib/lists.js';
	import type { PublishTarget, PublishTargetsView } from '#lib/types.js';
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
	const running = $derived(anyRunning(v));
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
			else await api.addPublishTarget(targetBody(form));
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
			pushError = e instanceof ApiError ? e.message : 'The push could not be started.';
		}
	}

	// the switches: each kind of a location is switched on its own; "Switch on" of the templates and of the security
	// data asks first. The page reloads after a switch, even a failed one, so a row shows the true state.
	let switching = $state<string[]>([]); // "<id>:<kind>" of the requests in flight
	const switchKey = (t: PublishTarget, kind: TargetKind) => t.id + ':' + kind;
	async function requestSwitch(t: PublishTarget, kind: TargetKind, on: boolean): Promise<string> {
		const key = switchKey(t, kind);
		switching = [...switching, key];
		let failed = '';
		try {
			await api.switchPublishTarget(t.id, kind, on);
			pollsLeft = POLLS_AFTER_PUSH;
		} catch (e) {
			failed = e instanceof ApiError ? e.message : 'The switch could not be changed.';
		}
		try {
			await invalidateAll();
		} finally {
			switching = switching.filter((k) => k !== key);
		}
		return failed;
	}
	async function switchNow(t: PublishTarget, kind: TargetKind, on: boolean) {
		pushError = '';
		pushError = await requestSwitch(t, kind, on);
	}
	let switchOn = $state<{ t: PublishTarget; kind: TargetKind } | null>(null);
	let switchError = $state('');
	function askSwitch(t: PublishTarget, kind: TargetKind) {
		if (kind === 'catalogue') {
			void switchNow(t, kind, true);
			return;
		}
		switchError = '';
		switchOn = { t, kind };
	}
	async function confirmSwitch() {
		if (!switchOn) return;
		const asked = switchOn;
		const failed = await requestSwitch(asked.t, asked.kind, true);
		if (switchOn !== asked) {
			// the dialog was closed (or another opened) while the request ran: the page says it
			pushError = failed;
			return;
		}
		switchError = failed;
		if (!failed) switchOn = null;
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

	// while a push runs, the first make waits for a check, or just after a push was started, the
	// page looks again every few seconds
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
		}, 3000);
		return () => clearInterval(t);
	});
</script>

<svelte:head><title>Publishing - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">Publishing</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Every version of the catalogue is made in this service's database and pushed to each target below whose Catalogue is on, each on its own:
				<code class="font-mono">v1/icons/&lt;sha256&gt;.svg|.png</code> (each icon file once, named by its content), then
				<code class="font-mono">v1/versions/&lt;n&gt;.json.gz</code> and <code class="font-mono">v1/latest.json</code> (under the prefix, when one is
				set). Push now also lists the target's icon files and uploads any that is missing.
			</p>
			<p class="mt-1 text-sm text-muted-foreground">{NUCLEI_LAYOUT_NOTE}</p>
			<p class="mt-1 text-sm break-words [overflow-wrap:anywhere] text-muted-foreground">{securitySetLine(v.security_set, when)}</p>
			{#if securityLeftOut(v.security_set)}<p class="mt-1 text-sm text-muted-foreground">{securityLeftOut(v.security_set)}</p>{/if}
		</div>
		<div class="flex flex-wrap gap-2">
			<Button variant="outline" disabled={!anyOn(v, 'catalogue')} onclick={() => push(api.pushAllPublishTargets)}>Push to all</Button>
			<Button variant="outline" disabled={!anyOn(v, 'nuclei')} onclick={() => push(api.pushNucleiAll)}>Publish templates to all</Button>
			<Button variant="outline" disabled={!anyOn(v, 'security')} onclick={() => push(api.pushSecurityAll)}>Publish security data to all</Button>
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
				<p class="px-6 pb-6 text-sm text-muted-foreground">No target yet: versions are kept in the database. Add a target, then switch on what it takes.</p>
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
								<div class="flex flex-wrap justify-end gap-2">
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
									{@const on = kindOn(t, kind)}
									<li class="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-3 py-2 text-sm">
										<div class="min-w-0 flex-1 basis-64 space-y-1">
											<div class="flex items-center gap-2">
												<span class="font-medium">{kindLabel(kind)}</span>
												<Badge variant={on ? 'default' : 'outline'}>{on ? 'On' : 'Off'}</Badge>
											</div>
											{#if kind === 'catalogue'}
												<p>{stateLine(t, v.newest, when)}</p>
												{#if iconsLine(t, v.newest)}<p class="text-muted-foreground">{iconsLine(t, v.newest)}</p>{/if}
												{#if on && t.last_error}<p class="text-destructive">Last push failed: {t.last_error}</p>{/if}
											{:else if kind === 'nuclei'}
												<p class={on && (t.nuclei.error || t.nuclei.ahead) ? 'text-destructive' : 'text-muted-foreground'}>
													{nucleiTargetLine(t, v.nuclei_revision, when)}
												</p>
											{:else}
												<p class="[overflow-wrap:anywhere] {on && t.security.error ? 'text-destructive' : 'text-muted-foreground'}">
													{securityTargetLine(t, when)}
												</p>
												{#if securityErrorLine(t)}
													<p class="break-words [overflow-wrap:anywhere] text-destructive">{securityErrorLine(t)}</p>
												{/if}
											{/if}
										</div>
										<div class="flex flex-wrap gap-2">
											{#if on}
												{#if kind === 'catalogue'}
													<Button
														variant="outline"
														size="sm"
														aria-label={'Push now: the catalogue to ' + t.name}
														disabled={t.running}
														onclick={() => push(() => api.pushPublishTarget(t.id))}>Push now</Button
													>
												{:else if kind === 'nuclei'}
													{#if t.nuclei.ahead}
														<Button
															variant="outline"
															size="sm"
															aria-label={'Publish anyway… the templates to ' + t.name}
															disabled={t.nuclei.running}
															onclick={() => {
																anywayError = '';
																anyway = t;
															}}>Publish anyway…</Button
														>
													{:else}
														<Button
															variant="outline"
															size="sm"
															aria-label={'Publish templates now: ' + t.name}
															disabled={t.nuclei.running}
															onclick={() => push(() => api.pushNucleiTarget(t.id))}>Publish templates now</Button
														>
													{/if}
												{:else}
													<Button
														variant="outline"
														size="sm"
														aria-label={'Publish security data now: ' + t.name}
														disabled={t.security.running}
														onclick={() => push(() => api.pushSecurityTarget(t.id))}>Publish security data now</Button
													>
												{/if}
											{/if}
											<Button
												variant="outline"
												size="sm"
												aria-label={(on ? 'Switch off ' : 'Switch on ') + kindLabel(kind) + ' for ' + t.name}
												disabled={switching.includes(switchKey(t, kind)) || (!on && !canAdd(v))}
												onclick={() => (on ? switchNow(t, kind, false) : askSwitch(t, kind))}>{on ? 'Switch off' : 'Switch on'}</Button
											>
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
			The keys are stored encrypted with this machine's key and never shown again. The target needs to read and write
			<code class="font-mono">v1/</code> under its prefix; readers get a read-only key of their own.
		</p>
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
	open={switchOn !== null}
	title={switchOn ? 'Switch on ' + kindLabel(switchOn.kind) + ' for ' + switchOn.t.name : ''}
	action="Switch on"
		variant="default"
	busy={switchOn ? switching.includes(switchKey(switchOn.t, switchOn.kind)) : false}
	error={switchError}
	onconfirm={confirmSwitch}
	onclose={() => (switchOn = null)}
>
	{#if switchOn}<p>{switchOnNote(switchOn.kind)}</p>{/if}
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
