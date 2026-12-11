<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Button } from '#lib/components/ui/button';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Sheet from '#lib/components/ui/sheet';
	import type { WappalyzerSettings, WappalyzerForm } from '#lib/types.js';

	let { settings }: { settings: WappalyzerSettings } = $props();
	const intervals = new Map([[5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'],
		[360, '6 hours'], [720, '12 hours'], [1440, '24 hours']]);
	let draft = $state<WappalyzerForm | null>(null);
	let busy = $state<'test' | 'save' | ''>('');
	let message = $state('');
	let error = $state('');
	const check = $derived(settings.check);

	function resetStatus() {
		message = '';
		error = '';
	}

	function edit() {
		resetStatus();
		const { repository, branch, auto_sync_enabled, sync_interval_minutes } = settings;
		draft = { repository, branch, auto_sync_enabled, sync_interval_minutes, github_token: '', remove_token: false };
	}

	async function submit(action: 'test' | 'save') {
		if (!draft || busy) return;
		busy = action;
		resetStatus();
		try {
			if (action === 'test') {
				const { commit } = await api.testWappalyzer(draft);
				message = 'Archive accessible at commit ' + commit.slice(0, 12) + '.';
			} else {
				await api.saveWappalyzerSettings(draft);
				draft = null;
				await invalidateAll();
			}
		} catch (e) {
			error = e instanceof ApiError ? e.message : 'Could not complete the request.';
		} finally {
			busy = '';
		}
	}
</script>

<div class="space-y-1">
	<div class="flex items-center justify-between gap-2">
		<span class="break-all font-medium">{settings.repository}</span>
		<Button size="sm" variant="outline" onclick={edit}>Settings</Button>
	</div>
	<div class="break-all text-muted-foreground">Branch <code>{settings.branch}</code> · {settings.token_configured ? 'Token configured' : 'Public access'}</div>
	{#if settings.token_unreadable}
		<p class="text-destructive">The token cannot be decrypted. Replace or remove it in Settings.</p>
	{/if}
	<div>{settings.auto_sync_enabled ? 'Checks every ' + intervals.get(settings.sync_interval_minutes) : 'Manual imports only'}</div>
	{#if check}
		<p class="text-muted-foreground">Last check {new Date(check.started_at).toLocaleString()} · {check.running ? 'Checking…' : check.error ? 'Failed' : check.finished_at ? 'Completed' : 'Interrupted'}</p>
		{#if check.error && !check.running}<p class="text-destructive">{check.error}</p>{/if}
	{/if}
</div>

<Sheet.Root open={draft !== null} onOpenChange={(open) => { if (!open && !busy) draft = null; }}>
	<Sheet.Content class="w-full overflow-y-auto sm:max-w-md" showCloseButton={!busy}>
		<Sheet.Header class="px-6 pt-6">
			<Sheet.Title>Wappalyzer settings</Sheet.Title>
			<Sheet.Description>Choose the GitHub source for technology definitions and icons.</Sheet.Description>
		</Sheet.Header>
		{#if draft}
			<form class="flex flex-1 flex-col" onsubmit={(event) => { event.preventDefault(); void submit('save'); }} oninput={resetStatus}>
				<fieldset disabled={!!busy} class="flex-1 space-y-5 px-6 py-3">
					<div class="space-y-2">
						<Label for="wap-repo">GitHub repository</Label>
						<Input id="wap-repo" required placeholder="owner/repository" bind:value={draft.repository} />
					</div>
					<div class="space-y-2">
						<Label for="wap-branch">Branch</Label>
						<Input id="wap-branch" required bind:value={draft.branch} />
					</div>
					<div class="space-y-2">
						<Label for="wap-token">{settings.token_configured ? 'Replace GitHub token' : 'GitHub token'}</Label>
						<Input id="wap-token" type="password" autocomplete="new-password" disabled={!settings.can_save_token || draft.remove_token}
							placeholder={settings.token_configured ? 'Leave blank to keep the saved token' : 'Optional for public repositories'} bind:value={draft.github_token} />
						<p class="text-xs text-muted-foreground">
							{settings.can_save_token ? 'Use a fine-grained token with read-only access to this repository’s contents.' : 'Set PC_SECRET_KEY on the server to store a token.'}
						</p>
						{#if settings.token_configured}
							<label class="flex items-center gap-2">
								<input type="checkbox" bind:checked={draft.remove_token} onchange={() => { if (draft) draft.github_token = ''; }} />
								Remove saved token on save
							</label>
						{/if}
					</div>
					<label class="flex items-center gap-2 font-medium">
						<input type="checkbox" bind:checked={draft.auto_sync_enabled} /> Automatic synchronization
					</label>
					{#if draft.auto_sync_enabled}
						<div class="space-y-2">
							<Label for="wap-every">Check for updates every</Label>
							<select id="wap-every" bind:value={draft.sync_interval_minutes} class="h-9 w-full rounded-md border bg-background px-3">
								{#each Array.from(intervals) as [value, label]}<option {value}>{label}</option>{/each}
							</select>
						</div>
					{/if}
					{#if message}<p role="status">{message}</p>{/if}
					{#if error}<p role="alert" class="text-destructive">{error}</p>{/if}
				</fieldset>
				<Sheet.Footer class="flex-row flex-wrap items-center gap-2 border-t px-6 py-4">
					<Button type="button" variant="outline" disabled={!!busy} onclick={() => submit('test')}>{busy === 'test' ? 'Testing…' : 'Test connection'}</Button>
					<Button type="button" variant="ghost" class="ml-auto" disabled={!!busy} onclick={() => draft = null}>Cancel</Button>
					<Button type="submit" disabled={!!busy}>{busy === 'save' ? 'Saving…' : 'Save'}</Button>
				</Sheet.Footer>
			</form>
		{/if}
	</Sheet.Content>
</Sheet.Root>
