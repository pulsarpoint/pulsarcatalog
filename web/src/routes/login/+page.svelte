<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Alert, AlertDescription } from '#lib/components/ui/alert';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';

	let username = $state('');
	let password = $state('');
	let busy = $state(false);
	let message = $state('');

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		message = '';
		try {
			await api.login(username, password);
			await invalidateAll();
			await goto('/');
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) message = 'Wrong user name or password.';
			else if (err instanceof ApiError && err.status === 429) message = 'Too many attempts. Try again later.';
			else message = err instanceof ApiError ? err.message : 'Sign-in failed.';
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Sign in - PulsarCatalog</title></svelte:head>

<div class="mx-auto mt-16 max-w-sm">
	<Card>
		<CardHeader><CardTitle>Sign in to PulsarCatalog</CardTitle></CardHeader>
		<CardContent>
			<form class="space-y-4" onsubmit={submit}>
				{#if message}
					<Alert variant="destructive"><AlertDescription>{message}</AlertDescription></Alert>
				{/if}
				<div class="space-y-1.5">
					<Label for="username">User name</Label>
					<Input id="username" autocomplete="username" bind:value={username} required />
				</div>
				<div class="space-y-1.5">
					<Label for="password">Password</Label>
					<Input id="password" type="password" autocomplete="current-password" bind:value={password} required />
				</div>
				<Button type="submit" class="w-full" disabled={busy}>Sign in</Button>
			</form>
		</CardContent>
	</Card>
</div>
