<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { acceptMessage, prettyDefinition, proposalSubject, rejectReasonError, stateLabel } from '#lib/proposals.js';

	let { data } = $props();
	const p = $derived(data.proposal);
	const isLink = $derived(/^https?:\/\//i.test(p.source_url));
	const minute = (s: string) => s.slice(0, 16).replace('T', ' ');
	const stateVariant = (s: string) => (s === 'open' ? 'default' : s === 'rejected' ? 'destructive' : 'secondary');

	let busy = $state(false);
	let failure = $state('');
	let done = $state('');
	let rejecting = $state(false);
	let reason = $state('');
	const reasonError = $derived(rejectReasonError(reason));

	// The page is one component for every proposal: going to another one starts afresh.
	const shown = $derived(p.id);
	$effect(() => {
		void shown;
		rejecting = false;
		reason = '';
		failure = '';
		done = '';
	});

	async function accept() {
		if (busy || !confirm(`Accept the proposal for ${proposalSubject(p)}? It is written to the catalogue; the new version is made now and pushed to the publish targets.`)) return;
		busy = true;
		failure = '';
		try {
			done = acceptMessage(await api.acceptProposal(p.id));
		} catch (err) {
			failure = err instanceof ApiError ? err.message : 'The accept failed.';
		} finally {
			await invalidateAll();
			busy = false;
		}
	}
	async function reject(ev: SubmitEvent) {
		ev.preventDefault();
		if (busy || reasonError) return;
		busy = true;
		failure = '';
		try {
			await api.rejectProposal(p.id, reason.trim());
			done = 'Rejected.';
			rejecting = false;
		} catch (err) {
			failure = err instanceof ApiError ? err.message : 'The reject failed.';
		} finally {
			await invalidateAll();
			busy = false;
		}
	}
</script>

<svelte:head><title>{proposalSubject(p)} - Proposals - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<a href="/proposals" class="text-sm text-muted-foreground hover:underline">Proposals</a>
		<h1 class="mt-1 text-2xl font-semibold">{proposalSubject(p)}</h1>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<Badge variant={stateVariant(p.state)}>{stateLabel(p.state)}</Badge>
			<Badge variant="outline">
				{p.kind === 'replacement' ? 'Replacement' : p.product_key ? 'Change to an entry' : 'New product'}
			</Badge>
			{#if p.product_key}
				<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(p.product_key)}>The entry today</a>
			{/if}
		</div>
	</div>

	<Card>
		<CardHeader><CardTitle>Why</CardTitle></CardHeader>
		<CardContent class="space-y-4 text-sm">
			<p class="whitespace-pre-wrap break-words">{p.reason}</p>
			<dl class="grid gap-x-8 gap-y-3 sm:grid-cols-3">
				<div class="min-w-0">
					<dt class="font-medium">Source</dt>
					<dd class="break-words text-muted-foreground">
						{#if isLink}
							<a class="text-primary hover:underline" href={p.source_url} target="_blank" rel="noopener noreferrer">{p.source_url}</a>
						{:else}
							{p.source_url}
						{/if}
					</dd>
				</div>
				<div>
					<dt class="font-medium">Proposed by</dt>
					<dd class="text-muted-foreground">
						agent key <code class="font-mono">{p.proposed_by}</code>
						{#if p.imported_from}(sent by {p.imported_from}){/if}
					</dd>
				</div>
				<div>
					<dt class="font-medium">Proposed</dt>
					<dd class="text-muted-foreground">{minute(p.created_at)}</dd>
				</div>
			</dl>
			{#if p.decided_at}
				<div class="rounded-md border p-3">
					<p class="font-medium">{stateLabel(p.state)} by {p.decided_by}, {minute(p.decided_at)}</p>
					{#if p.reject_reason}<p class="mt-1 whitespace-pre-wrap break-words text-muted-foreground">{p.reject_reason}</p>{/if}
				</div>
			{/if}
		</CardContent>
	</Card>

	{#if p.state === 'open'}
		<Card>
			<CardHeader><CardTitle>Decide</CardTitle></CardHeader>
			<CardContent class="space-y-3 text-sm">
				{#if p.stale}
					<p class="text-destructive" role="alert">
						The product changed since the agent made this proposal, so it cannot be accepted. Reject it with that reason; the agent then
						proposes again from the product as it is now.
					</p>
				{/if}
				<div class="flex flex-wrap gap-2">
					<Button disabled={busy || p.stale} onclick={accept}>Accept</Button>
					<Button variant="outline" disabled={busy} onclick={() => (rejecting = !rejecting)}>Reject…</Button>
				</div>
				{#if rejecting}
					<form class="space-y-2" onsubmit={reject}>
						<label class="block space-y-1">
							<span class="block text-muted-foreground">Reason (the agent reads it before it proposes again)</span>
							<textarea
								class="min-h-20 w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
								bind:value={reason}
							></textarea>
						</label>
						{#if reason && reasonError}<p class="text-destructive">{reasonError}</p>{/if}
						<Button type="submit" variant="destructive" disabled={busy || !!reasonError}>Reject the proposal</Button>
					</form>
				{/if}
			</CardContent>
		</Card>
	{/if}
	{#if failure}<p class="text-sm text-destructive" role="alert">{failure}</p>{/if}
	{#if done}<p class="text-sm" role="status">{done}</p>{/if}

	{#if p.kind === 'definition'}
		<div class="grid gap-4 lg:grid-cols-2">
			<Card>
				<CardHeader><CardTitle>Proposed definition</CardTitle></CardHeader>
				<CardContent>
					<pre class="overflow-x-auto rounded-md border bg-muted/40 p-3 text-xs">{prettyDefinition(p.definition)}</pre>
				</CardContent>
			</Card>
			<Card>
				<CardHeader><CardTitle>The definition the agent saw</CardTitle></CardHeader>
				<CardContent>
					{#if p.seen_definition}
						<pre class="overflow-x-auto rounded-md border bg-muted/40 p-3 text-xs">{prettyDefinition(p.seen_definition)}</pre>
					{:else}
						<p class="text-sm text-muted-foreground">The product had no definition of ours.</p>
					{/if}
				</CardContent>
			</Card>
		</div>
	{/if}
</div>
