<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { canAllow, canDisallow, canReset, looksAgain, reasonLabel, referenceLink, seenOfTemplate, signatureLabel, stateLabel, templateHref } from '#lib/nuclei.js';

	let { data } = $props();

	const t = $derived(data.t);
	const names = $derived(Object.fromEntries(data.sources.map((s) => [s.slug, s.name])));
	const source = $derived(data.sources.find((s) => s.slug === t.slug));
	const when = (x: string) => new Date(x).toLocaleString();

	// what a template says of itself: text only, whatever its type
	const items = (v: unknown): string[] => {
		if (v === undefined || v === null) return [];
		if (Array.isArray(v)) return v.flatMap(items);
		if (typeof v === 'object') return [JSON.stringify(v)];
		return [String(v)];
	};
	const info = $derived(t.info ?? {});
	const references = $derived(items(info.reference));
	const facts = $derived(
		[
			['Description', items(info.description).join(' ')],
			['Authors', items(info.author).join(', ')],
			['Tags', (t.tags ?? []).join(', ')],
			['Runs', t.runs.join(', ')]
		].filter(([, v]) => v !== '')
	);

	// the heading of the reasons depends on the state they sit beside
	const reasonsHead = $derived(
		t.state === 'held' ? 'Held because:' : t.state === 'published' && t.decision?.kind === 'allow' ? 'Allowed although:' : t.state === 'published' ? 'Reasons:' : 'Also applies:'
	);

	let busy = $state(false);
	let error = $state('');
	async function decide(action: 'allow' | 'disallow' | 'reset') {
		busy = true;
		error = '';
		try {
			// what the page shows now is what the decision is bound to
			await api.decideNuclei({ slug: t.slug, path: t.path, action, seen: seenOfTemplate(t) });
			await invalidateAll();
		} catch (e) {
			error = e instanceof ApiError ? e.message : 'The decision could not be made.';
			// stale: the page shows the template as it is now; an import being written: it stays, to be sent again
			if (e instanceof ApiError && looksAgain(e)) await invalidateAll();
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>{t.id} - Nuclei templates - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div>
		<h1 class="font-mono text-xl font-semibold break-all">{t.id}</h1>
		<p class="mt-1 text-sm text-muted-foreground">{t.name}</p>
		<p class="mt-1 font-mono text-xs break-all text-muted-foreground">{t.slug}: {t.path}</p>
	</div>

	<Card>
		<CardHeader><CardTitle>State</CardTitle></CardHeader>
		<CardContent class="space-y-3 text-sm">
			<div class="flex flex-wrap items-center gap-2">
				<Badge variant={t.state === 'published' ? 'secondary' : 'outline'}>{stateLabel(t.state, source?.publishing ?? false)}</Badge>
				<span class="text-muted-foreground">Severity: {t.severity || 'none given'}</span>
				<span class="text-muted-foreground">{signatureLabel(t.signature_line)}</span>
			</div>
			{#if t.reasons.length > 0}
				<div>
					<p class="font-medium">{reasonsHead}</p>
					<ul class="list-disc pl-5 text-muted-foreground">
						{#each t.reasons as c (c)}<li>{reasonLabel(c, names)}</li>{/each}
					</ul>
				</div>
			{/if}
			{#if t.decision}
				<p>
					{t.decision.kind === 'allow' ? 'Allowed' : 'Disallowed'} by {t.decision.by} on {when(t.decision.at)}.
				</p>
			{:else}
				<p class="text-muted-foreground">No one has decided on this id; the source's rules give the state.</p>
			{/if}
			<div class="flex flex-wrap gap-2">
				<Button variant="outline" disabled={busy || !canAllow(t)} onclick={() => decide('allow')}>Allow</Button>
				<Button variant="outline" disabled={busy || !canDisallow(t)} onclick={() => decide('disallow')}>Disallow</Button>
				<Button variant="outline" disabled={busy || !canReset(t)} onclick={() => decide('reset')}>Back to the source's rules</Button>
			</div>
			{#if error}<p class="text-destructive" role="alert">{error}</p>{/if}
			<p class="text-xs text-muted-foreground">The check last changed {when(t.check_changed_at)}.</p>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>What it says about itself</CardTitle></CardHeader>
		<CardContent class="space-y-2 text-sm">
			{#each facts as [k, v] (k)}
				<p><span class="text-muted-foreground">{k}:</span> {v}</p>
			{/each}
			{#if references.length > 0}
				<div>
					<span class="text-muted-foreground">References:</span>
					<ul class="list-disc pl-5">
						{#each references as ref, i (i)}
							<li class="break-all">
								{#if referenceLink(ref)}
									<a class="text-primary underline underline-offset-2" href={referenceLink(ref)} target="_blank" rel="noopener noreferrer">{ref}</a>
								{:else}
									{ref}
								{/if}
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if t.source_url && referenceLink(t.source_url)}
				<p>
					<span class="text-muted-foreground">In the source:</span>
					<a class="text-primary underline underline-offset-2" href={referenceLink(t.source_url)} target="_blank" rel="noopener noreferrer">{source?.name ?? t.slug}, at the imported commit</a>
				</p>
			{/if}
		</CardContent>
	</Card>

	{#if t.also_in.length > 0}
		<Card>
			<CardHeader><CardTitle>Other files with this id</CardTitle></CardHeader>
			<CardContent class="space-y-1 text-sm">
				<p class="text-muted-foreground">Nuclei runs only the first it loads.</p>
				<ul class="list-disc pl-5">
					{#each t.also_in as a (a.slug + '/' + a.path)}
						<li class="break-all"><a class="font-mono text-primary hover:underline" href={templateHref(a.slug, a.path)}>{names[a.slug] ?? a.slug}: {a.path}</a></li>
					{/each}
				</ul>
			</CardContent>
		</Card>
	{/if}

	{#if t.helpers.length > 0}
		<Card>
			<CardHeader><CardTitle>Helper files it names</CardTitle></CardHeader>
			<CardContent class="text-sm">
				<ul class="list-disc pl-5">
					{#each t.helpers as h (h.path)}
						<li class="font-mono break-all">{h.path}{#if !h.present} <span class="font-sans text-destructive">not there</span>{/if}</li>
					{/each}
				</ul>
			</CardContent>
		</Card>
	{/if}

	<Card>
		<CardHeader><CardTitle>Content</CardTitle></CardHeader>
		<CardContent>
			{#if t.content_binary}
				<p class="text-sm text-muted-foreground">This file is not text and cannot be shown.</p>
			{:else}
				<pre class="max-h-[40rem] overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap break-words">{t.content ?? ''}</pre>
			{/if}
		</CardContent>
	</Card>
</div>
