<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import SortHead from '#lib/components/SortHead.svelte';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Checkbox } from '#lib/components/ui/checkbox';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import {
		allowLeavesOut, decidedLine, filterBody, filterWords, looksAgain, nucleiHref, nucleiSortHead, reasonLabel, seenOfList, stateLabel, templateHref,
		type NucleiFilters
	} from '#lib/nuclei.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	const names = $derived(Object.fromEntries(list.sources.map((s) => [s.slug, s.name])));
	const publishing = $derived(Object.fromEntries(list.sources.map((s) => [s.id, s.publishing])));
	const num = (n: number) => n.toLocaleString('en-US');
	const when = (t: string) => new Date(t).toLocaleString();

	// the text fields, filled from the address and applied with Search
	let text = $state({ q: '', reason: '', tag: '', folder: '', cve: '' });
	$effect(() => {
		text = { q: data.filters.q, reason: data.filters.reason, tag: data.filters.tag, folder: data.filters.folder, cve: data.filters.cve };
	});

	function go(next: Partial<NucleiFilters>, page = 1) {
		void goto(nucleiHref({ ...f, ...next }, page));
	}
	const filtered = $derived(nucleiHref({ ...f, sort: '', dir: '' }, 1) !== '/nuclei/templates');

	const severities = ['info', 'low', 'medium', 'high', 'critical', 'unknown'].map((v) => ({ value: v, label: v[0].toUpperCase() + v.slice(1) }));
	const runsChoices = ['http', 'dns', 'file', 'tcp', 'headless', 'ssl', 'websocket', 'whois', 'code', 'javascript', 'workflows'].map((v) => ({ value: v, label: v }));
	const sourceChoices = $derived([{ value: '', label: 'Any' }, ...list.sources.map((s) => ({ value: s.slug, label: s.name }))]);
	const states = [
		{ key: 'published', label: 'Published' },
		{ key: 'held', label: 'Held' },
		{ key: 'disallowed', label: 'Disallowed' },
		{ key: 'workflow', label: 'Workflows' }
	];

	// the two actions on the whole filtered list, behind a confirmation
	let acting = $state<'allow' | 'disallow' | null>(null);
	let busy = $state(false);
	let error = $state('');
	let result = $state('');
	// the result of a decision belongs to the list it was made on: another filter or page clears it (a reload of the same list does not)
	let shownKey: string | null = null;
	$effect(() => {
		const key = nucleiHref(data.filters, data.list.page);
		if (shownKey !== null && key !== shownKey) result = '';
		shownKey = key;
	});
	async function decide() {
		if (!acting) return;
		const action = acting;
		busy = true;
		error = '';
		try {
			// what the list shows now is what the decision is bound to
			const r = await api.decideAllNuclei({ filter: filterBody(f), action, seen: seenOfList(list) });
			acting = null;
			result = decidedLine(action, r.done, r.left_out);
			await invalidateAll();
		} catch (e) {
			error = e instanceof ApiError ? e.message : 'The decision could not be made.';
			if (e instanceof ApiError && looksAgain(e)) {
				// the dialog closes: the list is shown as it is now, and the person decides again on what they see (an import being
				// written keeps the dialog open with its text: the same list can be confirmed again)
				acting = null;
				result = '';
				await invalidateAll();
			}
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head><title>Nuclei templates - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="flex flex-wrap items-baseline justify-between gap-4">
		<h1 class="text-xl font-semibold">Nuclei templates</h1>
		<p class="text-sm text-muted-foreground">{num(list.total)} {list.total === 1 ? 'template' : 'templates'}</p>
	</div>

	<div class="grid grid-cols-2 gap-3 sm:max-w-3xl sm:grid-cols-4">
		{#each states as s (s.key)}
			<a href={nucleiHref({ ...f, state: f.state === s.key ? '' : s.key }, 1)} data-sveltekit-preload-data="tap">
				<Card class={'gap-1 p-4 hover:bg-muted/50 ' + (f.state === s.key ? 'border-primary' : '')}>
					<span class="text-xs text-muted-foreground">{s.label}</span>
					<span class="text-2xl font-semibold tabular">{num(list.counts[s.key] ?? 0)}</span>
				</Card>
			</a>
		{/each}
	</div>

	<Card class="gap-4 p-4">
		<form
			class="flex flex-wrap items-end gap-3"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: text.q.trim(), reason: text.reason.trim(), tag: text.tag.trim(), folder: text.folder.trim(), cve: text.cve.trim() });
			}}
		>
			<label class="block space-y-1 text-sm"><span class="block text-muted-foreground">Id or name</span><Input class="w-44" bind:value={text.q} /></label>
			<label class="block space-y-1 text-sm"><span class="block text-muted-foreground">Tag</span><Input class="w-32" bind:value={text.tag} /></label>
			<label class="block space-y-1 text-sm"><span class="block text-muted-foreground">Folder</span><Input class="w-40" bind:value={text.folder} placeholder="http/cves/" /></label>
			<label class="block space-y-1 text-sm"><span class="block text-muted-foreground">CVE</span><Input class="w-40" bind:value={text.cve} placeholder="CVE-2024-6387" /></label>
			<label class="block space-y-1 text-sm"><span class="block text-muted-foreground">Reason</span><Input class="w-40" bind:value={text.reason} placeholder="tag:intrusive" /></label>
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect label="Source" value={f.source} options={sourceChoices} onchange={(v) => go({ source: v })} />
			<FilterSelect label="State" value={f.state} options={[{ value: '', label: 'Any' }, ...states.map((s) => ({ value: s.key, label: s.label }))]} onchange={(v) => go({ state: v })} />
			<FilterSelect label="Severity" value={f.severity} options={[{ value: '', label: 'Any' }, ...severities]} onchange={(v) => go({ severity: v })} />
			<FilterSelect label="Runs" value={f.runs} options={[{ value: '', label: 'Any' }, ...runsChoices]} onchange={(v) => go({ runs: v })} />
			<div class="flex items-center gap-2 pb-2">
				<Checkbox id="flag-changed" checked={f.changed} onCheckedChange={(v) => go({ changed: v === true })} />
				<Label for="flag-changed">Changed in the last import</Label>
			</div>
			{#if filtered}<a class="pb-2 text-sm text-primary underline underline-offset-2" href="/nuclei/templates">Clear the filters</a>{/if}
		</div>
		<div class="flex flex-wrap items-center gap-2 border-t pt-3">
			<Button
				variant="outline"
				disabled={list.total === 0}
				onclick={() => {
					error = '';
					acting = 'allow';
				}}>Allow these</Button
			>
			<Button
				variant="outline"
				disabled={list.total === 0}
				onclick={() => {
					error = '';
					acting = 'disallow';
				}}>Disallow these</Button
			>
			<span class="text-sm text-muted-foreground">Both act on every template the filters match, not only this page.</span>
		</div>
	</Card>

	{#if result}<p class="text-sm" role="status">{result}</p>{/if}
	{#if error && acting === null}<p class="text-sm text-destructive" role="alert">{error}</p>{/if}

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="p-6 text-sm text-muted-foreground">
				{#if filtered}No template matches. <a class="text-primary underline underline-offset-2" href="/nuclei/templates">Clear the filters</a>
				{:else}No template is stored yet. Import a source on the <a class="text-primary underline underline-offset-2" href="/nuclei/sources">Sources</a> page.{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<SortHead label="Id" head={nucleiSortHead(f, 'id')} />
						<Table.Head>Name</Table.Head>
						<Table.Head>Source</Table.Head>
						<Table.Head>Severity</Table.Head>
						<Table.Head>Runs</Table.Head>
						<Table.Head>State</Table.Head>
						<SortHead label="Changed" head={nucleiSortHead(f, 'changed')} />
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as r (r.source_id + '/' + r.path)}
						<Table.Row>
							<Table.Cell class="align-top whitespace-normal">
								<a class="font-mono text-primary hover:underline" href={templateHref(r.slug, r.path)}>{r.id}</a>
							</Table.Cell>
							<Table.Cell class="max-w-xs align-top whitespace-normal"><span class="line-clamp-2">{r.name}</span></Table.Cell>
							<Table.Cell class="align-top">{names[r.slug] ?? r.slug}</Table.Cell>
							<Table.Cell class="align-top">{r.severity || 'none given'}</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">{r.runs.join(', ')}</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								<div>{stateLabel(r.state, publishing[r.source_id] ?? false)}</div>
								{#if r.reasons.length > 0}
									<div class="text-xs text-muted-foreground">{r.reasons.map((c) => reasonLabel(c, names)).join('; ')}</div>
								{/if}
							</Table.Cell>
							<Table.Cell class="align-top text-xs">{when(r.check_changed_at)}</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={nucleiHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={nucleiHref(f, list.page + 1)}>Next</Button>
	</div>
</div>

<ConfirmDialog
	open={acting !== null}
	title={acting === 'allow' ? 'Allow these templates' : 'Disallow these templates'}
	action={acting === 'allow' ? 'Allow' : 'Disallow'}
	{busy}
	{error}
	onconfirm={decide}
	onclose={() => (acting = null)}
>
	<p>
		{acting === 'allow' ? 'Allow' : 'Disallow'}
		{num(list.total)} {list.total === 1 ? 'template' : 'templates'}: {filterWords(f, names)}.
	</p>
	{#if acting === 'allow'}
		<p>{allowLeavesOut(f)}</p>
	{/if}
</ConfirmDialog>
