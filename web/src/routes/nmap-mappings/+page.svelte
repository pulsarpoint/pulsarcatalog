<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { api, ApiError } from '#lib/api.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import {
		IGNORE_REASONS,
		emptyNmapFilters,
		nmapHref,
		resolutionLabel,
		resolutionVariant,
		type NmapEntry,
		type NmapFilters
	} from '#lib/nmapMappings.js';
	import type { EntryRow } from '#lib/types.js';

	let { data } = $props();
	const list = $derived(data.list);
	const summary = $derived(list.summary);
	const filters = $derived(data.filters);
	const page = $derived(data.page);

	let search = $state('');
	$effect(() => {
		search = data.filters.q;
	});

	function apply(patch: Partial<NmapFilters>, nextPage = 1) {
		void goto(nmapHref({ ...filters, ...patch }, nextPage));
	}

	function submitSearch(ev: SubmitEvent) {
		ev.preventDefault();
		apply({ q: search.trim() }, 1);
	}

	// Expandable per-line evidence drawer
	let expandedKey = $state('');
	function toggleEvidence(e: NmapEntry) {
		const id = e.kind + ':' + e.key;
		expandedKey = expandedKey === id ? '' : id;
	}

	// Active curation action panel ('map' | 'create' | 'ignore' | '')
	let mode = $state<'' | 'map' | 'create' | 'ignore'>('');
	let activeEntry = $state<NmapEntry | null>(null);
	let actionBusy = $state(false);
	let actionError = $state('');
	let actionNotice = $state('');

	// Map-to-product state
	let prodQuery = $state('');
	let prodResults = $state<EntryRow[]>([]);
	let selectedProductKey = $state('');
	let selectedProductName = $state('');
	let addExtraAliases = $state<string[]>([]);
	let addExtraCPE = $state('');

	// Create-product state
	let createName = $state('');
	let createDesc = $state('');
	let createWebsite = $state('');
	let createVendor = $state('');
	let createProduct = $state('');
	let createAliases = $state('');

	// Ignore state
	let ignoreReason = $state('generic_banner');
	let ignoreNote = $state('');

	let searchSeq = 0;

	function unanimousCPEOf(e: NmapEntry | null): string {
		if (
			!e ||
			e.kind !== 'product_name' ||
			e.co_occurring_cpes.length !== 1 ||
			e.lines_with_multi_cpe !== 0 ||
			e.lines_with_dynamic_cpe !== 0 ||
			e.lines_with_no_app_cpe !== 0
		) {
			return '';
		}
		return e.co_occurring_cpes[0];
	}

	const activeUnanimousCPE = $derived(unanimousCPEOf(activeEntry));

	function closePanel() {
		searchSeq++;
		mode = '';
		activeEntry = null;
		actionError = '';
		prodResults = [];
	}

	function openMap(e: NmapEntry) {
		searchSeq++;
		activeEntry = e;
		mode = 'map';
		actionError = '';
		actionNotice = '';
		prodResults = [];
		const remapping = Boolean(e.approved_product_key);
		selectedProductKey = remapping ? '' : e.inferred_product_key || '';
		selectedProductName = remapping ? '' : e.inferred_product_name || '';
		prodQuery = remapping ? e.display_name : selectedProductName || e.display_name;
		addExtraAliases = !remapping && e.kind === 'cpe' ? [...e.single_cpe_names] : [];
		addExtraCPE = !remapping ? unanimousCPEOf(e) : '';
		if (prodQuery.trim()) {
			void searchProducts();
		}
	}

	function openCreate(e: NmapEntry) {
		searchSeq++;
		activeEntry = e;
		mode = 'create';
		actionError = '';
		actionNotice = '';
		createName = e.kind === 'cpe' ? e.single_cpe_names[0] || e.cpe_product : e.display_name;
		createDesc = '';
		createWebsite = '';
		createVendor = e.cpe_vendor || '';
		createProduct = e.cpe_product || '';
		createAliases = e.kind === 'cpe' ? e.single_cpe_names.join(', ') : e.display_name;
	}

	function openIgnore(e: NmapEntry) {
		searchSeq++;
		activeEntry = e;
		mode = 'ignore';
		actionError = '';
		actionNotice = '';
		ignoreReason = e.ignore_reason || 'generic_banner';
		ignoreNote = e.ignore_note || '';
	}

	async function searchProducts() {
		const seq = ++searchSeq;
		actionError = '';
		const q = prodQuery.trim();
		if (!q) {
			prodResults = [];
			return;
		}
		try {
			const res = await api.entries(new URLSearchParams({ q }));
			if (seq !== searchSeq || mode !== 'map') return;
			prodResults = res.items.slice(0, 12);
		} catch (err) {
			if (seq !== searchSeq || mode !== 'map') return;
			actionError = err instanceof ApiError ? err.message : 'Product search failed.';
		}
	}

	function toggleExtraAlias(a: string) {
		if (addExtraAliases.includes(a)) {
			addExtraAliases = addExtraAliases.filter((x) => x !== a);
		} else {
			addExtraAliases = [...addExtraAliases, a];
		}
	}

	async function submitMap() {
		if (!activeEntry || !selectedProductKey) return;
		actionBusy = true;
		actionError = '';
		const wasMapped = Boolean(activeEntry.approved_product_key && activeEntry.approved_product_key !== selectedProductKey);
		const targetLabel = selectedProductName || selectedProductKey;
		try {
			const res = await api.mapNmapEntry({
				kind: activeEntry.kind,
				key: activeEntry.key,
				product_key: selectedProductKey,
				add_cpe: addExtraCPE || undefined,
				add_aliases: addExtraAliases.length ? addExtraAliases : undefined
			});
			actionNotice =
				res.note ||
				(wasMapped
					? `Changed mapping of ${activeEntry.display_name} to ${targetLabel}.`
					: `Mapped ${activeEntry.display_name} to ${targetLabel}.`);
			closePanel();
			await invalidateAll();
		} catch (err) {
			actionError = err instanceof ApiError ? err.message : 'Mapping failed.';
		} finally {
			actionBusy = false;
		}
	}

	async function unmap(e: NmapEntry) {
		if (activeEntry && (activeEntry.kind !== e.kind || activeEntry.key !== e.key)) {
			closePanel();
		}
		actionBusy = true;
		actionError = '';
		actionNotice = '';
		const prevOwner = e.approved_product_name || e.approved_product_key;
		try {
			const res = await api.unmapNmapEntry(e.kind, e.key);
			actionNotice = res.note || `Unmapped ${e.display_name} from ${prevOwner}.`;
			if (activeEntry && activeEntry.kind === e.kind && activeEntry.key === e.key) {
				closePanel();
			}
			await invalidateAll();
		} catch (err) {
			actionError = err instanceof ApiError ? err.message : 'Unmapping failed.';
		} finally {
			actionBusy = false;
		}
	}

	async function submitCreate() {
		if (!activeEntry) return;
		actionBusy = true;
		actionError = '';
		const aliases = createAliases
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);
		try {
			const res = await api.createProductFromNmap({
				kind: activeEntry.kind,
				key: activeEntry.key,
				definition: {
					name: createName.trim(),
					description: createDesc.trim() || undefined,
					website: createWebsite.trim() || undefined,
					cpe_vendor: createVendor.trim() || undefined,
					cpe_product: createProduct.trim() || undefined,
					nmap_aliases: aliases.length ? aliases : undefined
				}
			});
			actionNotice = res.note || `Created product ${res.product_key} and mapped ${activeEntry.display_name}.`;
			closePanel();
			await invalidateAll();
		} catch (err) {
			actionError = err instanceof ApiError ? err.message : 'Creating product failed.';
		} finally {
			actionBusy = false;
		}
	}

	async function submitIgnore() {
		if (!activeEntry) return;
		actionBusy = true;
		actionError = '';
		try {
			await api.ignoreNmapEntry(activeEntry.kind, activeEntry.key, ignoreReason, ignoreNote.trim());
			actionNotice = `Ignored ${activeEntry.display_name}.`;
			closePanel();
			await invalidateAll();
		} catch (err) {
			actionError = err instanceof ApiError ? err.message : 'Ignoring entry failed.';
		} finally {
			actionBusy = false;
		}
	}

	async function unignore(e: NmapEntry) {
		actionBusy = true;
		actionError = '';
		try {
			await api.unignoreNmapEntry(e.kind, e.key);
			actionNotice = `Removed ignore on ${e.display_name}.`;
			await invalidateAll();
		} catch (err) {
			actionError = err instanceof ApiError ? err.message : 'Unignoring entry failed.';
		} finally {
			actionBusy = false;
		}
	}
</script>

<svelte:head><title>Nmap mappings - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div>
			<h1 class="text-xl font-semibold">Nmap mappings</h1>
			<p class="mt-1 text-sm text-muted-foreground">
				Map raw Nmap service-probe CPEs and product names to curated PulsarCatalog products. Approved ownership, inferred
				evidence, and ignore state are tracked separately.
			</p>
		</div>
		<Button variant="outline" href="/imports">Import Nmap probes</Button>
	</div>

	<div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
		<button class="text-left" onclick={() => apply({ resolution: 'approved', ignored: '' })}>
			<Card class="hover:border-primary/50">
				<CardHeader class="pb-2"><CardTitle class="text-xs font-medium text-muted-foreground">Approved</CardTitle></CardHeader>
				<CardContent><div class="text-2xl font-semibold">{summary.approved.toLocaleString()}</div></CardContent>
			</Card>
		</button>
		<button class="text-left" onclick={() => apply({ resolution: 'inferred', ignored: '' })}>
			<Card class="hover:border-primary/50">
				<CardHeader class="pb-2"><CardTitle class="text-xs font-medium text-muted-foreground">Inferred (unapproved)</CardTitle></CardHeader>
				<CardContent><div class="text-2xl font-semibold">{summary.inferred.toLocaleString()}</div></CardContent>
			</Card>
		</button>
		<button class="text-left" onclick={() => apply({ resolution: 'needs_review', ignored: '' })}>
			<Card class="hover:border-primary/50">
				<CardHeader class="pb-2"><CardTitle class="text-xs font-medium text-muted-foreground">Needs review</CardTitle></CardHeader>
				<CardContent>
					<div class="text-2xl font-semibold">{summary.needs_review.toLocaleString()}</div>
					{#if summary.conflicts > 0}
						<div class="text-xs text-destructive">{summary.conflicts} conflicts / disagreements</div>
					{/if}
				</CardContent>
			</Card>
		</button>
		<button class="text-left" onclick={() => apply({ resolution: 'unmatched', ignored: '' })}>
			<Card class="hover:border-primary/50">
				<CardHeader class="pb-2"><CardTitle class="text-xs font-medium text-muted-foreground">Unmatched</CardTitle></CardHeader>
				<CardContent><div class="text-2xl font-semibold">{summary.unmatched.toLocaleString()}</div></CardContent>
			</Card>
		</button>
		<button class="text-left" onclick={() => apply({ resolution: '', ignored: 'only' })}>
			<Card class="hover:border-primary/50">
				<CardHeader class="pb-2"><CardTitle class="text-xs font-medium text-muted-foreground">Ignored</CardTitle></CardHeader>
				<CardContent>
					<div class="text-2xl font-semibold">{summary.ignored.toLocaleString()}</div>
					{#if summary.ignored_and_approved > 0}
						<div class="text-xs text-muted-foreground">{summary.ignored_and_approved} also approved</div>
					{/if}
				</CardContent>
			</Card>
		</button>
	</div>

	{#if actionNotice}
		<div class="rounded-md border border-border bg-muted/40 px-4 py-2 text-sm">{actionNotice}</div>
	{/if}
	{#if actionError && !activeEntry}
		<div class="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-2 text-sm text-destructive" role="alert">
			{actionError}
		</div>
	{/if}

	{#if activeEntry && mode === 'map'}
		<Card class="border-primary/40">
			<CardHeader class="flex flex-row items-center justify-between">
				<CardTitle class="text-base">
					{activeEntry.approved_product_key ? 'Change mapping for' : 'Map'}
					{activeEntry.kind === 'cpe' ? 'CPE' : 'Nmap product name'}: {activeEntry.display_name}
				</CardTitle>
				<Button variant="ghost" size="sm" onclick={closePanel}>Close</Button>
			</CardHeader>
			<CardContent class="space-y-4 text-sm">
				<div class="font-mono text-xs text-muted-foreground">{activeEntry.key}</div>

				{#if activeEntry.approved_product_key}
					<div class="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs">
						<div class="flex flex-wrap items-center gap-1.5">
							<span class="text-muted-foreground">Currently mapped to:</span>
							<Badge variant="secondary">{activeEntry.approved_product_name || activeEntry.approved_product_key}</Badge>
							<code class="font-mono text-muted-foreground">{activeEntry.approved_product_key}</code>
							{#if activeEntry.approved_via}
								<span class="text-muted-foreground">via {activeEntry.approved_via}</span>
							{/if}
						</div>
						<Button size="sm" variant="destructive" disabled={actionBusy} onclick={() => activeEntry && unmap(activeEntry)}>
							{actionBusy ? 'Working...' : 'Unmap'}
						</Button>
					</div>
				{/if}

				{#if activeEntry.lines_with_multi_cpe > 0 || activeEntry.lines_with_dynamic_cpe > 0 || activeEntry.resolution === 'ambiguous_evidence' || activeEntry.resolution === 'contested'}
					<div class="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs text-destructive">
						<strong>Ambiguous / contested evidence:</strong>
						{activeEntry.resolution_detail || 'Multiple or dynamic CPEs appear on lines matching this entry.'}
						Review the match lines carefully before attaching an alias.
					</div>
				{/if}

				<form
					class="flex flex-wrap gap-2"
					onsubmit={(ev) => {
						ev.preventDefault();
						void searchProducts();
					}}
				>
					<Input class="max-w-sm" placeholder="Search living products" bind:value={prodQuery} />
					<Button type="submit" variant="secondary">Search</Button>
				</form>

				{#if selectedProductKey}
					<div>
						Selected target: <Badge variant="default">{selectedProductName || selectedProductKey}</Badge>
						<code class="ml-1 font-mono text-xs text-muted-foreground">{selectedProductKey}</code>
					</div>
				{/if}

				{#if prodResults.length > 0}
					<ul class="max-h-48 space-y-1 overflow-y-auto rounded-md border p-2">
						{#each prodResults as p (p.key)}
							<li class="flex items-center justify-between gap-2 text-xs">
								<span class="flex flex-wrap items-center gap-1.5">
									<strong>{p.name}</strong>
									<code class="font-mono text-muted-foreground">{p.key}</code>
									{#if p.key === activeEntry.approved_product_key}
										<Badge variant="outline" class="text-[10px]">Current</Badge>
									{/if}
								</span>
								<Button
									size="sm"
									variant={selectedProductKey === p.key ? 'default' : 'outline'}
									onclick={() => {
										selectedProductKey = p.key;
										selectedProductName = p.name;
									}}
								>
									Select
								</Button>
							</li>
						{/each}
					</ul>
				{/if}

				{#if activeEntry.kind === 'cpe' && activeEntry.single_cpe_names.length > 0}
					<div class="space-y-1">
						<div class="font-medium">Also attach unambiguous single-CPE Nmap aliases:</div>
						<div class="flex flex-wrap gap-2">
							{#each activeEntry.single_cpe_names as a (a)}
								<label class="flex items-center gap-1.5 rounded border px-2 py-1 text-xs">
									<input type="checkbox" checked={addExtraAliases.includes(a)} onchange={() => toggleExtraAlias(a)} />
									<span class="font-mono">{a}</span>
								</label>
							{/each}
						</div>
					</div>
				{/if}

				{#if activeUnanimousCPE}
					<label class="flex items-center gap-2 text-xs">
						<input
							type="checkbox"
							checked={addExtraCPE !== ''}
							onchange={(ev) => {
								addExtraCPE = (ev.currentTarget as HTMLInputElement).checked ? activeUnanimousCPE : '';
							}}
						/>
						<span>Also attach unanimous CPE <code class="font-mono">{activeUnanimousCPE}</code></span>
					</label>
				{/if}

				{#if actionError}<p class="text-destructive" role="alert">{actionError}</p>{/if}

				<div class="flex gap-2">
					<Button
						disabled={actionBusy ||
							!selectedProductKey ||
							(selectedProductKey === activeEntry.approved_product_key && addExtraAliases.length === 0 && !addExtraCPE)}
						onclick={submitMap}
					>
						{actionBusy ? 'Saving...' : activeEntry.approved_product_key ? 'Change mapping' : 'Save mapping'}
					</Button>
					<Button variant="outline" onclick={closePanel}>Cancel</Button>
				</div>
			</CardContent>
		</Card>
	{/if}

	{#if activeEntry && mode === 'create'}
		<Card class="border-primary/40">
			<CardHeader class="flex flex-row items-center justify-between">
				<CardTitle class="text-base">Create curated product from {activeEntry.display_name}</CardTitle>
				<Button variant="ghost" size="sm" onclick={closePanel}>Close</Button>
			</CardHeader>
			<CardContent class="space-y-3 text-sm">
				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label class="text-xs font-medium" for="create-name">Name</label>
						<Input id="create-name" bind:value={createName} />
					</div>
					<div>
						<label class="text-xs font-medium" for="create-website">Website</label>
						<Input id="create-website" placeholder="https://..." bind:value={createWebsite} />
					</div>
					<div>
						<label class="text-xs font-medium" for="create-vendor">CPE vendor</label>
						<Input id="create-vendor" bind:value={createVendor} />
					</div>
					<div>
						<label class="text-xs font-medium" for="create-product">CPE product</label>
						<Input id="create-product" bind:value={createProduct} />
					</div>
				</div>
				<div>
					<label class="text-xs font-medium" for="create-desc">Description</label>
					<Input id="create-desc" bind:value={createDesc} />
				</div>
				<div>
					<label class="text-xs font-medium" for="create-aliases">Nmap aliases (comma-separated)</label>
					<Input id="create-aliases" bind:value={createAliases} />
				</div>
				{#if actionError}<p class="text-destructive" role="alert">{actionError}</p>{/if}
				<div class="flex gap-2">
					<Button disabled={actionBusy || !createName.trim()} onclick={submitCreate}>
						{actionBusy ? 'Creating...' : 'Create product & map'}
					</Button>
					<Button variant="outline" onclick={closePanel}>Cancel</Button>
				</div>
			</CardContent>
		</Card>
	{/if}

	{#if activeEntry && mode === 'ignore'}
		<Card class="border-primary/40">
			<CardHeader class="flex flex-row items-center justify-between">
				<CardTitle class="text-base">Ignore {activeEntry.display_name}</CardTitle>
				<Button variant="ghost" size="sm" onclick={closePanel}>Close</Button>
			</CardHeader>
			<CardContent class="space-y-3 text-sm">
				<div class="grid gap-3 sm:grid-cols-2">
					<div>
						<label class="text-xs font-medium" for="ignore-reason">Reason</label>
						<select
							id="ignore-reason"
							class="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
							bind:value={ignoreReason}
						>
							{#each IGNORE_REASONS as r (r.value)}
								<option value={r.value}>{r.label}</option>
							{/each}
						</select>
					</div>
					<div>
						<label class="text-xs font-medium" for="ignore-note">Note (optional)</label>
						<Input id="ignore-note" bind:value={ignoreNote} />
					</div>
				</div>
				{#if actionError}<p class="text-destructive" role="alert">{actionError}</p>{/if}
				<div class="flex gap-2">
					<Button disabled={actionBusy} onclick={submitIgnore}>{actionBusy ? 'Saving...' : 'Save ignore'}</Button>
					<Button variant="outline" onclick={closePanel}>Cancel</Button>
				</div>
			</CardContent>
		</Card>
	{/if}

	<Card>
		<CardContent class="pt-6">
			<form class="flex flex-wrap items-center gap-2" onsubmit={submitSearch}>
				<Input class="w-56" placeholder="Search CPE, name, product..." bind:value={search} />
				<select
					class="h-9 rounded-md border border-input bg-background px-2 text-sm"
					aria-label="Kind"
					value={filters.kind}
					onchange={(ev) => apply({ kind: (ev.currentTarget as HTMLSelectElement).value })}
				>
					<option value="">All kinds ({summary.total})</option>
					<option value="cpe">CPE ({summary.cpes})</option>
					<option value="product_name">Product name ({summary.product_names})</option>
				</select>
				<select
					class="h-9 rounded-md border border-input bg-background px-2 text-sm"
					aria-label="Resolution"
					value={filters.resolution}
					onchange={(ev) => apply({ resolution: (ev.currentTarget as HTMLSelectElement).value })}
				>
					<option value="">All resolutions</option>
					<option value="unapproved">Unapproved</option>
					<option value="unmatched">Unmatched</option>
					<option value="needs_review">Needs review</option>
					<option value="contested">Contested</option>
					<option value="ambiguous_evidence">Ambiguous evidence</option>
					<option value="disagreement">Disagreement</option>
					<option value="inferred">Inferred</option>
					<option value="approved">Approved</option>
				</select>
				<select
					class="h-9 rounded-md border border-input bg-background px-2 text-sm"
					aria-label="Ignored"
					value={filters.ignored}
					onchange={(ev) => apply({ ignored: (ev.currentTarget as HTMLSelectElement).value })}
				>
					<option value="">Active (not ignored)</option>
					<option value="only">Ignored only</option>
					<option value="all">Include ignored</option>
				</select>
				<select
					class="h-9 rounded-md border border-input bg-background px-2 text-sm"
					aria-label="Service"
					value={filters.service}
					onchange={(ev) => apply({ service: (ev.currentTarget as HTMLSelectElement).value })}
				>
					<option value="">All services</option>
					{#each list.services as svc (svc)}
						<option value={svc}>{svc}</option>
					{/each}
				</select>
				<select
					class="h-9 rounded-md border border-input bg-background px-2 text-sm"
					aria-label="Sort"
					value={filters.sort}
					onchange={(ev) => apply({ sort: (ev.currentTarget as HTMLSelectElement).value })}
				>
					<option value="">Most probe matches</option>
					<option value="name">Name</option>
				</select>
				<Button type="submit" variant="secondary">Filter</Button>
				<Button type="button" variant="ghost" onclick={() => void goto(nmapHref(emptyNmapFilters, 1))}>Reset</Button>
			</form>
		</CardContent>
	</Card>

	<Card class="p-0">
		<CardContent class="p-0">
			{#if list.items.length === 0}
				<p class="p-6 text-sm text-muted-foreground">
					{#if summary.total === 0}
						No Nmap service probes imported yet. On the <a class="text-primary hover:underline" href="/imports">Imports</a> page,
						press "Import the newest commit" on the Nmap card to load them.
					{:else}
						No Nmap entries match the current filters.
					{/if}
				</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Raw Nmap entry</Table.Head>
							<Table.Head>Matches</Table.Head>
							<Table.Head>Approved ownership</Table.Head>
							<Table.Head>Evidence & resolution</Table.Head>
							<Table.Head>Ignore state</Table.Head>
							<Table.Head class="text-right">Actions</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each list.items as e (e.kind + ':' + e.key)}
							{@const rowId = e.kind + ':' + e.key}
							<Table.Row>
								<Table.Cell class="max-w-xs whitespace-normal align-top">
									<div class="flex flex-wrap items-center gap-1.5">
										<Badge variant="outline" class="text-[10px] uppercase">{e.kind === 'cpe' ? 'CPE' : 'Name'}</Badge>
										<span class="font-medium">{e.display_name}</span>
									</div>
									<div class="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">{e.key}</div>
									<div class="mt-1 flex flex-wrap gap-1">
										{#each e.services.slice(0, 5) as svc (svc)}
											<Badge variant="secondary" class="text-[10px]">{svc}</Badge>
										{/each}
										{#if e.services.length > 5}
											<span class="text-[11px] text-muted-foreground">+{e.services.length - 5}</span>
										{/if}
									</div>
								</Table.Cell>
								<Table.Cell class="align-top text-sm">
									<div>{e.match_count}</div>
									{#if e.softmatch_count > 0}
										<div class="text-xs text-muted-foreground">+{e.softmatch_count} soft</div>
									{/if}
								</Table.Cell>
								<Table.Cell class="align-top text-sm">
									{#if e.approved_product_key}
										<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(e.approved_product_key)}>
											{e.approved_product_name || e.approved_product_key}
										</a>
										<div class="text-xs text-muted-foreground">via {e.approved_via}</div>
									{:else}
										<span class="text-muted-foreground">—</span>
									{/if}
								</Table.Cell>
								<Table.Cell class="max-w-sm whitespace-normal align-top text-sm">
									<div class="flex flex-wrap items-center gap-1.5">
										<Badge variant={resolutionVariant(e.resolution)}>{resolutionLabel(e.resolution)}</Badge>
										{#if e.inferred_product_key && !e.approved_product_key}
											<a class="text-xs text-primary hover:underline" href={'/entries/' + encodeURIComponent(e.inferred_product_key)}>
												→ {e.inferred_product_name || e.inferred_product_key}
											</a>
										{/if}
									</div>
									{#if e.resolution_detail}
										<p class="mt-1 text-xs text-muted-foreground">{e.resolution_detail}</p>
									{/if}
									<button
										class="mt-1 text-xs text-primary hover:underline"
										onclick={() => toggleEvidence(e)}
									>
										{expandedKey === rowId ? 'Hide' : 'Show'} match lines ({e.evidence_lines.length})
									</button>
									{#if expandedKey === rowId}
										<ul class="mt-2 space-y-1.5 rounded border bg-muted/30 p-2 font-mono text-[11px]">
											{#each e.evidence_lines as el, idx (idx)}
												<li>
													<span class="font-semibold">{el.line_count}×</span> {el.directive} {el.service}
													{#if el.product_name} p/{el.product_name}/{/if}
													{#each el.static_app_cpes as sc (sc)} <span class="text-primary">{sc}</span>{/each}
													{#each el.dynamic_app_cpes as dc (dc)} <span class="text-destructive">dynamic:{dc}</span>{/each}
												</li>
											{/each}
										</ul>
									{/if}
								</Table.Cell>
								<Table.Cell class="align-top text-xs">
									{#if e.ignored}
										<Badge variant="outline">Ignored: {e.ignore_reason}</Badge>
										{#if e.ignore_note}<div class="mt-1 text-muted-foreground">{e.ignore_note}</div>{/if}
									{:else}
										<span class="text-muted-foreground">—</span>
									{/if}
								</Table.Cell>
								<Table.Cell class="text-right align-top">
									<div class="flex flex-wrap justify-end gap-1">
										{#if e.approved_product_key}
											<Button size="sm" variant="outline" onclick={() => openMap(e)}>Change</Button>
											<Button size="sm" variant="ghost" disabled={actionBusy} onclick={() => unmap(e)}>Unmap</Button>
										{:else}
											<Button size="sm" variant="outline" onclick={() => openMap(e)}>Map</Button>
											<Button size="sm" variant="outline" onclick={() => openCreate(e)}>Create</Button>
										{/if}
										{#if e.ignored}
											<Button size="sm" variant="ghost" disabled={actionBusy} onclick={() => unignore(e)}>Unignore</Button>
										{:else}
											<Button size="sm" variant="ghost" onclick={() => openIgnore(e)}>Ignore</Button>
										{/if}
									</div>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	{#if list.total > list.page_size}
		<div class="flex items-center justify-between text-sm">
			<span class="text-muted-foreground">
				Page {page} · {list.total.toLocaleString()} matching entries
			</span>
			<div class="flex gap-2">
				{#if page > 1}
					<Button variant="outline" size="sm" href={nmapHref(filters, page - 1)}>Previous</Button>
				{/if}
				{#if list.has_more}
					<Button variant="outline" size="sm" href={nmapHref(filters, page + 1)}>Next</Button>
				{/if}
			</div>
		</div>
	{/if}
</div>
