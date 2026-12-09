<script lang="ts">
	import { api, ApiError } from '#lib/api.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import Sheet from '#lib/components/Sheet.svelte';
	import { cpeFilterPreview } from '#lib/entries.js';
	import type { CPEOptions } from '#lib/types.js';

	let {
		open,
		part = '',
		vendor = '',
		product = '',
		retired = false,
		onapply,
		onclose
	}: {
		open: boolean;
		part: string;
		vendor: string;
		product: string;
		retired: boolean;
		onapply: (next: { cpe_part: string; cpe_vendor: string; cpe_product: string }) => void;
		onclose: () => void;
	} = $props();

	let draftPart = $state('');
	let draftVendor = $state('');
	let draftProduct = $state('');

	let options = $state<CPEOptions>({
		parts: [
			{ value: 'a', label: 'Application (a)', count: 0 },
			{ value: 'h', label: 'Hardware (h)', count: 0 },
			{ value: 'o', label: 'Operating system (o)', count: 0 }
		],
		vendors: [],
		products: []
	});
	let loading = $state(false);
	let loadError = $state('');

	let vendorDropdownOpen = $state(false);
	let vendorSearch = $state('');
	let productDropdownOpen = $state(false);
	let productSearch = $state('');

	let reqSeq = 0;

	async function fetchOptions(p: string, v: string) {
		const seq = ++reqSeq;
		loading = true;
		loadError = '';
		try {
			const res = await api.entryCPEOptions(p, v, retired);
			if (seq !== reqSeq) return;
			options = res;
		} catch (err) {
			if (seq !== reqSeq) return;
			loadError = err instanceof ApiError ? err.message : 'Could not load CPE options.';
		} finally {
			if (seq === reqSeq) loading = false;
		}
	}

	// Reset drafts and fetch fresh DB options whenever the sheet opens.
	$effect(() => {
		if (!open) return;
		draftPart = part || 'a';
		draftVendor = vendor;
		draftProduct = product;
		vendorSearch = '';
		productSearch = '';
		vendorDropdownOpen = false;
		productDropdownOpen = false;
		void fetchOptions(draftPart, draftVendor);
	});

	const filteredVendors = $derived.by(() => {
		const q = vendorSearch.trim().toLowerCase();
		if (!q) return options.vendors;
		return options.vendors.filter((v) => v.value.toLowerCase().includes(q));
	});

	const filteredProducts = $derived.by(() => {
		const q = productSearch.trim().toLowerCase();
		if (!q) return options.products;
		return options.products.filter((p) => p.value.toLowerCase().includes(q));
	});

	function selectPart(nextPart: string) {
		draftPart = nextPart;
		draftVendor = '';
		draftProduct = '';
		vendorSearch = '';
		productSearch = '';
		vendorDropdownOpen = false;
		productDropdownOpen = false;
		void fetchOptions(draftPart, '');
	}

	function selectVendor(nextVendor: string) {
		draftVendor = nextVendor;
		draftProduct = '';
		vendorDropdownOpen = false;
		productSearch = '';
		void fetchOptions(draftPart, draftVendor);
	}

	function selectProduct(nextProduct: string) {
		draftProduct = nextProduct;
		productDropdownOpen = false;
	}

	function applyFilter() {
		onapply({
			cpe_part: draftPart,
			cpe_vendor: draftVendor,
			cpe_product: draftProduct
		});
		onclose();
	}

	function clearFilter() {
		onapply({ cpe_part: '', cpe_vendor: '', cpe_product: '' });
		onclose();
	}
</script>

<Sheet {open} title="Filter by CPE" {onclose}>
	<div class="space-y-5 text-sm">
		<div class="space-y-1.5">
			<div class="text-xs font-medium text-muted-foreground">CPE filter pattern</div>
			<div class="break-all rounded-md border bg-muted/50 px-3 py-2 font-mono text-xs">
				{cpeFilterPreview(draftPart, draftVendor, draftProduct)}
			</div>
		</div>

		{#if loadError}
			<p class="text-xs text-destructive" role="alert">{loadError}</p>
		{/if}

		<!-- Step 1: Part (a | h | o) -->
		<div class="space-y-1.5">
			<Label for="cpe-part-select">1. Part (a | h | o)</Label>
			<select
				id="cpe-part-select"
				class="h-9 w-full rounded-md border border-input bg-background px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50"
				value={draftPart}
				onchange={(e) => selectPart((e.currentTarget as HTMLSelectElement).value)}
			>
				<option value="">Any part (*)</option>
				{#each options.parts as p (p.value)}
					<option value={p.value}>{p.label} — {p.count}</option>
				{/each}
			</select>
		</div>

		<!-- Step 2: Vendor (searchable dropdown) -->
		<div class="space-y-1.5">
			<div class="flex items-center justify-between">
				<Label for="cpe-vendor-trigger">2. Vendor ({options.vendors.length})</Label>
				{#if draftVendor}
					<button
						type="button"
						class="text-xs text-primary hover:underline"
						onclick={() => selectVendor('')}
					>
						Clear vendor
					</button>
				{/if}
			</div>
			<button
				id="cpe-vendor-trigger"
				type="button"
				disabled={options.vendors.length === 0 && !loading}
				class="flex h-9 w-full items-center justify-between rounded-md border border-input bg-background px-3 text-left text-sm shadow-xs disabled:opacity-50"
				onclick={() => {
					vendorDropdownOpen = !vendorDropdownOpen;
					if (vendorDropdownOpen) productDropdownOpen = false;
				}}
			>
				<span class={draftVendor ? 'font-mono text-xs' : 'text-muted-foreground'}>
					{#if draftVendor}
						{draftVendor}
					{:else if loading}
						Loading vendors...
					{:else if options.vendors.length === 0}
						No vendors for part "{draftPart || '*'}"
					{:else}
						Select a CPE vendor...
					{/if}
				</span>
				<span class="text-xs text-muted-foreground">▾</span>
			</button>

			{#if vendorDropdownOpen}
				<div class="space-y-2 rounded-md border bg-popover p-2 shadow-md">
					<Input
						placeholder="Search CPE vendors..."
						aria-label="Search CPE vendors"
						bind:value={vendorSearch}
					/>
					<ul class="max-h-52 space-y-0.5 overflow-y-auto">
						<li>
							<button
								type="button"
								class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs hover:bg-muted {draftVendor === '' ? 'bg-muted font-medium' : ''}"
								onclick={() => selectVendor('')}
							>
								<span>Any vendor (*)</span>
							</button>
						</li>
						{#each filteredVendors as v (v.value)}
							<li>
								<button
									type="button"
									class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-muted {draftVendor === v.value ? 'bg-muted font-semibold' : ''}"
									onclick={() => selectVendor(v.value)}
								>
									<span class="truncate">{v.value}</span>
									<Badge variant="secondary" class="ml-2 text-[10px]">{v.count}</Badge>
								</button>
							</li>
						{:else}
							<li class="px-2 py-2 text-xs text-muted-foreground">No matching vendor.</li>
						{/each}
					</ul>
				</div>
			{/if}
		</div>

		<!-- Step 3: Software / Product (searchable dropdown filtered by selected vendor) -->
		<div class="space-y-1.5">
			<div class="flex items-center justify-between">
				<Label for="cpe-product-trigger">
					3. Software {draftVendor ? `by ${draftVendor}` : ''} ({options.products.length})
				</Label>
				{#if draftProduct}
					<button
						type="button"
						class="text-xs text-primary hover:underline"
						onclick={() => selectProduct('')}
					>
						Clear software
					</button>
				{/if}
			</div>
			<button
				id="cpe-product-trigger"
				type="button"
				disabled={options.products.length === 0 && !loading}
				class="flex h-9 w-full items-center justify-between rounded-md border border-input bg-background px-3 text-left text-sm shadow-xs disabled:opacity-50"
				onclick={() => {
					productDropdownOpen = !productDropdownOpen;
					if (productDropdownOpen) vendorDropdownOpen = false;
				}}
			>
				<span class={draftProduct ? 'font-mono text-xs' : 'text-muted-foreground'}>
					{#if draftProduct}
						{draftProduct}
					{:else if loading}
						Loading software...
					{:else if options.products.length === 0}
						No software available for this selection
					{:else}
						Search & select software...
					{/if}
				</span>
				<span class="text-xs text-muted-foreground">▾</span>
			</button>

			{#if productDropdownOpen}
				<div class="space-y-2 rounded-md border bg-popover p-2 shadow-md">
					<Input
						placeholder={draftVendor ? `Search ${draftVendor} software...` : 'Search CPE software...'}
						aria-label="Search CPE software"
						bind:value={productSearch}
					/>
					<ul class="max-h-52 space-y-0.5 overflow-y-auto">
						<li>
							<button
								type="button"
								class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs hover:bg-muted {draftProduct === '' ? 'bg-muted font-medium' : ''}"
								onclick={() => selectProduct('')}
							>
								<span>Any software (*)</span>
							</button>
						</li>
						{#each filteredProducts as p (p.value)}
							<li>
								<button
									type="button"
									class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-muted {draftProduct === p.value ? 'bg-muted font-semibold' : ''}"
									onclick={() => selectProduct(p.value)}
								>
									<span class="truncate">{p.value}</span>
									<Badge variant="secondary" class="ml-2 text-[10px]">{p.count}</Badge>
								</button>
							</li>
						{:else}
							<li class="px-2 py-2 text-xs text-muted-foreground">No matching software.</li>
						{/each}
					</ul>
				</div>
			{/if}
		</div>

		<div class="flex flex-wrap items-center justify-between gap-2 border-t pt-4">
			<Button type="button" variant="ghost" onclick={clearFilter}>Clear</Button>
			<div class="flex gap-2">
				<Button type="button" variant="outline" onclick={onclose}>Cancel</Button>
				<Button type="button" onclick={applyFilter}>Apply CPE filter</Button>
			</div>
		</div>
	</div>
</Sheet>
