<script lang="ts">
	import { untrack } from 'svelte';
	import CheckIcon from '@lucide/svelte/icons/check';
	import ChevronDownIcon from '@lucide/svelte/icons/chevron-down';
	import SearchIcon from '@lucide/svelte/icons/search';
	import { api, ApiError } from '#lib/api.js';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import { Separator } from '#lib/components/ui/separator';
	import * as Sheet from '#lib/components/ui/sheet';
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

	let draftPart = $state('a');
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
	let loadingVendors = $state(false);
	let loadingProducts = $state(false);
	let loadError = $state('');

	let vendorDropdownOpen = $state(false);
	let vendorSearch = $state('');
	let productDropdownOpen = $state(false);
	let productSearch = $state('');

	let reqSeq = 0;
	let vendorTimer: ReturnType<typeof setTimeout> | undefined;
	let productTimer: ReturnType<typeof setTimeout> | undefined;
	let wasOpen = false;

	async function fetchOptions(
		p: string,
		v: string,
		vq: string,
		pq: string,
		scope: 'all' | 'vendors' | 'products' = 'all'
	) {
		const seq = ++reqSeq;
		if (scope === 'all' || scope === 'vendors') loadingVendors = true;
		if (scope === 'all' || scope === 'products') loadingProducts = true;
		loadError = '';
		try {
			const res = await api.entryCPEOptions({
				part: p,
				vendor: v,
				vendorQ: vq.trim(),
				productQ: pq.trim(),
				retired
			});
			if (seq !== reqSeq) return;
			options = res;
		} catch (err) {
			if (seq !== reqSeq) return;
			loadError = err instanceof ApiError ? err.message : 'Could not load CPE options.';
		} finally {
			if (seq === reqSeq) {
				loadingVendors = false;
				loadingProducts = false;
			}
		}
	}

	// Only initialize draft values on the closed -> open transition so selecting part,
	// vendor, or software never resets the form while the sheet is open.
	$effect(() => {
		if (open && !wasOpen) {
			wasOpen = true;
			untrack(() => {
				draftPart = part || 'a';
				draftVendor = vendor;
				draftProduct = product;
				vendorSearch = '';
				productSearch = '';
				vendorDropdownOpen = false;
				productDropdownOpen = false;
				void fetchOptions(draftPart, draftVendor, '', '', 'all');
			});
		} else if (!open && wasOpen) {
			wasOpen = false;
			clearTimeout(vendorTimer);
			clearTimeout(productTimer);
		}
	});

	function selectPart(nextPart: string) {
		draftPart = nextPart;
		draftVendor = '';
		draftProduct = '';
		vendorSearch = '';
		productSearch = '';
		vendorDropdownOpen = false;
		productDropdownOpen = false;
		void fetchOptions(draftPart, '', '', '', 'all');
	}

	function onVendorSearchInput(val: string) {
		vendorSearch = val;
		clearTimeout(vendorTimer);
		vendorTimer = setTimeout(() => {
			void fetchOptions(draftPart, draftVendor, vendorSearch, productSearch, 'vendors');
		}, 150);
	}

	function selectVendor(nextVendor: string) {
		draftVendor = nextVendor;
		draftProduct = '';
		productSearch = '';
		vendorDropdownOpen = false;
		void fetchOptions(draftPart, draftVendor, vendorSearch, '', 'products');
	}

	function onProductSearchInput(val: string) {
		productSearch = val;
		if (!draftVendor) return;
		clearTimeout(productTimer);
		productTimer = setTimeout(() => {
			void fetchOptions(draftPart, draftVendor, vendorSearch, productSearch, 'products');
		}, 150);
	}

	function selectProduct(nextProduct: string) {
		draftProduct = nextProduct;
		productDropdownOpen = false;
	}

	function handleSubmit(ev: SubmitEvent) {
		ev.preventDefault();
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

<Sheet.Root {open} onOpenChange={(next) => { if (!next) onclose(); }}>
	<Sheet.Content side="right" class="flex w-full flex-col sm:max-w-md">
		<Sheet.Header class="px-6 pt-6">
			<Sheet.Title>Filter by CPE</Sheet.Title>
			<Sheet.Description>
				Choose a CPE part, vendor, and software product from the database to filter matching entries.
			</Sheet.Description>
		</Sheet.Header>

		<form class="flex min-h-0 flex-1 flex-col" onsubmit={handleSubmit}>
			<div class="flex-1 space-y-5 overflow-y-auto px-6 py-4">
				<!-- Live CPE pattern preview -->
				<div class="space-y-1.5">
					<Label class="text-xs text-muted-foreground">Selected CPE filter</Label>
					<div
						class="break-all rounded-md border bg-muted/50 px-3 py-2 font-mono text-xs"
						data-testid="cpe-preview"
					>
						{cpeFilterPreview(draftPart, draftVendor, draftProduct)}
					</div>
				</div>

				<Separator />

				{#if loadError}
					<p class="text-xs text-destructive" role="alert">{loadError}</p>
				{/if}

				<!-- 1. Part (a | h | o) -->
				<div class="space-y-2">
					<Label for="cpe-part-select">1. Part (a | h | o)</Label>
					<select
						id="cpe-part-select"
						name="cpe_part"
						class="h-9 w-full rounded-md border border-input bg-background px-3 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 dark:bg-input/30"
						value={draftPart}
						onchange={(e) => selectPart((e.currentTarget as HTMLSelectElement).value)}
					>
						<option value="">Any part (*)</option>
						{#each options.parts as p (p.value)}
							<option value={p.value}>{p.label} — {p.count}</option>
						{/each}
					</select>
				</div>

				<!-- 2. Vendor (backend-filtered searchable dropdown) -->
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<Label for="cpe-vendor-trigger">2. Vendor</Label>
						{#if draftVendor}
							<Button type="button" variant="link" size="sm" class="h-auto p-0 text-xs" onclick={() => selectVendor('')}>
								Clear
							</Button>
						{/if}
					</div>
					<Button
						id="cpe-vendor-trigger"
						type="button"
						variant="outline"
						disabled={draftPart !== '' && draftPart !== 'a'}
						class="w-full justify-between font-normal"
						onclick={() => {
							vendorDropdownOpen = !vendorDropdownOpen;
							if (vendorDropdownOpen) productDropdownOpen = false;
						}}
					>
						<span class="truncate {draftVendor ? 'font-mono text-xs font-medium' : 'text-muted-foreground'}">
							{#if draftVendor}
								{draftVendor}
							{:else if draftPart !== '' && draftPart !== 'a'}
								No vendors for part "{draftPart}"
							{:else if loadingVendors}
								Loading vendors...
							{:else}
								Select a vendor...
							{/if}
						</span>
						<ChevronDownIcon class="size-4 shrink-0 opacity-50" />
					</Button>

					{#if vendorDropdownOpen}
						<div class="space-y-2 rounded-md border bg-popover p-2 shadow-md">
							<div class="relative">
								<SearchIcon class="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
								<Input
									class="pl-8"
									placeholder="Search vendors in database..."
									aria-label="Search CPE vendors"
									value={vendorSearch}
									oninput={(e) => onVendorSearchInput((e.currentTarget as HTMLInputElement).value)}
								/>
							</div>
							<ul class="max-h-52 space-y-0.5 overflow-y-auto">
								{#if loadingVendors}
									<li class="px-2 py-2 text-xs text-muted-foreground">Searching...</li>
								{:else}
									<li>
										<button
											type="button"
											class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs hover:bg-accent hover:text-accent-foreground {draftVendor === '' ? 'bg-accent font-medium' : ''}"
											onclick={() => selectVendor('')}
										>
											<span class="flex items-center gap-1.5">
												{#if draftVendor === ''}<CheckIcon class="size-3.5" />{/if}
												Any vendor (*)
											</span>
										</button>
									</li>
									{#each options.vendors as v (v.value)}
										<li>
											<button
												type="button"
												class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground {draftVendor === v.value ? 'bg-accent font-semibold' : ''}"
												onclick={() => selectVendor(v.value)}
											>
												<span class="flex min-w-0 items-center gap-1.5">
													{#if draftVendor === v.value}<CheckIcon class="size-3.5 shrink-0" />{/if}
													<span class="truncate">{v.value}</span>
												</span>
												<Badge variant="secondary" class="ml-2 shrink-0 text-[10px]">{v.count}</Badge>
											</button>
										</li>
									{:else}
										<li class="px-2 py-2 text-xs text-muted-foreground">No matching vendor in database.</li>
									{/each}
								{/if}
							</ul>
						</div>
					{/if}
				</div>

				<!-- 3. Software by selected vendor (backend-filtered searchable dropdown) -->
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<Label for="cpe-product-trigger">
							3. Software {#if draftVendor}by <code class="font-mono text-xs">{draftVendor}</code>{/if}
						</Label>
						{#if draftProduct}
							<Button type="button" variant="link" size="sm" class="h-auto p-0 text-xs" onclick={() => selectProduct('')}>
								Clear
							</Button>
						{/if}
					</div>
					<Button
						id="cpe-product-trigger"
						type="button"
						variant="outline"
						disabled={!draftVendor}
						class="w-full justify-between font-normal"
						onclick={() => {
							productDropdownOpen = !productDropdownOpen;
							if (productDropdownOpen) vendorDropdownOpen = false;
						}}
					>
						<span class="truncate {draftProduct ? 'font-mono text-xs font-medium' : 'text-muted-foreground'}">
							{#if !draftVendor}
								Select a vendor first...
							{:else if draftProduct}
								{draftProduct}
							{:else if loadingProducts}
								Loading software for {draftVendor}...
							{:else}
								Select software ({options.products.length})...
							{/if}
						</span>
						<ChevronDownIcon class="size-4 shrink-0 opacity-50" />
					</Button>

					{#if productDropdownOpen && draftVendor}
						<div class="space-y-2 rounded-md border bg-popover p-2 shadow-md">
							<div class="relative">
								<SearchIcon class="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
								<Input
									class="pl-8"
									placeholder={`Search ${draftVendor} software...`}
									aria-label="Search CPE software"
									value={productSearch}
									oninput={(e) => onProductSearchInput((e.currentTarget as HTMLInputElement).value)}
								/>
							</div>
							<ul class="max-h-52 space-y-0.5 overflow-y-auto">
								{#if loadingProducts}
									<li class="px-2 py-2 text-xs text-muted-foreground">Searching...</li>
								{:else}
									<li>
										<button
											type="button"
											class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs hover:bg-accent hover:text-accent-foreground {draftProduct === '' ? 'bg-accent font-medium' : ''}"
											onclick={() => selectProduct('')}
										>
											<span class="flex items-center gap-1.5">
												{#if draftProduct === ''}<CheckIcon class="size-3.5" />{/if}
												All software by {draftVendor} (*)
											</span>
										</button>
									</li>
									{#each options.products as p (p.value)}
										<li>
											<button
												type="button"
												class="flex w-full items-center justify-between rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground {draftProduct === p.value ? 'bg-accent font-semibold' : ''}"
												onclick={() => selectProduct(p.value)}
											>
												<span class="flex min-w-0 items-center gap-1.5">
													{#if draftProduct === p.value}<CheckIcon class="size-3.5 shrink-0" />{/if}
													<span class="truncate">{p.value}</span>
												</span>
												<Badge variant="secondary" class="ml-2 shrink-0 text-[10px]">{p.count}</Badge>
											</button>
										</li>
									{:else}
										<li class="px-2 py-2 text-xs text-muted-foreground">No matching software for {draftVendor}.</li>
									{/each}
								{/if}
							</ul>
						</div>
					{/if}
				</div>
			</div>

			<Sheet.Footer class="flex-row items-center justify-between border-t px-6 py-4">
				<Button type="button" variant="ghost" onclick={clearFilter}>Clear</Button>
				<div class="flex gap-2">
					<Button type="button" variant="outline" onclick={onclose}>Cancel</Button>
					<Button type="submit">Apply CPE filter</Button>
				</div>
			</Sheet.Footer>
		</form>
	</Sheet.Content>
</Sheet.Root>
