<script lang="ts">
	import { goto } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import * as Table from '#lib/components/ui/table';
	import {
		emptyProviderFilters, emptyServiceFilters, PROVIDER_SORTS, providersHref, providerServicesHref, SERVICE_SORTS, sourceLine,
		type ProviderFilters, type ServiceFilters
	} from '#lib/providers.js';

	let { data } = $props();

	const frame = $derived(data.view === 'services' ? data.services : data.providers);
	const totals = $derived(frame.totals);
	let q = $state('');
	$effect(() => {
		q = data.view === 'services' ? data.serviceFilters.q : data.providerFilters.q;
	});

	const num = (n: number) => n.toLocaleString('en-US');
	const providerHref = (slug: string) => '/providers/' + encodeURIComponent(slug);

	function goProviders(next: Partial<ProviderFilters>, page = 1) {
		if (data.view === 'providers') void goto(providersHref({ ...data.providerFilters, ...next }, page));
	}
	function goServices(next: Partial<ServiceFilters>, page = 1) {
		if (data.view === 'services') void goto(providerServicesHref({ ...data.serviceFilters, ...next }, page));
	}
	function search() {
		if (data.view === 'services') goServices({ q: q.trim() });
		else goProviders({ q: q.trim() });
	}
	const pageHref = (page: number) =>
		data.view === 'services' ? providerServicesHref(data.serviceFilters, page) : providersHref(data.providerFilters, page);
	const filtered = $derived(
		data.view === 'services'
			? providerServicesHref(data.serviceFilters, 1) !== providerServicesHref(emptyServiceFilters, 1)
			: providersHref(data.providerFilters, 1) !== '/providers'
	);
	const clearHref = $derived(data.view === 'services' ? providerServicesHref(emptyServiceFilters, 1) : providersHref(emptyProviderFilters, 1));

	const tabClass = (on: boolean) =>
		'rounded-md px-3 py-1.5 text-sm ' + (on ? 'bg-background font-medium shadow-xs' : 'text-muted-foreground hover:text-foreground');
</script>

<svelte:head><title>Providers - PulsarCatalog</title></svelte:head>

<div class="space-y-4">
	<div class="space-y-1">
		<h1 class="text-xl font-semibold">Providers</h1>
		<p class="text-sm text-muted-foreground">{sourceLine(frame.source)}</p>
	</div>

	<div class="grid grid-cols-3 gap-3 sm:max-w-xl">
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Providers</span>
			<span class="text-2xl font-semibold tabular">{num(totals.providers)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Services</span>
			<span class="text-2xl font-semibold tabular">{num(totals.services)}</span>
		</Card>
		<Card class="gap-1 p-4">
			<span class="text-xs text-muted-foreground">Active address ranges</span>
			<span class="text-2xl font-semibold tabular">{num(totals.active_ranges)}</span>
		</Card>
	</div>

	<nav class="inline-flex gap-1 rounded-lg bg-muted p-1" aria-label="Lists">
		<a href={providersHref(emptyProviderFilters, 1)} class={tabClass(data.view === 'providers')} aria-current={data.view === 'providers' ? 'page' : undefined}
			>Providers</a
		>
		<a href={providerServicesHref(emptyServiceFilters, 1)} class={tabClass(data.view === 'services')} aria-current={data.view === 'services' ? 'page' : undefined}
			>All services</a
		>
	</nav>

	<Card class="space-y-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				search();
			}}
		>
			<Input
				class="max-w-sm"
				placeholder={data.view === 'services' ? 'Search service, key or provider' : 'Search name, slug, alias or provider key'}
				aria-label="Search"
				bind:value={q}
			/>
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			{#if data.view === 'services'}
				{@const f = data.serviceFilters}
				<FilterSelect
					label="Service type"
					value={f.type}
					options={[{ value: '', label: 'Any type' }, ...data.services.filters.service_types.map((t) => ({ value: t, label: t }))]}
					onchange={(v) => goServices({ type: v })}
				/>
				<FilterSelect
					label="Provider"
					value={f.provider}
					options={[{ value: '', label: 'Any provider' }, ...data.services.filters.providers.map((p) => ({ value: p.slug, label: p.name || p.slug }))]}
					onchange={(v) => goServices({ provider: v })}
				/>
				<FilterSelect label="Sort by" value={f.sort} options={SERVICE_SORTS} onchange={(v) => goServices({ sort: v })} />
			{:else}
				{@const f = data.providerFilters}
				<FilterSelect
					label="Category"
					value={f.category}
					options={[{ value: '', label: 'Any category' }, ...data.providers.filters.categories.map((c) => ({ value: c, label: c }))]}
					onchange={(v) => goProviders({ category: v })}
				/>
				<FilterSelect
					label="Address ranges"
					value={f.has_ranges}
					options={[
						{ value: '', label: 'Any' },
						{ value: '1', label: 'Has active ranges' },
						{ value: '0', label: 'No active range' }
					]}
					onchange={(v) => goProviders({ has_ranges: v === '1' || v === '0' ? v : '' })}
				/>
				<FilterSelect label="Sort by" value={f.sort} options={PROVIDER_SORTS} onchange={(v) => goProviders({ sort: v })} />
			{/if}
		</div>
	</Card>

	<div class="flex items-baseline justify-between text-sm text-muted-foreground">
		<span>{num(frame.total)} {data.view === 'services' ? (frame.total === 1 ? 'service' : 'services') : frame.total === 1 ? 'provider' : 'providers'}</span>
	</div>

	<Card class="p-0">
		{#if frame.items.length === 0}
			<div class="space-y-2 p-6 text-sm">
				{#if totals.providers === 0}
					<p>No provider data has been imported yet.</p>
				{:else}
					<p>{data.view === 'services' ? 'No service matches.' : 'No provider matches.'}</p>
					{#if filtered}<a class="text-primary underline underline-offset-2" href={clearHref}>Clear the filters</a>{/if}
				{/if}
			</div>
		{:else if data.view === 'services'}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Service</Table.Head>
						<Table.Head>Provider</Table.Head>
						<Table.Head>Types</Table.Head>
						<Table.Head class="text-right">Active rules</Table.Head>
						<Table.Head class="text-right">Active ranges</Table.Head>
						<Table.Head>Catalogue entry</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each data.services.items as s, i (i + ':' + s.provider.slug + '/' + s.service_key)}
						<Table.Row>
							<Table.Cell class="whitespace-normal">
								<a class="font-medium text-primary hover:underline" href={providerHref(s.provider.slug) + '#service-' + encodeURIComponent(s.service_key)}
									>{s.display_name || s.service_key}</a
								>
								{#if s.removed}<Badge class="ml-2" variant="destructive">Removed</Badge>{/if}
								<div class="font-mono text-xs text-muted-foreground">{s.service_key}</div>
							</Table.Cell>
							<Table.Cell class="whitespace-normal">
								<a class="text-primary hover:underline" href={providerHref(s.provider.slug)}>{s.provider.name || s.provider.slug}</a>
							</Table.Cell>
							<Table.Cell class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each s.service_types as t (t)}<Badge variant="secondary">{t}</Badge>{:else}—{/each}
								</div>
							</Table.Cell>
							<Table.Cell class="text-right tabular">{s.rule_count}</Table.Cell>
							<Table.Cell class="text-right tabular">{s.active_ranges || '—'}</Table.Cell>
							<Table.Cell class="whitespace-normal">
								{#if s.entry}<a class="text-primary hover:underline" href={'/entries/' + encodeURIComponent(s.entry.key)}>{s.entry.name}</a>{:else}—{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Provider</Table.Head>
						<Table.Head>Category</Table.Head>
						<Table.Head>Country</Table.Head>
						<Table.Head class="text-right">Services</Table.Head>
						<Table.Head class="text-right">Active rules</Table.Head>
						<Table.Head class="text-right">Active ranges</Table.Head>
						<Table.Head>Vendor</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each data.providers.items as p (p.slug)}
						<Table.Row>
							<Table.Cell class="whitespace-normal">
								<a class="font-medium text-primary hover:underline" href={providerHref(p.slug)}>{p.display_name || p.slug}</a>
								<div class="font-mono text-xs text-muted-foreground">{p.slug}</div>
							</Table.Cell>
							<Table.Cell>{#if p.category}<Badge variant="secondary">{p.category}</Badge>{:else}—{/if}</Table.Cell>
							<Table.Cell>{p.country || '—'}</Table.Cell>
							<Table.Cell class="text-right tabular">{p.service_count}</Table.Cell>
							<Table.Cell class="text-right tabular">{p.rule_count}</Table.Cell>
							<Table.Cell class="text-right whitespace-normal">
								{#if p.active_ranges > 0}
									<span class="tabular">{num(p.active_ranges)}</span>
									<div class="text-xs text-muted-foreground">{p.feeds.join(', ')}</div>
								{:else}—{/if}
							</Table.Cell>
							<Table.Cell>
								{#if p.vendor_key}<a class="text-primary hover:underline" href={'/vendors/' + encodeURIComponent(p.vendor_key)}>Vendor page</a>{:else}—{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={frame.page <= 1} href={pageHref(frame.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {frame.page}</span>
		<Button variant="outline" disabled={!frame.has_more} href={pageHref(frame.page + 1)}>Next</Button>
	</div>
</div>
