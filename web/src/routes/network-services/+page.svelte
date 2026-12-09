<script lang="ts">
	import { goto } from '$app/navigation';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import Sheet from '#lib/components/Sheet.svelte';
	import * as Alert from '#lib/components/ui/alert';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { api, ApiError } from '#lib/api.js';
	import {
		categoryLabel,
		emptyNetworkServiceFilters,
		exposureBadgeVariant,
		exposureLabel,
		formatPort,
		NETWORK_SERVICE_CATEGORIES,
		NETWORK_SERVICE_EXPOSURES,
		NETWORK_SERVICE_SORTS,
		networkServicesHref,
		parseLines,
		parseTokens,
		TLS_MODES,
		TRANSPORTS,
		type NetworkServiceFilters
	} from '#lib/networkServices.js';

	let { data } = $props();

	const f = $derived(data.filters);
	const list = $derived(data.list);
	let q = $state('');
	$effect(() => {
		q = data.filters.q;
	});

	function go(next: Partial<NetworkServiceFilters>, page = 1) {
		void goto(networkServicesHref({ ...f, ...next }, page));
	}
	const filtered = $derived(networkServicesHref(f, 1) !== '/network-services');

	// Create-new sheet state.
	let createOpen = $state(false);
	let saving = $state(false);
	let createErr = $state('');
	let newKey = $state('');
	let newName = $state('');
	let newCategory = $state('other');
	let newExposure = $state('avoid_public');
	let newSummary = $state('');
	let newAliases = $state('');
	let newPort = $state('');
	let newTransport = $state('tcp');
	let newTLS = $state('none');
	let newNotes = $state('');

	function openCreate() {
		createErr = '';
		newKey = '';
		newName = '';
		newCategory = 'other';
		newExposure = 'avoid_public';
		newSummary = '';
		newAliases = '';
		newPort = '';
		newTransport = 'tcp';
		newTLS = 'none';
		newNotes = '';
		createOpen = true;
	}

	async function submitCreate(e: SubmitEvent) {
		e.preventDefault();
		createErr = '';
		const key = newKey.trim().toLowerCase();
		const aliases = parseTokens(newAliases || key);
		const defaultPorts = [];
		const portTrim = newPort.trim();
		if (portTrim) {
			const portNum = Number(portTrim);
			if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
				createErr = 'Default port must be an integer between 1 and 65535.';
				return;
			}
			defaultPorts.push({ port: portNum, transport: newTransport, tls: newTLS });
		}

		saving = true;
		try {
			const res = await api.createNetworkService({
				key,
				name: newName.trim(),
				category: newCategory,
				exposure: newExposure,
				summary: newSummary.trim(),
				nmap_names: aliases,
				implicit_tls_names: [],
				default_ports: defaultPorts,
				products: [],
				security_notes: parseLines(newNotes),
				notices: []
			});
			createOpen = false;
			await goto('/network-services/' + encodeURIComponent(res.service.key));
		} catch (err) {
			createErr = err instanceof ApiError ? err.message : 'Could not create the network service.';
		} finally {
			saving = false;
		}
	}
</script>

<svelte:head><title>Network services - PulsarCatalog</title></svelte:head>

<div class="flex flex-col gap-4">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-baseline gap-3">
			<h1 class="text-xl font-semibold">Network services</h1>
			<p class="text-sm text-muted-foreground">{list.total} {list.total === 1 ? 'service' : 'services'}</p>
		</div>
		<Button onclick={openCreate}>
			<PlusIcon />
			Add network service
		</Button>
	</div>

	<Card class="flex flex-col gap-4 p-4">
		<form
			class="flex flex-wrap gap-2"
			onsubmit={(e) => {
				e.preventDefault();
				go({ q: q.trim() });
			}}
		>
			<Input
				class="max-w-md"
				placeholder="Search key, name, Nmap alias, or port (e.g. 6379, ms-wbt-server)"
				aria-label="Search"
				bind:value={q}
			/>
			<Button type="submit">Search</Button>
		</form>
		<div class="flex flex-wrap items-end gap-4">
			<FilterSelect
				label="Category"
				value={f.category}
				options={[{ value: '', label: 'Any category' }, ...NETWORK_SERVICE_CATEGORIES]}
				onchange={(v) => go({ category: v })}
			/>
			<FilterSelect
				label="Exposure"
				value={f.exposure}
				options={[{ value: '', label: 'Any exposure' }, ...NETWORK_SERVICE_EXPOSURES]}
				onchange={(v) => go({ exposure: v })}
			/>
			<FilterSelect label="Sort by" value={f.sort} options={NETWORK_SERVICE_SORTS} onchange={(v) => go({ sort: v })} />
		</div>
	</Card>

	<Card class="p-0">
		{#if list.items.length === 0}
			<div class="flex flex-col gap-2 p-6 text-sm">
				<p>No network service matches.</p>
				{#if filtered}
					<a class="text-primary underline underline-offset-2" href={networkServicesHref(emptyNetworkServiceFilters, 1)}>
						Clear the filters
					</a>
				{/if}
			</div>
		{:else}
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Service</Table.Head>
						<Table.Head>Category</Table.Head>
						<Table.Head>Exposure</Table.Head>
						<Table.Head>Default ports</Table.Head>
						<Table.Head>Nmap names</Table.Head>
						<Table.Head class="text-right">Products</Table.Head>
						<Table.Head class="text-right">Notices</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each list.items as svc (svc.key)}
						<Table.Row>
							<Table.Cell class="align-top">
								<div class="flex flex-col gap-0.5">
									<a class="font-medium text-primary hover:underline" href={'/network-services/' + encodeURIComponent(svc.key)}>
										{svc.name}
									</a>
									<code class="font-mono text-xs text-muted-foreground">{svc.key}</code>
								</div>
							</Table.Cell>
							<Table.Cell class="align-top text-sm">{categoryLabel(svc.category)}</Table.Cell>
							<Table.Cell class="align-top">
								<Badge variant={exposureBadgeVariant(svc.exposure)}>{exposureLabel(svc.exposure)}</Badge>
							</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each svc.default_ports as dp (`${dp.port}/${dp.transport}`)}
										<Badge variant="outline" class="font-mono">{formatPort(dp)}</Badge>
									{:else}
										<span class="text-muted-foreground">—</span>
									{/each}
								</div>
							</Table.Cell>
							<Table.Cell class="align-top whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each svc.nmap_names.slice(0, 4) as alias (alias)}
										<Badge variant="secondary" class="font-mono">{alias}</Badge>
									{/each}
									{#if svc.nmap_names.length > 4}
										<Badge variant="outline">+{svc.nmap_names.length - 4}</Badge>
									{/if}
								</div>
							</Table.Cell>
							<Table.Cell class="align-top text-right tabular">{svc.products.length}</Table.Cell>
							<Table.Cell class="align-top text-right tabular">{svc.notices.length}</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		{/if}
	</Card>

	<div class="flex items-center justify-between text-sm">
		<Button variant="outline" disabled={list.page <= 1} href={networkServicesHref(f, list.page - 1)}>Previous</Button>
		<span class="text-muted-foreground">Page {list.page}</span>
		<Button variant="outline" disabled={!list.has_more} href={networkServicesHref(f, list.page + 1)}>Next</Button>
	</div>
</div>

<Sheet open={createOpen} title="Add network service" onclose={() => (createOpen = false)}>
	<form class="flex flex-col gap-4" onsubmit={submitCreate}>
		{#if createErr}
			<Alert.Root variant="destructive">
				<Alert.Description>{createErr}</Alert.Description>
			</Alert.Root>
		{/if}

		<div class="flex flex-col gap-1.5">
			<Label for="ns-new-key">Key (lowercase slug)</Label>
			<Input id="ns-new-key" placeholder="e.g. nats" required bind:value={newKey} />
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="ns-new-name">Display name</Label>
			<Input id="ns-new-name" placeholder="e.g. NATS" required bind:value={newName} />
		</div>

		<div class="grid grid-cols-2 gap-3">
			<div class="flex flex-col gap-1.5">
				<Label for="ns-new-category">Category</Label>
				<select
					id="ns-new-category"
					bind:value={newCategory}
					class="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
				>
					{#each NETWORK_SERVICE_CATEGORIES as c (c.value)}
						<option value={c.value}>{c.label}</option>
					{/each}
				</select>
			</div>
			<div class="flex flex-col gap-1.5">
				<Label for="ns-new-exposure">Exposure</Label>
				<select
					id="ns-new-exposure"
					bind:value={newExposure}
					class="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
				>
					{#each NETWORK_SERVICE_EXPOSURES as ex (ex.value)}
						<option value={ex.value}>{ex.label}</option>
					{/each}
				</select>
			</div>
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="ns-new-summary">Summary</Label>
			<textarea
				id="ns-new-summary"
				rows="3"
				required
				placeholder="Plain-English description of what this service is and what it is used for."
				bind:value={newSummary}
				class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground"
			></textarea>
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="ns-new-aliases">Nmap service names (comma- or newline-separated)</Label>
			<Input id="ns-new-aliases" placeholder="Defaults to key if left blank" bind:value={newAliases} />
		</div>

		<div class="grid grid-cols-3 gap-2">
			<div class="flex flex-col gap-1.5">
				<Label for="ns-new-port">Default port</Label>
				<Input id="ns-new-port" type="number" min="1" max="65535" placeholder="Optional" bind:value={newPort} />
			</div>
			<div class="flex flex-col gap-1.5">
				<Label for="ns-new-transport">Transport</Label>
				<select
					id="ns-new-transport"
					bind:value={newTransport}
					class="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground"
				>
					{#each TRANSPORTS as t (t)}
						<option value={t}>{t}</option>
					{/each}
				</select>
			</div>
			<div class="flex flex-col gap-1.5">
				<Label for="ns-new-tls">TLS</Label>
				<select
					id="ns-new-tls"
					bind:value={newTLS}
					class="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground"
				>
					{#each TLS_MODES as m (m.value)}
						<option value={m.value}>{m.label}</option>
					{/each}
				</select>
			</div>
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="ns-new-notes">Security notes (one per line)</Label>
			<textarea
				id="ns-new-notes"
				rows="3"
				placeholder="What an operator should check when this port is exposed."
				bind:value={newNotes}
				class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground"
			></textarea>
		</div>

		<div class="flex justify-end gap-2 pt-2">
			<Button type="button" variant="outline" onclick={() => (createOpen = false)} disabled={saving}>Cancel</Button>
			<Button type="submit" disabled={saving}>{saving ? 'Saving…' : 'Create service'}</Button>
		</div>
	</form>
</Sheet>
