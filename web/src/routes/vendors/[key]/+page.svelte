<script lang="ts">
	import { Badge } from '#lib/components/ui/badge';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import IconImage from '#lib/components/IconImage.svelte';
	import { fieldLabel, fieldValueText, safeLink, sourceLabel, sourceLabels } from '#lib/entries.js';
	import { iconNameLine } from '#lib/icons.js';
	import type { FieldValue } from '#lib/types.js';

	let { data } = $props();
	const v = $derived(data.vendor);

	// One row per field: the winning value with its source, then the other sources' values that differ.
	const fields = $derived.by(() => {
		const byField = new Map<string, FieldValue[]>();
		for (const x of v.fields) byField.set(x.field, [...(byField.get(x.field) ?? []), x]);
		return [...byField].map(([field, values]) => {
			const win = values.find((x) => x.wins);
			return { field, win, others: values.filter((x) => x !== win && (!win || x.value !== win.value)) };
		});
	});
</script>

<svelte:head><title>{v.name} - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<a href="/vendors" class="text-sm text-muted-foreground hover:underline">Vendors</a>
		<div class="mt-1 flex items-center gap-3">
			<IconImage sha256={v.icon_sha256} label="Logo of {v.name}" size="lg" />
			<h1 class="text-2xl font-semibold">{v.name}</h1>
		</div>
		<p class="mt-1 text-sm text-muted-foreground">{iconNameLine('logo', v.icon, v.icon_sha256)}</p>
		<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
			<code class="font-mono text-muted-foreground">{v.key}</code>
			{#if v.retired}<Badge variant="destructive">Retired</Badge>{/if}
			{#each sourceLabels(v.sources) as s (s)}<Badge variant="secondary">{s}</Badge>{/each}
		</div>
	</div>

	<Card>
		<CardHeader><CardTitle>Fields</CardTitle></CardHeader>
		<CardContent class="p-0">
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Field</Table.Head>
						<Table.Head>Value</Table.Head>
						<Table.Head>Source</Table.Head>
						<Table.Head>Other sources</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each fields as row (row.field)}
						<Table.Row>
							<Table.Cell class="align-top font-medium">{fieldLabel(row.field)}</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#if row.win}
									{#if row.field === 'website' && safeLink(row.win.value)}
										<a class="text-primary hover:underline" href={row.win.value} rel="noopener noreferrer" target="_blank">{row.win.value}</a>
									{:else}{fieldValueText(row.field, row.win.value)}{/if}
								{:else}<span class="text-muted-foreground">—</span>{/if}
							</Table.Cell>
							<Table.Cell class="align-top">
								{#if row.win}<Badge variant="secondary">{sourceLabel(row.win.source)}</Badge>{/if}
							</Table.Cell>
							<Table.Cell class="max-w-xl whitespace-normal break-words align-top">
								{#each row.others as o (o.source + o.value)}
									<div><Badge variant="outline">{sourceLabel(o.source)}</Badge> {fieldValueText(row.field, o.value)}</div>
								{/each}
							</Table.Cell>
						</Table.Row>
					{:else}
						<Table.Row><Table.Cell colspan={4} class="text-muted-foreground">No fields.</Table.Cell></Table.Row>
					{/each}
					<Table.Row>
						<Table.Cell class="align-top font-medium">Provider keys</Table.Cell>
						<Table.Cell colspan={3} class="whitespace-normal">
							<div class="flex flex-wrap gap-1">
								{#each v.provider_keys as k (k)}<Badge variant="outline" class="font-mono">{k}</Badge>{:else}—{/each}
							</div>
						</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">CPE vendor ids</Table.Cell>
						<Table.Cell colspan={3} class="whitespace-normal">
							<div class="flex flex-wrap gap-1">
								{#each v.cpe_vendors as k (k)}<Badge variant="outline" class="font-mono">{k}</Badge>{:else}—{/each}
							</div>
						</Table.Cell>
					</Table.Row>
					<Table.Row>
						<Table.Cell class="align-top font-medium">Aliases</Table.Cell>
						<Table.Cell colspan={3} class="whitespace-normal">
							<div class="flex flex-wrap gap-1">
								{#each v.aliases as a (a)}<Badge variant="outline">{a}</Badge>{:else}—{/each}
							</div>
						</Table.Cell>
					</Table.Row>
				</Table.Body>
			</Table.Root>
		</CardContent>
	</Card>

	<Card>
		<CardHeader><CardTitle>Products ({v.products.length})</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if v.products.length === 0}
				<p class="px-6 pb-6 text-sm text-muted-foreground">No product.</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Product</Table.Head>
							<Table.Head>Key</Table.Head>
							<Table.Head class="text-right">Detections</Table.Head>
							<Table.Head class="text-right">Services</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each v.products as p (p.key)}
							<Table.Row>
								<Table.Cell>
									<a class="font-medium text-primary hover:underline" href={'/entries/' + encodeURIComponent(p.key)}>{p.name}</a>
									{#if p.retired}<Badge class="ml-2" variant="destructive">Retired</Badge>{/if}
								</Table.Cell>
								<Table.Cell class="font-mono text-xs">{p.key}</Table.Cell>
								<Table.Cell class="text-right tabular">{p.detection_count}</Table.Cell>
								<Table.Cell class="text-right tabular">{p.service_count}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>
</div>
