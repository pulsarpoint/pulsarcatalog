<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import PencilIcon from '@lucide/svelte/icons/pencil';
	import PlusIcon from '@lucide/svelte/icons/plus';
	import Trash2Icon from '@lucide/svelte/icons/trash-2';
	import * as Alert from '#lib/components/ui/alert';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '#lib/components/ui/card';
	import { Input } from '#lib/components/ui/input';
	import { Label } from '#lib/components/ui/label';
	import * as Table from '#lib/components/ui/table';
	import { api, ApiError } from '#lib/api.js';
	import { safeLink } from '#lib/entries.js';
	import {
		categoryLabel,
		exposureBadgeVariant,
		exposureLabel,
		formatPort,
		NETWORK_SERVICE_CATEGORIES,
		NETWORK_SERVICE_EXPOSURES,
		NOTICE_SEVERITIES,
		parseLines,
		parseOptionalPort,
		parseTokens,
		TLS_MODES,
		TRANSPORTS,
		type DefaultPort,
		type Notice,
		type PortInputValue
	} from '#lib/networkServices.js';

	let { data } = $props();
	const svc = $derived(data.service);

	let editing = $state(false);
	let saving = $state(false);
	let errorMsg = $state('');
	let staleConflict = $state(false);
	let savedNote = $state('');

	// Editable form state populated when entering edit mode.
	let formRevision = $state('');
	let formName = $state('');
	let formCategory = $state('other');
	let formExposure = $state('avoid_public');
	let formSummary = $state('');
	let formAliases = $state('');
	let formImplicitTLS = $state('');
	let formProducts = $state('');
	let formNotes = $state('');
	let formPorts = $state<{ port: PortInputValue; transport: string; tls: string }[]>([]);
	let formNotices = $state<Notice[]>([]);

	function startEdit() {
		errorMsg = '';
		staleConflict = false;
		savedNote = '';
		formRevision = svc.revision;
		formName = svc.name;
		formCategory = svc.category;
		formExposure = svc.exposure;
		formSummary = svc.summary;
		formAliases = svc.nmap_names.join(', ');
		formImplicitTLS = svc.implicit_tls_names.join(', ');
		formProducts = svc.products.join(', ');
		formNotes = svc.security_notes.join('\n');
		formPorts = svc.default_ports.map((p) => ({ ...p }));
		formNotices = svc.notices.map((n) => ({ ...n, url: n.url ?? '' }));
		editing = true;
	}

	function cancelEdit() {
		editing = false;
		errorMsg = '';
		staleConflict = false;
	}

	async function reloadLatest() {
		await invalidateAll();
		startEdit();
	}

	function addPort() {
		formPorts = [...formPorts, { port: 80, transport: 'tcp', tls: 'none' }];
	}

	function removePort(idx: number) {
		formPorts = formPorts.filter((_, i) => i !== idx);
	}

	function addNotice() {
		const today = new Date().toISOString().slice(0, 10);
		formNotices = [
			...formNotices,
			{ id: `${today}-${formNotices.length + 1}`, title: '', body: '', severity: 'medium', published_at: today, url: '' }
		];
	}

	function removeNotice(idx: number) {
		formNotices = formNotices.filter((_, i) => i !== idx);
	}

	async function saveEdit(e: SubmitEvent) {
		e.preventDefault();
		errorMsg = '';
		staleConflict = false;
		savedNote = '';
		const validatedPorts: DefaultPort[] = [];
		for (const p of formPorts) {
			const parsed = parseOptionalPort(p.port);
			if (parsed.error || parsed.port === null) {
				errorMsg = 'Every default port must be an integer between 1 and 65535.';
				return;
			}
			validatedPorts.push({ port: parsed.port, transport: p.transport, tls: p.tls });
		}

		saving = true;
		try {
			const res = await api.updateNetworkService(svc.key, {
				revision: formRevision,
				name: formName.trim(),
				category: formCategory,
				exposure: formExposure,
				summary: formSummary.trim(),
				nmap_names: parseTokens(formAliases),
				implicit_tls_names: parseTokens(formImplicitTLS),
				default_ports: validatedPorts,
				products: parseTokens(formProducts),
				security_notes: parseLines(formNotes),
				notices: formNotices.map((n) => ({
					id: n.id.trim(),
					title: n.title.trim(),
					body: n.body.trim(),
					severity: n.severity,
					published_at: n.published_at.trim(),
					url: n.url?.trim() || undefined
				}))
			});
			editing = false;
			if (res.note) savedNote = res.note;
			else if (res.published > 0) savedNote = `Saved and published catalogue version ${res.published}.`;
			else savedNote = 'Saved changes.';
			await invalidateAll();
		} catch (err) {
			if (err instanceof ApiError) {
				errorMsg = err.message;
				staleConflict = err.status === 409;
			} else {
				errorMsg = 'Could not save the network service.';
			}
		} finally {
			saving = false;
		}
	}

	function severityVariant(sev: string): 'destructive' | 'secondary' | 'outline' {
		if (sev === 'critical' || sev === 'high') return 'destructive';
		if (sev === 'medium') return 'secondary';
		return 'outline';
	}
</script>

<svelte:head><title>{svc.name} - Network services - PulsarCatalog</title></svelte:head>

<div class="flex flex-col gap-6">
	<div class="flex flex-wrap items-start justify-between gap-4">
		<div class="flex flex-col gap-1">
			<a href="/network-services" class="text-sm text-muted-foreground hover:underline">Network services</a>
			<h1 class="text-2xl font-semibold">{svc.name}</h1>
			<div class="mt-1 flex flex-wrap items-center gap-2 text-sm">
				<code class="font-mono text-muted-foreground">{svc.key}</code>
				<Badge variant={exposureBadgeVariant(svc.exposure)}>{exposureLabel(svc.exposure)}</Badge>
				<Badge variant="secondary">{categoryLabel(svc.category)}</Badge>
				{#if svc.edited_by}
					<span class="text-xs text-muted-foreground">
						Edited locally by {svc.edited_by}
					</span>
				{/if}
			</div>
		</div>
		{#if !editing}
			<Button variant="outline" onclick={startEdit}>
				<PencilIcon />
				Edit service
			</Button>
		{/if}
	</div>

	{#if savedNote}
		<Alert.Root>
			<Alert.Description>{savedNote}</Alert.Description>
		</Alert.Root>
	{/if}

	{#if editing}
		<form class="flex flex-col gap-6" onsubmit={saveEdit}>
			{#if errorMsg}
				<Alert.Root variant="destructive">
					<Alert.Description class="flex flex-wrap items-center justify-between gap-2">
						<span>{errorMsg}</span>
						{#if staleConflict}
							<Button type="button" variant="outline" size="sm" onclick={reloadLatest}>Reload latest</Button>
						{/if}
					</Alert.Description>
				</Alert.Root>
			{/if}

			<Card>
				<CardHeader>
					<CardTitle>Identity and guidance</CardTitle>
				</CardHeader>
				<CardContent class="flex flex-col gap-4">
					<div class="grid gap-4 md:grid-cols-3">
						<div class="flex flex-col gap-1.5">
							<Label for="edit-name">Display name</Label>
							<Input id="edit-name" required bind:value={formName} />
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="edit-category">Category</Label>
							<select
								id="edit-category"
								bind:value={formCategory}
								class="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
							>
								{#each NETWORK_SERVICE_CATEGORIES as c (c.value)}
									<option value={c.value}>{c.label}</option>
								{/each}
							</select>
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="edit-exposure">Exposure posture</Label>
							<select
								id="edit-exposure"
								bind:value={formExposure}
								class="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
							>
								{#each NETWORK_SERVICE_EXPOSURES as ex (ex.value)}
									<option value={ex.value}>{ex.label}</option>
								{/each}
							</select>
						</div>
					</div>

					<div class="flex flex-col gap-1.5">
						<Label for="edit-summary">Summary</Label>
						<textarea
							id="edit-summary"
							rows="3"
							required
							bind:value={formSummary}
							class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground"
						></textarea>
					</div>

					<div class="flex flex-col gap-1.5">
						<Label for="edit-notes">Security notes (one concrete check per line)</Label>
						<textarea
							id="edit-notes"
							rows="5"
							bind:value={formNotes}
							class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground"
						></textarea>
					</div>
				</CardContent>
			</Card>

			<Card>
				<CardHeader>
					<CardTitle>Nmap matching and ports</CardTitle>
					<CardDescription>
						Nmap aliases must be globally unique across all network services. Reserved pseudo-names (unknown, tcpwrapped) are not allowed.
					</CardDescription>
				</CardHeader>
				<CardContent class="flex flex-col gap-4">
					<div class="grid gap-4 md:grid-cols-2">
						<div class="flex flex-col gap-1.5">
							<Label for="edit-aliases">Nmap service names (comma- or newline-separated)</Label>
							<Input id="edit-aliases" required bind:value={formAliases} />
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="edit-implicit-tls">Implicit TLS Nmap names (optional)</Label>
							<Input id="edit-implicit-tls" placeholder="e.g. imaps, imap4-ssl" bind:value={formImplicitTLS} />
						</div>
					</div>

					<div class="flex flex-col gap-1.5">
						<Label for="edit-products">Linked product keys (comma-separated)</Label>
						<Input id="edit-products" placeholder="e.g. openssh, redis, postfix" bind:value={formProducts} />
					</div>

					<div class="flex flex-col gap-2">
						<div class="flex items-center justify-between">
							<Label>Default ports (reference metadata)</Label>
							<Button type="button" variant="outline" size="sm" onclick={addPort}>
								<PlusIcon />
								Add port
							</Button>
						</div>
						{#each formPorts as dp, idx (idx)}
							<div class="flex flex-wrap items-center gap-2">
								<Input
									type="number"
									min="1"
									max="65535"
									class="w-28"
									aria-label="Port number"
									bind:value={dp.port}
								/>
								<select
									aria-label="Transport"
									bind:value={dp.transport}
									class="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground"
								>
									{#each TRANSPORTS as t (t)}
										<option value={t}>{t}</option>
									{/each}
								</select>
								<select
									aria-label="TLS mode"
									bind:value={dp.tls}
									class="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground"
								>
									{#each TLS_MODES as m (m.value)}
										<option value={m.value}>{m.label}</option>
									{/each}
								</select>
								<Button type="button" variant="ghost" size="sm" onclick={() => removePort(idx)} aria-label="Remove port">
									<Trash2Icon />
								</Button>
							</div>
						{/each}
					</div>
				</CardContent>
			</Card>

			<Card>
				<CardHeader class="flex flex-row items-center justify-between gap-4">
					<div>
						<CardTitle>Security notices</CardTitle>
						<CardDescription>Optional dated service-wide advisories or protocol warnings.</CardDescription>
					</div>
					<Button type="button" variant="outline" size="sm" onclick={addNotice}>
						<PlusIcon />
						Add notice
					</Button>
				</CardHeader>
				<CardContent class="flex flex-col gap-4">
					{#each formNotices as notice, idx (idx)}
						<div class="flex flex-col gap-3 rounded-md border p-4">
							<div class="grid gap-3 md:grid-cols-4">
								<div class="flex flex-col gap-1">
									<Label for={`notice-id-${idx}`}>ID</Label>
									<Input id={`notice-id-${idx}`} required bind:value={notice.id} />
								</div>
								<div class="flex flex-col gap-1">
									<Label for={`notice-sev-${idx}`}>Severity</Label>
									<select
										id={`notice-sev-${idx}`}
										bind:value={notice.severity}
										class="h-9 rounded-md border border-input bg-background px-2 text-sm text-foreground"
									>
										{#each NOTICE_SEVERITIES as sev (sev)}
											<option value={sev}>{sev}</option>
										{/each}
									</select>
								</div>
								<div class="flex flex-col gap-1">
									<Label for={`notice-date-${idx}`}>Published date</Label>
									<Input id={`notice-date-${idx}`} placeholder="YYYY-MM-DD" required bind:value={notice.published_at} />
								</div>
								<div class="flex items-end justify-end">
									<Button type="button" variant="ghost" size="sm" onclick={() => removeNotice(idx)}>
										<Trash2Icon />
										Remove
									</Button>
								</div>
							</div>
							<div class="grid gap-3 md:grid-cols-2">
								<div class="flex flex-col gap-1">
									<Label for={`notice-title-${idx}`}>Title</Label>
									<Input id={`notice-title-${idx}`} required bind:value={notice.title} />
								</div>
								<div class="flex flex-col gap-1">
									<Label for={`notice-url-${idx}`}>Reference URL (optional)</Label>
									<Input id={`notice-url-${idx}`} placeholder="https://..." bind:value={notice.url} />
								</div>
							</div>
							<div class="flex flex-col gap-1">
								<Label for={`notice-body-${idx}`}>Body</Label>
								<textarea
									id={`notice-body-${idx}`}
									rows="2"
									required
									bind:value={notice.body}
									class="w-full rounded-md border border-input bg-background px-3 py-2 text-sm text-foreground"
								></textarea>
							</div>
						</div>
					{:else}
						<p class="text-sm text-muted-foreground">No security notices.</p>
					{/each}
				</CardContent>
			</Card>

			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={cancelEdit} disabled={saving}>Cancel</Button>
				<Button type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save changes'}</Button>
			</div>
		</form>
	{:else}
		<Card>
			<CardHeader>
				<CardTitle>Overview and security guidance</CardTitle>
			</CardHeader>
			<CardContent class="flex flex-col gap-4">
				<p class="text-sm leading-relaxed">{svc.summary}</p>
				<div class="flex flex-col gap-2">
					<h3 class="text-sm font-medium">What to check when exposed</h3>
					{#if svc.security_notes.length === 0}
						<p class="text-sm text-muted-foreground">No security notes recorded yet.</p>
					{:else}
						<ul class="list-disc pl-5 text-sm leading-relaxed text-muted-foreground">
							{#each svc.security_notes as note, i (i)}
								<li>{note}</li>
							{/each}
						</ul>
					{/if}
				</div>
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle>Nmap matching and default ports</CardTitle>
				<CardDescription>
					Default ports are reference metadata for display and search; scanners never guess a service from port number alone.
				</CardDescription>
			</CardHeader>
			<CardContent class="p-0">
				<Table.Root>
					<Table.Body>
						<Table.Row>
							<Table.Cell class="w-48 align-top font-medium">Nmap names</Table.Cell>
							<Table.Cell class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each svc.nmap_names as alias (alias)}
										<Badge variant="secondary" class="font-mono">{alias}</Badge>
									{/each}
								</div>
							</Table.Cell>
						</Table.Row>
						<Table.Row>
							<Table.Cell class="align-top font-medium">Implicit TLS names</Table.Cell>
							<Table.Cell class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each svc.implicit_tls_names as alias (alias)}
										<Badge variant="outline" class="font-mono">{alias}</Badge>
									{:else}
										<span class="text-muted-foreground">—</span>
									{/each}
								</div>
							</Table.Cell>
						</Table.Row>
						<Table.Row>
							<Table.Cell class="align-top font-medium">Default ports</Table.Cell>
							<Table.Cell class="whitespace-normal">
								<div class="flex flex-wrap gap-1">
									{#each svc.default_ports as dp (`${dp.port}/${dp.transport}`)}
										<Badge variant="outline" class="font-mono">{formatPort(dp)}</Badge>
									{:else}
										<span class="text-muted-foreground">—</span>
									{/each}
								</div>
							</Table.Cell>
						</Table.Row>
					</Table.Body>
				</Table.Root>
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle>Linked software products ({svc.linked_products.length})</CardTitle>
			</CardHeader>
			<CardContent class="p-0">
				{#if svc.linked_products.length === 0}
					<p class="px-6 pb-6 text-sm text-muted-foreground">No linked software products.</p>
				{:else}
					<Table.Root>
						<Table.Header>
							<Table.Row>
								<Table.Head>Product</Table.Head>
								<Table.Head>Key</Table.Head>
								<Table.Head>Status</Table.Head>
							</Table.Row>
						</Table.Header>
						<Table.Body>
							{#each svc.linked_products as prod (prod.key)}
								<Table.Row>
									<Table.Cell>
										{#if prod.exists}
											<a class="font-medium text-primary hover:underline" href={'/entries/' + encodeURIComponent(prod.key)}>
												{prod.name}
											</a>
										{:else}
											<span class="font-medium">{prod.name}</span>
										{/if}
									</Table.Cell>
									<Table.Cell class="font-mono text-xs text-muted-foreground">{prod.key}</Table.Cell>
									<Table.Cell>
										{#if !prod.exists}
											<Badge variant="outline">Not in catalogue yet</Badge>
										{:else if prod.retired}
											<Badge variant="destructive">Retired</Badge>
										{:else}
											<Badge variant="secondary">Linked</Badge>
										{/if}
									</Table.Cell>
								</Table.Row>
							{/each}
						</Table.Body>
					</Table.Root>
				{/if}
			</CardContent>
		</Card>

		<Card>
			<CardHeader>
				<CardTitle>Security notices ({svc.notices.length})</CardTitle>
			</CardHeader>
			<CardContent class="flex flex-col gap-3">
				{#each svc.notices as notice (notice.id)}
					<div class="flex flex-col gap-1.5 rounded-md border p-4">
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant={severityVariant(notice.severity)}>{notice.severity}</Badge>
							<span class="font-medium">{notice.title}</span>
							<span class="ml-auto text-xs text-muted-foreground">{notice.published_at}</span>
						</div>
						<p class="text-sm text-muted-foreground">{notice.body}</p>
						{#if notice.url && safeLink(notice.url)}
							<a class="text-xs text-primary hover:underline" href={notice.url} rel="noopener noreferrer" target="_blank">
								{notice.url}
							</a>
						{/if}
					</div>
				{:else}
					<p class="text-sm text-muted-foreground">No active security notices.</p>
				{/each}
			</CardContent>
		</Card>
	{/if}
</div>
