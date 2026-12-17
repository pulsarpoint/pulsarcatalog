<script lang="ts">
	import { onMount } from 'svelte';
	import { goto, invalidateAll } from '$app/navigation';
	import FilterSelect from '#lib/components/FilterSelect.svelte';
	import { Badge } from '#lib/components/ui/badge';
	import { Button } from '#lib/components/ui/button';
	import { Card, CardContent, CardHeader, CardTitle } from '#lib/components/ui/card';
	import * as Table from '#lib/components/ui/table';
	import { duration, progressLine, taskKindLabel, taskStatusLabel, tasksHref, type Task, type TaskKindName } from '#lib/tasks.js';

	let { data } = $props();
	const list = $derived(data.list);
	const filtered = $derived(!!(data.target || data.kind || data.status));
	const when = (t: string) => new Date(t).toLocaleString();
	// the name of the location a filter by target shows: the one its tasks carry
	const targetName = $derived(list.items.find((t) => t.target_name)?.target_name ?? '');

	const KINDS: TaskKindName[] = ['publish-catalogue', 'publish-templates', 'publish-security', 'check', 'make-security-set', 'make-templates'];
	const STATUSES: Task['status'][] = ['running', 'done', 'nothing', 'failed', 'interrupted'];
	const kindOptions = [{ value: '', label: 'All' }, ...KINDS.map((k) => ({ value: k, label: taskKindLabel(k) }))];
	const statusOptions = [{ value: '', label: 'All' }, ...STATUSES.map((s) => ({ value: s, label: taskStatusLabel(s) }))];

	const VARIANTS = { running: 'default', done: 'secondary', nothing: 'outline', failed: 'destructive', interrupted: 'destructive' } as const;

	// the duration of a running task grows with this clock
	let now = $state(new Date());
	const looking = $derived(list.items.some((t) => t.status === 'running'));
	onMount(() => {
		const timer = setInterval(() => {
			now = new Date();
			if (looking) void invalidateAll();
		}, 2000);
		return () => clearInterval(timer);
	});

	const filters = (over: { kind?: string; status?: string } = {}) => ({ target: data.target, kind: data.kind, status: data.status, ...over });
</script>

<svelte:head><title>Tasks - PulsarCatalog</title></svelte:head>

<div class="space-y-6">
	<div>
		<h1 class="text-xl font-semibold">Tasks</h1>
		<p class="mt-1 text-sm text-muted-foreground">Publishes, checks and makes of the last 30 days. A scheduled run that had nothing to do is not listed.</p>
	</div>

	<div class="flex flex-wrap items-end gap-3">
		<FilterSelect label="What" value={data.kind} options={kindOptions} onchange={(kind) => goto(tasksHref(filters({ kind })))} />
		<FilterSelect label="Status" value={data.status} options={statusOptions} onchange={(status) => goto(tasksHref(filters({ status })))} />
		{#if data.target}
			<span class="pb-2 text-sm text-muted-foreground">Target: {targetName || '#' + data.target}</span>
		{/if}
		{#if filtered}<a class="pb-2 text-sm text-primary hover:underline" href={tasksHref({})}>Clear</a>{/if}
	</div>

	<Card class="p-0">
		<CardHeader><CardTitle class="sr-only">Tasks</CardTitle></CardHeader>
		<CardContent class="p-0">
			{#if list.items.length === 0}
				<p class="px-6 py-6 text-sm text-muted-foreground">{filtered ? 'No task matches.' : 'No task yet.'}</p>
			{:else}
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>What</Table.Head>
							<Table.Head>Target</Table.Head>
							<Table.Head>Started</Table.Head>
							<Table.Head>By</Table.Head>
							<Table.Head>Took</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head>Result</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each list.items as t (t.id)}
							<Table.Row>
								<Table.Cell>{taskKindLabel(t.kind)}</Table.Cell>
								<Table.Cell>{t.target_name || '—'}</Table.Cell>
								<Table.Cell>{when(t.started_at)}</Table.Cell>
								<Table.Cell>{t.started_by}</Table.Cell>
								<Table.Cell class="tabular">{duration(t, now)}</Table.Cell>
								<Table.Cell><Badge variant={VARIANTS[t.status] ?? 'outline'}>{taskStatusLabel(t.status)}</Badge></Table.Cell>
								<Table.Cell class="max-w-md whitespace-normal break-words [overflow-wrap:anywhere]">
									{#if t.status === 'running'}
										{progressLine(t) || '—'}
									{:else if t.status === 'failed'}
										<span class="text-destructive">{t.error || '—'}</span>
										{#if t.repeats > 0}<div class="text-xs text-muted-foreground">repeated {t.repeats} {t.repeats === 1 ? 'time' : 'times'}, last {when(t.finished_at ?? t.started_at)}</div>{/if}
									{:else}
										{t.result || '—'}
									{/if}
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			{/if}
		</CardContent>
	</Card>

	{#if list.page > 1 || list.has_more}
		<div class="flex items-center justify-between text-sm">
			<Button variant="outline" disabled={list.page <= 1} href={tasksHref({ ...filters(), page: list.page - 1 })}>Previous</Button>
			<span class="text-muted-foreground">Page {list.page}</span>
			<Button variant="outline" disabled={!list.has_more} href={tasksHref({ ...filters(), page: list.page + 1 })}>Next</Button>
		</div>
	{/if}
</div>
