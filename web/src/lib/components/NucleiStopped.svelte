<script lang="ts">
	// The report of an import that waits for a person: the counts and the paths it would lose or could not
	// keep, as text, and "Apply this import" behind a confirmation.
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import { Button } from '#lib/components/ui/button';
	import { stoppedReport } from '#lib/nuclei.js';

	let {
		stopped,
		busy,
		error,
		onapply
	}: { stopped: { commit: string; report: Record<string, unknown> }; busy: boolean; error: string; onapply: (commit: string) => void } = $props();

	const r = $derived(stoppedReport(stopped.report));
	// the commit the open dialog shows: taken when it opened, and the one it confirms
	let asking = $state<string | null>(null);
</script>

<div class="space-y-2 rounded-md border p-3 text-sm">
	<p class="font-medium">An import waits for you (commit {stopped.commit.slice(0, 7)}).</p>
	<p class="text-muted-foreground">It would lose templates that are stored now, so nothing was replaced. Look at what it found, then apply it or leave it.</p>
	{#if r.lines.length > 0}
		<ul class="list-disc pl-5">
			{#each r.lines as l (l)}<li>{l}</li>{/each}
		</ul>
	{/if}
	{#if r.paths.length > 0}
		<p class="text-muted-foreground">Files that could not be kept:</p>
		<ul class="max-h-48 list-disc space-y-0.5 overflow-auto pl-5 font-mono text-xs">
			{#each r.paths as p (p.path)}<li class="break-all">{p.path}: {p.why}</li>{/each}
		</ul>
		{#if r.more > 0}<p class="text-xs text-muted-foreground">{r.more.toLocaleString('en-US')} more are not listed.</p>{/if}
	{/if}
	<Button variant="outline" size="sm" disabled={busy} onclick={() => (asking = stopped.commit)}>Apply this import</Button>
</div>

<ConfirmDialog
	open={asking !== null}
	title="Apply this import"
	action="Apply"
	{busy}
	{error}
	onconfirm={() => {
		if (asking === null) return;
		onapply(asking);
		asking = null;
	}}
	onclose={() => (asking = null)}
>
	<p>The templates that are stored now are replaced by what commit {(asking ?? stopped.commit).slice(0, 7)} holds. The ones it lost are gone from the list.</p>
</ConfirmDialog>
