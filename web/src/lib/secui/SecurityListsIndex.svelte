<script lang="ts">
	// The index of the security lists: one row for each, with how many rows it has and the version and
	// time of its last import. The End of life row links to the End of life page; every other to the
	// list's table. The data is the server's answer, loaded by the route.
	import { Card } from '$ui/card';
	import * as Table from '$ui/table';
	import { listTitle } from './lists';
	import type { ListsIndex, SecuiHost } from './types';

	let { lists, host }: { lists: ListsIndex; host: SecuiHost } = $props();

	const hrefOf = (key: string) => (key === 'eol' ? host.paths.eol : host.paths.securityList(key));
</script>

<div class="space-y-4">
	<h1 class="text-xl font-semibold">Security lists</h1>

	<Card class="p-0">
		<Table.Root>
			<Table.Header>
				<Table.Row>
					<Table.Head>List</Table.Head>
					<Table.Head class="text-right">Rows</Table.Head>
					<Table.Head>Version</Table.Head>
					<Table.Head>Imported</Table.Head>
				</Table.Row>
			</Table.Header>
			<Table.Body>
				{#each lists.lists as l (l.key)}
					<Table.Row>
						<Table.Cell><a class="font-medium text-primary hover:underline" href={hrefOf(l.key)}>{listTitle(l.key)}</a></Table.Cell>
						<Table.Cell class="tabular text-right">{l.rows.toLocaleString('en-US')}</Table.Cell>
						<Table.Cell>
							{#if l.version}<span class="block max-w-64 truncate font-mono text-xs" title={l.version}>{l.version}</span>{:else}—{/if}
						</Table.Cell>
						<Table.Cell>{l.imported_at ? new Date(l.imported_at).toLocaleString() : '—'}</Table.Cell>
					</Table.Row>
				{/each}
			</Table.Body>
		</Table.Root>
	</Card>
</div>
