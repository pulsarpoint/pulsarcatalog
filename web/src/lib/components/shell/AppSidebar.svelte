<script lang="ts">
	import type { ComponentProps } from 'svelte';
	import { page } from '$app/state';
	import DatabaseIcon from '@lucide/svelte/icons/database';
	import * as Sidebar from '#lib/components/ui/sidebar';
	import { activeHref, navGroups } from '#lib/nav.js';
	import type { Me } from '#lib/types.js';
	import NavUser from './NavUser.svelte';

	type Props = {
		user: Me;
	} & ComponentProps<typeof Sidebar.Root>;

	let { user, ...restProps }: Props = $props();

	const sidebar = Sidebar.useSidebar();
	const current = $derived(activeHref(page.url.pathname));
</script>

<Sidebar.Root collapsible="icon" variant="inset" {...restProps}>
	<Sidebar.Header>
		<Sidebar.Menu>
			<Sidebar.MenuItem>
				<Sidebar.MenuButton class="data-[slot=sidebar-menu-button]:p-1.5!" tooltipContent="PulsarCatalog">
					{#snippet child({ props })}
						<a href="/" {...props} onclick={() => sidebar.setOpenMobile(false)}>
							<DatabaseIcon class="text-primary" aria-hidden="true" />
							<span class="truncate font-semibold">PulsarCatalog</span>
						</a>
					{/snippet}
				</Sidebar.MenuButton>
			</Sidebar.MenuItem>
		</Sidebar.Menu>
	</Sidebar.Header>

	<Sidebar.Content>
		{#each navGroups as group (group.label)}
			<Sidebar.Group>
				<Sidebar.GroupLabel>{group.label}</Sidebar.GroupLabel>
				<Sidebar.GroupContent>
					<Sidebar.Menu>
						{#each group.entries as entry (entry.href)}
							<Sidebar.MenuItem>
								<Sidebar.MenuButton isActive={current === entry.href} tooltipContent={entry.label}>
									{#snippet child({ props })}
										<a
											href={entry.href}
											{...props}
											aria-current={current === entry.href ? 'page' : undefined}
											onclick={() => sidebar.setOpenMobile(false)}
										>
											<entry.icon />
											<span>{entry.label}</span>
										</a>
									{/snippet}
								</Sidebar.MenuButton>
							</Sidebar.MenuItem>
						{/each}
					</Sidebar.Menu>
				</Sidebar.GroupContent>
			</Sidebar.Group>
		{/each}
	</Sidebar.Content>

	<Sidebar.Footer>
		<NavUser {user} />
	</Sidebar.Footer>
	<Sidebar.Rail />
</Sidebar.Root>
