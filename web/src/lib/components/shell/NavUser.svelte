<script lang="ts">
	import { goto, invalidateAll } from '$app/navigation';
	import { mode, toggleMode } from 'mode-watcher';
	import ChevronsUpDownIcon from '@lucide/svelte/icons/chevrons-up-down';
	import LogOutIcon from '@lucide/svelte/icons/log-out';
	import MoonIcon from '@lucide/svelte/icons/moon';
	import SunIcon from '@lucide/svelte/icons/sun';
	import UserRoundIcon from '@lucide/svelte/icons/user-round';
	import * as DropdownMenu from '#lib/components/ui/dropdown-menu';
	import * as Sidebar from '#lib/components/ui/sidebar';
	import { api } from '#lib/api.js';
	import type { Me } from '#lib/types.js';

	let { user }: { user: Me } = $props();

	const sidebar = Sidebar.useSidebar();
	const dark = $derived(mode.current === 'dark');

	async function signOut() {
		try {
			await api.logout();
		} finally {
			await goto('/login');
			await invalidateAll();
		}
	}
</script>

{#snippet who()}
	<span class="flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
		<UserRoundIcon class="size-4" />
	</span>
	<div class="grid flex-1 text-left text-sm leading-tight">
		<span class="truncate font-medium">{user.username}</span>
		<span class="truncate text-xs text-muted-foreground">Administrator</span>
	</div>
{/snippet}

<Sidebar.Menu>
	<Sidebar.MenuItem>
		<DropdownMenu.Root>
			<DropdownMenu.Trigger>
				{#snippet child({ props })}
					<Sidebar.MenuButton
						{...props}
						size="lg"
						class="data-open:bg-sidebar-accent data-open:text-sidebar-accent-foreground"
						aria-label="Account menu"
					>
						{@render who()}
						<ChevronsUpDownIcon class="ml-auto" />
					</Sidebar.MenuButton>
				{/snippet}
			</DropdownMenu.Trigger>
			<DropdownMenu.Content
				class="w-(--bits-dropdown-menu-anchor-width) min-w-56 rounded-lg"
				side={sidebar.isMobile ? 'bottom' : 'right'}
				align="end"
				sideOffset={4}
			>
				<DropdownMenu.Label class="p-0 font-normal">
					<div class="flex items-center gap-2 px-1 py-1.5 text-left text-sm">{@render who()}</div>
				</DropdownMenu.Label>
				<DropdownMenu.Separator />
				<DropdownMenu.Group>
					<DropdownMenu.Item onSelect={toggleMode}>
						{#if dark}<SunIcon /> Light mode{:else}<MoonIcon /> Dark mode{/if}
					</DropdownMenu.Item>
				</DropdownMenu.Group>
				<DropdownMenu.Separator />
				<DropdownMenu.Group>
					<DropdownMenu.Item onSelect={signOut}><LogOutIcon /> Sign out</DropdownMenu.Item>
				</DropdownMenu.Group>
			</DropdownMenu.Content>
		</DropdownMenu.Root>
	</Sidebar.MenuItem>
</Sidebar.Menu>
