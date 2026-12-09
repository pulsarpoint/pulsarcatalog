<script lang="ts">
	import '../app.css';
	import { ModeWatcher } from 'mode-watcher';
	import * as Sidebar from '#lib/components/ui/sidebar';
	import { SIDEBAR_COOKIE_NAME } from '#lib/components/ui/sidebar/constants.js';
	import AppSidebar from '#lib/components/shell/AppSidebar.svelte';
	import DashboardHeader from '#lib/components/shell/DashboardHeader.svelte';

	let { data, children } = $props();

	// The sidebar saves its state in a cookie; read it back (there is no server render).
	let open = $state(!document.cookie.split('; ').includes(`${SIDEBAR_COOKIE_NAME}=false`));
</script>

<svelte:head><title>PulsarCatalog</title></svelte:head>

<ModeWatcher />

{#if data.user}
	<Sidebar.Provider bind:open style="--header-height: calc(var(--spacing) * 12);">
		<AppSidebar user={data.user} />
		<Sidebar.Inset class="min-w-0">
			<DashboardHeader />
			<main class="@container/main flex min-w-0 flex-1 flex-col px-4 py-4 md:py-6 lg:px-6">
				{@render children()}
			</main>
		</Sidebar.Inset>
	</Sidebar.Provider>
{:else}
	<main class="mx-auto max-w-7xl px-4 py-6">
		{@render children()}
	</main>
{/if}
