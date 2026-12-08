<script lang="ts">
	import '../app.css';
	import { goto, invalidateAll } from '$app/navigation';
	import { page } from '$app/state';
	import { api } from '#lib/api.js';
	import { Button } from '#lib/components/ui/button';

	let { data, children } = $props();

	const nav = [
		{ href: '/', label: 'Entries' },
		{ href: '/vendors', label: 'Vendors' },
		{ href: '/providers', label: 'Providers' },
		{ href: '/detections', label: 'Detections' },
		{ href: '/unknown', label: 'Unknown names' },
		{ href: '/proposals', label: 'Proposals' },
		{ href: '/imports', label: 'Imports' },
		{ href: '/publishing', label: 'Publishing' },
		{ href: '/backups', label: 'Backups' }
	];

	function active(href: string): boolean {
		const p = page.url.pathname;
		return href === '/' ? p === '/' || p.startsWith('/entries') : p.startsWith(href);
	}

	async function signOut() {
		try {
			await api.logout();
		} finally {
			await goto('/login');
			await invalidateAll();
		}
	}
</script>

<svelte:head><title>PulsarCatalog</title></svelte:head>

{#if data.user}
	<header class="border-b bg-card">
		<div class="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
			<a href="/" class="font-semibold">PulsarCatalog</a>
			<nav class="flex flex-wrap gap-1 text-sm">
				{#each nav as n (n.href)}
					<a
						href={n.href}
						class="rounded-md px-3 py-1.5 hover:bg-muted {active(n.href) ? 'bg-muted font-medium' : 'text-muted-foreground'}"
						aria-current={active(n.href) ? 'page' : undefined}>{n.label}</a
					>
				{/each}
			</nav>
			<div class="ml-auto flex items-center gap-3 text-sm">
				<span class="text-muted-foreground">{data.user.username}</span>
				<Button variant="outline" size="sm" onclick={signOut}>Sign out</Button>
			</div>
		</div>
	</header>
{/if}
<main class="mx-auto max-w-7xl px-4 py-6">
	{@render children()}
</main>
