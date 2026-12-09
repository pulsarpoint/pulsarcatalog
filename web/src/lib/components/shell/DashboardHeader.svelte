<script lang="ts">
	import { page } from '$app/state';
	import * as Breadcrumb from '#lib/components/ui/breadcrumb';
	import { Separator } from '#lib/components/ui/separator';
	import * as Sidebar from '#lib/components/ui/sidebar';
	import { breadcrumbFor } from '#lib/nav.js';

	const crumbs = $derived(breadcrumbFor(page.url.pathname));
</script>

<header
	class="sticky top-0 z-10 flex h-(--header-height) shrink-0 items-center gap-2 border-b bg-background transition-[width,height] ease-linear md:rounded-t-xl"
>
	<div class="flex w-full min-w-0 items-center gap-1 px-4 lg:gap-2 lg:px-6">
		<Sidebar.Trigger class="-ml-1" />
		<Separator orientation="vertical" class="mx-2 data-vertical:h-4 data-vertical:self-center" />
		<Breadcrumb.Root class="min-w-0">
			<Breadcrumb.List class="flex-nowrap">
				{#each crumbs as c, i (i)}
					{@const last = i === crumbs.length - 1}
					{#if i > 0}<Breadcrumb.Separator class="hidden md:block" />{/if}
					<Breadcrumb.Item class={last ? 'min-w-0' : 'hidden md:inline-flex'}>
						{#if last || !c.href}
							<Breadcrumb.Page class="truncate font-medium">{c.label}</Breadcrumb.Page>
						{:else}
							<Breadcrumb.Link href={c.href}>{c.label}</Breadcrumb.Link>
						{/if}
					</Breadcrumb.Item>
				{/each}
			</Breadcrumb.List>
		</Breadcrumb.Root>
	</div>
</header>
