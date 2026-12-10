<script lang="ts">
	import ImageOffIcon from '@lucide/svelte/icons/image-off';
	import { iconURL } from '#lib/icons.js';

	// An entry's icon or a vendor's logo, shown only through <img> (the file is served with a policy that lets an SVG run
	// nothing); a neutral placeholder when there is no stored file. label names it for a screen reader.
	let { sha256, label, size = 'sm' }: { sha256: string; label: string; size?: 'sm' | 'lg' } = $props();
	const box = $derived(size === 'lg' ? 'size-12' : 'size-6');
</script>

{#if sha256}
	<img src={iconURL(sha256)} alt={label} class="{box} shrink-0 rounded-sm object-contain" loading="lazy" decoding="async" />
{:else}
	<span class="{box} inline-flex shrink-0 items-center justify-center rounded-sm bg-muted text-muted-foreground" title="No file" role="img" aria-label="{label}: none">
		<ImageOffIcon class={size === 'lg' ? 'size-5' : 'size-3.5'} />
	</span>
{/if}
