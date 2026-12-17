<script lang="ts">
	import NucleiCard from '#lib/components/NucleiCard.svelte';
	import CveView from '#lib/secui/CveView.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>{data.cve.id} - PulsarCatalog</title></svelte:head>

<CveView c={data.cve} gpage={data.gpage} {host}>
	{#snippet extra()}<NucleiCard c={data.cve} gpage={data.gpage} />{/snippet}
</CveView>
