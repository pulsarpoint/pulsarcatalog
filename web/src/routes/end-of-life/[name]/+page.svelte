<script lang="ts">
	import EolProductView from '#lib/secui/EolProductView.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>{data.detail.product.label} end of life - PulsarCatalog</title></svelte:head>

<EolProductView detail={data.detail} {host} />
