<script lang="ts">
	import EolList from '#lib/secui/EolList.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>End of life - PulsarCatalog</title></svelte:head>

<EolList items={data.list.items} {host} />
