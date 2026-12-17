<script lang="ts">
	import SecurityListsIndex from '#lib/secui/SecurityListsIndex.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>Security lists - PulsarCatalog</title></svelte:head>

<SecurityListsIndex lists={data.lists} {host} />
