<script lang="ts">
	import SecurityListTable from '#lib/secui/SecurityListTable.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>{data.def.title} - PulsarCatalog</title></svelte:head>

<SecurityListTable def={data.def} data={data.data} state={data.state} {host} />
