<script lang="ts">
	import VulnerabilitiesList from '#lib/secui/VulnerabilitiesList.svelte';
	import { host } from '#lib/secuiHost.js';

	let { data } = $props();
</script>

<svelte:head><title>Vulnerabilities - PulsarCatalog</title></svelte:head>

<VulnerabilitiesList list={data.list} filters={data.filters} pinned={data.pinned} {host} />
