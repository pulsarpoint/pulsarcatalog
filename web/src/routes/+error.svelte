<script lang="ts">
	import { page } from '$app/state';
</script>

<div class="space-y-2">
	<h1 class="text-xl font-semibold">{page.status === 404 ? 'Not found' : 'Something went wrong'}</h1>
	<p class="text-sm text-muted-foreground">{page.error?.message}</p>
	<a href="/" class="text-sm text-primary underline underline-offset-2">Back to the entries</a>
</div>
