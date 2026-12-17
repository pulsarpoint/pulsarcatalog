import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const q = new URLSearchParams();
	for (const key of ['target', 'kind', 'status']) {
		const v = url.searchParams.get(key);
		if (v) q.set(key, v);
	}
	const page = pageFromURL(url);
	if (page > 1) q.set('page', String(page));
	const list = await signedIn(() => api.tasks(q));
	return { list, target: Number(url.searchParams.get('target')) || 0, kind: url.searchParams.get('kind') ?? '', status: url.searchParams.get('status') ?? '' };
};
