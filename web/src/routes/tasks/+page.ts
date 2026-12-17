import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { tasksFilters } from '#lib/tasks.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const f = tasksFilters(url.searchParams);
	const q = new URLSearchParams();
	if (f.target) q.set('target', String(f.target));
	if (f.kind) q.set('kind', f.kind);
	if (f.status) q.set('status', f.status);
	const page = pageFromURL(url);
	if (page > 1) q.set('page', String(page));
	const list = await signedIn(() => api.tasks(q));
	return { list, target: f.target, kind: f.kind, status: f.status };
};
