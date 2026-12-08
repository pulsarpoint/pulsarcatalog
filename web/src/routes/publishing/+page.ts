import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const page = Number(url.searchParams.get('page')) || 1;
	const view = await signedIn(() => api.publishTargets(page));
	return { view, page };
};
