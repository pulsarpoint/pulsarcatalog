import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import { pageParam } from '#lib/security.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	const p = new URLSearchParams();
	const mpage = pageParam(url, 'mpage');
	const apage = pageParam(url, 'apage');
	if (mpage > 1) p.set('mpage', String(mpage));
	if (apage > 1) p.set('apage', String(apage));
	try {
		return { cve: await signedIn(() => api.vulnerability(params.id, p)), mpage, apage };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such CVE.');
		throw e;
	}
};
