import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import { pageParam } from '#lib/secui/vulns.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	const p = new URLSearchParams();
	const mpage = pageParam(url, 'mpage');
	const apage = pageParam(url, 'apage');
	if (mpage > 1) p.set('mpage', String(mpage));
	const gpage = pageParam(url, 'gpage');
	if (apage > 1) p.set('apage', String(apage));
	if (gpage > 1) p.set('gpage', String(gpage));
	const npage = pageParam(url, 'npage');
	if (npage > 1) p.set('npage', String(npage));
	try {
		// gpage 0: no gpage in the address, the short view of the GitHub list (its first 10 rows)
		const gshown = url.searchParams.has('gpage') ? gpage : 0;
		return { cve: await signedIn(() => api.vulnerability(params.id, p)), gpage: gshown };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such CVE.');
		throw e;
	}
};
