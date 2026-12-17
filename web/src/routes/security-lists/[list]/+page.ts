import { error } from '@sveltejs/kit';
import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import { listDef, listQuery, listStateFromURL } from '#lib/secui/lists.js';
import type { PageLoad } from './$types';

// the address is the state (text, facets, sort, page); the server answers the page it asks for.
// A key that has no table (the End of life list has its own page) is a 404.
export const load: PageLoad = async ({ params, url }) => {
	const def = listDef(params.list);
	if (!def) error(404, 'No such list');
	const state = listStateFromURL(def, url);
	const data = await signedIn(() => api.securityList(def.key, listQuery(def, state)));
	return { def, data, state };
};
