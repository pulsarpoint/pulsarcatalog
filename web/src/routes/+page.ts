import { api } from '#lib/api.js';
import { filtersFromURL, filtersToParams, pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = filtersFromURL(url);
	const pageNo = pageFromURL(url);
	const list = await signedIn(() => api.entries(filtersToParams(filters, pageNo)));
	return { list, filters, pageNo };
};
