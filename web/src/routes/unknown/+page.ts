import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { unknownFiltersFromURL, unknownParams } from '#lib/lists.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = unknownFiltersFromURL(url);
	const pageNo = pageFromURL(url);
	const list = await signedIn(() => api.unknownNames(unknownParams(filters, pageNo)));
	return { list, filters };
};
