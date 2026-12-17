import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { eolFiltersFromURL, eolParams } from '#lib/secui/eol.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = eolFiltersFromURL(url);
	const list = await signedIn(() => api.endOfLife(eolParams(filters, pageFromURL(url))));
	return { list, filters };
};
