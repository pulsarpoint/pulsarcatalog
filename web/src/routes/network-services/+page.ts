import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { networkServiceFiltersFromURL, networkServiceParams } from '#lib/networkServices.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = networkServiceFiltersFromURL(url);
	const pageNo = pageFromURL(url);
	const list = await signedIn(() => api.networkServices(networkServiceParams(filters, pageNo)));
	return { list, filters };
};
