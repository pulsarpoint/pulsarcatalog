import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { nmapFiltersFromURL, nmapParams } from '#lib/nmapMappings.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = nmapFiltersFromURL(url);
	const page = pageFromURL(url);
	const list = await api.nmapEntries(nmapParams(filters, page));
	return { filters, page, list };
};
