import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { nucleiFiltersFromURL, nucleiParams } from '#lib/nuclei.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = nucleiFiltersFromURL(url);
	const list = await signedIn(() => api.nucleiTemplates(nucleiParams(filters, pageFromURL(url))));
	return { list, filters };
};
