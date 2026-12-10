import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { vulnFiltersFromURL, vulnParams } from '#lib/security.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = vulnFiltersFromURL(url);
	const list = await signedIn(() => api.vulnerabilities(vulnParams(filters, pageFromURL(url))));
	return { list, filters };
};
