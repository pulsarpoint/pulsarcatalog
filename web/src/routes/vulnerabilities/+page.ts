import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { readPinnedSort, shownSort, vulnFiltersFromURL, vulnParams, withSort } from '#lib/secui/vulns.js';
import type { PageLoad } from './$types';

// An address with no sort is "my default": the pinned sort, else the newest first. The API is
// asked with the sort written out, and the page is given the pinned sort to say what is shown.
export const load: PageLoad = async ({ url, parent }) => {
	const { user } = await parent();
	const pinned = readPinnedSort(user?.prefs?.vuln_sort);
	const filters = vulnFiltersFromURL(url);
	const shown = shownSort(filters, pinned);
	const list = await signedIn(() => api.vulnerabilities(vulnParams(withSort(filters, shown), pageFromURL(url))));
	return { list, filters, pinned };
};
