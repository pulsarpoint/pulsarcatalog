import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { detectionFiltersFromURL, detectionParams } from '#lib/lists.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = detectionFiltersFromURL(url);
	const pageNo = pageFromURL(url);
	const list = await signedIn(() => api.detections(detectionParams(filters, pageNo)));
	return { list, filters };
};
