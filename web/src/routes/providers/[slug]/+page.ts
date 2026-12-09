import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { providerView, rangeFiltersFromURL, rangeParams } from '#lib/providers.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params, url }) => {
	try {
		if (providerView(url) === 'ranges') {
			const filters = rangeFiltersFromURL(url);
			const ranges = await signedIn(() => api.providerRanges(params.slug, rangeParams(filters, pageFromURL(url))));
			return { view: 'ranges' as const, slug: params.slug, ranges, rangeFilters: filters };
		}
		return { view: 'overview' as const, slug: params.slug, provider: await signedIn(() => api.provider(params.slug)) };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such provider.');
		throw e;
	}
};
