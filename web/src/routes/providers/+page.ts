import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import {
	providerFiltersFromURL, providerParams, providersView, rangeSearchFiltersFromURL, rangeSearchParams, serviceFiltersFromURL, serviceParams
} from '#lib/providers.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const pageNo = pageFromURL(url);
	const view = providersView(url);
	if (view === 'services') {
		const filters = serviceFiltersFromURL(url);
		const list = await signedIn(() => api.providerServices(serviceParams(filters, pageNo)));
		return { view: 'services' as const, services: list, serviceFilters: filters };
	}
	if (view === 'ranges') {
		const filters = rangeSearchFiltersFromURL(url);
		const list = await signedIn(() => api.providerRangesSearch(rangeSearchParams(filters, pageNo)));
		return { view: 'ranges' as const, ranges: list, rangeFilters: filters };
	}
	const filters = providerFiltersFromURL(url);
	const list = await signedIn(() => api.providers(providerParams(filters, pageNo)));
	return { view: 'providers' as const, providers: list, providerFilters: filters };
};
