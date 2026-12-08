import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { providerFiltersFromURL, providerParams, providersView, serviceFiltersFromURL, serviceParams } from '#lib/providers.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const pageNo = pageFromURL(url);
	if (providersView(url) === 'services') {
		const filters = serviceFiltersFromURL(url);
		const list = await signedIn(() => api.providerServices(serviceParams(filters, pageNo)));
		return { view: 'services' as const, services: list, serviceFilters: filters };
	}
	const filters = providerFiltersFromURL(url);
	const list = await signedIn(() => api.providers(providerParams(filters, pageNo)));
	return { view: 'providers' as const, providers: list, providerFilters: filters };
};
