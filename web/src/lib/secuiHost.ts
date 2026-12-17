import { invalidate } from '$app/navigation';
import { api, ApiError } from '#lib/api.js';
import type { SecuiHost } from '#lib/secui/types.js';

/** What PulsarCatalog gives the shared security views (secui) that differs from another app. */
export const host: SecuiHost = {
	paths: {
		vulns: '/vulnerabilities',
		cve: (id) => '/vulnerabilities/' + encodeURIComponent(id),
		eol: '/end-of-life',
		eolProduct: (name) => '/end-of-life/' + encodeURIComponent(name),
		product: (key) => '/entries/' + encodeURIComponent(key),
		lists: '/imports',
		listsLabel: 'Imports',
		securityLists: '/security-lists',
		securityList: (key) => '/security-lists/' + encodeURIComponent(key)
	},
	api: {
		vulnNames: (text, signal) => api.vulnerabilityNames(text, signal),
		pinVulnSort: (sort) => api.pinVulnSort(sort),
		unpinVulnSort: () => api.unpinVulnSort()
	},
	reloadMe: () => invalidate('app:me'),
	// the service's own words for a failed request; "" for any other failure (the view then says its own)
	errorText: (e) => (e instanceof ApiError ? e.message : '')
};
