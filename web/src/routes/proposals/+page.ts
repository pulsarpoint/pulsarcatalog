import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import { proposalFiltersFromURL, proposalParams } from '#lib/proposals.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const filters = proposalFiltersFromURL(url);
	const pageNo = pageFromURL(url);
	const list = await signedIn(() => api.proposals(proposalParams(filters, pageNo)));
	return { list, filters };
};
