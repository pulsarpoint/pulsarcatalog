import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params }) => {
	try {
		return { proposal: await signedIn(() => api.proposal(params.id)) };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such proposal.');
		throw e;
	}
};
