import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params }) => {
	try {
		return { vendor: await signedIn(() => api.vendor(params.key)) };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such vendor.');
		throw e;
	}
};
