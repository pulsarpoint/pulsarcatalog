import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ params }) => {
	try {
		const [entry, security] = await signedIn(() =>
			Promise.all([
				api.entry(params.key),
				// A failed security call must not take the entry's page down; the section says so.
				api.entrySecurity(params.key).catch((): null => null)
			])
		);
		return { entry, security };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such entry.');
		throw e;
	}
};
