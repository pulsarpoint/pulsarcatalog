import { error } from '@sveltejs/kit';
import { api, ApiError } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

// The template's answer names its source by slug only: the sources (names, whether each publishes) come with it.
export const load: PageLoad = async ({ params }) => {
	try {
		const [t, sources] = await signedIn(() => Promise.all([api.nucleiTemplate(params.slug, params.path), api.nucleiSources()]));
		return { t, sources: sources.sources };
	} catch (e) {
		if (e instanceof ApiError && e.status === 404) error(404, 'No such template.');
		throw e;
	}
};
