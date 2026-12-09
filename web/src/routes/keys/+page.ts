import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async () => {
	const view = await signedIn(() => api.keys());
	return { view };
};
