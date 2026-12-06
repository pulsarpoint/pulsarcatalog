import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const list = await signedIn(() => api.imports(new URLSearchParams(pageFromURL(url) > 1 ? { page: String(pageFromURL(url)) } : {})));
	return { list };
};
