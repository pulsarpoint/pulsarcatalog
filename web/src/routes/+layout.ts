import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { LayoutLoad } from './$types';

// A client-rendered app: every route is served from index.html.
export const ssr = false;
export const prerender = false;
export const trailingSlash = 'never';

export const load: LayoutLoad = async ({ url }) => {
	if (url.pathname === '/login') return { user: null };
	return { user: await signedIn(() => api.me()) };
};
