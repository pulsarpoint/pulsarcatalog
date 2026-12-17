import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { LayoutLoad } from './$types';

// A client-rendered app: every route is served from index.html.
export const ssr = false;
export const prerender = false;
export const trailingSlash = 'never';

// 'app:me': a page reloads the signed-in user (and its preferences) with invalidate('app:me')
export const load: LayoutLoad = async ({ url, depends }) => {
	depends('app:me');
	if (url.pathname === '/login') return { user: null };
	return { user: await signedIn(() => api.me()) };
};
