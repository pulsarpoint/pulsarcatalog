import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const opage = Number(url.searchParams.get('opage')) || 1;
	const view = await signedIn(() => api.backups(opage));
	return { view, opage };
};
