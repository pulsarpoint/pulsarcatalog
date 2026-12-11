import { api } from '#lib/api.js';
import { pageFromURL } from '#lib/entries.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ url }) => {
	const vpage = Number(url.searchParams.get('vpage')) || 1;
	const [list, versions, wappalyzer] = await signedIn(() =>
		Promise.all([
			api.imports(new URLSearchParams(pageFromURL(url) > 1 ? { page: String(pageFromURL(url)) } : {})),
			api.publishedVersions(new URLSearchParams(vpage > 1 ? { page: String(vpage) } : {})),
			api.wappalyzerSettings()
		])
	);
	return { list, versions, wappalyzer };
};
