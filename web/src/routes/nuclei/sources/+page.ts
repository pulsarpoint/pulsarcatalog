import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async () => ({ view: await signedIn(() => api.nucleiSources()) });
