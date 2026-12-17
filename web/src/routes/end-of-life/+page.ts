import { api } from '#lib/api.js';
import { signedIn } from '#lib/guard.js';
import type { PageLoad } from './$types';

// the whole list: the page searches, filters, sorts and pages it in the browser
export const load: PageLoad = async () => ({ list: await signedIn(() => api.endOfLife()) });
