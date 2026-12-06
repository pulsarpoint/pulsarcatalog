import { redirect } from '@sveltejs/kit';
import { ApiError } from './api';

/** Runs a page's load; a 401 answer sends the browser to the sign-in page. */
export async function signedIn<T>(load: () => Promise<T>): Promise<T> {
	try {
		return await load();
	} catch (e) {
		if (e instanceof ApiError && e.status === 401) redirect(307, '/login');
		throw e;
	}
}
