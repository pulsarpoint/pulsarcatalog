import type { EolRelease } from './types';

/** A product's link from the end-of-life list, when it is an http(s) address on endoflife.date; else "" (no link). */
export function eolLink(url: string): string {
	try {
		const u = new URL(url);
		return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname === 'endoflife.date' ? url : '';
	} catch {
		return '';
	}
}

/** The filters of the End of life list, as the address and the API carry them. */
export type EolFilters = { q: string; linked: '' | 'yes' | 'no' };

export function eolFiltersFromURL(url: URL): EolFilters {
	const l = url.searchParams.get('linked');
	return { q: url.searchParams.get('q') ?? '', linked: l === 'yes' || l === 'no' ? l : '' };
}

/** The query the end-of-life API takes: the same names as the address; empty values and page 1 are left out. */
export function eolParams(f: EolFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.linked) p.set('linked', f.linked);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function eolHref(f: EolFilters, page: number): string {
	const q = eolParams(f, page).toString();
	return q ? '/end-of-life?' + q : '/end-of-life';
}

/** How far ahead "Ends soon" looks. 90 days is the text's own rule, a display hint, not a limit on anything. */
const ENDS_SOON_DAYS = 90;
const DAY_MS = 86_400_000;

const dayNumber = (d: string) => Date.parse(d + 'T00:00:00Z') / DAY_MS;

/** A release's state on a day; today is "YYYY-MM-DD" and the function never reads the clock. */
export function releaseState(r: EolRelease, today: string): 'Supported' | 'End of life' | 'Ends soon' | 'Unknown' {
	if (r.is_eol || (r.eol_from && r.eol_from <= today)) return 'End of life';
	if (r.eol_from && dayNumber(r.eol_from) - dayNumber(today) <= ENDS_SOON_DAYS) return 'Ends soon';
	if (r.is_maintained) return 'Supported';
	return 'Unknown';
}
