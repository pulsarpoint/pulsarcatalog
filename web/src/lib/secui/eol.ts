import { headStateOf, menuItemsOf, type HeadState, type SortItems } from './sortmenu';
import type { EolProduct, EolRelease, Facet } from './types';
export type { Facet };

/** A product's link from the end-of-life list, when it is an http(s) address on endoflife.date; else "" (no link). */
export function eolLink(url: string): string {
	try {
		const u = new URL(url);
		return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname === 'endoflife.date' ? url : '';
	} catch {
		return '';
	}
}

/** A product's state: no releases listed, a supported release, support not known (no supported release, some release neither flagged, dated nor marked maintained), or every release end of life. */
export type EolStatus = 'supported' | 'eol' | 'unknown' | 'none';
const STATUSES: EolStatus[] = ['supported', 'eol', 'unknown', 'none'];

/** The list's columns that sort, as the address names them. */
export const EOL_COLUMNS: Record<string, string> = { product: 'Product', category: 'Category', releases: 'Releases', supported: 'Supported', next_eol: 'Next end of life' };
/** The order as the address carries it: a column and a direction each ('asc' or 'desc'), a second level that may be empty. */
export type EolSort = { sort: string; dir: string; then: string; thendir: string };
/** Everything the End of life list shows its rows by. A category of '' is the products without one. */
export type EolView = { q: string; category: string[]; status: EolStatus[]; linked: '' | 'yes' | 'no'; sort: EolSort; page: number };
export const EOL_PAGE_SIZE = 50;

const dirOf = (d: string): 'asc' | 'desc' => (d === 'desc' ? 'desc' : 'asc');

/** A sort with its defaults filled in and what makes no sense dropped: Product ascending, no second level. */
export function normalEolSort(s: EolSort): EolSort {
	const sort = s.sort in EOL_COLUMNS ? s.sort : 'product';
	const then = s.then in EOL_COLUMNS && s.then !== sort ? s.then : '';
	return { sort, dir: dirOf(s.dir), then, thendir: then ? dirOf(s.thendir) : '' };
}

const DEFAULT_SORT: EolSort = { sort: 'product', dir: 'asc', then: '', thendir: '' };

/** The view an address asks for; unknown values are dropped. */
export function eolViewFromURL(url: { searchParams: Pick<URLSearchParams, 'get' | 'getAll'> }): EolView {
	const p = url.searchParams;
	const status = STATUSES.filter((s) => p.getAll('status').includes(s));
	const l = p.get('linked');
	const n = Number(p.get('page'));
	return {
		q: p.get('q') ?? '',
		category: [...new Set(p.getAll('category'))],
		status,
		linked: l === 'yes' || l === 'no' ? l : '',
		sort: normalEolSort({ sort: p.get('sort') ?? '', dir: p.get('dir') ?? '', then: p.get('then') ?? '', thendir: p.get('thendir') ?? '' }),
		page: Number.isInteger(n) && n > 1 ? n : 1
	};
}

/** The address of a view: only what is not the default is written. */
export function eolHref(v: EolView, base = '/end-of-life'): string {
	const p = new URLSearchParams();
	if (v.q) p.set('q', v.q);
	for (const c of v.category) p.append('category', c);
	for (const s of v.status) p.append('status', s);
	if (v.linked) p.set('linked', v.linked);
	const s = normalEolSort(v.sort);
	if (JSON.stringify(s) !== JSON.stringify(DEFAULT_SORT)) {
		p.set('sort', s.sort);
		p.set('dir', s.dir);
		if (s.then) {
			p.set('then', s.then);
			p.set('thendir', s.thendir);
		}
	}
	if (v.page > 1) p.set('page', String(v.page));
	const q = p.toString();
	return q ? base + '?' + q : base;
}

/** What Reset leads to: no search, no filter, the first page; the order (both levels) is kept. */
export function eolReset(v: EolView): EolView {
	return { q: '', category: [], status: [], linked: '', sort: v.sort, page: 1 };
}

/** Whether a text, case-insensitively, is anywhere in the product's name, label, category, a CPE name or a catalogue product's name; an empty text matches all. */
export function matchesText(p: EolProduct, text: string): boolean {
	const t = text.trim().toLowerCase();
	if (t === '') return true;
	return [p.name, p.label, p.category, ...(p.cpes ?? []), ...(p.products ?? []).map((c) => c.name)].some((x) => x.toLowerCase().includes(t));
}

/** Whether any product carries the count of supported releases (a backend without it leaves it out, and the view leaves out what depends on it). */
export function eolHasSupport(items: EolProduct[]): boolean {
	return items.some((p) => p.supported !== undefined);
}

/** A product's status; null for one with releases whose support the backend did not count (never "all releases end of life"). */
export function eolStatus(p: EolProduct): EolStatus | null {
	if (p.releases === 0) return 'none';
	if (p.supported === undefined) return null;
	if (p.supported > 0) return 'supported';
	return (p.unknown ?? 0) > 0 ? 'unknown' : 'eol';
}

export const STATUS_LABELS: Record<EolStatus, string> = { supported: 'Has a supported release', eol: 'All releases end of life', unknown: 'Support not known', none: 'No releases listed' };
export const NO_CATEGORY = 'No category';

/** What each facet offers, counted over the whole list: the categories present by name (No category last), the three states, linked or not. */
export function facetCounts(items: EolProduct[]): { category: Facet[]; status: Facet[]; linked: Facet[] } {
	const cats = new Map<string, number>();
	const st: Record<EolStatus, number> = { supported: 0, eol: 0, unknown: 0, none: 0 };
	let linked = 0;
	for (const p of items) {
		cats.set(p.category, (cats.get(p.category) ?? 0) + 1);
		const s = eolStatus(p);
		if (s !== null) st[s]++;
		if (p.products?.length) linked++;
	}
	const named = [...cats.keys()].filter((c) => c !== '').sort((a, b) => (a.toLowerCase() < b.toLowerCase() ? -1 : a.toLowerCase() > b.toLowerCase() ? 1 : a < b ? -1 : a > b ? 1 : 0));
	const category = named.map((c) => ({ value: c, label: c, count: cats.get(c) ?? 0 }));
	if (cats.has('')) category.push({ value: '', label: NO_CATEGORY, count: cats.get('') ?? 0 });
	return {
		category,
		status: eolHasSupport(items) ? STATUSES.map((s) => ({ value: s, label: STATUS_LABELS[s], count: st[s] })) : [],
		linked: [
			{ value: 'yes', label: 'Linked to a catalogue product', count: linked },
			{ value: 'no', label: 'Not linked', count: items.length - linked }
		]
	};
}

/** The rows that pass the text, the facets (any of the values of one) and the link. */
export function filterItems(items: EolProduct[], f: { q: string; category: readonly string[]; status: readonly EolStatus[]; linked: '' | 'yes' | 'no' }): EolProduct[] {
	return items.filter(
		(p) =>
			matchesText(p, f.q) &&
			(f.category.length === 0 || f.category.includes(p.category)) &&
			(f.status.length === 0 || (f.status as readonly string[]).includes(eolStatus(p) ?? '')) &&
			(f.linked === '' || (f.linked === 'yes') === ((p.products?.length ?? 0) > 0))
	);
}

const text = (a: string, b: string) => {
	const x = a.toLowerCase();
	const y = b.toLowerCase();
	return x < y ? -1 : x > y ? 1 : a < b ? -1 : a > b ? 1 : 0;
};

/** One column's order between two products; null when either has no value (those go last, whatever the direction). */
function compareBy(col: string, dir: 'asc' | 'desc', a: EolProduct, b: EolProduct): number | null {
	let c: number;
	switch (col) {
		case 'category':
			if (a.category === '' || b.category === '') return a.category === b.category ? 0 : a.category === '' ? 1 : -1;
			c = text(a.category, b.category);
			break;
		case 'releases':
			c = a.releases - b.releases;
			break;
		case 'supported':
			if (a.supported === undefined || b.supported === undefined) return a.supported === b.supported ? 0 : a.supported === undefined ? 1 : -1;
			c = a.supported - b.supported;
			break;
		case 'next_eol':
			if (!a.next_eol || !b.next_eol) return a.next_eol === b.next_eol ? 0 : !a.next_eol ? 1 : -1;
			c = a.next_eol < b.next_eol ? -1 : a.next_eol > b.next_eol ? 1 : 0;
			break;
		default:
			c = text(a.label, b.label);
	}
	return dir === 'desc' ? -c : c;
}

/** A sorted copy: the first level, then the second, ties by name; a row without the column's value last in either direction. */
export function sortItems(items: EolProduct[], sort: EolSort): EolProduct[] {
	const n = normalEolSort(sort);
	const levels: [string, 'asc' | 'desc'][] = [[n.sort, dirOf(n.dir)]];
	if (n.then) levels.push([n.then, dirOf(n.thendir)]);
	return [...items].sort((a, b) => {
		for (const [col, dir] of levels) {
			const c = compareBy(col, dir, a, b);
			if (c) return c;
		}
		return text(a.name, b.name);
	});
}

/** One page of the rows (EOL_PAGE_SIZE); the page is held inside 1 to the last. */
export function pageOf<T>(items: T[], page: number): { rows: T[]; page: number; pages: number } {
	const pages = Math.max(1, Math.ceil(items.length / EOL_PAGE_SIZE));
	const at = Math.min(Math.max(1, Math.trunc(page) || 1), pages);
	return { rows: items.slice((at - 1) * EOL_PAGE_SIZE, at * EOL_PAGE_SIZE), page: at, pages };
}

/** Where a column stands in a sort (see SortMenuHead). */
export function eolHeadState(sort: EolSort, col: string): HeadState {
	return headStateOf(normalEolSort(sort), col);
}

/** The sort in words, "Product ↑" or "Next end of life ↓, then Product ↑". */
export function eolSortWords(sort: EolSort): string {
	const n = normalEolSort(sort);
	const arrow = (d: string) => (d === 'desc' ? '↓' : '↑');
	const first = EOL_COLUMNS[n.sort] + ' ' + arrow(n.dir);
	return n.then ? first + ', then ' + EOL_COLUMNS[n.then] + ' ' + arrow(n.thendir) : first;
}

/** The sort each item of a column's menu leads to (see menuItemsOf). */
export function eolMenuItems(sort: EolSort, col: string): SortItems<EolSort> {
	return menuItemsOf(normalEolSort(sort), col);
}

/** How far ahead "Ends soon" looks. 90 days is the text's own rule, a display hint, not a limit on anything. */
const ENDS_SOON_DAYS = 90;
const DAY_MS = 86_400_000;

const dayNumber = (d: string) => Date.parse(d + 'T00:00:00Z') / DAY_MS;

/** A release's state on a day: End of life (flagged, or its date has come), Supported (a date ahead, or no date and marked maintained; Ends soon when the date is within 90 days), else Unknown; today is "YYYY-MM-DD" and the function never reads the clock. */
export function releaseState(r: EolRelease, today: string): 'Supported' | 'End of life' | 'Ends soon' | 'Unknown' {
	if (r.is_eol || (r.eol_from && r.eol_from <= today)) return 'End of life';
	// a date still ahead is support (whatever the mark); without a date only the mark says so
	if (r.eol_from) return dayNumber(r.eol_from) - dayNumber(today) <= ENDS_SOON_DAYS ? 'Ends soon' : 'Supported';
	return r.is_maintained ? 'Supported' : 'Unknown';
}
