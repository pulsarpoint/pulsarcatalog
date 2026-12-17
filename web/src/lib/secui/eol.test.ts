import { describe, expect, it } from 'vitest';
import {
	eolReset,
	EOL_PAGE_SIZE, eolHasSupport, eolHeadState, eolHref, eolLink, eolMenuItems, eolSortWords, eolStatus, eolViewFromURL, facetCounts, filterItems, matchesText, pageOf, releaseState, sortItems, type EolSort
} from './eol';
import type { EolProduct, EolRelease } from './types';

const rel = (r: Partial<EolRelease>): EolRelease => ({
	cycle: '1.0', label: '1.0', release_date: null, eol_from: null, eoas_from: null, is_eol: false, is_maintained: false, is_lts: false, latest: '', latest_date: null, ...r
});

describe('a release’s state', () => {
	const today = '2026-12-10';
	it('is End of life when flagged or when its date has come', () => {
		expect(releaseState(rel({ is_eol: true }), today)).toBe('End of life');
		expect(releaseState(rel({ eol_from: '2026-12-10' }), today)).toBe('End of life');
		expect(releaseState(rel({ eol_from: '2024-01-01', is_eol: false, is_maintained: true }), today)).toBe('End of life');
	});
	it('is Ends soon up to 90 days ahead, Supported beyond', () => {
		expect(releaseState(rel({ eol_from: '2026-12-11', is_maintained: true }), today)).toBe('Ends soon');
		expect(releaseState(rel({ eol_from: '2027-03-10', is_maintained: true }), today)).toBe('Ends soon');
		expect(releaseState(rel({ eol_from: '2027-03-11', is_maintained: true }), today)).toBe('Supported');
	});
	it('is Supported when maintained, Unknown otherwise', () => {
		expect(releaseState(rel({ is_maintained: true }), today)).toBe('Supported');
		expect(releaseState(rel({}), today)).toBe('Unknown');
		// a date still ahead is support, marked maintained or not (it was Unknown before the rule of unknown support)
		expect(releaseState(rel({ eol_from: '2027-06-01' }), today)).toBe('Supported');
		expect(releaseState(rel({ eol_from: '2026-12-20' }), today)).toBe('Ends soon');
	});
});

const item = (o: Partial<EolProduct>): EolProduct => ({
	name: 'x', label: 'X', category: '', link: '', releases: 0, supported: 0, next_eol: null, cpes: [], products: null, ...o
});
const nginx = item({ name: 'nginx', label: 'nginx', category: 'server-app', releases: 2, supported: 1, next_eol: '2027-04-01', cpes: ['a:f5:nginx'], products: [{ key: 'nginx-oss', name: 'NGINX Open Source' }] });
const alma = item({ name: 'almalinux', label: 'AlmaLinux OS', category: 'os', releases: 3, supported: 0, next_eol: null, cpes: ['o:almalinux:almalinux'] });
const bare = item({ name: 'zeta', label: 'Zeta', category: '', releases: 0 });
const mine = item({ name: 'Mine', label: 'mine', category: 'os', releases: 5, supported: 5, next_eol: '2026-12-31' });
const all = [nginx, alma, bare, mine];

describe('the End of life view in the address', () => {
	it('reads every parameter', () => {
		const v = eolViewFromURL(new URL('http://x/end-of-life?q=ng&category=os&category=&status=eol&status=supported&linked=yes&sort=next_eol&dir=desc&then=category&thendir=asc&page=3'));
		expect(v).toEqual({
			q: 'ng', category: ['os', ''], status: ['supported', 'eol'], linked: 'yes',
			sort: { sort: 'next_eol', dir: 'desc', then: 'category', thendir: 'asc' }, page: 3
		});
	});
	it('drops unknown values and takes the defaults', () => {
		const v = eolViewFromURL(new URL('http://x/end-of-life?status=maybe&linked=perhaps&sort=cve&dir=up&then=product&thendir=x&page=-2'));
		expect(v).toEqual({ q: '', category: [], status: [], linked: '', sort: { sort: 'product', dir: 'asc', then: '', thendir: '' }, page: 1 });
		expect(eolViewFromURL(new URL('http://x/?page=abc')).page).toBe(1);
		expect(eolViewFromURL(new URL('http://x/?sort=releases&then=releases')).sort).toEqual({ sort: 'releases', dir: 'asc', then: '', thendir: '' });
	});
	it('writes only what is not the default, and reads back what it wrote', () => {
		expect(eolHref(eolViewFromURL(new URL('http://x/')))).toBe('/end-of-life');
		const v = eolViewFromURL(new URL('http://x/?q=ng&category=os&category=&status=none&linked=no&sort=supported&dir=desc&then=product&thendir=desc&page=2'));
		const h = eolHref(v);
		expect(h).toBe('/end-of-life?q=ng&category=os&category=&status=none&linked=no&sort=supported&dir=desc&then=product&thendir=desc&page=2');
		expect(eolViewFromURL(new URL('http://x' + h))).toEqual(v);
		expect(eolHref({ ...v, page: 1, q: '' }, '/eol')).toBe('/eol?category=os&category=&status=none&linked=no&sort=supported&dir=desc&then=product&thendir=desc');
		expect(eolHref(eolViewFromURL(new URL('http://x/?sort=product&dir=asc')))).toBe('/end-of-life');
	});
});

describe('matching a text', () => {
	it('is case-insensitive, anywhere in name, label, category, a CPE name or a catalogue product', () => {
		expect(matchesText(nginx, 'NGIN')).toBe(true);
		expect(matchesText(alma, 'linux os')).toBe(true);
		expect(matchesText(nginx, 'SERVER-')).toBe(true);
		expect(matchesText(nginx, 'f5:ngi')).toBe(true);
		expect(matchesText(nginx, 'open source')).toBe(true);
		expect(matchesText(alma, 'open source')).toBe(false);
		expect(matchesText(alma, '')).toBe(true);
		expect(matchesText(alma, '   ')).toBe(true);
		expect(matchesText(alma, ' alma ')).toBe(true);
		expect(matchesText(item({ products: null, cpes: [] }), 'q')).toBe(false);
	});
});

describe('a product’s status', () => {
	it('is none without releases, supported with a supported release, else eol', () => {
		expect(eolStatus(bare)).toBe('none');
		expect(eolStatus(nginx)).toBe('supported');
		expect(eolStatus(alma)).toBe('eol');
	});
	it('is unknown with no supported release and some release of unknown support, supported over unknown', () => {
		expect(eolStatus(item({ releases: 3, supported: 0, unknown: 2 }))).toBe('unknown');
		expect(eolStatus(item({ releases: 3, supported: 1, unknown: 2 }))).toBe('supported');
		expect(eolStatus(item({ releases: 3, supported: 0, unknown: 0 }))).toBe('eol');
	});
});

describe('the facets', () => {
	it('count the whole list, categories by name with No category last', () => {
		const f = facetCounts(all);
		expect(f.category).toEqual([{ value: 'os', label: 'os', count: 2 }, { value: 'server-app', label: 'server-app', count: 1 }, { value: '', label: 'No category', count: 1 }]);
		expect(f.status).toEqual([
			{ value: 'supported', label: 'Has a supported release', count: 2 },
			{ value: 'eol', label: 'All releases end of life', count: 1 },
			{ value: 'unknown', label: 'Support not known', count: 0 },
			{ value: 'none', label: 'No releases listed', count: 1 }
		]);
		expect(f.linked).toEqual([
			{ value: 'yes', label: 'Linked to a catalogue product', count: 1 },
			{ value: 'no', label: 'Not linked', count: 3 }
		]);
		expect(facetCounts([]).category).toEqual([]);
	});
});

const none = { q: '', category: [], status: [], linked: '' } as const;
const names = (xs: EolProduct[]) => xs.map((x) => x.name);

describe('filtering', () => {
	it('keeps everything with no filter', () => expect(filterItems(all, none)).toEqual(all));
	it('ANDs the text, the facets and the link; ORs the values of one facet', () => {
		expect(names(filterItems(all, { ...none, q: 'os' }))).toEqual(['almalinux', 'Mine']);
		expect(names(filterItems(all, { ...none, category: ['os', 'server-app'] }))).toEqual(['nginx', 'almalinux', 'Mine']);
		expect(names(filterItems(all, { ...none, category: [''] }))).toEqual(['zeta']);
		expect(names(filterItems(all, { ...none, category: ['os', ''] }))).toEqual(['almalinux', 'zeta', 'Mine']);
		expect(names(filterItems(all, { ...none, status: ['eol', 'none'] }))).toEqual(['almalinux', 'zeta']);
		expect(names(filterItems(all, { ...none, linked: 'yes' }))).toEqual(['nginx']);
		expect(names(filterItems(all, { ...none, linked: 'no', category: ['os'], status: ['supported'] }))).toEqual(['Mine']);
		expect(filterItems(all, { ...none, q: 'nothing' })).toEqual([]);
	});
});

describe('sorting', () => {
	const by = (sort: string, dir = 'asc', then = '', thendir = '') => names(sortItems(all, { sort, dir, then, thendir }));
	it('puts text in case-insensitive order, ties by name', () => {
		expect(by('product')).toEqual(['almalinux', 'mine', 'nginx', 'zeta'].map((n) => (n === 'mine' ? 'Mine' : n)));
		expect(by('product', 'desc')).toEqual(['zeta', 'nginx', 'Mine', 'almalinux']);
		expect(by('category')).toEqual(['almalinux', 'Mine', 'nginx', 'zeta']); // os (almalinux, Mine by name), server-app, none last
		expect(by('category', 'desc')).toEqual(['nginx', 'almalinux', 'Mine', 'zeta']);
	});
	it('orders numbers and dates, a missing value last either way', () => {
		expect(by('releases')).toEqual(['zeta', 'nginx', 'almalinux', 'Mine']);
		expect(by('releases', 'desc')).toEqual(['Mine', 'almalinux', 'nginx', 'zeta']);
		expect(by('supported', 'desc')).toEqual(['Mine', 'nginx', 'almalinux', 'zeta']);
		expect(by('next_eol')).toEqual(['Mine', 'nginx', 'almalinux', 'zeta']);
		expect(by('next_eol', 'desc')).toEqual(['nginx', 'Mine', 'almalinux', 'zeta']);
	});
	it('has a second level, and does not change its input', () => {
		expect(by('category', 'asc', 'releases', 'desc')).toEqual(['Mine', 'almalinux', 'nginx', 'zeta']);
		const copy = [...all];
		sortItems(all, { sort: 'releases', dir: 'desc', then: '', thendir: '' });
		expect(all).toEqual(copy);
	});
});

describe('a page', () => {
	const many = Array.from({ length: 120 }, (_, i) => item({ name: 'p' + i }));
	it('is 50 rows, and says how many pages there are', () => {
		expect(EOL_PAGE_SIZE).toBe(50);
		expect(pageOf(many, 1)).toMatchObject({ page: 1, pages: 3 });
		expect(pageOf(many, 1).rows).toHaveLength(50);
		expect(pageOf(many, 3).rows.map((x) => x.name)).toEqual(many.slice(100).map((x) => x.name));
	});
	it('stays inside the list', () => {
		expect(pageOf(many, 9).page).toBe(3);
		expect(pageOf(many, 0).page).toBe(1);
		expect(pageOf([], 4)).toEqual({ rows: [], page: 1, pages: 1 });
	});
});

describe('the sort menu of a column', () => {
	const s = (o: Partial<EolSort>): EolSort => ({ sort: 'product', dir: 'asc', then: '', thendir: '', ...o });
	it('says where a column stands', () => {
		const two = s({ sort: 'category', dir: 'desc', then: 'releases', thendir: 'asc' });
		expect(eolHeadState(two, 'category')).toEqual({ level: 1, dir: 'desc' });
		expect(eolHeadState(two, 'releases')).toEqual({ level: 2, dir: 'asc' });
		expect(eolHeadState(two, 'supported')).toEqual({ level: 0, dir: '' });
		expect(eolHeadState(s({}), 'product')).toEqual({ level: 1, dir: 'asc' });
	});
	it('says the sort in words', () => {
		expect(eolSortWords(s({}))).toBe('Product ↑');
		expect(eolSortWords(s({ sort: 'next_eol', dir: 'desc', then: 'product', thendir: 'asc' }))).toBe('Next end of life ↓, then Product ↑');
	});
	it('leads each item to a sort', () => {
		const one = s({});
		const m = eolMenuItems(one, 'category');
		expect(m.asc).toEqual(s({ sort: 'category' }));
		expect(m.desc).toEqual(s({ sort: 'category', dir: 'desc' }));
		expect(m.thenBy).toEqual(s({ then: 'category', thendir: 'asc' }));
		expect(m.remove).toBeNull();
		const two = s({ then: 'category', thendir: 'asc' });
		expect(eolMenuItems(two, 'category').desc).toEqual(s({ then: 'category', thendir: 'desc' }));
		expect(eolMenuItems(two, 'category').thenBy).toBeNull();
		expect(eolMenuItems(two, 'category').remove).toEqual(s({}));
		expect(eolMenuItems(two, 'product').remove).toEqual({ sort: 'category', dir: 'asc', then: '', thendir: '' });
		// the second-level column, made first by its own menu, is chosen as a second level only
		expect(eolMenuItems(two, 'category').asc).toEqual(s({ then: 'category', thendir: 'asc' }));
		expect(eolMenuItems(s({ sort: 'releases', then: 'category' , thendir: 'asc'}), 'category').remove).toEqual(s({ sort: 'releases' }));
	});
});

describe('the end-of-life link', () => {
	it('is a link only to endoflife.date', () => {
		expect(eolLink('https://endoflife.date/nginx')).toBe('https://endoflife.date/nginx');
		for (const bad of ['https://endoflife.date.evil.example/nginx', 'https://evil.example/endoflife.date', 'https://user@evil.example/', 'javascript:alert(1)', 'endoflife.date/nginx', '', 'https://www.endoflife.date/x'])
			expect(eolLink(bad)).toBe('');
	});
});

describe('a product list whose backend does not count supported releases', () => {
	// supported and next_eol are optional: a product without them is not "all releases end of life"
	const bare2 = (o: Partial<EolProduct>): EolProduct => ({ name: 'x', label: 'X', category: '', link: '', releases: 3, cpes: [], products: null, ...o });
	const a = bare2({ name: 'a', label: 'A' });
	const b = bare2({ name: 'b', label: 'B', releases: 0 });
	it('knows whether any product carries the counts', () => {
		expect(eolHasSupport([a, b])).toBe(false);
		expect(eolHasSupport([a, nginx])).toBe(true);
		expect(eolHasSupport([])).toBe(false);
	});
	it('has no status for releases whose support is not known, never "eol"', () => {
		expect(eolStatus(a)).toBeNull(); // (it was the text 'unknown'; that is a status now: Support not known)
		expect(eolStatus(b)).toBe('none');
	});
	it('offers no status facet and finds nothing by a status the data cannot tell', () => {
		expect(facetCounts([a, b]).status).toEqual([]);
		expect(filterItems([a, b], { q: '', category: [], status: ['eol'], linked: '' })).toEqual([]);
		expect(filterItems([a, b], { q: '', category: [], status: [], linked: '' })).toEqual([a, b]);
	});
	it('sorts without a value for the counts, those last', () => {
		expect(sortItems([a, nginx], { sort: 'supported', dir: 'asc', then: '', thendir: '' }).map((p) => p.name)).toEqual(['nginx', 'a']);
		expect(sortItems([a, nginx], { sort: 'next_eol', dir: 'desc', then: '', thendir: '' }).map((p) => p.name)).toEqual(['nginx', 'a']);
	});
});

describe('the status unknown', () => {
	const u = item({ name: 'u', label: 'U', releases: 2, supported: 0, unknown: 2 });
	it('is in the address and filters', () => {
		expect(eolViewFromURL(new URL('http://x/e?status=unknown')).status).toEqual(['unknown']);
		expect(names(filterItems([...all, u], { ...none, status: ['unknown'] }))).toEqual(['u']);
		expect(facetCounts([...all, u]).status.find((s) => s.value === 'unknown')).toEqual({ value: 'unknown', label: 'Support not known', count: 1 });
	});
});

describe('Reset', () => {
	it('clears the search, the filters and the page, and keeps both levels of the sort', () => {
		const v = { q: 'x', category: ['os'], status: ['eol' as const], linked: 'yes' as const, sort: { sort: 'releases', dir: 'desc', then: 'product', thendir: 'asc' }, page: 3 };
		expect(eolReset(v)).toEqual({ q: '', category: [], status: [], linked: '', sort: v.sort, page: 1 });
		expect(eolHref(eolReset(v), '/e')).toBe('/e?sort=releases&dir=desc&then=product&thendir=asc');
	});
});
