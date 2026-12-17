import { describe, expect, it } from 'vitest';
import { addressChange, countText, facetChoice, vulnsFiltered, vulnsReset } from './toolbar';
import { emptyVulnFilters } from './vulns';

const opts = [{ value: 'a' }, { value: 'b' }, { value: 'c' }];

describe('facetChoice', () => {
	it('with several choices keeps the options order', () => {
		expect(facetChoice(opts, ['c'], 'a', true)).toEqual(['a', 'c']);
		expect(facetChoice(opts, ['a', 'c'], 'a', false)).toEqual(['c']);
	});
	it('in single mode makes the value the only one, or clears it', () => {
		expect(facetChoice(opts, ['a'], 'b', true, true)).toEqual(['b']);
		expect(facetChoice(opts, [], 'b', true, true)).toEqual(['b']);
		expect(facetChoice(opts, ['b'], 'b', false, true)).toEqual([]);
	});
});

describe('countText', () => {
	it('says shown of total, or the total alone', () => {
		expect(countText(12, 1490, 'product', 'products')).toBe('12 of 1,490 products');
		expect(countText(1, 1, 'CVE', 'CVEs', false)).toBe('1 CVE');
		expect(countText(0, 2400, 'CVE', 'CVEs', false)).toBe('2,400 CVEs');
	});
});

describe('the Vulnerabilities list toolbar', () => {
	it('is not filtered by the sort alone', () => {
		expect(vulnsFiltered(emptyVulnFilters)).toBe(false);
		expect(vulnsFiltered({ ...emptyVulnFilters, sort: 'epss', dir: 'asc', then: 'cve', thendir: 'desc' })).toBe(false);
	});
	it('is filtered by each of the search, the filters and the chips', () => {
		for (const set of [{ q: 'CVE-1' }, { severity: 'high' }, { exploit: '2' }, { kev: true }, { linked: true }, { product: 'p' }, { vendors: ['v'] }, { vproduct: 'x' }]) {
			expect(vulnsFiltered({ ...emptyVulnFilters, ...set })).toBe(true);
		}
	});
	it('resets everything but the sort', () => {
		const f = { ...emptyVulnFilters, q: 'x', severity: 'low', kev: true, vendors: ['v'], sort: 'epss', dir: 'asc', then: 'cve', thendir: 'desc' };
		expect(vulnsReset(f)).toEqual({ ...emptyVulnFilters, sort: 'epss', dir: 'asc', then: 'cve', thendir: 'desc' });
	});
});

describe('addressChange', () => {
	it('lets the table\'s own navigation land without cancelling typing that went on meanwhile', () => {
		expect(addressChange('/l?q=a', '/l?q=a', 'a', 'a', true)).toEqual({ own: undefined, cancel: false, text: null });
		expect(addressChange('/l?q=a', '/l?q=a', 'a', 'b', false)).toEqual({ own: undefined, cancel: false, text: 'a' });
	});
	it('cancels pending typing when the address changes for any other reason, and shows its q', () => {
		expect(addressChange('/l?page=2', undefined, '', '', true)).toEqual({ own: undefined, cancel: true, text: '' });
		expect(addressChange('/m?q=z', '/l?q=a', 'z', 'abc', true)).toEqual({ own: undefined, cancel: true, text: 'z' });
	});
});
