import { describe, expect, it } from 'vitest';
import { eolFiltersFromURL, eolLink, eolHref, eolParams, releaseState } from './eol';
import type { EolRelease } from './types';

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
		expect(releaseState(rel({ eol_from: '2027-06-01' }), today)).toBe('Unknown');
	});
});

describe('the End of life filters', () => {
	it('round trip through the address', () => {
		const f = eolFiltersFromURL(new URL('http://x/end-of-life?q=ng&linked=yes&page=3'));
		expect(f).toEqual({ q: 'ng', linked: 'yes' });
		expect(eolParams(f, 3).toString()).toBe('q=ng&linked=yes&page=3');
		expect(eolHref(f, 3)).toBe('/end-of-life?q=ng&linked=yes&page=3');
		expect(eolFiltersFromURL(new URL('http://x/end-of-life?linked=no'))).toEqual({ q: '', linked: 'no' });
	});
	it('leaves out empty values and page 1; junk linked is empty', () => {
		expect(eolHref({ q: '', linked: '' }, 1)).toBe('/end-of-life');
		expect(eolHref({ q: '', linked: 'no' }, 1)).toBe('/end-of-life?linked=no');
		expect(eolFiltersFromURL(new URL('http://x/?linked=maybe')).linked).toBe('');
	});
});

describe('the end-of-life link', () => {
	it('is a link only to endoflife.date', () => {
		expect(eolLink('https://endoflife.date/nginx')).toBe('https://endoflife.date/nginx');
		for (const bad of ['https://endoflife.date.evil.example/nginx', 'https://evil.example/endoflife.date', 'https://user@evil.example/', 'javascript:alert(1)', 'endoflife.date/nginx', '', 'https://www.endoflife.date/x'])
			expect(eolLink(bad)).toBe('');
	});
});
