import { describe, expect, it } from 'vitest';
import { ICON_FILTERS, iconCountsLine, iconNameLine, iconURL } from './icons';
import { emptyFilters, entriesHref, filtersFromURL } from './entries';
import { emptyVendorFilters, vendorFiltersFromURL, vendorsHref } from './lists';

describe('a version’s icons in one line', () => {
	it('names the icons by kind and the files, with the server’s numbers', () => {
		expect(iconCountsLine({ names: 7153, products: 7021, vendors: 132, files: 7016 })).toBe(
			'7,153 icons named (7,021 products, 132 vendors) in 7,016 files'
		);
		expect(iconCountsLine({ names: 1, products: 1, vendors: 0, files: 1 })).toBe('1 icon named (1 product, 0 vendors) in 1 file');
		expect(iconCountsLine({ names: 3, products: 2, vendors: 1, files: 1 })).toBe('3 icons named (2 products, 1 vendor) in 1 file');
	});
	it('says plainly when a version has none, and when it was made before icons were counted', () => {
		expect(iconCountsLine({ names: 0, products: 0, vendors: 0, files: 0 })).toBe('no icons');
		expect(iconCountsLine(null)).toBe('icons not counted (made before they were counted)');
	});
});

describe('an icon image', () => {
	it('is the admin’s icon file address of its sha256', () => {
		expect(iconURL('ab'.repeat(32))).toBe('/api/icons/' + 'ab'.repeat(32));
		expect(iconURL('')).toBe('');
	});
});

describe('the Icon filter', () => {
	it('offers any, has one and has none', () => {
		expect(ICON_FILTERS.map((o) => o.value)).toEqual(['', 'yes', 'no']);
	});
	it('is kept in the address of Entries and of Vendors', () => {
		const f = { ...emptyFilters, icon: 'no' };
		expect(entriesHref(f, 1)).toBe('/?icon=no');
		expect(filtersFromURL(new URL('http://x/?icon=yes')).icon).toBe('yes');
		const v = { ...emptyVendorFilters, icon: 'yes' };
		expect(vendorsHref(v, 2)).toBe('/vendors?icon=yes&page=2');
		expect(vendorFiltersFromURL(new URL('http://x/vendors?icon=no')).icon).toBe('no');
	});
});

describe('the icon line of an entry’s or a vendor’s page', () => {
	it('names the file; an entry has an icon, a vendor a logo', () => {
		expect(iconNameLine('icon', 'Nginx.svg', 'ab'.repeat(32))).toBe('Icon: Nginx.svg');
		expect(iconNameLine('logo', 'adobe.svg', 'ab'.repeat(32))).toBe('Logo: adobe.svg');
		expect(iconNameLine('icon', 'Gone.svg', '')).toBe('Icon: Gone.svg (no file is stored for it)');
		expect(iconNameLine('logo', '', '')).toBe('No logo');
		expect(iconNameLine('icon', '', '')).toBe('No icon');
	});
});
