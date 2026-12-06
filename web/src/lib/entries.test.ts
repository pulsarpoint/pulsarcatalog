import { describe, expect, it } from 'vitest';
import { entriesHref, filtersFromURL, methodLabel, sourceLabel, ynLabel } from './entries';

describe('entries helpers', () => {
	it('builds the address of a filtered list and reads it back', () => {
		const f = { q: 'x-powered', source: 'registry', method: 'dns_record', category: '', vendor: '', has_service: true,
			no_vendor: false, no_detection: false, disagree: false, protocol: false, retired: false, sort: 'detections' };
		const href = entriesHref(f, 2);
		expect(href).toBe('/?q=x-powered&source=registry&method=dns_record&has_service=1&sort=detections&page=2');
		expect(filtersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(entriesHref({ ...f, q: '', source: '', method: '', has_service: false, sort: '' }, 1)).toBe('/');
	});
	it('labels methods and sources', () => {
		expect(methodLabel('scriptSrc')).toBe('Script address');
		expect(methodLabel('dns_record')).toBe('DNS record');
		expect(methodLabel('mail_banner')).toBe('Mail greeting');
		expect(methodLabel('something_new')).toBe('something_new');
		expect(sourceLabel('wappalyzer')).toBe('Wappalyzer');
		expect(sourceLabel('registry')).toBe('Provider registry');
		expect(ynLabel(null)).toBe('—');
	});
});

describe('entries address with special characters', () => {
	it('round-trips a q with &, #, + and a space', () => {
		const f = { q: 'a&b #c+d e', source: '', method: '', category: '', vendor: '', has_service: false,
			no_vendor: false, no_detection: false, disagree: false, protocol: false, retired: false, sort: '' };
		const href = entriesHref(f, 1);
		expect(href).not.toContain('#');
		expect(filtersFromURL(new URL('http://x' + href)).q).toBe('a&b #c+d e');
	});
});
