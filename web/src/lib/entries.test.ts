import { describe, expect, it } from 'vitest';
import { cpeFilterPreview, cpeSheetPart, deliveryLabel, emptyFilters, entriesHref, hasCpeFilter, replacementChoices, replacementSearch, fieldLabel, fieldValueText, filtersFromURL, methodLabel, relationTarget, sourceLabel, sourceLabels, sourceOptions, ynLabel } from './entries';

describe('entries helpers', () => {
	it('builds the address of a filtered list and reads it back', () => {
		const f = { ...emptyFilters, q: 'x-powered', source: 'registry', method: 'dns_record', has_service: true, sort: 'detections' };
		const href = entriesHref(f, 2);
		expect(href).toBe('/?q=x-powered&source=registry&method=dns_record&has_service=1&sort=detections&page=2');
		expect(filtersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(entriesHref({ ...f, q: '', source: '', method: '', has_service: false, sort: '' }, 1)).toBe('/');
	});
	it('round-trips CPE filter params and formats preview', () => {
		const f = { ...emptyFilters, cpe_part: 'a', cpe_vendor: 'apache', cpe_product: 'http_server' };
		const href = entriesHref(f, 1);
		expect(href).toBe('/?cpe_part=a&cpe_vendor=apache&cpe_product=http_server');
		expect(filtersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(hasCpeFilter(f)).toBe(true);
		expect(hasCpeFilter(emptyFilters)).toBe(false);
		expect(cpeFilterPreview('a', 'apache', 'http_server')).toBe('cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*');
		expect(cpeFilterPreview('a', 'apache', '')).toBe('cpe:2.3:a:apache:*:*:*:*:*:*:*:*:*');
		expect(cpeFilterPreview('o', 'linux', 'linux_kernel')).toBe('cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*');
		expect(cpeFilterPreview('h', 'cisco', '')).toBe('cpe:2.3:h:cisco:*:*:*:*:*:*:*:*:*');
		expect(cpeFilterPreview('', '', '')).toBe('cpe:2.3:*:*:*:*:*:*:*:*:*:*:*');
	});
	it('opens the CPE filter sheet on application only when no CPE filter is active', () => {
		expect(cpeSheetPart('', '', '')).toBe('a');
		expect(cpeSheetPart('o', 'linux', '')).toBe('o');
		expect(cpeSheetPart('h', '', '')).toBe('h');
		// any part + a vendor stays any part: it also matches the vendor's o: and h: names
		expect(cpeSheetPart('', 'linux', '')).toBe('');
		expect(cpeSheetPart('', 'linux', 'linux_kernel')).toBe('');
	});
	it('labels methods and sources', () => {
		expect(methodLabel('scriptSrc')).toBe('Script address');
		expect(methodLabel('dns_record')).toBe('DNS record');
		expect(methodLabel('mail_banner')).toBe('Mail greeting');
		expect(methodLabel('something_new')).toBe('something_new');
		expect(sourceLabel('wappalyzer')).toBe('Wappalyzer');
		expect(sourceLabel('registry')).toBe('Provider registry');
		expect(sourceLabel('nmap')).toBe('Nmap');
		expect(ynLabel(null)).toBe('—');
	});
	it('shows the two built-in sources as one: Internal definitions', () => {
		for (const s of ['local', 'custom', 'internal']) expect(sourceLabel(s)).toBe('Internal definitions');
		expect(sourceLabels(['custom', 'local', 'wappalyzer'])).toEqual(['Internal definitions', 'Wappalyzer']);
		expect(sourceLabels(['registry', 'custom'])).toEqual(['Provider registry', 'Internal definitions']);
		for (const s of ['wappalyzer', 'registry', 'custom', 'local', 'internal', 'nmap', 'merge']) {
			expect(sourceLabel(s)).not.toMatch(/companycollect|Own definitions|Own catalogue files|own data/i);
		}
	});
	it('offers the source filter as the server lists it, the internal definitions once', () => {
		const opts = sourceOptions(['wappalyzer', 'registry', 'internal', 'nmap']);
		expect(opts).toEqual([
			{ value: '', label: 'Any source' },
			{ value: 'wappalyzer', label: 'Wappalyzer' },
			{ value: 'registry', label: 'Provider registry' },
			{ value: 'internal', label: 'Internal definitions' },
			{ value: 'nmap', label: 'Nmap' }
		]);
		expect(opts.filter((o) => o.label === 'Internal definitions')).toHaveLength(1);
		expect(opts.some((o) => o.value === 'local' || o.value === 'custom')).toBe(false);
	});
});

describe('entries address with special characters', () => {
	it('round-trips a q with &, #, + and a space', () => {
		const f = { ...emptyFilters, q: 'a&b #c+d e' };
		const href = entriesHref(f, 1);
		expect(href).not.toContain('#');
		expect(filtersFromURL(new URL('http://x' + href)).q).toBe('a&b #c+d e');
	});
});

describe('field texts', () => {
	it('labels fields', () => {
		expect(fieldLabel('saas')).toBe('SaaS');
		expect(fieldLabel('oss')).toBe('Open source');
		expect(fieldLabel('cpe')).toBe('CPE');
		expect(fieldLabel('odd')).toBe('odd');
	});
	it('writes values readably', () => {
		const cats = { '903': 'Identity & directory', '75': 'Email' };
		expect(fieldValueText('saas', 'true')).toBe('Yes');
		expect(fieldValueText('oss', 'false')).toBe('No');
		expect(fieldValueText('categories', '903', cats)).toBe('Identity & directory');
		expect(fieldValueText('categories', '32,75', cats)).toBe('32, Email');
		expect(fieldValueText('description', 'true')).toBe('true');
	});
	it("names a losing source's category ids from the entry's category_names", () => {
		// the winner says 900; the losing source's 1 is named although only the winner's ids are the entry's categories
		const names = { '1': 'Web servers', '900': 'Email security' };
		expect(fieldValueText('categories', '1', names)).toBe('Web servers');
		expect(fieldValueText('categories', '1, 4242', names)).toBe('Web servers, 4242');
	});
});

describe('relationTarget', () => {
	const rel = (kind: string, target: string, target_key: string | null, target_name: string) =>
		({ kind, target, target_key, target_name, confidence: null, version: '' });
	it('links only a target that has a key, to that key', () => {
		expect(relationTarget(rel('implies', 'PHP', 'php', 'PHP'))).toEqual({ href: '/entries/php', text: 'PHP' });
		expect(relationTarget(rel('implies', 'A/B', 'a b', 'A/B'))).toEqual({ href: '/entries/a%20b', text: 'A/B' });
		expect(relationTarget(rel('requires', 'Ghost', null, 'Ghost'))).toEqual({ href: null, text: 'Ghost' });
		expect(relationTarget(rel('excludes', 'Ghost', null, ''))).toEqual({ href: null, text: 'Ghost' });
	});
	it('shows a category relation as text with its name', () => {
		expect(relationTarget(rel('requiresCategory', '6', null, 'Blogs'))).toEqual({ href: null, text: 'category: Blogs' });
		expect(relationTarget(rel('requiresCategory', '99', null, '99'))).toEqual({ href: null, text: 'category: 99' });
	});
});

describe('replacement picker', () => {
	it('searches the living entries only, by the typed text', () => {
		expect(replacementSearch('  nginx ')?.toString()).toBe('q=nginx');
		expect(replacementSearch('   ')).toBeNull();
		expect(replacementSearch('a&b')?.has('retired')).toBe(false);
	});
	it('offers every found entry except the retired one itself', () => {
		const rows = [{ key: 'a', name: 'A' }, { key: 'b', name: 'B' }];
		expect(replacementChoices(rows, 'a')).toEqual([{ key: 'b', name: 'B' }]);
	});
	it('labels deliveries', () => {
		expect(deliveryLabel('self_hosted')).toBe('Self-hosted');
		expect(deliveryLabel('managed_service')).toBe('Managed service');
		expect(deliveryLabel('hybrid')).toBe('Hybrid');
		expect(deliveryLabel('web_tech')).toBe('Web tech');
		expect(deliveryLabel('protocol')).toBe('Protocol');
		expect(deliveryLabel('unknown')).toBe('unknown');
	});
});
