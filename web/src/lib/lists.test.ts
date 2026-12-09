import { describe, expect, it } from 'vitest';
import {
	detectionFiltersFromURL, detectionsHref, detectionsTotal, formatBytes, importCounts, importFailed, importStatusLabel, runningImport, reportLine, reportSections, vendorFiltersFromURL,
	vendorsHref, unknownFiltersFromURL, unknownHref, unknownParams, placeLabel
} from './lists';

describe('list addresses', () => {
	it('builds the vendors address and reads it back', () => {
		const f = { q: 'a&b #c+d', source: 'registry', retired: true, sort: 'products' };
		const href = vendorsHref(f, 3);
		expect(vendorFiltersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(new URL('http://x' + href).searchParams.get('page')).toBe('3');
		expect(vendorsHref({ q: '', source: '', retired: false, sort: '' }, 1)).toBe('/vendors');
	});
	it('builds the detections address and reads it back', () => {
		const f = { q: 'x-powered by', source: 'wappalyzer', method: 'headers', evaluated: '0' as const };
		const href = detectionsHref(f, 2);
		expect(href).toBe('/detections?q=x-powered+by&method=headers&source=wappalyzer&evaluated=0&page=2');
		expect(detectionFiltersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(detectionsHref({ q: '', source: '', method: '', evaluated: '' }, 1)).toBe('/detections');
		expect(detectionFiltersFromURL(new URL('http://x/detections?evaluated=7')).evaluated).toBe('');
	});
});

describe('running imports and sizes', () => {
	it('labels the new statuses and tells failures', () => {
		expect(importStatusLabel('running')).toBe('Running');
		expect(importStatusLabel('failed')).toBe('Failed');
		expect(importFailed('failed')).toBe(true);
		expect(importFailed('merge_failed')).toBe(true);
		expect(importFailed('merged')).toBe(false);
	});
	it('finds the running import of one source', () => {
		const sources = [
			{ source: 'wappalyzer', import: { status: 'running', id: 4 } },
			{ source: 'registry', import: { status: 'merged', id: 3 } },
			{ source: 'local', import: null }
		];
		expect(runningImport(sources, 'wappalyzer')?.id).toBe(4);
		expect(runningImport(sources, 'registry')).toBeNull();
		expect(runningImport(sources, 'local')).toBeNull();
		expect(runningImport(sources, 'nope')).toBeNull();
	});
	it('writes sizes', () => {
		expect(formatBytes(0)).toBe('0 B');
		expect(formatBytes(1023)).toBe('1023 B');
		expect(formatBytes(1536)).toBe('1.5 KB');
		expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
	});
});

describe('import texts', () => {
	it('labels statuses', () => {
		expect(importStatusLabel('merge_failed')).toBe('Merge failed');
		expect(importStatusLabel('merged')).toBe('Merged');
		expect(importStatusLabel('odd')).toBe('odd');
	});
	it('makes a section for each non-empty list, in order', () => {
		const report = {
			numbered_keys: [{ key: 'titan-2', name: 'Titan' }],
			joined_by_normalised_name: [{ name: 'sendgrid', names: [{ name: 'Sendgrid', source: 'registry' }, { name: 'SendGrid', source: 'wappalyzer' }] }],
			new: [], retired: []
		};
		const s = reportSections(report);
		expect(s.map((x) => x.title)).toEqual(['Joined by normalised name', 'Keys that got a number']);
		expect(s[0].lines).toEqual(['name: sendgrid, names: name: Sendgrid, source: registry / name: SendGrid, source: wappalyzer']);
		expect(s[1].lines).toEqual(['key: titan-2, name: Titan']);
		expect(reportSections({ counts: { products: 3 }, new: [] })).toEqual([]);
	});
	it('shows the first 100 lines and counts the rest', () => {
		const s = reportSections({ rules_not_understood: Array.from({ length: 130 }, (_, i) => 'r' + i) });
		expect(s[0].count).toBe(130);
		expect(s[0].lines.length).toBe(100);
		expect(s[0].more).toBe(30);
	});
	it('writes lists and strings as text', () => {
		expect(reportLine(['a', 'b'])).toBe('a / b');
		expect(reportLine('plain')).toBe('plain');
	});
});

describe('importCounts', () => {
	it('gives the lines the counts have', () => {
		const rec = { added: 0, changed: 0, removed: 0, unchanged: 28 };
		const merge = { products: 7836, vendors: 200, services: 274, detections: 16226, not_evaluated: 250 };
		expect(importCounts({ ...rec, ...merge })).toEqual([
			'Records: 0 added, 0 changed, 0 removed, 28 unchanged',
			'After the merge: 7,836 entries, 200 vendors, 274 services, 16,226 evaluated rules, 250 not evaluated'
		]);
		expect(importCounts(rec)).toEqual(['Records: 0 added, 0 changed, 0 removed, 28 unchanged']);
		expect(importCounts(merge)).toHaveLength(1);
		expect(importCounts(merge)[0]).toMatch(/^After the merge: 7,836 entries/);
		expect(importCounts({})).toEqual([]);
		expect(importCounts({ ...rec, ranges_providers: 2, ranges: 30455, ranges_skipped: 0, ranges_dates_unreadable: 0, ranges_masked: 0 })).toEqual([
			'Records: 0 added, 0 changed, 0 removed, 28 unchanged',
			'Address ranges: 30,455 written for 2 providers (the others unchanged), 0 skipped'
		]);
		expect(importCounts({ ranges_providers: 1, ranges: 3, ranges_skipped: 5, ranges_dates_unreadable: 2, ranges_masked: 1 })).toEqual([
			'Address ranges: 3 written for 1 provider (the others unchanged), 5 skipped (no CIDR), 2 dates unreadable (stored empty), 1 CIDR kept as its block'
		]);
	});
	it('gives the icons an import brought', () => {
		const rec = { added: 0, changed: 0, removed: 0, unchanged: 28 };
		expect(importCounts({ ...rec, icons: 7527, icon_files_new: 7019 })).toEqual([
			'Records: 0 added, 0 changed, 0 removed, 28 unchanged',
			'Icons: 7,527 named, 7,019 files new'
		]);
	});
});

describe('report sections of this fix', () => {
	it('titles the relations without a target and the records not read', () => {
		const s = reportSections({
			relations_without_target: [{ product_key: 'wordpress', kind: 'implies', target: 'Ghost' }],
			records_not_read: [{ source: 'wappalyzer', kind: 'technology', key: 'X', reason: 'the document does not have the shape of its kind' }]
		});
		expect(s.map((x) => x.title)).toEqual(['Relations whose target is no entry', 'Records the merge could not read']);
		expect(s[0].lines).toEqual(['product_key: wordpress, kind: implies, target: Ghost']);
	});
});

describe('detectionsTotal', () => {
	it('says how many of the rules no scanner evaluates', () => {
		expect(detectionsTotal(16476, 250)).toBe('16,476 rules, 250 of them not evaluated by a scanner');
		expect(detectionsTotal(16226, 0)).toBe('16,226 rules');
		expect(detectionsTotal(1, 0)).toBe('1 rule');
		expect(detectionsTotal(0, 0)).toBe('0 rules');
		expect(detectionsTotal(1, 1)).toBe('1 rule, 1 of them not evaluated by a scanner');
		expect(detectionsTotal(5, undefined)).toBe('5 rules');
	});
});

describe('unknown names addresses', () => {
	it('builds the address and reads it back', () => {
		const f = { q: 'foo bar&x', place: 'server_header', sort: 'last_seen' };
		const href = unknownHref(f, 2);
		expect(href).toBe('/unknown?q=foo+bar%26x&place=server_header&sort=last_seen&page=2');
		expect(unknownFiltersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(unknownHref({ q: '', place: '', sort: '' }, 1)).toBe('/unknown');
		expect(unknownParams(f, 1).toString()).toBe('q=foo+bar%26x&place=server_header&sort=last_seen');
	});
	it('keeps only the places and sorts it knows', () => {
		expect(unknownFiltersFromURL(new URL('http://x/unknown?place=cookie&sort=odd'))).toEqual({ q: '', place: '', sort: '' });
	});
	it('labels places', () => {
		expect(placeLabel('server_header')).toBe('Server header');
		expect(placeLabel('mail_greeting')).toBe('Mail greeting');
		expect(placeLabel('other')).toBe('other');
	});
});
