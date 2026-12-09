import { describe, expect, it } from 'vitest';
import {
	emptyProviderFilters, emptyRangeFilters, emptyRangeSearchFilters, emptyServiceFilters, providerFiltersFromURL, providerParams,
	providerRangesHref, providersHref, providerServicesHref, providersView, providerTabs, providerView, rangeCountsLine, rangeFiltersFromURL,
	rangeParams, rangeQueryLine, rangeSearchFiltersFromURL, rangeSearchHref, rangeSearchParams, RULE_KINDS, ruleCells, ruleSectionCount,
	rulesTotal, serviceAnchors, serviceFiltersFromURL, serviceParams, sourceLine, rangeDetails, statusKind
} from './providers';

const u = (href: string) => new URL('http://x' + href);

describe('providers addresses', () => {
	it('builds the providers address and reads it back', () => {
		const f = { q: 'a&b #c+d', category: 'email', has_ranges: '1' as const, sort: 'rules' };
		const href = providersHref(f, 3);
		expect(href).toBe('/providers?q=a%26b+%23c%2Bd&category=email&has_ranges=1&sort=rules&page=3');
		expect(providerFiltersFromURL(u(href))).toEqual(f);
		expect(providersView(u(href))).toBe('providers');
		expect(providersHref(emptyProviderFilters, 1)).toBe('/providers');
		expect(providerParams(f, 1).toString()).toBe('q=a%26b+%23c%2Bd&category=email&has_ranges=1&sort=rules');
		expect(providerParams(f, 2).get('page')).toBe('2');
	});
	it('keeps has_ranges 0, and drops what the page does not offer', () => {
		expect(providerFiltersFromURL(u('/providers?has_ranges=0')).has_ranges).toBe('0');
		expect(providerFiltersFromURL(u('/providers?has_ranges=yes&sort=odd'))).toEqual(emptyProviderFilters);
	});
	it('builds the all-services address under the same page and reads it back', () => {
		const f = { q: 'mail', type: 'email_sending', provider: 'sendgrid', sort: 'provider' };
		const href = providerServicesHref(f, 2);
		expect(href).toBe('/providers?view=services&q=mail&type=email_sending&provider=sendgrid&sort=provider&page=2');
		expect(providersView(u(href))).toBe('services');
		expect(serviceFiltersFromURL(u(href))).toEqual(f);
		expect(providerServicesHref(emptyServiceFilters, 1)).toBe('/providers?view=services');
		// the API takes the filters without the view
		expect(serviceParams(f, 1).toString()).toBe('q=mail&type=email_sending&provider=sendgrid&sort=provider');
		expect(serviceFiltersFromURL(u('/providers?view=services&sort=odd')).sort).toBe('');
		expect(providersView(u('/providers?view=odd'))).toBe('providers');
	});
});

describe('rules', () => {
	it('names every kind the API answers, DNS first', () => {
		expect(RULE_KINDS.map((k) => k.key)).toEqual([
			'dns_rules', 'http_rules', 'ptr_rules', 'certificate_identities', 'envfrom_rules', 'banner_rules', 'probe_rules', 'asns'
		]);
		expect(RULE_KINDS[0].label).toBe('DNS rules');
	});
	it('gives a rule its kind\'s cells, with a dash for an empty one', () => {
		const dns = RULE_KINDS[0];
		expect(dns.columns.map((c) => c.label)).toEqual(['Record type', 'Match field', 'Matcher', 'Pattern', 'Confidence', 'Priority', 'Note']);
		const rule = { record_type: 'MX', match_field: 'target', matcher_type: 'suffix', pattern: 'google.com', confidence: 1, priority: 100, status: 'active' };
		expect(ruleCells(dns, rule)).toEqual(['MX', 'target', 'suffix', 'google.com', '1', '100', '—']);
		const asn = RULE_KINDS.find((k) => k.key === 'asns')!;
		expect(ruleCells(asn, { asn: 15169, confidence: 0.5 })).toEqual(['15169', '0.5', '—']);
	});
});

describe('source line', () => {
	it('says where the data comes from and when it was last imported', () => {
		const when = (t: string) => t.replace('T', ' ').replace('Z', ' UTC');
		expect(sourceLine({ version: 'run-7 2026-12-01T03:00:00Z', imported_at: '2026-12-08T10:00:00Z' }, when)).toBe(
			'Read-only. This data is imported from the provider bucket; the last import was on 2026-12-08 10:00:00 UTC (version run-7 2026-12-01T03:00:00Z).'
		);
		expect(sourceLine(null, when)).toBe('Read-only. This data is imported from the provider bucket; nothing has been imported yet.');
	});
});

describe('active and removed rules', () => {
	it('says the totals as active rules, with the removed ones apart', () => {
		expect(rulesTotal(45, 2)).toBe('45 active rules (2 removed)');
		expect(rulesTotal(1, 0)).toBe('1 active rule');
		expect(rulesTotal(0, 1)).toBe('0 active rules (1 removed)');
	});
	it('heads a rules section with its active rows and the removed ones', () => {
		const r = (status: string) => ({ status });
		expect(ruleSectionCount([r('active'), r('removed'), r('missing'), r('removed')])).toBe('(2) · 2 removed');
		expect(ruleSectionCount([r('active')])).toBe('(1)');
		expect(ruleSectionCount([r('removed')])).toBe('(0) · 1 removed');
		expect(ruleSectionCount([{}])).toBe('(1)');
	});
});

describe('service anchors', () => {
	it('gives every service its own anchor, the first of a key the plain one', () => {
		const a = serviceAnchors(['m.dns', 'm.mail', 'm.dns', 'm.dns', 'a b']);
		expect(a).toEqual(['service-m.dns', 'service-m.mail', 'service/2', 'service/3', 'service-a%20b']);
		expect(new Set(serviceAnchors(['x', 'x', 'service/1'])).size).toBe(3);
	});
});

describe('address ranges', () => {
	it('builds the address-ranges search under the providers page and reads it back', () => {
		const f = { q: '20.50.2.1', provider: 'microsoft', service: 'azure.cloud', status: 'active', source: 'bgp', sort: 'last_seen' };
		const href = rangeSearchHref(f, 2);
		expect(href).toBe('/providers?view=ranges&q=20.50.2.1&provider=microsoft&service=azure.cloud&status=active&source=bgp&sort=last_seen&page=2');
		expect(providersView(u(href))).toBe('ranges');
		expect(rangeSearchFiltersFromURL(u(href))).toEqual(f);
		expect(rangeSearchHref(emptyRangeSearchFilters, 1)).toBe('/providers?view=ranges');
		// the API takes the filters without the view
		expect(rangeSearchParams(f, 1).toString()).toBe('q=20.50.2.1&provider=microsoft&service=azure.cloud&status=active&source=bgp&sort=last_seen');
		expect(rangeSearchFiltersFromURL(u('/providers?view=ranges&status=odd&sort=odd&service=a%20b'))).toEqual(emptyRangeSearchFilters);
	});
	it('has three tabs, each with its own address', () => {
		for (const view of ['providers', 'services', 'ranges'] as const) {
			const tabs = providerTabs(view);
			expect(tabs.map((t) => t.label)).toEqual(['Providers', 'All services', 'Address ranges']);
			expect(tabs.map((t) => t.href)).toEqual(['/providers', '/providers?view=services', '/providers?view=ranges']);
			expect(tabs.filter((t) => t.current).map((t) => t.view)).toEqual([view]);
			for (const t of tabs) expect(providersView(u(t.href))).toBe(t.view);
		}
	});
	it("builds a provider's ranges view beside its page, so no slug can hide it", () => {
		const f = { q: '10.0.0.0/8', service: 'azure.cloud', status: 'removed', source: 'official_feed', sort: 'last_seen' };
		const href = providerRangesHref('micro soft', f, 3);
		expect(href).toBe('/providers/micro%20soft?view=ranges&q=10.0.0.0%2F8&service=azure.cloud&status=removed&source=official_feed&sort=last_seen&page=3');
		expect(providerView(u(href))).toBe('ranges');
		expect(providerView(u('/providers/x'))).toBe('overview');
		expect(providerView(u('/providers/x?view=odd'))).toBe('overview');
		expect(rangeFiltersFromURL(u(href))).toEqual(f);
		expect(rangeParams(f, 1).toString()).toBe('q=10.0.0.0%2F8&service=azure.cloud&status=removed&source=official_feed&sort=last_seen');
		expect(providerRangesHref('a', emptyRangeFilters, 1)).toBe('/providers/a?view=ranges');
		expect(rangeFiltersFromURL(u('/providers/a?view=ranges&sort=odd&status=gone'))).toEqual(emptyRangeFilters);
		expect(providerRangesHref('a', { ...emptyRangeFilters, service: 'a.b' }, 1)).toBe('/providers/a?view=ranges&service=a.b');
	});
	it('says the counts and what the search read', () => {
		expect(rangeCountsLine({ active: 1200, missing: 1, removed: 0, other: 0 })).toBe('1,200 active · 1 missing · 0 removed');
		expect(rangeCountsLine({ active: 1, missing: 0, removed: 0, other: 2 })).toBe('1 active · 0 missing · 0 removed · 2 other');
		expect(rangeQueryLine({ kind: 'address', net: '20.50.2.1/32' }, '20.50.2.1')).toBe('Ranges that contain the address 20.50.2.1');
		expect(rangeQueryLine({ kind: 'address', net: '2001:db8::1/128' }, '2001:DB8::1')).toBe('Ranges that contain the address 2001:db8::1');
		expect(rangeQueryLine({ kind: 'block', net: '10.0.0.0/8' }, '10.1.2.3/8')).toBe(
			'Ranges that contain the block 10.0.0.0/8 or lie inside it'
		);
		expect(rangeQueryLine({ kind: 'text', net: '' }, 'eu-west')).toBe('Ranges whose region or feed tag has “eu-west”');
		expect(rangeQueryLine({ kind: '', net: '' }, '')).toBe('');
	});
});

describe('a range in detail', () => {
	const row = {
		service_key: 's', cidr: '192.0.2.0/24', region: '', feed_tag: '', confidence: 0.8, note: 'n', source: 'bgp', collector: 'c',
		source_url: 'https://stat.ripe.net/x', source_version: 'v1', status: 'removed', first_seen: '2026-01-01', last_seen: '2026-02-01',
		missing_since: '2026-02-02', removed_at: '2026-02-16', removal_action: 'grace_expired', restored_at: ''
	};
	it('gives every field the table leaves out, a dash for an empty one, and links only a web address', () => {
		expect(rangeDetails(row)).toEqual([
			{ label: 'Confidence', value: '0.8', link: false },
			{ label: 'Note', value: 'n', link: false },
			{ label: 'Source URL', value: 'https://stat.ripe.net/x', link: true },
			{ label: 'Source version', value: 'v1', link: false },
			{ label: 'Missing since', value: '2026-02-02', link: false },
			{ label: 'Removal', value: 'grace_expired', link: false },
			{ label: 'Restored', value: '—', link: false }
		]);
		expect(rangeDetails({ ...row, source_url: 'javascript:alert(1)' })[2]).toEqual({ label: 'Source URL', value: 'javascript:alert(1)', link: false });
	});
	it('names a status the pages know, and shows any other as it is', () => {
		expect(statusKind('active')).toBe('active');
		expect(statusKind('quarantined')).toBe('other');
	});
});
