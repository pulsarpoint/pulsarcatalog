import { describe, expect, it } from 'vitest';
import {
	SECURITY_SCHEDULE, affectedRange, securityScheduleLine, cleanVulnFilters, cpeChip, cveHref, emptyNote, emptyVulnFilters, eolFiltersFromURL, eolLink, eolHref, eolParams, releaseState, epssPercent, feedCards, pageParam, partLabel, scoreSourceLabel, severityLabel, subPageLine, versionRange, vulnFiltersFromURL, vulnParams, vulnsHref
} from './security';
import type { AffectedName, BackupRun, CpeMatch, EolRelease, ImportList, SecurityFeed, SecurityFeedName } from './types';

const run = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });
const feed = (name: SecurityFeedName, r: BackupRun | null): SecurityFeed => ({ feed: name, run: r, version: '', imported_at: null, counts: {} });
const list = (security: SecurityFeed[]): ImportList => ({
	items: [], page: 1, page_size: 50, has_more: false, total: 0, sources: [], registry: { configured: true, check: null }, security, security_scheduled: true
});
const at = (t: string) => t.slice(11, 16);

describe('the security list cards', () => {
	it('are the five lists in the server’s order, with their titles and sources', () => {
		const cards = feedCards(list(['cvelist', 'nvd', 'kev', 'epss', 'eol'].map((n) => feed(n as SecurityFeedName, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(['cvelist', 'nvd', 'kev', 'epss', 'eol']);
		expect(cards.map((c) => c.title)).toEqual(['CVE list', 'NVD', 'CISA KEV', 'EPSS', 'End of life']);
		expect(cards.map((c) => c.from)).toEqual([
			'cve.org, the archive of midnight UTC',
			'nvd.nist.gov, the yearly files',
			'Known exploited vulnerabilities',
			'Probability of exploitation, FIRST',
			'endoflife.date'
		]);
	});
	it('say each state in the registry check’s wording, and disable only the running one', () => {
		const cards = feedCards(
			list([
				feed('cvelist', null),
				feed('nvd', run({ running: true })),
				feed('kev', run({ finished_at: '2026-12-10T10:01:00Z', error: 'the download broke' })),
				feed('epss', run({})),
				feed('eol', run({ finished_at: '2026-12-10T10:01:00Z', result: '412 products' }))
			]),
			at
		);
		expect(cards.map((c) => c.line)).toEqual([
			'Not imported yet.',
			'Importing since 10:00.',
			'The import of 10:00 failed: the download broke.',
			'The import of 10:00 was cut off by a stop of the service.',
			'Last run 10:00: 412 products.'
		]);
		expect(cards.map((c) => c.disabled)).toEqual(['', 'This import is running.', '', '', '']);
	});
	it('mark only a failed run as failed', () => {
		const cards = feedCards(
			list([
				feed('kev', run({ finished_at: '2026-12-10T10:01:00Z', error: 'the download broke' })),
				feed('epss', run({ error: 'the run before broke' })),
				feed('eol', run({ finished_at: '2026-12-10T10:01:00Z', result: '412 products' })),
				feed('nvd', null)
			]),
			at
		);
		expect(cards.map((c) => c.failed)).toEqual([true, false, false, false]);
	});
	it('say a failed run’s longest wait for data, which its result holds', () => {
		const [c] = feedCards(
			list([feed('nvd', run({ finished_at: '2026-12-10T10:01:00Z', error: 'nvd 2019: no bytes came for 7.12s: the download stalled', result: 'longest wait for data 7,120 ms' }))]),
			at
		);
		expect(c.line).toBe('The import of 10:00 failed: nvd 2019: no bytes came for 7.12s: the download stalled. The longest wait for data was 7,120 ms.');
	});
	it('say a run with no end was cut off, never an error it carries from the run before', () => {
		const [c] = feedCards(list([feed('kev', run({ error: 'the run before broke' }))]), at);
		expect(c.line).toBe('The import of 10:00 was cut off by a stop of the service.');
	});
	it('show the step a running import is at', () => {
		const [c] = feedCards(list([feed('nvd', run({ running: true, result: 'year 2019 of 2026' }))]), at);
		expect(c.line).toBe('Importing since 10:00: year 2019 of 2026.');
	});
	it('are none when the jobs are off', () => {
		expect(feedCards(list([]), at)).toEqual([]);
	});
	it('say how often the service imports', () => {
		expect(SECURITY_SCHEDULE).toBe('The service imports each list once a day.');
		expect(securityScheduleLine(list([]))).toBe('The service imports each list once a day.');
	});
	it('say when the daily import is off on this machine', () => {
		expect(securityScheduleLine({ ...list([]), security_scheduled: false })).toBe('The daily import is off on this machine. Use Import now.');
	});
});

describe('the vulnerabilities address', () => {
	it('is empty for no filter, and adds the page from 2', () => {
		expect(vulnParams(emptyVulnFilters, 1).toString()).toBe('');
		expect(vulnParams(emptyVulnFilters, 3).toString()).toBe('page=3');
		expect(vulnsHref(emptyVulnFilters, 1)).toBe('/vulnerabilities');
		expect(vulnsHref(emptyVulnFilters, 2)).toBe('/vulnerabilities?page=2');
	});
	it('round-trips through the address', () => {
		const f = vulnFiltersFromURL(new URL('http://x/vulnerabilities?q=CVE-2024&kev=1&sort=epss'));
		expect(f).toEqual({ ...emptyVulnFilters, q: 'CVE-2024', kev: true, sort: 'epss' });
		expect(vulnsHref(f, 1)).toBe('/vulnerabilities?q=CVE-2024&kev=1&sort=epss');
		expect(vulnFiltersFromURL(new URL('http://x' + vulnsHref(f, 1)))).toEqual(f);
	});
	it('uses the API’s names for every filter', () => {
		const f = { q: 'x', severity: 'high', kev: true, linked: true, product: 'nginx', cpe_part: 'a', cpe_vendor: 'f5', cpe_product: 'nginx', sort: 'epss' };
		const p = vulnParams(f, 1);
		expect(Object.fromEntries(p)).toEqual({ q: 'x', severity: 'high', kev: '1', linked: '1', product: 'nginx', cpe_part: 'a', cpe_vendor: 'f5', cpe_product: 'nginx', sort: 'epss' });
		expect(vulnFiltersFromURL(new URL('http://x/?' + p))).toEqual(f);
	});
});

describe('the vulnerabilities filters the API takes', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	it('keep a whole CPE filter and the known values', () => {
		const whole = f({ severity: 'unscored', sort: 'epss', cpe_part: 'o', cpe_vendor: 'redhat', cpe_product: 'x' });
		expect(cleanVulnFilters(whole)).toEqual(whole);
	});
	it('drop a CPE vendor without a product and the reverse, with their part', () => {
		expect(cleanVulnFilters(f({ cpe_vendor: 'foo' }))).toEqual(emptyVulnFilters);
		expect(cleanVulnFilters(f({ cpe_part: 'a', cpe_product: 'foo' }))).toEqual(emptyVulnFilters);
	});
	it('drop a part without both, or one that is no part', () => {
		expect(cleanVulnFilters(f({ cpe_part: 'a' }))).toEqual(emptyVulnFilters);
		expect(cleanVulnFilters(f({ cpe_part: 'x', cpe_vendor: 'v', cpe_product: 'p' }))).toEqual(f({ cpe_vendor: 'v', cpe_product: 'p' }));
	});
	it('drop an unknown severity or sort', () => {
		expect(cleanVulnFilters(f({ severity: 'extreme', sort: 'random', q: 'CVE-2024' }))).toEqual(f({ q: 'CVE-2024' }));
	});
	it('are cleaned as the address is read', () => {
		expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?cpe_vendor=foo&kev=1'))).toEqual(f({ kev: true }));
	});
});

describe('the chip of a CPE filter', () => {
	it('shows the part when it is set', () => {
		expect(cpeChip({ ...emptyVulnFilters, cpe_vendor: 'redhat', cpe_product: 'x' })).toBe('redhat x');
		expect(cpeChip({ ...emptyVulnFilters, cpe_part: 'o', cpe_vendor: 'redhat', cpe_product: 'x' })).toBe('redhat x (Operating system)');
		expect(cpeChip({ ...emptyVulnFilters, cpe_part: 'a', cpe_vendor: 'redhat', cpe_product: 'x' })).toBe('redhat x (Application)');
		expect(cpeChip(emptyVulnFilters)).toBe('');
	});
});

describe('the words of a CVE', () => {
	it('name the severities', () => {
		expect(['critical', 'high', 'medium', 'low', 'none', 'unscored', ''].map(severityLabel)).toEqual(['Critical', 'High', 'Medium', 'Low', 'None', 'Not scored', 'Not scored']);
	});
	it('name the score sources', () => {
		expect(['nvd', 'cna', 'adp', ''].map(scoreSourceLabel)).toEqual(['NVD', 'Publisher', 'CISA or another ADP', '']);
	});
	it('show EPSS as a percentage', () => {
		expect(epssPercent(0.61234)).toBe('61.2%');
		expect(epssPercent(null)).toBe('—');
	});
	it('say the page and the count under a table, never "page of rows"', () => {
		expect(subPageLine(1, 115, 'row', 'rows')).toBe('Page 1 · 115 rows');
		expect(subPageLine(3, 1234, 'statement', 'statements')).toBe('Page 3 · 1,234 statements');
		expect(subPageLine(1, 1, 'statement', 'statements')).toBe('Page 1 · 1 statement');
	});
});

const m = (o: Partial<CpeMatch>): CpeMatch => ({
	source: 'nvd', part: 'a', vendor: 'v', product: 'p', version: '', update: '', start_including: '', start_excluding: '', end_including: '', end_excluding: '', rest: '', owner: null, ...o
});
const a = (o: Partial<AffectedName>): AffectedName => ({
	vendor: 'v', product: 'p', default_status: '', version: '', less_than: '', less_than_or_equal: '', version_type: '', status: '', ...o
});

describe('the version range of a CPE match', () => {
	it('words each bound', () => {
		expect(versionRange(m({ start_including: '8.5', end_excluding: '9.8' }))).toBe('from 8.5 up to (not including) 9.8');
		expect(versionRange(m({ start_excluding: '1.0', end_including: '2.0' }))).toBe('after 1.0 up to and including 2.0');
	});
	it('shows an exact version, with its update', () => {
		expect(versionRange(m({ version: '4.4' }))).toBe('4.4');
		expect(versionRange(m({ version: '4.4', update: 'p1' }))).toBe('4.4 p1');
	});
	it('unescapes CPE backslashes', () => {
		expect(versionRange(m({ version: '1.0\\+build' }))).toBe('1.0+build');
		expect(versionRange(m({ version: '1', update: 'beta\\-2' }))).toBe('1 beta-2');
	});
	it('says all versions and no version', () => {
		expect(versionRange(m({ version: '' }))).toBe('All versions');
		expect(versionRange(m({ version: '-' }))).toBe('No version');
	});
	it('prefers bounds over a wildcard-free version of any', () => {
		expect(versionRange(m({ version: '', end_excluding: '3' }))).toBe('up to (not including) 3');
	});
});

describe('the range of an affected statement', () => {
	it('words the bounds', () => {
		expect(affectedRange(a({ version: '8.5p1', less_than: '9.8p1' }))).toBe('from 8.5p1 up to (not including) 9.8p1');
		expect(affectedRange(a({ version: '*', less_than: '9.8' }))).toBe('up to (not including) 9.8');
		expect(affectedRange(a({ version: 'unspecified', less_than_or_equal: '9.8' }))).toBe('up to and including 9.8');
		expect(affectedRange(a({ version: '1.0', less_than_or_equal: '2.0' }))).toBe('from 1.0 up to and including 2.0');
	});
	it('shows a lone version, or all versions', () => {
		expect(affectedRange(a({ version: '4.4' }))).toBe('4.4');
		expect(affectedRange(a({}))).toBe('All versions');
	});
});

describe('a CVE’s page address', () => {
	it('keeps both pagers’ pages', () => {
		expect(cveHref('CVE-2024-6387', 1, 1)).toBe('/vulnerabilities/CVE-2024-6387');
		expect(cveHref('CVE-2024-6387', 3, 1)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3');
		expect(cveHref('CVE-2024-6387', 3, 2)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&apage=2');
	});
	it('reads a page number, 1 when it is missing or junk', () => {
		expect(pageParam(new URL('http://x/?mpage=4'), 'mpage')).toBe(4);
		expect(pageParam(new URL('http://x/?mpage=zz'), 'mpage')).toBe(1);
		expect(pageParam(new URL('http://x/'), 'apage')).toBe(1);
	});
	it('names the CPE parts', () => {
		expect(['a', 'o', 'h'].map(partLabel)).toEqual(['Application', 'Operating system', 'Device']);
	});
});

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

describe('the note of a list page with no rows', () => {
	it('says "not imported yet" only when the unfiltered list is empty on the server', () => {
		expect(emptyNote('cve', 0, false, '/vulnerabilities', '/vulnerabilities')).toEqual({
			text: 'The CVE list has not been imported yet.', href: '/imports', label: 'Go to Imports'
		});
		expect(emptyNote('eol', 0, false, '/end-of-life', '/end-of-life')).toEqual({
			text: 'The end-of-life list has not been imported yet.', href: '/imports', label: 'Go to Imports'
		});
	});
	it('offers to clear the filters of a filtered empty list, on both pages', () => {
		expect(emptyNote('cve', 0, true, '/vulnerabilities?kev=1', '/vulnerabilities')).toEqual({
			text: 'No CVE matches.', href: '/vulnerabilities', label: 'Clear the filters'
		});
		expect(emptyNote('eol', 0, true, '/end-of-life?q=zz', '/end-of-life')).toEqual({
			text: 'No product matches.', href: '/end-of-life', label: 'Clear the filters'
		});
	});
	it('says a page past the last one is so and links to the first page, filtered or not', () => {
		const past = { text: 'This page is past the last one.', label: 'Go to the first page' };
		expect(emptyNote('eol', 490, false, '/end-of-life', '/end-of-life')).toEqual({ ...past, href: '/end-of-life' });
		expect(emptyNote('cve', 12, true, '/vulnerabilities?kev=1', '/vulnerabilities')).toEqual({ ...past, href: '/vulnerabilities?kev=1' });
	});
});

describe('the end-of-life link', () => {
	it('is a link only to endoflife.date', () => {
		expect(eolLink('https://endoflife.date/nginx')).toBe('https://endoflife.date/nginx');
		for (const bad of ['https://endoflife.date.evil.example/nginx', 'https://evil.example/endoflife.date', 'https://user@evil.example/', 'javascript:alert(1)', 'endoflife.date/nginx', '', 'https://www.endoflife.date/x'])
			expect(eolLink(bad)).toBe('');
	});
});
