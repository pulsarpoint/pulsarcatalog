import { describe, expect, it } from 'vitest';
import {
	PIN_LABEL, SECURITY_SCHEDULE, UNPIN_LABEL, chooseFirst, chooseThen, flipFirst, flipThen, normalSort, pinButton, sameSort, searchKind, searchQuery, shownSort, thenChoices, withSort, affectedFrom, affectedPendingNote, affectedRange, conditionText, matchVersions, nameQualifiers, platformsText, refusedParts, securityScheduleLine, cleanVulnFilters, cveHref, emptyNote, emptyVulnFilters, eolFiltersFromURL, eolLink, eolHref, eolParams, releaseState, epssPercent, feedCards, focusReopens, nameChips, nameHrefs, namesCard, namesNotBuilt, nextRow, pageParam, panelBox, panelColumns, panelFit, plainClick, partLabel, pickProduct, pickVendor, productLabel, removeProduct, removeVendor, scoreSourceLabel, severityLabel, sortHead, sortWords, subPageLine, versionRange, vulnFiltersFromURL, vulnParams, vulnsHref
} from './security';
import type { VulnSort } from './security';
import type { AffectedName, BackupRun, Condition, ConditionName, CpeMatch, CpeRefused, EolRelease, FilterNames, ImportList, SecurityFeed, SecurityFeedName, SecurityNames } from './types';

const run = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });
const feed = (name: SecurityFeedName, r: BackupRun | null): SecurityFeed => ({ feed: name, run: r, version: '', imported_at: null, counts: {}, checked_at: null });
const neverBuilt: SecurityNames = { run: null, built: false, cvelist_version: '', nvd_version: '', built_at: null, counts: {} };
const list = (security: SecurityFeed[], names: SecurityNames = neverBuilt): ImportList => ({
	items: [], page: 1, page_size: 50, has_more: false, total: 0, sources: [], registry: { configured: true, check: null }, security, security_scheduled: true,
	security_names: names
});
const at = (t: string) => t.slice(11, 16);

describe('the security list cards', () => {
	it('are the eight lists in the server’s order, with their titles and sources', () => {
		const all: SecurityFeedName[] = ['cvelist', 'nvd', 'kev', 'epss', 'eol', 'exploitdb', 'metasploit', 'pocgithub'];
		const cards = feedCards(list(all.map((n) => feed(n, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(all);
		expect(cards.map((c) => c.title)).toEqual(['CVE list', 'NVD', 'CISA KEV', 'EPSS', 'End of life', 'Exploit-DB', 'Metasploit', 'PoC-in-GitHub']);
		expect(cards.map((c) => c.from)).toEqual([
			'cve.org, midnight archive and hourly deltas',
			'nvd.nist.gov, yearly files and modified feed',
			'Known exploited vulnerabilities',
			'Probability of exploitation, FIRST',
			'endoflife.date',
			'Public exploits, exploit-database on GitLab',
			'Modules of the Metasploit Framework',
			'Repositories that claim a proof of concept'
		]);
	});
	it('include the three exploit lists, each with a card', () => {
		const names: SecurityFeedName[] = ['exploitdb', 'metasploit', 'pocgithub'];
		const cards = feedCards(list(names.map((n) => feed(n, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(names);
		expect(cards.map((c) => c.title)).toEqual(['Exploit-DB', 'Metasploit', 'PoC-in-GitHub']);
		expect(cards.every((c) => c.from !== '')).toBe(true);
	});
	it('end with when the list was last read well, whenever that is known, and not otherwise', () => {
		const read = (r: BackupRun | null, checked: string | null) => ({ ...feed('kev', r), checked_at: checked });
		const [ok, failed, never, running] = feedCards(
			list([
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries' }), '2026-12-10T10:01:00Z'),
				read(run({ finished_at: '2026-12-11T11:01:00Z', error: 'the download broke' }), '2026-12-10T10:01:00Z'),
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries' }), null),
				read(run({ running: true }), '2026-12-09T09:00:00Z')
			]),
			at
		);
		expect(ok.line).toBe('Last run 10:00: 412 entries. Last read 10:01.');
		expect(failed.line).toBe('The import of 10:00 failed: the download broke. Last read 10:01.');
		expect(never.line).toBe('Last run 10:00: 412 entries.');
		expect(running.line).toBe('Importing since 10:00. Last read 09:00.');
		expect(never.line).not.toContain('Last read');
	});
	it('give the last read a sentence of its own after the longest wait for data, and after a run cut off or none', () => {
		const read = (r: BackupRun | null) => ({ ...feed('kev', r), checked_at: '2026-12-10T10:01:00Z' });
		const [ok, failed, cut, none] = feedCards(
			list([
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries; longest wait for data 307 ms' })),
				read(run({ finished_at: '2026-12-11T11:01:00Z', error: 'the download broke', result: 'longest wait for data 1,307 ms' })),
				read(run({})),
				read(null)
			]),
			at
		);
		expect(ok.line).toBe('Last run 10:00: 412 entries; longest wait for data 307 ms. Last read 10:01.');
		expect(failed.line).toBe('The import of 10:00 failed: the download broke. The longest wait for data was 1,307 ms. Last read 10:01.');
		expect(cut.line).toBe('The import of 10:00 was cut off by a stop of the service. Last read 10:01.');
		expect(none.line).toBe('Not imported yet. Last read 10:01.');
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
		expect(SECURITY_SCHEDULE).toBe('The service checks the CVE list and NVD every hour, and imports the other lists once a day.');
		expect(securityScheduleLine(list([]))).toBe('The service checks the CVE list and NVD every hour, and imports the other lists once a day.');
	});
	it('say when the automatic import is off on this machine', () => {
		expect(securityScheduleLine({ ...list([]), security_scheduled: false })).toBe('The automatic import is off on this machine. Use Import now.');
	});
});

describe('the names for search card', () => {
	const card = (names: SecurityNames) => namesCard(list([], names), at);
	it('says it was never built', () => {
		expect(card(neverBuilt)).toEqual({ title: 'Names for search', from: 'Built from the CVE list and NVD', line: 'Not built yet.', failed: false, disabled: '' });
	});
	it('shows the step a running build is at, and cannot be started again', () => {
		const c = card({ ...neverBuilt, run: run({ running: true, result: 'reading the names' }) });
		expect(c.line).toBe('Building since 10:00: reading the names.');
		expect(c.disabled).toBe('The build is running.');
		expect(c.failed).toBe(false);
	});
	it('says a failed build in the failed style', () => {
		const c = card({ ...neverBuilt, run: run({ finished_at: '2026-12-10T10:01:00Z', error: 'the disk is full' }) });
		expect(c.line).toBe('The build of 10:00 failed: the disk is full.');
		expect(c.failed).toBe(true);
		expect(c.disabled).toBe('');
	});
	it('says a build cut off by a stop', () => {
		expect(card({ ...neverBuilt, run: run({}) }).line).toBe('The build of 10:00 was cut off by a stop of the service.');
	});
	it('says what the last build counted', () => {
		const c = card({
			run: run({ finished_at: '2026-12-10T10:01:00Z', result: '1,501,825 pairs, 209,738 names, 55,879 vendors' }),
			built: true, cvelist_version: 'a', nvd_version: 'b', built_at: '2026-12-10T10:01:00Z', counts: { vendors: 55879, names: 209738, pairs: 1501825 }
		});
		expect(c.line).toBe('Last run 10:00: 1,501,825 pairs, 209,738 names, 55,879 vendors.');
		expect(c.failed).toBe(false);
	});
	it('says a run that built nothing without a colon', () => {
		expect(card({ ...neverBuilt, run: run({ finished_at: '2026-12-10T10:01:00Z' }) }).line).toBe('Last run 10:00.');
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
		const f = { q: 'x', severity: 'high', kev: true, linked: true, exploit: '3', product: 'nginx', vendors: ['f5'], vproduct: 'nginx', sort: 'epss', dir: 'asc', then: '', thendir: '' };
		const p = vulnParams(f, 1);
		expect(p.toString()).toBe('q=x&severity=high&kev=1&linked=1&exploit=3&product=nginx&vendor=f5&vproduct=nginx&sort=epss&dir=asc');
		expect(vulnFiltersFromURL(new URL('http://x/?' + p))).toEqual(f);
	});
	it('reads and writes the exploit level, and reads a value outside 1 to 4 as none', () => {
		const f = vulnFiltersFromURL(new URL('http://x/vulnerabilities?exploit=2'));
		expect(f).toEqual({ ...emptyVulnFilters, exploit: '2' });
		expect(vulnsHref(f, 1)).toBe('/vulnerabilities?exploit=2');
		for (const bad of ['0', '5', 'x', '', '-1', '1.5']) {
			expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?exploit=' + bad)).exploit).toBe('');
		}
	});
	it('reads every vendor and the product, and no longer the CPE filter', () => {
		const f = vulnFiltersFromURL(new URL('http://x/vulnerabilities?vendor=a&vendor=b&vproduct=x&cpe_vendor=z&cpe_product=y&cpe_part=a'));
		expect(f).toEqual({ ...emptyVulnFilters, vendors: ['a', 'b'] });
		expect(f).not.toHaveProperty('cpe_vendor');
	});
	it('writes one vendor per key', () => {
		const f = { ...emptyVulnFilters, vendors: ['apache', 'f5'] };
		expect(vulnsHref(f, 1)).toBe('/vulnerabilities?vendor=apache&vendor=f5');
		expect(vulnFiltersFromURL(new URL('http://x' + vulnsHref(f, 1)))).toEqual(f);
	});
	it('writes a product of no vendor as vproduct alone', () => {
		const f = { ...emptyVulnFilters, vproduct: 'widget' };
		expect(vulnsHref(f, 1)).toBe('/vulnerabilities?vproduct=widget');
		expect(vulnFiltersFromURL(new URL('http://x' + vulnsHref(f, 1)))).toEqual(f);
	});
});

describe('a sortable column’s header', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	it('shows the publication date, newest first, as the order of a plain list', () => {
		expect(sortHead(f({}), 'published').order).toBe('descending');
		for (const col of ['severity', 'epss', 'cve'] as const) expect(sortHead(f({}), col).order).toBe('none');
	});
	it('orders by a column, highest first, on the first press', () => {
		expect(sortHead(f({}), 'severity')).toEqual({ order: 'none', href: '/vulnerabilities?sort=severity&dir=desc', hint: 'Highest score first; CVEs without a score come last', second: false });
		expect(sortHead(f({ sort: 'epss', dir: 'asc' }), 'cve')).toEqual({ order: 'none', href: '/vulnerabilities?sort=cve&dir=desc', hint: 'Highest id first', second: false });
		// the address says the sort also when it is the built-in one
		expect(sortHead(f({ sort: 'cve' }), 'published')).toEqual({ order: 'none', href: '/vulnerabilities?sort=published&dir=desc', hint: 'Newest first', second: false });
	});
	it('turns the order round on a press of the column the list is ordered by', () => {
		expect(sortHead(f({ sort: 'epss' }), 'epss')).toEqual({ order: 'descending', href: '/vulnerabilities?sort=epss&dir=asc', hint: 'Lowest EPSS first; CVEs without an EPSS score come last', second: false });
		expect(sortHead(f({ sort: 'epss', dir: 'asc' }), 'epss')).toEqual({ order: 'ascending', href: '/vulnerabilities?sort=epss&dir=desc', hint: 'Highest EPSS first; CVEs without an EPSS score come last', second: false });
		expect(sortHead(f({}), 'published')).toEqual({ order: 'descending', href: '/vulnerabilities?sort=published&dir=asc', hint: 'Oldest first', second: false });
		expect(sortHead(f({ sort: 'published', dir: 'asc' }), 'published')).toEqual({ order: 'ascending', href: '/vulnerabilities?sort=published&dir=desc', hint: 'Newest first', second: false });
	});
	it('keeps the filters and goes to page 1', () => {
		expect(sortHead(f({ q: 'CVE-2024', kev: true, vendors: ['f5'] }), 'severity').href).toBe('/vulnerabilities?q=CVE-2024&kev=1&vendor=f5&sort=severity&dir=desc');
	});
});

describe('the vulnerabilities filters the API takes', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	it('keep the known values and a product of one vendor', () => {
		const whole = f({ severity: 'unscored', sort: 'epss', vendors: ['redhat'], vproduct: 'x' });
		expect(cleanVulnFilters(whole)).toEqual(whole);
	});
	it('drop a product named with two or more vendors', () => {
		expect(cleanVulnFilters(f({ vendors: ['a', 'b'], vproduct: 'x' }))).toEqual(f({ vendors: ['a', 'b'] }));
	});
	it('drop empty and repeated vendors', () => {
		expect(cleanVulnFilters(f({ vendors: ['', 'a', 'a'] }))).toEqual(f({ vendors: ['a'] }));
	});
	it('drop an unknown severity, sort or direction', () => {
		expect(cleanVulnFilters(f({ severity: 'extreme', sort: 'random', dir: 'up', q: 'CVE-2024' }))).toEqual(f({ q: 'CVE-2024' }));
	});
	it('keep every sort and the ascending direction', () => {
		for (const sort of ['published', 'severity', 'epss', 'cve']) {
			expect(cleanVulnFilters(f({ sort, dir: 'asc' }))).toEqual(f({ sort, dir: 'asc' }));
		}
	});
	it('keep the defaults’ own names as written: the address says the sort a press chose', () => {
		expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?sort=published&dir=desc'))).toEqual(f({ sort: 'published', dir: 'desc' }));
		expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?sort=published&dir=asc'))).toEqual(f({ sort: 'published', dir: 'asc' }));
	});
	it('take an address with no sort as "my default": a direction or a second level without a sort is dropped', () => {
		expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?dir=asc&then=severity&thendir=asc'))).toEqual(f({}));
	});
	it('keep a second level and drop one the API would refuse', () => {
		const url = (q: string) => vulnFiltersFromURL(new URL('http://x/vulnerabilities?' + q));
		expect(url('sort=published&dir=desc&then=severity&thendir=asc')).toEqual(f({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'asc' }));
		expect(url('sort=severity&then=severity&thendir=asc')).toEqual(f({ sort: 'severity' }));
		expect(url('sort=cve&then=severity')).toEqual(f({ sort: 'cve' }));
		expect(url('sort=epss&then=title&thendir=asc')).toEqual(f({ sort: 'epss' }));
		expect(url('sort=epss&then=cve&thendir=up')).toEqual(f({ sort: 'epss', then: 'cve' }));
		expect(url('sort=epss&thendir=asc')).toEqual(f({ sort: 'epss' }));
	});
	it('are cleaned as the address is read', () => {
		expect(vulnFiltersFromURL(new URL('http://x/vulnerabilities?vendor=&vendor=a&vendor=b&vproduct=x&kev=1'))).toEqual(f({ vendors: ['a', 'b'], kev: true }));
	});
});

describe('picking a name', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	it('adds a vendor once, keeping the other filters', () => {
		const one = pickVendor(f({ kev: true }), 'apache');
		expect(one).toEqual(f({ kev: true, vendors: ['apache'] }));
		expect(pickVendor(one, 'apache')).toEqual(one);
		expect(pickVendor(one, 'f5')).toEqual(f({ kev: true, vendors: ['apache', 'f5'] }));
	});
	it('puts a vendor in the place of a product', () => {
		expect(pickVendor(f({ vendors: ['f5'], vproduct: 'nginx' }), 'apache')).toEqual(f({ vendors: ['apache'] }));
		expect(pickVendor(f({ vproduct: 'widget' }), 'apache')).toEqual(f({ vendors: ['apache'] }));
	});
	it('puts a product in the place of the vendors', () => {
		expect(pickProduct(f({ vendors: ['a', 'b'], linked: true }), 'f5', 'nginx')).toEqual(f({ vendors: ['f5'], vproduct: 'nginx', linked: true }));
	});
	it('picks a product of no vendor', () => {
		expect(pickProduct(f({ vendors: ['a'] }), '', 'widget')).toEqual(f({ vproduct: 'widget' }));
	});
	it('removes one vendor, or the product with its vendor', () => {
		expect(removeVendor(f({ vendors: ['a', 'b'], kev: true }), 'a')).toEqual(f({ vendors: ['b'], kev: true }));
		expect(removeProduct(f({ vendors: ['f5'], vproduct: 'nginx', kev: true }))).toEqual(f({ kev: true }));
	});
	it('never leaves a product without the vendor it was named with', () => {
		expect(removeVendor(f({ vendors: ['f5'], vproduct: 'nginx' }), 'f5')).toEqual(emptyVulnFilters);
	});
});

describe('the chips of the name filters', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	const names = (o: Partial<FilterNames>): FilterNames => ({ built: true, vendors: [], product: null, ...o });
	it('are none without a name filter', () => {
		expect(nameChips(f({ kev: true }), names({}))).toEqual([]);
	});
	it('are one per vendor, labelled by the shown spelling, falling back to the key', () => {
		const chips = nameChips(f({ vendors: ['apache', 'f5'], kev: true }), names({ vendors: [{ key: 'apache', name: 'Apache Software Foundation' }] }));
		expect(chips.map((c) => c.label)).toEqual(['Apache Software Foundation', 'f5']);
		expect(chips.map((c) => c.remove)).toEqual([f({ vendors: ['f5'], kev: true }), f({ vendors: ['apache'], kev: true })]);
	});
	it('are one "vendor · product" chip for a product', () => {
		const chips = nameChips(
			f({ vendors: ['f5'], vproduct: 'nginx', severity: 'high' }),
			names({ vendors: [{ key: 'f5', name: 'F5' }], product: { vendor_key: 'f5', vendor: 'F5', product_key: 'nginx', product: 'NGINX' } })
		);
		expect(chips).toEqual([{ label: 'F5 · NGINX', remove: f({ severity: 'high' }) }]);
	});
	it('show a product of no vendor alone, and the keys without spellings', () => {
		expect(nameChips(f({ vproduct: 'widget' }), names({})).map((c) => c.label)).toEqual(['widget']);
		expect(nameChips(f({ vendors: ['f5'], vproduct: 'nginx' }), names({})).map((c) => c.label)).toEqual(['f5 · nginx']);
	});
});

describe('a click on a suggestion', () => {
	const click = { button: 0, metaKey: false, ctrlKey: false, shiftKey: false, altKey: false };
	it('is a pick when it is a plain primary click (Enter on a focused row is one)', () => {
		expect(plainClick(click)).toBe(true);
	});
	it('is no pick when it opens the address elsewhere', () => {
		expect(plainClick({ ...click, button: 1 })).toBe(false);
		for (const k of ['metaKey', 'ctrlKey', 'shiftKey', 'altKey']) expect(plainClick({ ...click, [k]: true })).toBe(false);
	});
});

describe('the height of the suggestions panel', () => {
	it('is the room between its top and the bottom of the window, less the margin', () => {
		expect(panelFit(380, 800, 16, 160)).toEqual({ maxHeight: 404, intoView: false });
	});
	it('keeps the minimum when there is less room, and asks to be brought into view', () => {
		expect(panelFit(700, 800, 16, 160)).toEqual({ maxHeight: 160, intoView: true });
		expect(panelFit(900, 800, 16, 160)).toEqual({ maxHeight: 160, intoView: true });
	});
	it('fits exactly at the minimum without scrolling the page', () => {
		expect(panelFit(624, 800, 16, 160)).toEqual({ maxHeight: 160, intoView: false });
	});
});

describe('the line that the names are not built', () => {
	const built = { built: true, vendors: [], product: null };
	const notBuilt = { ...built, built: false };
	it('shows above a list filtered by a vendor or a product while nothing is built', () => {
		expect(namesNotBuilt({ ...emptyVulnFilters, vendors: ['linux'] }, notBuilt)).toBe(true);
		expect(namesNotBuilt({ ...emptyVulnFilters, vproduct: 'widget' }, notBuilt)).toBe(true);
	});
	it('does not show without a name filter, or once the names are built', () => {
		expect(namesNotBuilt({ ...emptyVulnFilters, kev: true }, notBuilt)).toBe(false);
		expect(namesNotBuilt({ ...emptyVulnFilters, vendors: ['linux'] }, built)).toBe(false);
	});
});

describe('the place and width of the suggestions panel', () => {
	it('starts under the field when the room to its right holds the width it wants', () => {
		expect(panelBox(500, 300, 1400, 768)).toEqual({ offset: 0, width: 768 });
	});
	it('moves left, never past the card, when the room to the right is too small', () => {
		expect(panelBox(700, 300, 1200, 768)).toEqual({ offset: -268, width: 768 });
		expect(panelBox(700, 300, 1000, 768)).toEqual({ offset: -400, width: 700 });
	});
	it('is never wider than the card', () => {
		expect(panelBox(32, 16, 374, 10_000)).toEqual({ offset: -16, width: 358 });
	});
});

describe('the columns of the suggestions panel', () => {
	it('are two, Vendors and Products, when the panel is at least 640 px wide', () => {
		expect(panelColumns(896)).toBe(2);
		expect(panelColumns(640)).toBe(2);
	});
	it('stack below it (a narrow window, or the sidebar beside a 768 px window)', () => {
		expect(panelColumns(639)).toBe(1);
		expect(panelColumns(440)).toBe(1);
	});
});

describe('the arrow keys in the suggestions', () => {
	it('go down from the field (-1) to the first row and on, and stay on the last', () => {
		expect(nextRow(-1, 20, 'ArrowDown')).toBe(0);
		expect(nextRow(0, 20, 'ArrowDown')).toBe(1);
		expect(nextRow(19, 20, 'ArrowDown')).toBe(19);
	});
	it('go up row by row, from the first row back to the field, and stay in the field', () => {
		expect(nextRow(5, 20, 'ArrowUp')).toBe(4);
		expect(nextRow(0, 20, 'ArrowUp')).toBe(-1);
		expect(nextRow(-1, 20, 'ArrowUp')).toBe(-1);
	});
	it('stay in the field when there is no row', () => {
		expect(nextRow(-1, 0, 'ArrowDown')).toBe(-1);
	});
});

describe('a focus on the field', () => {
	it('opens the panel again when it comes from outside the field and its rows, with text in the field', () => {
		expect(focusReopens('server', false)).toBe(true);
	});
	it('does not when it comes back from a row (Escape on a row closes the panel and returns the focus)', () => {
		expect(focusReopens('server', true)).toBe(false);
	});
	it('does not with a blank field', () => {
		expect(focusReopens('  ', false)).toBe(false);
	});
});

describe('the label of a product', () => {
	it('names its vendor, or stands alone without one', () => {
		expect(productLabel({ vendor: 'F5', product: 'NGINX' })).toBe('F5 · NGINX');
		expect(productLabel({ vendor: '', product: 'widget' })).toBe('widget');
	});
});

describe('the name links of a CVE’s rows', () => {
	it('filter by the vendor, and by the vendor and the product', () => {
		expect(nameHrefs({ vendor_key: 'f5', product_key: 'nginx' })).toEqual({
			vendor: '/vulnerabilities?vendor=f5', product: '/vulnerabilities?vendor=f5&vproduct=nginx'
		});
	});
	it('are no link for an empty key', () => {
		expect(nameHrefs({ vendor_key: '', product_key: '' })).toEqual({ vendor: '', product: '' });
		expect(nameHrefs({ vendor_key: 'f5', product_key: '' })).toEqual({ vendor: '/vulnerabilities?vendor=f5', product: '' });
	});
	it('filter a product of no vendor by the product alone', () => {
		expect(nameHrefs({ vendor_key: '', product_key: 'widget' })).toEqual({ vendor: '', product: '/vulnerabilities?vproduct=widget' });
	});
	it('escape the keys', () => {
		expect(nameHrefs({ vendor_key: 'a&b', product_key: 'c d' }).product).toBe('/vulnerabilities?vendor=a%26b&vproduct=c+d');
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
	source: 'nvd', part: 'a', vendor: 'v', product: 'p', vendor_key: 'v', product_key: 'p', version: '', update: '', start_including: '', start_excluding: '', end_including: '', end_excluding: '', rest: '', owner: null, condition: null, affected_entry: null, pending: false, ...o
});
const a = (o: Partial<AffectedName>): AffectedName => ({
	vendor: 'v', product: 'p', vendor_key: 'v', product_key: 'p', default_status: '', version: '', less_than: '', less_than_or_equal: '', version_type: '', status: '', source: 'cna', entry_ord: 0, container: '', platforms: [], changes: [], pending: false, ...o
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

const cn = (o: Partial<ConditionName>): ConditionName => ({
	part: 'o', vendor: 'microsoft', product: 'windows', version: '', update: '', start_including: '', start_excluding: '', end_including: '', end_excluding: '', rest: '', ...o
});
const cond = (groups: { names: ConditionName[]; more?: number }[], unclear = false): Condition => ({
	groups: groups.map((g) => ({ names: g.names, more: g.more ?? 0 })), unclear
});

describe('the condition of a CPE match', () => {
	it('is empty for no condition', () => {
		expect(conditionText(null)).toBe('');
	});
	it('says the running-on condition', () => {
		expect(conditionText(cond([{ names: [cn({ product: 'windows_10', version: '-' }), cn({ product: 'windows_11', version: '-' })] }]))).toBe(
			'Only when running on or with: microsoft windows_10, microsoft windows_11'
		);
	});
	it('joins two groups, with the names left out counted', () => {
		expect(conditionText(cond([{ names: [cn({})] }, { names: [cn({ vendor: 'intel', product: 'core_i7' })], more: 3 }]))).toBe(
			'Only when running on or with: microsoft windows; and with: intel core_i7 and 3 more'
		);
	});
	it('says when it is unclear', () => {
		expect(conditionText(cond([], true))).toBe('Only under a further condition this page cannot spell out.');
	});
	it('is unclear, never empty, when it names no group', () => {
		expect(conditionText(cond([]))).toBe('Only under a further condition this page cannot spell out.');
	});
	it('shows a version only when the name has one', () => {
		expect(conditionText(cond([{ names: [cn({ version: '*' }), cn({ product: 'windows_10', version: '1809' })] }]))).toBe(
			'Only when running on or with: microsoft windows, microsoft windows_10 1809'
		);
	});
	it('is unclear, never an empty name, when a name has no part, vendor or product', () => {
		const unclear = 'Only under a further condition this page cannot spell out.';
		expect(conditionText(cond([{ names: [cn({ part: '', vendor: '', product: '' })] }]))).toBe(unclear);
		expect(conditionText(cond([{ names: [cn({}), cn({ part: '' })] }]))).toBe(unclear);
		expect(conditionText(cond([{ names: [cn({})] }, { names: [cn({ vendor: '' })] }]))).toBe(unclear);
		expect(conditionText(cond([{ names: [cn({ product: '' })] }]))).toBe(unclear);
	});
	it('keeps a required name’s update and architecture', () => {
		const win7 = { product: 'windows_7', version: '-', update: 'sp1', rest: '*:*:*:*:x64:*' };
		expect(conditionText(cond([{ names: [cn(win7)] }]))).toBe('Only when running on or with: microsoft windows_7 sp1 (x64)');
		expect(conditionText(cond([{ names: [cn({ ...win7, update: '', rest: '' })] }]))).toBe('Only when running on or with: microsoft windows_7');
		expect(conditionText(cond([{ names: [cn({ ...win7, version: '6.1' })] }]))).toBe('Only when running on or with: microsoft windows_7 6.1 sp1 (x64)');
		expect(conditionText(cond([{ names: [cn({ end_excluding: '10.0', update: '', rest: 'enterprise:*:*:*:x86:*' })] }]))).toBe(
			'Only when running on or with: microsoft windows up to (not including) 10.0 (enterprise, x86)'
		);
	});
	it('writes the update of a name with a bound apart from the bound', () => {
		expect(conditionText(cond([{ names: [cn({ end_excluding: '10.0', update: 'sp1', rest: '*:*:*:*:x64:*' })] }]))).toBe(
			'Only when running on or with: microsoft windows up to (not including) 10.0, update: sp1 (x64)'
		);
		expect(conditionText(cond([{ names: [cn({ start_including: '6.0', update: 'sp1' })] }]))).toBe(
			'Only when running on or with: microsoft windows from 6.0, update: sp1'
		);
	});
	it('words the versions of a name that has a bound', () => {
		const n = cn({ product: 'linux_kernel', end_excluding: '5.10' });
		expect(conditionText(cond([{ names: [n] }])).endsWith(' ' + versionRange(n))).toBe(true);
		expect(versionRange(n)).toBe('up to (not including) 5.10');
	});
});

describe('the qualifiers of a required name', () => {
	it('are its update, then its other attributes in parentheses', () => {
		expect(nameQualifiers(cn({ update: 'sp1', rest: '*:*:*:*:x64:*' }))).toBe('sp1 (x64)');
		expect(nameQualifiers(cn({ update: 'sp1' }))).toBe('sp1');
		expect(nameQualifiers(cn({ rest: 'enterprise:*:*:*:x86:*' }))).toBe('(enterprise, x86)');
		expect(nameQualifiers(cn({ rest: 'a:b:c:d:e:f' }))).toBe('(a, b, c, d, e, f)');
	});
	it('are nothing for any, none or empty', () => {
		expect(nameQualifiers(cn({}))).toBe('');
		expect(nameQualifiers(cn({ update: '*', rest: '*:*:*:*:*:*' }))).toBe('');
	});
	it('say none (NA) in the place of the update and of each other attribute', () => {
		expect(nameQualifiers(cn({ update: '-', rest: '-:*:*:*:*:*' }))).toBe('update: none (no edition)');
		expect(nameQualifiers(cn({ rest: '-:*:*:*:x64:*' }))).toBe('(no edition, x64)');
		expect(nameQualifiers(cn({ rest: '-:-:-:-:-:-' }))).toBe(
			'(no edition, no language, no software edition, no target software, no target hardware, no other attribute)'
		);
		expect(conditionText(cond([{ names: [cn({ vendor: 'samsung', product: 'android', version: '16.0', update: '-' })] }]))).toBe(
			'Only when running on or with: samsung android 16.0, update: none'
		);
		expect(conditionText(cond([{ names: [cn({ product: 'windows_7', version: '-', update: '-' })] }]))).toBe(
			'Only when running on or with: microsoft windows_7, update: none'
		);
		expect(conditionText(cond([{ names: [cn({ end_excluding: '10.0', update: '-' })] }]))).toBe(
			'Only when running on or with: microsoft windows up to (not including) 10.0, update: none'
		);
		expect(conditionText(cond([{ names: [cn({ end_excluding: '10.0', update: '-', rest: '-:*:*:*:x64:*' })] }]))).toBe(
			'Only when running on or with: microsoft windows up to (not including) 10.0, update: none (no edition, x64)'
		);
	});
	it('split on unescaped colons only, and unescape', () => {
		expect(nameQualifiers(cn({ rest: '*:*:*:foo\\:bar:*:*' }))).toBe('(foo:bar)');
		expect(nameQualifiers(cn({ update: 'beta\\-2' }))).toBe('beta-2');
		expect(conditionText(cond([{ names: [cn({ rest: '*:*:*:foo\\:bar:*:*' })] }]))).toBe('Only when running on or with: microsoft windows (foo:bar)');
		expect(conditionText(cond([{ names: [cn({ rest: '-:*:*:*:*:*' })] }]))).toBe('Only when running on or with: microsoft windows (no edition)');
	});
});

describe('the versions of a CPE match', () => {
	it('never says all versions for a name from a publisher entry', () => {
		expect(matchVersions(m({ affected_entry: 1 }))).toBe("See publisher's version restrictions");
	});
	it('says all versions for a name of its own', () => {
		expect(matchVersions(m({ affected_entry: null }))).toBe('All versions');
	});
	it('shows the version a name from an entry has', () => {
		expect(matchVersions(m({ affected_entry: 1, version: '1.18.0' }))).toBe('1.18.0');
	});
	it('says no version for a name from an entry whose version is NA', () => {
		expect(matchVersions(m({ affected_entry: 1, version: '-' }))).toBe('No version');
	});
	it('keeps the row’s own update when the words alone would drop it', () => {
		expect(matchVersions(m({ version: '-', update: 'sp1' }))).toBe('No version, update: sp1');
		expect(matchVersions(m({ version: '', update: 'sp1', affected_entry: null }))).toBe('All versions, update: sp1');
		expect(matchVersions(m({ end_excluding: '10.0', update: 'sp1' }))).toBe('up to (not including) 10.0, update: sp1');
		expect(matchVersions(m({ version: '6.1', update: 'sp1' }))).toBe('6.1 sp1');
		expect(matchVersions(m({ affected_entry: 1, update: 'sp1' }))).toBe("See publisher's version restrictions, update: sp1");
		expect(matchVersions(m({ version: '*', update: 'beta\\-2' }))).toBe('All versions, update: beta-2');
		expect(matchVersions(m({ version: '-', update: '-' }))).toBe('No version, update: none');
		expect(matchVersions(m({ version: '', update: '*' }))).toBe('All versions');
		expect(matchVersions(m({ pending: true, update: 'sp1' }))).toBe('Applicability data pending reimport');
	});
	it('says the update is none, also after an exact version', () => {
		expect(matchVersions(m({ version: '1.0', update: '-' }))).toBe('1.0, update: none');
		expect(matchVersions(m({ version: '-', update: '-' }))).toBe('No version, update: none');
		expect(matchVersions(m({ version: '', update: '-' }))).toBe('All versions, update: none');
		expect(matchVersions(m({ end_excluding: '10.0', update: '-' }))).toBe('up to (not including) 10.0, update: none');
		expect(matchVersions(m({ affected_entry: 1, update: '-' }))).toBe("See publisher's version restrictions, update: none");
		expect(matchVersions(m({ pending: true, update: '-' }))).toBe('Applicability data pending reimport');
	});
	it('says the data is pending, never all versions, for a row not read since the upgrade', () => {
		expect(matchVersions(m({ pending: true, affected_entry: null }))).toBe('Applicability data pending reimport');
		expect(matchVersions(m({ pending: true, affected_entry: null }))).not.toBe('All versions');
		expect(matchVersions(m({ pending: true, version: '1.18.0' }))).toBe('Applicability data pending reimport');
		expect(matchVersions(m({ pending: true, end_excluding: '2.0' }))).toBe('Applicability data pending reimport');
	});
});

describe('the note of the affected card', () => {
	it('is empty when the record was read since the upgrade', () => {
		expect(affectedPendingNote(false)).toBe('');
	});
	it('says the record was not read since the upgrade, with or without rows', () => {
		expect(affectedPendingNote(true)).toBe(
			'This record has not been read since the last upgrade: what is shown here may be incomplete until it is imported again.'
		);
	});
});

describe('the platforms of an affected statement', () => {
	it('are empty for none', () => {
		expect(platformsText([])).toBe('');
	});
	it('list up to five', () => {
		expect(platformsText(['A', 'B', 'C'])).toBe('A, B, C');
	});
	it('count the rest after five', () => {
		expect(platformsText(['A', 'B', 'C', 'D', 'E', 'F'])).toBe('A, B, C, D, E and 1 more');
	});
});

describe('where an affected statement came from', () => {
	it('is empty for the publisher', () => {
		expect(affectedFrom(a({ source: 'cna' }))).toBe('');
	});
	it('names the ADP container, or says an ADP', () => {
		expect(affectedFrom(a({ source: 'adp', container: 'CISA-ADP' }))).toBe('added by CISA-ADP');
		expect(affectedFrom(a({ source: 'adp', container: '' }))).toBe('added by an ADP');
	});
});

describe('the changes of an affected statement', () => {
	it('end its range, in order', () => {
		const r = affectedRange(a({ version: '1.0', changes: [{ at: '1.5', status: 'unaffected' }, { at: '1.8', status: 'affected' }] }));
		expect(r.endsWith('; from 1.5: unaffected; from 1.8: affected')).toBe(true);
		expect(r).toBe('1.0; from 1.5: unaffected; from 1.8: affected');
	});
	it('say once that a change could not be read', () => {
		const r = affectedRange(a({ version: '1.0', changes: [{ at: '', status: 'x' }, { at: '', status: 'y' }] }));
		expect(r).toBe('1.0; with changes that could not be read');
	});
});

describe('a CVE’s page address', () => {
	it('keeps both pagers’ pages', () => {
		expect(cveHref('CVE-2024-6387', 1, 1)).toBe('/vulnerabilities/CVE-2024-6387');
		expect(cveHref('CVE-2024-6387', 3, 1)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3');
		expect(cveHref('CVE-2024-6387', 3, 2)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&apage=2');
		expect(cveHref('CVE-2024-6387', 1, 1, 1)).toBe('/vulnerabilities/CVE-2024-6387?gpage=1');
		expect(cveHref('CVE-2024-6387', 3, 2, 4)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&apage=2&gpage=4');
		expect(cveHref('CVE-2024-6387', 3, 1, 0)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3');
		// "Show first 10" of the paged GitHub view: the short view, the other lists' pages kept
		expect(cveHref('CVE-2024-6387', 3, 2, 0)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&apage=2');
	});
	it('keeps the Nuclei templates’ page, npage, last', () => {
		expect(cveHref('CVE-2024-6387', 1, 1, 0, 1)).toBe('/vulnerabilities/CVE-2024-6387');
		expect(cveHref('CVE-2024-6387', 1, 1, 0, 2)).toBe('/vulnerabilities/CVE-2024-6387?npage=2');
		expect(cveHref('CVE-2024-6387', 3, 2, 4, 5)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&apage=2&gpage=4&npage=5');
		expect(cveHref('CVE-2024-6387', 3, 1, 0, 2)).toBe('/vulnerabilities/CVE-2024-6387?mpage=3&npage=2');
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

describe('the CPE names that could not be read', () => {
	const r = (criteria: string, vulnerable = true): CpeRefused => ({ source: 'nvd', container: '', vulnerable, criteria });
	const one = '1 CPE name of this CVE could not be read and is not listed:';
	const many = (n: number) => `${n} CPE names of this CVE could not be read and are not listed:`;
	const name = (text: string, requirement = false) => ({ text, requirement });
	it('are nothing when there are none', () => {
		expect(refusedParts([], 0)).toBeNull();
	});
	it('name one', () => {
		expect(refusedParts([r('cpe:2.3:x:bad')], 1)).toEqual({ lead: one, names: [name('cpe:2.3:x:bad')], more: 0 });
	});
	it('name several', () => {
		expect(refusedParts([r('a'), r('b'), r('c')], 3)).toEqual({ lead: many(3), names: [name('a'), name('b'), name('c')], more: 0 });
	});
	it('name five, then count the rest', () => {
		const seven = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((c) => r(c));
		expect(refusedParts(seven, 7)).toEqual({ lead: many(7), names: ['a', 'b', 'c', 'd', 'e'].map((c) => name(c)), more: 2 });
		expect(refusedParts(seven.slice(0, 5), 25)?.more).toBe(20);
	});
	it('say which was only a requirement', () => {
		expect(refusedParts([r('a'), r('b', false)], 2)?.names).toEqual([name('a'), name('b', true)]);
	});
	it('give a name as written', () => {
		expect(refusedParts([r('<script>alert(1)</script>')], 1)?.names).toEqual([name('<script>alert(1)</script>')]);
		expect(refusedParts([r('a, b and 40 more')], 1)).toEqual({ lead: one, names: [name('a, b and 40 more')], more: 0 });
	});
	it('replace control and bidirectional characters', () => {
		const odd = 'a\nb\u202Ec\u0000d\u007Fe\u0085f\u200Eg\u2066h\u2069i\tj';
		expect(refusedParts([r(odd)], 1)?.names[0].text).toBe('a\uFFFDb\uFFFDc\uFFFDd\uFFFDe\uFFFDf\uFFFDg\uFFFDh\uFFFDi\uFFFDj');
		expect(refusedParts([r('caf\u00e9 \u20ac')], 1)?.names[0].text).toBe('caf\u00e9 \u20ac');
	});
	it('replace every format and line or paragraph separator character', () => {
		for (const ch of ['\u061C', '\u2028', '\u2029', '\u200B', '\u200D', '\u2060', '\uFEFF', '\u00AD', '\u{E0041}']) {
			expect(refusedParts([r(`a${ch}b`)], 1)?.names[0].text, `U+${ch.codePointAt(0)?.toString(16)}`).toBe('a\uFFFDb');
		}
		expect(refusedParts([r('a\nb\u202Ec')], 1)?.names[0].text).toBe('a\uFFFDb\uFFFDc');
		const plain = 'cpe:2.3:a:\u00e9\u4e2d:x:*:(1\\:2):\u00fc';
		expect(refusedParts([r(plain)], 1)?.names[0].text).toBe(plain);
	});
});

describe('the search box', () => {
	it('takes a text that starts an id for an id', () => {
		for (const t of ['CVE-', 'cve-2024', 'Cve-2024-6387', '2024-', '2024-63', ' 2024-6387 ']) expect(searchKind(t), t).toBe('cve');
	});
	it('takes any other text for a name, and none for nothing', () => {
		for (const t of ['apache', 'cve', 'CVE2024', '2024', '20245-1', '2024-63x', 'http_server', '24-1', 'x 2024-1']) expect(searchKind(t), t).toBe('name');
		for (const t of ['', '   ']) expect(searchKind(t), JSON.stringify(t)).toBe('');
	});
	it('asks for the id filter of an id text, "CVE-" put before a year', () => {
		expect(searchQuery(' 2024-63 ')).toBe('CVE-2024-63');
		expect(searchQuery('2024-')).toBe('CVE-2024-');
		expect(searchQuery('cve-2024')).toBe('cve-2024');
		expect(searchQuery('apache')).toBe('');
		expect(searchQuery('')).toBe('');
	});
});

describe('the order the page shows', () => {
	const s = (o: Partial<VulnSort>): VulnSort => ({ sort: '', dir: '', then: '', thendir: '', ...o });
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	const pin = s({ sort: 'severity', dir: 'desc', then: 'published', thendir: 'asc' });
	it('is the address’s when it has a sort', () => {
		expect(shownSort(f({ sort: 'epss', dir: 'asc' }), pin)).toEqual({ sort: 'epss', dir: 'asc', then: '', thendir: '' });
		expect(shownSort(f({ sort: 'published', dir: 'desc' }), pin)).toEqual({ sort: 'published', dir: 'desc', then: '', thendir: '' });
	});
	it('is the pinned one for an address with no sort, else the newest first', () => {
		expect(shownSort(f({ kev: true }), pin)).toEqual(pin);
		expect(shownSort(f({}), null)).toEqual({ sort: 'published', dir: 'desc', then: '', thendir: '' });
	});
	it('is written out in full when the API is asked', () => {
		expect(vulnsHref(withSort(f({ kev: true }), shownSort(f({}), null)), 1)).toBe('/vulnerabilities?kev=1&sort=published&dir=desc');
		expect(vulnParams(withSort(f({}), shownSort(f({}), pin)), 2).toString()).toBe('sort=severity&dir=desc&then=published&thendir=asc&page=2');
	});
	it('leaves an address with no sort without one for its paging links', () => {
		expect(vulnsHref(f({ kev: true }), 2)).toBe('/vulnerabilities?kev=1&page=2');
	});
	it('names a sort in words', () => {
		expect(sortWords(s({ sort: 'published', dir: 'desc' }))).toBe('Published ↓');
		expect(sortWords(s({}))).toBe('Published ↓');
		expect(sortWords(s({ sort: 'epss', dir: 'asc' }))).toBe('EPSS ↑');
		expect(sortWords(s({ sort: 'cve', dir: 'desc' }))).toBe('CVE id ↓');
		expect(sortWords(s({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'desc' }))).toBe('Published (by day) ↓, then Severity ↓');
		expect(sortWords(s({ sort: 'severity', dir: 'asc', then: 'published', thendir: 'asc' }))).toBe('Severity ↑, then Published ↑');
	});
	it('offers the other columns as the second level', () => {
		expect(thenChoices('published').map((c) => c.value)).toEqual(['', 'severity', 'epss', 'cve']);
		expect(thenChoices('severity').map((c) => c.label)).toEqual(['—', 'Published', 'EPSS', 'CVE id']);
	});
	it('drops the second level when the first level chosen is that column, or the id', () => {
		const two = s({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'asc' });
		expect(chooseFirst(two, 'severity')).toEqual({ sort: 'severity', dir: 'desc', then: '', thendir: '' });
		expect(chooseFirst(two, 'cve')).toEqual({ sort: 'cve', dir: 'desc', then: '', thendir: '' });
		expect(chooseFirst(two, 'epss')).toEqual({ sort: 'epss', dir: 'desc', then: 'severity', thendir: 'asc' });
	});
	it('chooses a second level, newest or highest first, or none', () => {
		const one = s({ sort: 'published', dir: 'asc' });
		expect(chooseThen(one, 'epss')).toEqual({ sort: 'published', dir: 'asc', then: 'epss', thendir: 'desc' });
		expect(chooseThen(chooseThen(one, 'epss'), '')).toEqual({ sort: 'published', dir: 'asc', then: '', thendir: '' });
		expect(chooseThen(s({ sort: 'cve' }), 'epss').then).toBe('');
	});
	it('turns a direction round', () => {
		expect(flipFirst(s({ sort: 'epss' })).dir).toBe('asc');
		expect(flipFirst(s({ sort: 'epss', dir: 'asc' })).dir).toBe('desc');
		expect(flipThen(s({ sort: 'epss', then: 'cve' })).thendir).toBe('asc');
		expect(flipThen(s({ sort: 'epss' })).thendir).toBe('');
	});
	it('says a sort is pinned when it is the pinned one, an empty part counting as its default', () => {
		expect(pinButton(s({ sort: 'published', dir: 'desc' }), null)).toEqual({ pinned: false, label: 'Pin this sort as my default' });
		expect(pinButton(pin, pin)).toEqual({ pinned: true, label: 'Pinned as my default — press to unpin' });
		expect(pinButton(s({ sort: 'published', dir: 'desc' }), s({}))).toEqual({ pinned: true, label: UNPIN_LABEL });
		expect(pinButton(s({ sort: 'severity', dir: 'asc' }), pin).label).toBe(PIN_LABEL);
		expect(sameSort(normalSort(pin), pin)).toBe(true);
	});
});

describe('the headers with two levels', () => {
	const f = (o: Partial<typeof emptyVulnFilters>) => ({ ...emptyVulnFilters, ...o });
	const two = f({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'asc' });
	it('keep the second level when another column becomes the first', () => {
		expect(sortHead(two, 'epss').href).toBe('/vulnerabilities?sort=epss&dir=desc&then=severity&thendir=asc');
	});
	it('keep it when the first level’s direction turns round', () => {
		expect(sortHead(two, 'published').href).toBe('/vulnerabilities?sort=published&dir=asc&then=severity&thendir=asc');
	});
	it('drop it when its own column becomes the first, or the id does', () => {
		expect(sortHead(two, 'severity').href).toBe('/vulnerabilities?sort=severity&dir=desc');
		expect(sortHead(two, 'cve').href).toBe('/vulnerabilities?sort=cve&dir=desc');
	});
	it('mark the second level’s column', () => {
		expect(sortHead(two, 'severity').second).toBe(true);
		expect(sortHead(two, 'severity').order).toBe('none');
		expect(sortHead(two, 'epss').second).toBe(false);
		expect(sortHead(two, 'published').second).toBe(false);
	});
});
