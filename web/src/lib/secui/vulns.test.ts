import { describe, expect, it } from 'vitest';
import {
	asking, navigateFrom, newestFilters, settled, chooseFirst, headLabel, headState, isPinned, menuItems, normalSort, sameSort, searchKind, searchQuery, shownSort, withSort, affectedFrom, affectedPendingNote, affectedRange, cpePendingNote, nvdScoreMissingText, readPinnedSort, conditionText, matchVersions, nameQualifiers, platformsText, refusedParts, cleanVulnFilters, cveHref, emptyNote, emptyVulnFilters, epssPercent, focusReopens, nameChips, nameHrefs, namesNotBuilt, nextRow, pageParam, panelBox, panelColumns, panelFit, plainClick, partLabel, pickProduct, pickVendor, productLabel, removeProduct, removeVendor, scoreSourceLabel, severityLabel, sortWords, subPageLine, versionRange, vulnFiltersFromURL, vulnParams, vulnsHref
} from './vulns';
import type { VulnFilters } from './vulns';
import { vulnsReset } from './toolbar';
import type { VulnSort } from './types';
import type { AffectedName, Condition, ConditionName, CpeMatch, CpeRefused, FilterNames } from './types';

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
		expect(sortWords(s({ sort: 'cve', dir: 'desc' }))).toBe('CVE ↓');
		expect(sortWords(s({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'desc' }))).toBe('Published (by day) ↓, then Severity ↓');
		expect(sortWords(s({ sort: 'severity', dir: 'asc', then: 'published', thendir: 'asc' }))).toBe('Severity ↑, then Published ↑');
	});
	it('drops the second level when the first level chosen is that column, or the id', () => {
		const two = s({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'asc' });
		expect(chooseFirst(two, 'severity')).toEqual({ sort: 'severity', dir: 'desc', then: '', thendir: '' });
		expect(chooseFirst(two, 'cve')).toEqual({ sort: 'cve', dir: 'desc', then: '', thendir: '' });
		expect(chooseFirst(two, 'epss')).toEqual({ sort: 'epss', dir: 'desc', then: 'severity', thendir: 'asc' });
	});
	it('says a sort is pinned when it is the pinned one, an empty part counting as its default', () => {
		expect(isPinned(s({ sort: 'published', dir: 'desc' }), null)).toBe(false);
		expect(isPinned(pin, pin)).toBe(true);
		expect(isPinned(s({ sort: 'published', dir: 'desc' }), s({}))).toBe(true);
		expect(isPinned(s({ sort: 'severity', dir: 'asc' }), pin)).toBe(false);
		expect(sameSort(normalSort(pin), pin)).toBe(true);
	});
});

describe('the column header menu', () => {
	const s = (o: Partial<VulnSort>): VulnSort => ({ sort: '', dir: '', then: '', thendir: '', ...o });
	const two = s({ sort: 'published', dir: 'desc', then: 'severity', thendir: 'asc' });
	const one = s({ sort: 'published', dir: 'asc' });
	const idFirst = s({ sort: 'cve', dir: 'desc' });
	it('says where a column stands', () => {
		expect(headState(two, 'published')).toEqual({ level: 1, dir: 'desc' });
		expect(headState(two, 'severity')).toEqual({ level: 2, dir: 'asc' });
		expect(headState(two, 'epss')).toEqual({ level: 0, dir: '' });
		expect(headState(s({}), 'published')).toEqual({ level: 1, dir: 'desc' });
	});
	it('words the state for the button', () => {
		expect(headLabel('Published', { level: 1, dir: 'desc' })).toBe('Published: sorted descending — sort options');
		expect(headLabel('Published', { level: 1, dir: 'asc' })).toBe('Published: sorted ascending — sort options');
		expect(headLabel('Severity', { level: 2, dir: 'desc' })).toBe('Severity: second level, descending — sort options');
		expect(headLabel('EPSS', { level: 0, dir: '' })).toBe('EPSS: not sorted — sort options');
		expect(headLabel('Published', { level: 1, dir: 'desc' }, true)).toBe('Published: sorted descending — pinned as your default — sort options');
		expect(headLabel('Severity', { level: 2, dir: 'desc' }, true)).toBe('Severity: second level, descending — sort options'); // only the first level is the pinned one
	});
	it('first level column: directions keep the second level, remove hands over to it', () => {
		const m = menuItems(two, 'published');
		expect(m.asc).toEqual({ sort: 'published', dir: 'asc', then: 'severity', thendir: 'asc' });
		expect(m.desc).toEqual(two);
		expect(m.thenBy).toBeNull();
		expect(m.remove).toEqual({ sort: 'severity', dir: 'asc', then: '', thendir: '' });
	});
	it('only level column: no remove, and then-by is not offered for it', () => {
		const m = menuItems(one, 'published');
		expect(m.remove).toBeNull();
		expect(m.thenBy).toBeNull();
		expect(m.desc).toEqual({ sort: 'published', dir: 'desc', then: '', thendir: '' });
	});
	it('second level column: directions set the second level, remove drops it', () => {
		const m = menuItems(two, 'severity');
		expect(m.asc).toEqual(two);
		expect(m.desc).toEqual({ ...two, thendir: 'desc' });
		expect(m.thenBy).toBeNull();
		expect(m.remove).toEqual({ sort: 'published', dir: 'desc', then: '', thendir: '' });
	});
	it('another column: directions make it first level; the second level stays unless it is that column or the id', () => {
		const m = menuItems(two, 'epss');
		expect(m.asc).toEqual({ sort: 'epss', dir: 'asc', then: 'severity', thendir: 'asc' });
		expect(m.thenBy).toEqual({ sort: 'published', dir: 'desc', then: 'epss', thendir: 'desc' });
		expect(m.remove).toBeNull();
		expect(menuItems(two, 'cve').desc).toEqual({ sort: 'cve', dir: 'desc', then: '', thendir: '' });
	});
	it('with the id first there is no then-by, and a column made first level keeps nothing of it', () => {
		const m = menuItems(idFirst, 'severity');
		expect(m.thenBy).toBeNull();
		expect(m.desc).toEqual({ sort: 'severity', dir: 'desc', then: '', thendir: '' });
		expect(menuItems(idFirst, 'cve').remove).toBeNull();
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

describe('applicability data that is pending or unreadable (never read as unrestricted)', () => {
	const row = { version: '?', update: '', start_including: '', start_excluding: '', end_including: '', end_excluding: '' };
	const cn = (o: Partial<ConditionName> = {}): ConditionName => ({
		part: 'o', vendor: 'microsoft', product: 'windows', version: '', update: '', start_including: '', start_excluding: '', end_including: '', end_excluding: '', rest: '', ...o
	});
	it('says a platform list that could not be read, never that there is no restriction', () => {
		expect(platformsText(['unknown'])).toBe('Platforms not readable');
	});
	it('says a version that could not be read, never "All versions"', () => {
		expect(versionRange(row)).toBe('Version not readable');
		expect(versionRange({ ...row, version: '' })).toBe('All versions');
		expect(versionRange({ ...row, version: '-' })).toBe('No version');
	});
	it('says so even when the row also has a bound', () => {
		expect(versionRange({ ...row, start_including: '1.0' })).toBe('Version not readable');
		expect(versionRange({ ...row, end_excluding: '2.0' })).toBe('Version not readable');
		expect(versionRange({ ...row, version: '*', end_excluding: '2.0' })).toBe('up to (not including) 2.0');
	});
	it('reads so in a match row too', () => {
		expect(matchVersions({ ...row, pending: false, affected_entry: null } as unknown as CpeMatch)).toBe('Version not readable');
	});
	it('makes a condition with a name of an unreadable version unclear', () => {
		const unclear = 'Only under a further condition this page cannot spell out.';
		expect(conditionText({ groups: [{ names: [cn({ version: '?' })], more: 0 }], unclear: false })).toBe(unclear);
		expect(conditionText({ groups: [{ names: [cn(), cn({ version: '?' })], more: 0 }], unclear: false })).toBe(unclear);
	});
	it('says rows of the CVE were not read since the upgrade, for the record or the NVD, and not otherwise', () => {
		const note = 'Applicability data pending reimport: CPE rows of this CVE may be missing here until it is imported again.';
		expect(cpePendingNote({ record_pending: true, nvd_pending: false })).toBe(note);
		expect(cpePendingNote({ record_pending: false, nvd_pending: true })).toBe(note);
		expect(cpePendingNote({ record_pending: false, nvd_pending: false })).toBe('');
		expect(cpePendingNote({ record_pending: false })).toBe('');
		expect(cpePendingNote({ record_pending: true })).toBe(note);
	});
	it('says why the NVD has no score', () => {
		expect(nvdScoreMissingText({ nvd_pending: true })).toBe('Pending reimport');
		expect(nvdScoreMissingText({ nvd_pending: false })).toBe('No score');
		expect(nvdScoreMissingText({})).toBe('No score');
	});
	it('reads the pinned sort of "me" only when it is a sort the list takes', () => {
		expect(readPinnedSort({ sort: 'severity', dir: 'desc', then: 'published', thendir: 'asc' })).toEqual({ sort: 'severity', dir: 'desc', then: 'published', thendir: 'asc' });
		expect(readPinnedSort({ sort: 'epss', dir: 'asc', then: '', thendir: '' })).toEqual({ sort: 'epss', dir: 'asc', then: '', thendir: '' });
		for (const bad of [null, undefined, 3, 'x', {}, { sort: 'name', dir: 'desc', then: '', thendir: '' }, { sort: 'cve', dir: 'desc', then: 'epss', thendir: 'desc' },
			{ sort: 'epss', dir: 'desc', then: 'epss', thendir: 'desc' }, { sort: 'epss', dir: 'up', then: '', thendir: '' }]) {
			expect(readPinnedSort(bad)).toBeNull();
		}
	});
	it('says the list is not loaded in the app’s words when the host has them', () => {
		expect(emptyNote('cve', 0, false, '/v', '/v', '/security-data', 'Security data', 'No security data is loaded yet.')).toEqual({
			text: 'No security data is loaded yet.', href: '/security-data', label: 'Go to Security data'
		});
		expect(emptyNote('eol', 0, false, '/e', '/e', '/security-data', 'Security data', 'No security data is loaded yet.').text).toBe('No security data is loaded yet.');
		expect(emptyNote('eol', 0, true, '/e?q=zz', '/e', '/security-data', 'Security data', 'No security data is loaded yet.').text).toBe('No product matches.');
	});
});

describe('one pending state of the Vulnerabilities list', () => {
	const loaded = { ...emptyVulnFilters };
	const href = (f: VulnFilters) => vulnsHref(f, 1);
	it('builds an action from the loaded filters when nothing is pending, with the typed id', () => {
		const next = navigateFrom(loaded, null, '2024-12', (f) => ({ ...f, severity: 'high' }));
		expect(next).toEqual({ ...loaded, q: 'CVE-2024-12', severity: 'high' });
	});
	it('a facet pressed first, then the id: the id keeps the facet', () => {
		const facet = navigateFrom(loaded, null, '', (f) => ({ ...f, severity: 'high' }));
		const pending = asking(null, facet, href(facet));
		expect(newestFilters(loaded, pending)).toBe(facet);
		const id = navigateFrom(loaded, pending, 'CVE-2024-1');
		expect(id).toEqual({ ...loaded, severity: 'high', q: 'CVE-2024-1' });
	});
	it('the id first, then a facet or a sort: they keep the id', () => {
		const id = navigateFrom(loaded, null, 'CVE-2024-1');
		const pending = asking(null, id, href(id));
		const facet = navigateFrom(loaded, pending, 'CVE-2024-1', (f) => ({ ...f, kev: true }));
		expect(facet).toEqual({ ...loaded, q: 'CVE-2024-1', kev: true });
		const sorted = navigateFrom(loaded, asking(pending, facet, href(facet)), 'CVE-2024-1', (f) => withSort(f, { sort: 'epss', dir: 'asc', then: '', thendir: '' }));
		expect(sorted).toEqual({ ...loaded, q: 'CVE-2024-1', kev: true, sort: 'epss', dir: 'asc' });
	});
	it('Reset clears the id and the field but keeps the sort', () => {
		const f = { ...loaded, severity: 'low', sort: 'epss', dir: 'asc' };
		const next = navigateFrom(f, null, 'CVE-2024-1', (x) => vulnsReset(x));
		expect(next).toEqual({ ...emptyVulnFilters, sort: 'epss', dir: 'asc' });
	});
	it('a name in the field leaves q as it is, an empty field clears it', () => {
		const f = { ...loaded, q: 'CVE-2020-1' };
		expect(navigateFrom(f, null, 'fortinet').q).toBe('CVE-2020-1');
		expect(navigateFrom(f, null, '  ').q).toBe('');
	});
	it('stays pending while an older request of ours loads, settles on the newest and on a foreign address', () => {
		const a = asking(null, { ...loaded, kev: true }, '/a');
		const b = asking(a, { ...loaded, kev: true, severity: 'low' }, '/b');
		expect(settled(b, '/a', '/b')).toBe(b);
		expect(settled(b, '/b', '/b')).toBeNull();
		expect(settled(b, '/elsewhere', '/b')).toBeNull();
		expect(settled(null, '/a', '/a')).toBeNull();
	});
});
