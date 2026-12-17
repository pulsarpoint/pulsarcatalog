import { describe, expect, it } from 'vitest';
import {
	LISTS, LIST_KEYS, defaultListSort, emptyListState, facetOptions, isFiltered, listDef, listHeadState, listHref, listReset, sortNote, EMPTY_LAST, listMenuItems, listQuery, listSortWords, listStateFromURL,
	listTitle, naturalDir, normalListSort, rowsText, sortLabel, sortNames
} from './lists';
import type { ListState } from './lists';

const url = (qs: string) => new URL('http://x/security-lists/cvelist' + qs);
const cve = LISTS.cvelist;
const kev = LISTS.kev;

describe('the definitions of the lists', () => {
	it('are seven tables and the eight keys of the index, End of life last', () => {
		expect(Object.keys(LISTS)).toEqual(['cvelist', 'nvd', 'kev', 'epss', 'exploitdb', 'metasploit', 'pocgithub']);
		expect(LIST_KEYS).toEqual(['cvelist', 'nvd', 'kev', 'epss', 'exploitdb', 'metasploit', 'pocgithub', 'eol']);
		expect(LIST_KEYS.map(listTitle)).toEqual(['CVE list', 'NVD', 'CISA KEV', 'EPSS', 'Exploit-DB', 'Metasploit', 'PoC on GitHub', 'End of life']);
		expect(listTitle('whatever')).toBe('whatever');
		expect(listDef('eol')).toBeNull();
		expect(listDef('constructor')).toBeNull();
		expect(listDef('kev')).toBe(kev);
	});
	it('have the columns, in order, with the JSON keys of the API', () => {
		const cols = (k: keyof typeof LISTS) => LISTS[k].columns.map((c) => c.key + ':' + c.label);
		expect(cols('cvelist')).toEqual(['id:CVE', 'state:State', 'published_at:Published', 'updated_at:Updated', 'assigner:Assigner', 'severity:Severity (publisher)', 'title:Title']);
		expect(cols('nvd')).toEqual(['id:CVE', 'status:NVD status', 'modified_at:Modified', 'severity:Severity (NVD)', 'cvss_version:CVSS']);
		expect(cols('kev')).toEqual(['id:CVE', 'vendor:Vendor', 'product:Product', 'name:Name', 'date_added:Added', 'due_date:Due', 'ransomware:Ransomware use']);
		expect(cols('epss')).toEqual(['id:CVE', 'score:EPSS', 'percentile:Percentile']);
		for (const k of ['exploitdb', 'metasploit', 'pocgithub'] as const) {
			expect(cols(k)).toEqual(['id:CVE', 'source_id:Entry', 'title:Title', 'published:Published', 'level:Evidence', 'url:Link']);
		}
	});
	it('sort by the columns the brief names, a severity column by its score', () => {
		expect(sortNames(LISTS.cvelist)).toEqual(['id', 'published_at', 'updated_at', 'score']);
		expect(sortNames(LISTS.nvd)).toEqual(['id', 'modified_at', 'score']);
		expect(sortNames(LISTS.kev)).toEqual(['id', 'vendor', 'product', 'date_added', 'due_date']);
		expect(sortNames(LISTS.epss)).toEqual(['id', 'score', 'percentile']);
		expect(sortNames(LISTS.exploitdb)).toEqual(['id', 'published', 'level']);
		expect(sortLabel(LISTS.cvelist, 'score')).toBe('Severity (publisher)');
		expect(sortLabel(LISTS.nvd, 'score')).toBe('Severity (NVD)');
	});
	it('default to the newest or highest first', () => {
		expect(Object.values(LISTS).map((d) => d.key + ':' + d.sort)).toEqual(['cvelist:published_at', 'nvd:modified_at', 'kev:date_added', 'epss:score', 'exploitdb:published', 'metasploit:published', 'pocgithub:published']);
		for (const d of Object.values(LISTS)) expect(sortNames(d)).toContain(d.sort);
		expect(defaultListSort(kev)).toEqual({ sort: 'date_added', dir: 'desc', then: '', thendir: '' });
	});
	it('search as the brief says', () => {
		expect(Object.values(LISTS).map((d) => d.placeholder)).toEqual([
			'Filter by CVE id…', 'Filter by CVE id…', 'Filter KEV entries…', 'Filter by CVE id…', 'Filter by CVE id or title…', 'Filter by CVE id or title…', 'Filter by CVE id or title…'
		]);
	});
	it('offer the facets with their words', () => {
		const f = (d: keyof typeof LISTS) => LISTS[d].facets.map((x) => x.key);
		expect([f('cvelist'), f('nvd'), f('kev'), f('epss'), f('exploitdb')]).toEqual([['state', 'severity'], ['status', 'severity'], ['ransomware'], ['band'], ['level']]);
		const band = LISTS.epss.facets[0];
		expect(band.values?.map(band.label)).toEqual(['50% and above', '10% to 50%', '1% to 10%', 'Below 1%']);
		const level = LISTS.exploitdb.facets[0];
		expect(level.values?.map(level.label)).toEqual(['Unverified PoC', 'Public exploit', 'Weaponised']);
		expect(LISTS.cvelist.facets[1].values?.map(LISTS.cvelist.facets[1].label)).toEqual(['Critical', 'High', 'Medium', 'Low', 'None']);
		expect(kev.facets[0].values?.map(kev.facets[0].label)).toEqual(['Known', 'Unknown']);
		expect(LISTS.nvd.facets[0].values).toBeNull();
		expect(LISTS.nvd.facets[0].label('Awaiting Analysis')).toBe('Awaiting Analysis');
	});
});

describe('the sort of a list', () => {
	it('reads a missing direction as the column’s natural one', () => {
		expect([naturalDir('id'), naturalDir('vendor'), naturalDir('product'), naturalDir('published_at'), naturalDir('score')]).toEqual(['asc', 'asc', 'asc', 'desc', 'desc']);
	});
	it('is normal: an unknown column is the default, a second level is another column', () => {
		expect(normalListSort(cve, { sort: '', dir: '', then: '', thendir: '' })).toEqual({ sort: 'published_at', dir: 'desc', then: '', thendir: '' });
		expect(normalListSort(cve, { sort: 'vendor', dir: 'asc', then: '', thendir: '' })).toEqual({ sort: 'published_at', dir: 'asc', then: '', thendir: '' });
		expect(normalListSort(cve, { sort: 'id', dir: '', then: 'id', thendir: 'asc' })).toEqual({ sort: 'id', dir: 'asc', then: '', thendir: '' });
		expect(normalListSort(cve, { sort: 'score', dir: 'x', then: 'updated_at', thendir: '' })).toEqual({ sort: 'score', dir: 'desc', then: 'updated_at', thendir: 'desc' });
		expect(normalListSort(cve, { sort: 'score', dir: 'asc', then: 'nope', thendir: 'asc' })).toEqual({ sort: 'score', dir: 'asc', then: '', thendir: '' });
	});
	it('says where a column stands and what its menu does', () => {
		const s = { sort: 'score', dir: 'desc', then: 'id', thendir: 'asc' };
		expect(listHeadState(cve, s, 'score')).toEqual({ level: 1, dir: 'desc' });
		expect(listHeadState(cve, s, 'id')).toEqual({ level: 2, dir: 'asc' });
		expect(listHeadState(cve, s, 'updated_at')).toEqual({ level: 0, dir: '' });
		const m = listMenuItems(cve, { sort: 'published_at', dir: 'desc', then: '', thendir: '' }, 'score');
		expect(m.asc).toEqual({ sort: 'score', dir: 'asc', then: '', thendir: '' });
		expect(m.thenBy).toEqual({ sort: 'published_at', dir: 'desc', then: 'score', thendir: 'asc' });
		expect(m.remove).toBeNull();
		const m2 = listMenuItems(cve, s, 'id');
		expect(m2.desc).toEqual({ ...s, thendir: 'desc' });
		expect(m2.remove).toEqual({ ...s, then: '', thendir: '' });
		expect(m2.thenBy).toBeNull();
		expect(listMenuItems(cve, s, 'score').remove).toEqual({ sort: 'id', dir: 'asc', then: '', thendir: '' });
		expect(listMenuItems(cve, s, 'score').asc).toEqual({ ...s, dir: 'asc' });
	});
	it('is told in words with the columns’ labels', () => {
		expect(listSortWords(cve, defaultListSort(cve))).toBe('Published ↓');
		expect(listSortWords(cve, { sort: 'score', dir: 'desc', then: 'id', thendir: 'asc' })).toBe('Severity (publisher) ↓, then CVE ↑');
	});
});

describe('the address of a list', () => {
	it('is empty for the default view and the first page', () => {
		expect(listQuery(cve, emptyListState(cve))).toBe('');
		expect(listHref(cve, emptyListState(cve), '/security-lists/cvelist')).toBe('/security-lists/cvelist');
		expect(listStateFromURL(cve, url(''))).toEqual(emptyListState(cve));
	});
	it('reads and writes the text, the facets, the sort and the page', () => {
		const s = listStateFromURL(cve, url('?q=2024&state=rejected&severity=high&severity=critical&sort=score&dir=asc&then=id&thendir=desc&page=3'));
		expect(s).toEqual({
			q: '2024',
			facets: { state: ['rejected'], severity: ['critical', 'high'] }, // in the facet's own order
			sort: { sort: 'score', dir: 'asc', then: 'id', thendir: 'desc' },
			page: 3
		});
		expect(listQuery(cve, s)).toBe('q=2024&state=rejected&severity=critical&severity=high&sort=score&dir=asc&then=id&thendir=desc&page=3');
		expect(listStateFromURL(cve, new URL('http://x/?' + listQuery(cve, s)))).toEqual(s);
		expect(listHref(cve, s, '/security-lists/cvelist')).toBe('/security-lists/cvelist?' + listQuery(cve, s));
	});
	it('writes a sort only when it is not the default, a second level with its direction', () => {
		const d = emptyListState(kev);
		expect(listQuery(kev, { ...d, sort: { sort: 'date_added', dir: 'desc', then: '', thendir: '' } })).toBe('');
		expect(listQuery(kev, { ...d, sort: { sort: 'date_added', dir: 'asc', then: '', thendir: '' } })).toBe('sort=date_added&dir=asc');
		expect(listQuery(kev, { ...d, sort: { sort: 'date_added', dir: 'desc', then: 'vendor', thendir: 'asc' } })).toBe('sort=date_added&dir=desc&then=vendor&thendir=asc');
		expect(listQuery(kev, { ...d, sort: { sort: 'vendor', dir: 'asc', then: '', thendir: '' } })).toBe('sort=vendor&dir=asc');
		// a column with no direction in the address is read as the server reads it
		expect(listStateFromURL(kev, new URL('http://x/?sort=vendor')).sort).toEqual({ sort: 'vendor', dir: 'asc', then: '', thendir: '' });
	});
	it('drops what the list does not have', () => {
		const s = listStateFromURL(kev, new URL('http://x/?state=rejected&ransomware=maybe&ransomware=known&ransomware=known&sort=score&then=nope&page=0'));
		expect(s).toEqual({ q: '', facets: { ransomware: ['known'] }, sort: defaultListSort(kev), page: 1 });
		expect(listStateFromURL(kev, new URL('http://x/?page=abc')).page).toBe(1);
		expect(listStateFromURL(kev, new URL('http://x/?page=2.5')).page).toBe(1);
		expect(listStateFromURL(kev, new URL('http://x/?page=-4')).page).toBe(1);
	});
	it('takes any status of the NVD (the server knows which are present) but never an empty one', () => {
		const s = listStateFromURL(LISTS.nvd, new URL('http://x/?status=Awaiting+Analysis&status=&status=Rejected'));
		expect(s.facets).toEqual({ status: ['Awaiting Analysis', 'Rejected'] });
		expect(listQuery(LISTS.nvd, s)).toBe('status=Awaiting+Analysis&status=Rejected');
	});
	it('keeps a text with characters that need escaping', () => {
		const s: ListState = { ...emptyListState(LISTS.exploitdb), q: 'a&b=c #1' };
		const q = listQuery(LISTS.exploitdb, s);
		expect(q).toBe('q=a%26b%3Dc+%231');
		expect(listStateFromURL(LISTS.exploitdb, new URL('http://x/?' + q)).q).toBe('a&b=c #1');
	});
});

describe('the toolbar’s words', () => {
	it('is filtered by a text or a facet, not by the order or the page', () => {
		const e = emptyListState(cve);
		expect(isFiltered(e)).toBe(false);
		expect(isFiltered({ ...e, page: 4, sort: { sort: 'id', dir: 'asc', then: '', thendir: '' } })).toBe(false);
		expect(isFiltered({ ...e, q: '  ' })).toBe(false);
		expect(isFiltered({ ...e, q: 'x' })).toBe(true);
		expect(isFiltered({ ...e, facets: { state: [] } })).toBe(false);
		expect(isFiltered({ ...e, facets: { state: ['rejected'] } })).toBe(true);
	});
	it('counts the rows', () => {
		expect([rowsText(0), rowsText(1), rowsText(448415)]).toEqual(['0 rows', '1 row', '448,415 rows']);
	});
	it('puts words on the server’s counts, in the server’s order', () => {
		const band = LISTS.epss.facets[0];
		expect(facetOptions(band, [{ value: '50', count: 3 }, { value: '0', count: 9 }])).toEqual([
			{ value: '50', label: '50% and above', count: 3 },
			{ value: '0', label: 'Below 1%', count: 9 }
		]);
		expect(facetOptions(band, undefined)).toEqual([]);
	});
});

describe('Reset', () => {
	it('clears the search, the facets and the page, and keeps both levels of the sort', () => {
		const s: ListState = { q: 'x', facets: { level: ['2'] }, sort: { sort: 'published', dir: 'asc', then: 'id', thendir: 'desc' }, page: 4 };
		expect(listReset(s)).toEqual({ q: '', facets: {}, sort: s.sort, page: 1 });
		expect(listHref(LISTS.exploitdb, listReset(s), '/b')).toBe('/b?sort=published&dir=asc&then=id&thendir=desc');
	});
});

describe('the sort note', () => {
	it('is said for a sortable column that can be empty, not for the id or a column that does not sort', () => {
		const col = (key: string) => LISTS.kev.columns.find((c) => c.key === key)!;
		expect(sortNote(col('id'))).toBe('');
		expect(sortNote(col('date_added'))).toBe(EMPTY_LAST);
		expect(sortNote(col('name'))).toBe('');
	});
});
