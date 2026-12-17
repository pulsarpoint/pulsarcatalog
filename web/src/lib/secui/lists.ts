// The security lists' tables as data: each list is a definition (its columns, the columns that sort,
// its facets, its search field) that the one generic table (SecurityListTable) shows. Also the
// address of a list's page: reading it into a state and writing a state back. Pure; no fetching.
import { levelLabel } from './exploits';
import { headStateOf, menuItemsOf, type HeadState, type SortItems, type TwoLevelSort } from './sortmenu';
import type { Facet, ListFacetCount, ListKey } from './types';
import { severityLabel } from './vulns';

/** How a column's value is shown. */
export type ColumnKind = 'cve' | 'text' | 'time' | 'date' | 'severity' | 'percent' | 'level' | 'link' | 'ransomware';

/** A column: the JSON key of its value, its header, how it is shown and, when its header sorts, the sort name the address and the API call it (a severity column sorts by its score). `long` marks a long-text column: at least 24rem wide, its text clamped to two lines. */
export type ListColumn = { key: string; label: string; kind: ColumnKind; sort?: string; long?: boolean };

/** A facet: its name in the address and the API, its button's title, the values it takes (null: whatever the server counts) and each value's words. */
export type FacetDef = { key: string; title: string; values: string[] | null; label: (value: string) => string };

/** One list: its title, columns, default sort column (newest or highest first) and search field. */
export type ListDef = { key: ListKey; title: string; columns: ListColumn[]; sort: string; facets: FacetDef[]; placeholder: string; searchLabel: string };

const words = (m: Record<string, string>) => (v: string) => m[v] ?? v;

const SEVERITY: FacetDef = { key: 'severity', title: 'Severity', values: ['critical', 'high', 'medium', 'low', 'none'], label: severityLabel };

const id: ListColumn = { key: 'id', label: 'CVE', kind: 'cve', sort: 'id' };

const exploitColumns: ListColumn[] = [
	id,
	{ key: 'source_id', label: 'Entry', kind: 'text' },
	{ key: 'title', label: 'Title', kind: 'text', long: true },
	{ key: 'published', label: 'Published', kind: 'date', sort: 'published' },
	{ key: 'level', label: 'Evidence', kind: 'level', sort: 'level' },
	{ key: 'url', label: 'Link', kind: 'link' }
];
const exploitFacets: FacetDef[] = [{ key: 'level', title: 'Evidence', values: ['1', '2', '3'], label: (v) => levelLabel(Number(v)) }];

function exploitList(key: ListKey, title: string): ListDef {
	return { key, title, columns: exploitColumns, sort: 'published', facets: exploitFacets, placeholder: 'Filter by CVE id or title…', searchLabel: 'Filter by CVE id or title' };
}

/** The seven tables. */
export const LISTS: Record<ListKey, ListDef> = {
	cvelist: {
		key: 'cvelist',
		title: 'CVE list',
		columns: [
			id,
			{ key: 'state', label: 'State', kind: 'text' },
			{ key: 'published_at', label: 'Published', kind: 'time', sort: 'published_at' },
			{ key: 'updated_at', label: 'Updated', kind: 'time', sort: 'updated_at' },
			{ key: 'assigner', label: 'Assigner', kind: 'text' },
			{ key: 'severity', label: 'Severity (publisher)', kind: 'severity', sort: 'score' },
			{ key: 'title', label: 'Title', kind: 'text', long: true }
		],
		sort: 'published_at',
		facets: [{ key: 'state', title: 'State', values: ['published', 'rejected'], label: words({ published: 'Published', rejected: 'Rejected' }) }, SEVERITY],
		placeholder: 'Filter by CVE id…',
		searchLabel: 'Filter by CVE id'
	},
	nvd: {
		key: 'nvd',
		title: 'NVD',
		columns: [
			id,
			{ key: 'status', label: 'NVD status', kind: 'text' },
			{ key: 'modified_at', label: 'Modified', kind: 'time', sort: 'modified_at' },
			{ key: 'severity', label: 'Severity (NVD)', kind: 'severity', sort: 'score' },
			{ key: 'cvss_version', label: 'CVSS', kind: 'text' }
		],
		sort: 'modified_at',
		facets: [{ key: 'status', title: 'NVD status', values: null, label: (v) => v }, SEVERITY],
		placeholder: 'Filter by CVE id…',
		searchLabel: 'Filter by CVE id'
	},
	kev: {
		key: 'kev',
		title: 'CISA KEV',
		columns: [
			id,
			{ key: 'vendor', label: 'Vendor', kind: 'text', sort: 'vendor' },
			{ key: 'product', label: 'Product', kind: 'text', sort: 'product' },
			{ key: 'name', label: 'Name', kind: 'text', long: true },
			{ key: 'date_added', label: 'Added', kind: 'date', sort: 'date_added' },
			{ key: 'due_date', label: 'Due', kind: 'date', sort: 'due_date' },
			{ key: 'ransomware', label: 'Ransomware use', kind: 'ransomware' }
		],
		sort: 'date_added',
		facets: [{ key: 'ransomware', title: 'Ransomware use', values: ['known', 'unknown'], label: words({ known: 'Known', unknown: 'Unknown' }) }],
		placeholder: 'Filter KEV entries…',
		searchLabel: 'Filter KEV entries'
	},
	epss: {
		key: 'epss',
		title: 'EPSS',
		columns: [
			id,
			{ key: 'score', label: 'EPSS', kind: 'percent', sort: 'score' },
			{ key: 'percentile', label: 'Percentile', kind: 'percent', sort: 'percentile' }
		],
		sort: 'score',
		facets: [{ key: 'band', title: 'EPSS', values: ['50', '10', '1', '0'], label: words({ '50': '50% and above', '10': '10% to 50%', '1': '1% to 10%', '0': 'Below 1%' }) }],
		placeholder: 'Filter by CVE id…',
		searchLabel: 'Filter by CVE id'
	},
	exploitdb: exploitList('exploitdb', 'Exploit-DB'),
	metasploit: exploitList('metasploit', 'Metasploit'),
	pocgithub: exploitList('pocgithub', 'PoC on GitHub')
};

/** The eight keys of the index, in order; the last, eol, has no table here: its row links to the End of life page. */
export const LIST_KEYS: string[] = ['cvelist', 'nvd', 'kev', 'epss', 'exploitdb', 'metasploit', 'pocgithub', 'eol'];

/** The title of a list of the index (End of life too); a key nobody knows is shown as it is. */
export function listTitle(key: string): string {
	return key === 'eol' ? 'End of life' : key in LISTS ? LISTS[key as ListKey].title : key;
}

/** The definition of a key, or null for a key that has no table (eol too). */
export function listDef(key: string): ListDef | null {
	return Object.hasOwn(LISTS, key) ? LISTS[key as ListKey] : null;
}

/** The order as the address and the API carry it. */
export type ListSort = TwoLevelSort;
/** Everything a list's table shows its rows by: the text, the chosen values of each facet, the order and the page. */
export type ListState = { q: string; facets: Record<string, string[]>; sort: ListSort; page: number };

/** The columns a list sorts by, by sort name. */
export function sortNames(def: ListDef): string[] {
	return def.columns.flatMap((c) => (c.sort ? [c.sort] : []));
}

/** The header's words for a sort name: the label of the column that sorts by it. */
export function sortLabel(def: ListDef, name: string): string {
	return def.columns.find((c) => c.sort === name)?.label ?? name;
}

/** The direction a column is first sorted in: ascending for the id, vendor and product, else the highest or newest first. The server reads a missing direction the same way. */
export function naturalDir(col: string): 'asc' | 'desc' {
	return col === 'id' || col === 'vendor' || col === 'product' ? 'asc' : 'desc';
}

const dirOr = (d: string, col: string): 'asc' | 'desc' => (d === 'asc' || d === 'desc' ? d : naturalDir(col));

/** A sort with its defaults filled in and what makes no sense dropped: the list's default column when the column is unknown, no second level that is the first. */
export function normalListSort(def: ListDef, s: ListSort): ListSort {
	const names = sortNames(def);
	const sort = names.includes(s.sort) ? s.sort : def.sort;
	const then = names.includes(s.then) && s.then !== sort ? s.then : '';
	return { sort, dir: dirOr(s.dir, sort), then, thendir: then ? dirOr(s.thendir, then) : '' };
}

/** The list's order when the address has none: its default column, the newest or highest first. */
export function defaultListSort(def: ListDef): ListSort {
	return { sort: def.sort, dir: 'desc', then: '', thendir: '' };
}

const sameSort = (a: ListSort, b: ListSort) => a.sort === b.sort && a.dir === b.dir && a.then === b.then && a.thendir === b.thendir;

/** The state with nothing chosen and the default order. */
export function emptyListState(def: ListDef): ListState {
	return { q: '', facets: {}, sort: defaultListSort(def), page: 1 };
}

/** The state an address asks for; a facet value the list does not have, a sort it does not have and a page that is no number are dropped. */
export function listStateFromURL(def: ListDef, url: { searchParams: Pick<URLSearchParams, 'get' | 'getAll'> }): ListState {
	const p = url.searchParams;
	const facets: Record<string, string[]> = {};
	for (const f of def.facets) {
		const got = [...new Set(p.getAll(f.key))].filter((v) => v !== '' && (f.values === null || f.values.includes(v)));
		const ordered = f.values === null ? got : f.values.filter((v) => got.includes(v));
		if (ordered.length) facets[f.key] = ordered;
	}
	const n = Number(p.get('page'));
	return {
		q: p.get('q') ?? '',
		facets,
		sort: normalListSort(def, { sort: p.get('sort') ?? '', dir: p.get('dir') ?? '', then: p.get('then') ?? '', thendir: p.get('thendir') ?? '' }),
		page: Number.isInteger(n) && n > 1 ? n : 1
	};
}

/** The query string of a state, for the address and for the API call alike: only what is not the default is written ("" for the first page of the default view). */
export function listQuery(def: ListDef, state: ListState): string {
	const p = new URLSearchParams();
	if (state.q) p.set('q', state.q);
	for (const f of def.facets) for (const v of state.facets[f.key] ?? []) p.append(f.key, v);
	const s = normalListSort(def, state.sort);
	if (!sameSort(s, defaultListSort(def))) {
		p.set('sort', s.sort);
		p.set('dir', s.dir);
		if (s.then) {
			p.set('then', s.then);
			p.set('thendir', s.thendir);
		}
	}
	if (state.page > 1) p.set('page', String(state.page));
	return p.toString();
}

/** The address of a state under the list's own path. */
export function listHref(def: ListDef, state: ListState, base: string): string {
	const q = listQuery(def, state);
	return q ? base + '?' + q : base;
}

/** Whether the text or any facet is set (the Reset button's condition); the order and the page are not filters. */
export function isFiltered(state: ListState): boolean {
	return state.q.trim() !== '' || Object.values(state.facets).some((v) => v.length > 0);
}

/** What Reset leads to: no search, no facet, the first page; the order (both levels) is kept. */
export function listReset(state: ListState): ListState {
	return { q: '', facets: {}, sort: state.sort, page: 1 };
}

/** The words under a sort menu about where rows without a value go ("" for the id, which every row has). */
export const EMPTY_LAST = 'Rows without a value come last, in either direction.';
export function sortNote(col: ListColumn): string {
	return col.sort && col.kind !== 'cve' ? EMPTY_LAST : '';
}

/** A facet's menu: the counts the server gave (the whole list's), each with its words. */
export function facetOptions(f: FacetDef, counts: ListFacetCount[] | undefined): Facet[] {
	return (counts ?? []).map((c) => ({ value: c.value, label: f.label(c.value), count: c.count }));
}

/** Where a sort name stands in a sort (see SortMenuHead). */
export function listHeadState(def: ListDef, sort: ListSort, name: string): HeadState {
	return headStateOf(normalListSort(def, sort), name);
}

/** The sort each item of a column's menu leads to. */
export function listMenuItems(def: ListDef, sort: ListSort, name: string): SortItems<ListSort> {
	return menuItemsOf(normalListSort(def, sort), name);
}

/** The sort in words, "Published ↓" or "Severity (publisher) ↓, then CVE ↑". */
export function listSortWords(def: ListDef, sort: ListSort): string {
	const n = normalListSort(def, sort);
	const arrow = (d: string) => (d === 'desc' ? '↓' : '↑');
	const first = sortLabel(def, n.sort) + ' ' + arrow(n.dir);
	return n.then ? first + ', then ' + sortLabel(def, n.then) + ' ' + arrow(n.thendir) : first;
}

/** The count at the right of the toolbar: "1,234 rows", "1 row". */
export function rowsText(total: number): string {
	return total.toLocaleString('en-US') + (total === 1 ? ' row' : ' rows');
}
