/** The Security lists cards of the Imports page: eight public lists, each with its last run and its button. */
import type { AffectedName, BackupRun, Condition, ConditionGroup, ConditionName, CpeMatch, CpeRefused, EolRelease, FilterNames, ImportList, SecurityFeedName } from './types';

/** The sentence beside the section's title when the service imports the lists by itself. */
export const SECURITY_SCHEDULE = 'The service checks the CVE list and NVD every hour, and imports the other lists once a day.';

/** The sentence beside the section's title: the automatic import schedule, or that it is off on this machine (PC_SECURITY_SCHEDULE=off). */
export function securityScheduleLine(list: ImportList): string {
	return list.security_scheduled ? SECURITY_SCHEDULE : 'The automatic import is off on this machine. Use Import now.';
}

/** A card: one list, where it comes from, its last run in one line, whether that run failed, and why "Import now" cannot be pressed ("" when it can). */
export type FeedCard = { feed: SecurityFeedName; title: string; from: string; line: string; failed: boolean; disabled: string };

const names: Record<SecurityFeedName, { title: string; from: string }> = {
	cvelist: { title: 'CVE list', from: 'cve.org, midnight archive and hourly deltas' },
	nvd: { title: 'NVD', from: 'nvd.nist.gov, yearly files and modified feed' },
	kev: { title: 'CISA KEV', from: 'Known exploited vulnerabilities' },
	epss: { title: 'EPSS', from: 'Probability of exploitation, FIRST' },
	eol: { title: 'End of life', from: 'endoflife.date' },
	exploitdb: { title: 'Exploit-DB', from: 'Public exploits, exploit-database on GitLab' },
	metasploit: { title: 'Metasploit', from: 'Modules of the Metasploit Framework' },
	pocgithub: { title: 'PoC-in-GitHub', from: 'Repositories that claim a proof of concept' }
};

/** A list's name as the cards have it. */
export function feedTitle(feed: SecurityFeedName): string {
	return names[feed]?.title ?? feed;
}

/** The words of a card's line: for a list's import, or for the names' build. */
type RunWords = { never: string; doing: string; noun: string };
const IMPORT_WORDS: RunWords = { never: 'Not imported yet.', doing: 'Importing', noun: 'import' };
const BUILD_WORDS: RunWords = { never: 'Not built yet.', doing: 'Building', noun: 'build' };

function runLine(run: BackupRun | null, when: (t: string) => string, w: RunWords): string {
	if (!run) return w.never;
	if (run.running) return `${w.doing} since ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
	if (!run.finished_at) return `The ${w.noun} of ${when(run.started_at)} was cut off by a stop of the service.`;
	if (run.error) {
		// the result of a failed run holds its longest wait for data, the figure a stall is judged by
		const wait = /longest wait for data ([\d,]+) ms/.exec(run.result);
		return `The ${w.noun} of ${when(run.started_at)} failed: ${run.error}.` + (wait ? ` The longest wait for data was ${wait[1]} ms.` : '');
	}
	return `Last run ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
}

const runFailed = (run: BackupRun | null) => !!run && !run.running && !!run.finished_at && !!run.error;

/** The cards in the server's order; when formats a time. No cards when the jobs are off. */
export function feedCards(list: ImportList, when: (t: string) => string): FeedCard[] {
	return list.security.map((f) => ({
		feed: f.feed,
		...names[f.feed],
		line: runLine(f.run, when, IMPORT_WORDS) + (f.checked_at ? ` Last read ${when(f.checked_at)}.` : ''),
		failed: runFailed(f.run),
		disabled: f.run?.running ? 'This import is running.' : ''
	}));
}

/** The "Names for search" card: what it is built from, its last build in one line (what it counted, or its step while it runs), whether that failed, and why "Build now" cannot be pressed ("" when it can). */
export type NamesCard = { title: string; from: string; line: string; failed: boolean; disabled: string };

export function namesCard(list: ImportList, when: (t: string) => string): NamesCard {
	const run = list.security_names.run;
	return {
		title: 'Names for search',
		from: 'Built from the CVE list and NVD',
		line: runLine(run, when, BUILD_WORDS),
		failed: runFailed(run),
		disabled: run?.running ? 'The build is running.' : ''
	};
}

/**
 * The order of the Vulnerabilities list as the address, the API and a pinned sort carry it: the
 * first level (sort) and its direction (dir), and a second level (then) with its direction
 * (thendir), a column each: 'published', 'severity', 'epss' or 'cve' (the id). A direction is
 * 'desc' (the highest or newest first) or 'asc'.
 */
export type VulnSort = { sort: string; dir: string; then: string; thendir: string };

/**
 * The filters and the order of the Vulnerabilities list, as the address and the API carry them.
 * vendors are vendor keys (the address repeats vendor); vproduct is a product key of the one
 * vendor, or of no vendor when vendors is empty. The order is what the address says, written as
 * it is: with no sort the address asks for "my default" (shownSort), and a sort is written out
 * with its direction even when it is the built-in one.
 */
export type VulnFilters = {
	q: string; severity: string; kev: boolean; linked: boolean; exploit: string; product: string; vendors: string[]; vproduct: string;
} & VulnSort;
export const emptyVulnFilters: VulnFilters = { q: '', severity: '', kev: false, linked: false, exploit: '', product: '', vendors: [], vproduct: '', sort: '', dir: '', then: '', thendir: '' };

/** The address's filters, with what the API would refuse dropped (cleanVulnFilters). */
export function vulnFiltersFromURL(url: URL): VulnFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return cleanVulnFilters({
		q: g('q'), severity: g('severity'), kev: g('kev') === '1', linked: g('linked') === '1', exploit: g('exploit'), product: g('product'),
		vendors: url.searchParams.getAll('vendor'), vproduct: g('vproduct'), sort: g('sort'), dir: g('dir'), then: g('then'), thendir: g('thendir')
	});
}

const SEVERITY_FILTERS = ['', 'critical', 'high', 'medium', 'low', 'none', 'unscored'];
const EXPLOIT_FILTERS = ['', '1', '2', '3', '4'];
const SORTS = ['published', 'severity', 'epss', 'cve'];

/**
 * The filters without what the API refuses: an unknown severity, exploit level, sort or direction, an empty
 * vendor (a repeated one counts once), a product named with two or more vendors, and a second level
 * the API would refuse (the first level's column, any with the id first). With no sort the address
 * asks for the default order, so a direction or a second level without a sort is dropped; a sort
 * and a direction are kept as written ('published' and 'desc' too).
 */
export function cleanVulnFilters(f: VulnFilters): VulnFilters {
	const out = { ...f, vendors: [...new Set(f.vendors.filter((v) => v !== ''))] };
	if (!SEVERITY_FILTERS.includes(out.severity)) out.severity = '';
	if (!EXPLOIT_FILTERS.includes(out.exploit)) out.exploit = '';
	if (!SORTS.includes(out.sort)) out.sort = '';
	if (out.dir !== 'asc' && out.dir !== 'desc') out.dir = '';
	if (out.thendir !== 'asc' && out.thendir !== 'desc') out.thendir = '';
	if (!SORTS.includes(out.then) || out.then === out.sort || out.sort === 'cve') out.then = '';
	if (out.sort === '') {
		out.dir = '';
		out.then = '';
	}
	if (out.then === '') out.thendir = '';
	if (out.vendors.length > 1) out.vproduct = '';
	return out;
}

const DEFAULT_SORT: VulnSort = { sort: 'published', dir: 'desc', then: '', thendir: '' };

/** A sort with every part written out: published, desc where empty; the second level's direction only with a second level. */
export function normalSort(s: VulnSort): VulnSort {
	return { sort: s.sort || 'published', dir: s.dir || 'desc', then: s.then, thendir: s.then ? s.thendir || 'desc' : '' };
}

/** Whether two sorts are the same order (an empty part counts as its default). */
export function sameSort(a: VulnSort, b: VulnSort): boolean {
	const x = normalSort(a);
	const y = normalSort(b);
	return x.sort === y.sort && x.dir === y.dir && x.then === y.then && x.thendir === y.thendir;
}

/**
 * The sort the page shows and asks the API for: the address's when it has a sort; else the user's
 * pinned one when there is one; else the newest first.
 */
export function shownSort(f: VulnFilters, pinned: VulnSort | null): VulnSort {
	if (f.sort) return normalSort(f);
	return normalSort(pinned ?? DEFAULT_SORT);
}

/** The filters with a sort written into them. */
export function withSort(f: VulnFilters, s: VulnSort): VulnFilters {
	return cleanVulnFilters({ ...f, ...normalSort(s) });
}

const COLUMN_NAMES: Record<string, string> = { published: 'Published', severity: 'Severity', epss: 'EPSS', cve: 'CVE id' };
const ARROWS: Record<string, string> = { desc: '↓', asc: '↑' };

/** The choices of the first level's select. */
export const SORT_CHOICES: { value: string; label: string }[] = SORTS.map((value) => ({ value, label: COLUMN_NAMES[value] }));

/** The choices of the second level's select: none ("—") and the columns other than the first level's (the page disables the select when the first level is the id). */
export function thenChoices(first: string): { value: string; label: string }[] {
	return [{ value: '', label: '—' }, ...SORT_CHOICES.filter((c) => c.value !== first)];
}

/** A sort in words, "Published ↓" or "Published (by day) ↓, then Severity ↓": the sort group's aria-label. */
export function sortWords(s: VulnSort): string {
	const n = normalSort(s);
	const first = COLUMN_NAMES[n.sort] + (n.sort === 'published' && n.then ? ' (by day)' : '') + ' ' + ARROWS[n.dir];
	return n.then ? first + ', then ' + COLUMN_NAMES[n.then] + ' ' + ARROWS[n.thendir] : first;
}

/** The sort after the first level's select chose a column: the direction stays; a second level that is that column goes, and so does any with the id first. */
export function chooseFirst(s: VulnSort, col: string): VulnSort {
	const n = normalSort(s);
	const drop = n.then === col || col === 'cve';
	return { ...n, sort: col, then: drop ? '' : n.then, thendir: drop ? '' : n.thendir };
}

/** The sort after the second level's select chose a column ('' none); a new second level starts newest or highest first. */
export function chooseThen(s: VulnSort, col: string): VulnSort {
	const n = normalSort(s);
	if (col === '' || col === n.sort || n.sort === 'cve') return { ...n, then: '', thendir: '' };
	return { ...n, then: col, thendir: col === n.then ? n.thendir : 'desc' };
}

/** The sort with the first level's direction turned round. */
export function flipFirst(s: VulnSort): VulnSort {
	const n = normalSort(s);
	return { ...n, dir: n.dir === 'desc' ? 'asc' : 'desc' };
}

/** The sort with the second level's direction turned round. */
export function flipThen(s: VulnSort): VulnSort {
	const n = normalSort(s);
	return n.then ? { ...n, thendir: n.thendir === 'desc' ? 'asc' : 'desc' } : n;
}

/** The pin button's words: for a sort that is not pinned, and for the pinned one. */
export const PIN_LABEL = 'Pin this sort as my default';
export const UNPIN_LABEL = 'Pinned as my default — press to unpin';

/** The pin button for the sort now shown: pinned when it is the pinned one. */
export function pinButton(shown: VulnSort, pinned: VulnSort | null): { pinned: boolean; label: string } {
	const on = pinned !== null && sameSort(shown, pinned);
	return { pinned: on, label: on ? UNPIN_LABEL : PIN_LABEL };
}

/**
 * What the one search box holds: 'cve' for a text that starts an id ("CVE-" in any case, or a
 * year and a dash, "2024-" or "2024-63"), 'name' for any other text, '' for none (the text is trimmed).
 */
export function searchKind(text: string): 'cve' | 'name' | '' {
	const t = text.trim();
	if (t === '') return '';
	return /^cve-/i.test(t) || /^\d{4}-\d*$/.test(t) ? 'cve' : 'name';
}

/** The id filter (q) a search text asks for: the trimmed text for an id ("2024-63" gets "CVE-" before it), else "" (none: a name's text is no id). */
export function searchQuery(text: string): string {
	if (searchKind(text) !== 'cve') return '';
	const t = text.trim();
	return /^\d/.test(t) ? 'CVE-' + t : t;
}

/** A picked vendor: added once; in the place of a product filter when one is set. */
export function pickVendor(f: VulnFilters, key: string): VulnFilters {
	if (f.vproduct) return { ...f, vendors: [key], vproduct: '' };
	return f.vendors.includes(key) ? f : { ...f, vendors: [...f.vendors, key] };
}

/** A picked product: in the place of the vendors; vendorKey "" is a product of no vendor. */
export function pickProduct(f: VulnFilters, vendorKey: string, productKey: string): VulnFilters {
	return { ...f, vendors: vendorKey ? [vendorKey] : [], vproduct: productKey };
}

/** The filters without one vendor; a product named with it goes with it. */
export function removeVendor(f: VulnFilters, key: string): VulnFilters {
	return { ...f, vendors: f.vendors.filter((v) => v !== key), vproduct: f.vendors.includes(key) ? '' : f.vproduct };
}

/** The filters without the product and its vendor. */
export function removeProduct(f: VulnFilters): VulnFilters {
	return { ...f, vendors: [], vproduct: '' };
}

/** A product as the suggestions and its chip show it: "vendor · product", or the product alone when it has no vendor. */
export function productLabel(p: { vendor: string; product: string }): string {
	return p.vendor ? `${p.vendor} · ${p.product}` : p.product;
}

/**
 * Whether a click on a suggestion picks it in this tab: a plain primary click (Enter on a focused
 * link is one). With a modifier or another button the browser opens the address elsewhere, and
 * the field keeps its text.
 */
export function plainClick(e: { button: number; metaKey: boolean; ctrlKey: boolean; shiftKey: boolean; altKey: boolean }): boolean {
	return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
}

/**
 * The suggestions panel's maximum height: the room between its top and the bottom of the window,
 * less margin, so it scrolls inside itself and stays in view. With less room than min it keeps
 * min, and intoView says the page should scroll to bring it in. All in CSS pixels.
 */
export function panelFit(top: number, innerHeight: number, margin: number, min: number): { maxHeight: number; intoView: boolean } {
	const room = innerHeight - top - margin;
	return room >= min ? { maxHeight: room, intoView: false } : { maxHeight: min, intoView: true };
}

/**
 * The suggestions panel's place and width: as wide as it wants (want), but never wider than the
 * card it hangs in (boundLeft to boundRight); it starts under the field (fieldLeft) when the room to
 * the right holds it, else as far right as the card allows. offset is the panel's left less the
 * field's. All in CSS pixels.
 */
export function panelBox(fieldLeft: number, boundLeft: number, boundRight: number, want: number): { offset: number; width: number } {
	const width = Math.min(want, boundRight - boundLeft);
	const left = Math.max(boundLeft, Math.min(fieldLeft, boundRight - width));
	return { offset: left - fieldLeft, width };
}

/**
 * The suggestions panel's columns for its width: Vendors and Products side by side from 640 px
 * (40rem) up, else stacked. A layout choice from the browser look of 2026-12-11: in a 440 px
 * panel (a 768 px window beside the sidebar) two columns cut every "Microsoft · Windows Server 2…"
 * at the same place; in a 680 px panel (a 1024 px window) two columns were seen to work. 640 is a
 * value chosen between the two, not a measured point.
 */
export function panelColumns(width: number): 1 | 2 {
	return width >= 640 ? 2 : 1;
}

/**
 * The row an arrow key moves to in the suggestions: at and the result are a row's index in the
 * page's order (vendors, then products), -1 the field. Down from the field goes to the first row
 * and stays on the last; up from the first row goes back to the field.
 */
export function nextRow(at: number, rows: number, key: 'ArrowDown' | 'ArrowUp'): number {
	if (key === 'ArrowUp') return Math.max(at - 1, -1);
	return Math.min(at + 1, rows - 1);
}

/**
 * Whether a focus on the suggestions' field opens the panel again: only one that comes from
 * outside the field and its rows (Tab from another field, a click), and only with text in the
 * field. A focus that comes back from a row (Escape on a row) leaves it closed. cameFromInside is
 * read from the focus event itself (its relatedTarget), so nothing stays set between two focuses.
 */
export function focusReopens(text: string, cameFromInside: boolean): boolean {
	return !cameFromInside && text.trim() !== '';
}

/** What the suggestions and a list filtered by a name say while the names were never built. */
export const NAMES_NOT_BUILT = 'The names are not built yet.';

/** Whether the list says the names are not built: a vendor or product filter is set and nothing was built. */
export function namesNotBuilt(f: VulnFilters, names: FilterNames): boolean {
	return (f.vendors.length > 0 || f.vproduct !== '') && !names.built;
}

/** A chip of an active name filter: its label and the filters without it. */
export type NameChip = { label: string; remove: VulnFilters };

/**
 * The chips of the name filters: one "vendor · product" chip when a product is set, else one chip
 * per vendor. names holds the shown spellings (the list's answer); a key it lacks shows as itself.
 */
export function nameChips(f: VulnFilters, names: FilterNames): NameChip[] {
	const vendorName = (k: string) => names.vendors.find((v) => v.key === k)?.name ?? k;
	if (f.vproduct) {
		const vendor = f.vendors[0] ?? '';
		const shown = names.product ?? { vendor: vendor && vendorName(vendor), product: f.vproduct };
		return [{ label: productLabel(shown), remove: removeProduct(f) }];
	}
	return f.vendors.map((k) => ({ label: vendorName(k), remove: removeVendor(f, k) }));
}

/** The query the vulnerabilities API takes: the same names as the address; empty and false values are left out. */
export function vulnParams(f: VulnFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.severity) p.set('severity', f.severity);
	if (f.kev) p.set('kev', '1');
	if (f.linked) p.set('linked', '1');
	if (f.exploit) p.set('exploit', f.exploit);
	if (f.product) p.set('product', f.product);
	for (const v of f.vendors) p.append('vendor', v);
	if (f.vproduct) p.set('vproduct', f.vproduct);
	if (f.sort) {
		p.set('sort', f.sort);
		if (f.dir) p.set('dir', f.dir);
		if (f.then) {
			p.set('then', f.then);
			if (f.thendir) p.set('thendir', f.thendir);
		}
	}
	if (page > 1) p.set('page', String(page));
	return p;
}

export function vulnsHref(f: VulnFilters, page: number): string {
	const q = vulnParams(f, page).toString();
	return q ? '/vulnerabilities?' + q : '/vulnerabilities';
}

/** A column the Vulnerabilities list can be ordered by. */
export type SortColumn = 'published' | 'severity' | 'epss' | 'cve';
export type SortOrder = 'ascending' | 'descending' | 'none';

// what each column's two orders put first, as its header's tooltip says it
const SORT_FIRST: Record<SortColumn, { desc: string; asc: string }> = {
	published: { desc: 'Newest first', asc: 'Oldest first' },
	severity: { desc: 'Highest score first', asc: 'Lowest score first' },
	epss: { desc: 'Highest EPSS first', asc: 'Lowest EPSS first' },
	cve: { desc: 'Highest id first', asc: 'Lowest id first' }
};
/** The CVEs that have no value in a column come last in both of its orders. */
const SORT_LAST: Partial<Record<SortColumn, string>> = { severity: 'CVEs without a score come last', epss: 'CVEs without an EPSS score come last' };

/**
 * A sortable column's header, for the sort shown (f carries it, shownSort): how the list is
 * ordered by it now (order, for aria-sort and the arrow; second, whether it is the second level),
 * where a press goes and what that press does, in words (hint). A press on the first level's
 * column turns its direction round; a press on another column makes it the first level, highest
 * or newest first. The second level stays, unless it is that column or the first level becomes
 * the id. The address always says the sort (also when it is the built-in one); always page 1.
 */
export function sortHead(f: VulnFilters, col: SortColumn): { order: SortOrder; href: string; hint: string; second: boolean } {
	const now = normalSort(f);
	const isFirst = now.sort === col;
	const order: SortOrder = !isFirst ? 'none' : now.dir === 'asc' ? 'ascending' : 'descending';
	const next = isFirst ? flipFirst(now) : chooseFirst({ ...now, dir: 'desc' }, col);
	const first = SORT_FIRST[col][next.dir === 'asc' ? 'asc' : 'desc'];
	const last = SORT_LAST[col];
	return { order, href: vulnsHref(withSort(f, next), 1), hint: last ? first + '; ' + last : first, second: now.then === col };
}

const SEVERITIES: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'None' };

export function severityLabel(s: string): string {
	return SEVERITIES[s] ?? 'Not scored';
}

const SCORE_SOURCES: Record<string, string> = { nvd: 'NVD', cna: 'Publisher', adp: 'CISA or another ADP' };

export function scoreSourceLabel(s: string): string {
	return SCORE_SOURCES[s] ?? '';
}

/** A product's link from the end-of-life list, when it is an http(s) address on endoflife.date; else "" (no link). */
export function eolLink(url: string): string {
	try {
		const u = new URL(url);
		return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname === 'endoflife.date' ? url : '';
	} catch {
		return '';
	}
}

/** The line under one of a CVE page's tables: "Page 2 · 115 rows" ("1 row"). */
export function subPageLine(page: number, total: number, one: string, many: string): string {
	return `Page ${page} · ${total.toLocaleString('en-US')} ${total === 1 ? one : many}`;
}

export function epssPercent(v: number | null): string {
	return v === null ? '—' : (v * 100).toFixed(1) + '%';
}

function bounds(from: string, after: string, upTo: string, below: string): string {
	return [
		from && `from ${from}`,
		after && `after ${after}`,
		upTo && `up to and including ${upTo}`,
		below && `up to (not including) ${below}`
	].filter(Boolean).join(' ');
}

/** CPE 2.3 escapes punctuation with a backslash; shown without. */
const unescapeCpe = (s: string) => s.replace(/\\(.)/g, '$1');

/** A CPE match's versions in words; version and update are in escaped CPE form. */
export function versionRange(m: Pick<CpeMatch, 'version' | 'update' | 'start_including' | 'start_excluding' | 'end_including' | 'end_excluding'>): string {
	const r = bounds(m.start_including, m.start_excluding, m.end_including, m.end_excluding);
	if (r) return r;
	if (m.version === '-') return 'No version';
	if (m.version === '' || m.version === '*') return 'All versions';
	const v = unescapeCpe(m.version);
	const u = m.update === '' || m.update === '*' || m.update === '-' ? '' : unescapeCpe(m.update);
	return u ? `${v} ${u}` : v;
}

/** An "affected" statement's versions in words, then its changes: "; from 1.5: unaffected". */
export function affectedRange(a: AffectedName): string {
	const from = a.version === '*' || a.version === 'unspecified' ? '' : a.version;
	let r = a.less_than || a.less_than_or_equal ? bounds(from, '', a.less_than_or_equal, a.less_than) : from || 'All versions';
	let unreadable = false;
	for (const c of a.changes) {
		if (c.at) r += `; from ${c.at}: ${c.status}`;
		else if (!unreadable) {
			unreadable = true;
			r += '; with changes that could not be read';
		}
	}
	return r;
}

/** Whether a name has a bound. */
function hasBound(n: Pick<CpeMatch, 'start_including' | 'start_excluding' | 'end_including' | 'end_excluding'>): boolean {
	return !!(n.start_including || n.start_excluding || n.end_including || n.end_excluding);
}

/** Whether a name has a bound, or a version that is none of the versions given. */
function hasVersion(n: Pick<CpeMatch, 'version' | 'start_including' | 'start_excluding' | 'end_including' | 'end_excluding'>, none: string[]): boolean {
	return !none.includes(n.version) || !!(n.start_including || n.start_excluding || n.end_including || n.end_excluding);
}

/** A CPE attribute that says something: none of empty, ANY ("*") and NA ("-"). */
const saysSomething = (v: string) => v !== '' && v !== '*' && v !== '-';

/** A CPE text split on its unescaped colons (an escaped colon, a backslash and a colon, is part of a value). */
function splitCpe(s: string): string[] {
	const out: string[] = [];
	let cur = '';
	for (let i = 0; i < s.length; i++) {
		if (s[i] === '\\' && i + 1 < s.length) {
			cur += s[i] + s[i + 1];
			i++;
		} else if (s[i] === ':') {
			out.push(cur);
			cur = '';
		} else cur += s[i];
	}
	out.push(cur);
	return out;
}

/**
 * What tells a required name apart beyond its vendor, product and versions: its update, then in
 * parentheses the attributes of rest (edition, language, sw_edition, target_sw, target_hw, other,
 * in formatted form joined by unescaped colons) that are not ANY, all unescaped; an update that is
 * NA ("-") is "update: none" (named as the CPE attribute, so that it never reads as "no fix"), an
 * other attribute that is NA is "no edition" and so on in its place; "" when none.
 */
export function nameQualifiers(n: Pick<ConditionName, 'update' | 'rest'>): string {
	const rest = n.rest === '' ? [] : splitCpe(n.rest).slice(0, 6).map((v, i) => qualifier(v, restSlots[i])).filter(Boolean);
	return [n.update === '-' ? 'update: none' : qualifier(n.update, 'update'), rest.length ? `(${rest.join(', ')})` : ''].filter(Boolean).join(' ');
}

/** The names of the six attributes of a CPE name after its update, as nameQualifiers says them when they are NA. */
const restSlots = ['edition', 'language', 'software edition', 'target software', 'target hardware', 'other attribute'];

/** One attribute in words: a value as written, NA ("-") as "no <slot>", ANY ("", "*") as nothing. */
function qualifier(v: string, slot: string): string {
	if (v === '-') return 'no ' + slot;
	return saysSomething(v) ? unescapeCpe(v) : '';
}

/**
 * What a CPE match requires beside itself, in words; "" when nothing. A name shows its versions
 * only when it has some. A group holding a name without a part, vendor or product (a name that
 * could not be read) makes the whole condition unclear: an empty name is never printed.
 */
export function conditionText(c: Condition | null): string {
	if (!c) return '';
	const unclear = 'Only under a further condition this page cannot spell out.';
	if (c.unclear || c.groups.length === 0) return unclear; // never "", which would say "no condition"
	if (c.groups.some((g) => g.names.some((n) => !n.part || !n.vendor || !n.product))) return unclear;
	// the versions without the update, which nameQualifiers says (versionRange appends it to an exact version)
	const name = (n: ConditionName) => {
		const q = nameQualifiers(n);
		// an update NA is always set off (", update: none", which leads q); a concrete one after a
		// bound only (", update: sp1"), so that it does not read as part of the bound; without a
		// bound it stays as written ("sp1")
		const after = !q ? '' : n.update === '-' ? ', ' + q : hasBound(n) && saysSomething(n.update) ? ', update: ' + q : ' ' + q;
		return `${n.vendor} ${n.product}` + (hasVersion(n, ['', '*', '-']) ? ' ' + versionRange({ ...n, update: '' }) : '') + after;
	};
	const group = (g: ConditionGroup) => g.names.map(name).join(', ') + (g.more > 0 ? ` and ${g.more} more` : '');
	return 'Only when running on or with: ' + c.groups.map(group).join('; and with: ');
}

/**
 * The versions a CPE match row shows; a generic name from a publisher's entry points to the
 * publisher's restrictions. A row not read since the last upgrade says so before anything else:
 * without its conditions and its entry it would read as all versions. The update is named as the
 * CPE attribute ("update: sp1"); one that is NA ("-") is always said ("update: none"), also after
 * an exact version.
 */
export function matchVersions(m: CpeMatch): string {
	if (m.pending) return 'Applicability data pending reimport';
	// the row's own update, unless the text is an exact version, which already carries it; NA is
	// always said, as an exact version does not carry it
	const exact = !hasBound(m) && hasVersion(m, ['', '*', '-']);
	const update = m.update === '-' ? ', update: none' : saysSomething(m.update) && !exact ? `, update: ${unescapeCpe(m.update)}` : '';
	if (m.affected_entry !== null && !hasVersion(m, ['', '*'])) return "See publisher's version restrictions" + update;
	return versionRange(m) + update;
}

/** The line above the affected card's table when the CVE's record was not read since the last upgrade, whatever rows it has; "" when it was. */
export function affectedPendingNote(recordPending: boolean): string {
	return recordPending
		? 'This record has not been read since the last upgrade: what is shown here may be incomplete until it is imported again.'
		: '';
}

/** The names under the "Affected, by CPE" table that could not be read, as the page prints them. */
export type RefusedParts = { lead: string; names: { text: string; requirement: boolean }[]; more: number };

/**
 * The names of the CVE that could not be read, in parts the page prints: the lead (how many, of
 * total), the first five as written (each printed as its own code element, so a name can never
 * pass for the page's own words), whether each was only a requirement, and how many more; null
 * when none. Each control, format, line separator and paragraph separator character of a name
 * is replaced by U+FFFD.
 */
export function refusedParts(items: CpeRefused[], total: number): RefusedParts | null {
	if (total <= 0) return null;
	const names = items.slice(0, 5).map((r) => ({ text: visible(r.criteria), requirement: !r.vulnerable }));
	const lead = total === 1 ? '1 CPE name of this CVE could not be read and is not listed:' : `${total} CPE names of this CVE could not be read and are not listed:`;
	return { lead, names, more: Math.max(0, total - names.length) };
}

/** Every control, format (bidirectional controls, zero-width characters, tags, soft hyphen) and line or paragraph separator character. */
const unseen = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

/** s with each control, format, line separator and paragraph separator character replaced by U+FFFD. */
function visible(s: string): string {
	return s.replace(unseen, '\uFFFD');
}

/** An affected statement's platforms: up to five, then how many more. */
export function platformsText(platforms: string[]): string {
	const text = platforms.slice(0, 5).join(', ');
	return platforms.length > 5 ? `${text} and ${platforms.length - 5} more` : text;
}

/** Where an affected statement came from: "" for the publisher, else the ADP that added it. */
export function affectedFrom(a: AffectedName): string {
	return a.source === 'cna' ? '' : 'added by ' + (a.container || 'an ADP');
}

/** The address of a CVE's page with its four pagers' pages (1 is left out; gpage 0 is the GitHub list's short view, left out too). */
export function cveHref(id: string, mpage: number, apage: number, gpage = 0, npage = 1): string {
	const p = new URLSearchParams();
	if (mpage > 1) p.set('mpage', String(mpage));
	if (apage > 1) p.set('apage', String(apage));
	if (gpage >= 1) p.set('gpage', String(gpage));
	if (npage > 1) p.set('npage', String(npage));
	const q = p.toString();
	return '/vulnerabilities/' + encodeURIComponent(id) + (q ? '?' + q : '');
}

/** A page number of the address ("" or junk is 1). */
export function pageParam(url: URL, name: string): number {
	const n = Number.parseInt(url.searchParams.get(name) ?? '', 10);
	return Number.isFinite(n) && n > 1 ? n : 1;
}

/**
 * The links of a CVE row's vendor and product to the list filtered by that vendor, and by that
 * vendor and product (by the product alone when it has no vendor); "" (plain text) for an empty key.
 */
export function nameHrefs(row: { vendor_key: string; product_key: string }): { vendor: string; product: string } {
	return {
		vendor: row.vendor_key ? vulnsHref(pickVendor(emptyVulnFilters, row.vendor_key), 1) : '',
		product: row.product_key ? vulnsHref(pickProduct(emptyVulnFilters, row.vendor_key, row.product_key), 1) : ''
	};
}

/** A CPE part letter in words. */
export function partLabel(p: string): string {
	return p === 'a' ? 'Application' : p === 'o' ? 'Operating system' : p === 'h' ? 'Device' : p;
}

/** What a list page says when its page has no rows: a sentence and one link. */
export type EmptyNote = { text: string; href: string; label: string };

const NOT_IMPORTED: Record<'cve' | 'eol', string> = {
	cve: 'The CVE list has not been imported yet.',
	eol: 'The end-of-life list has not been imported yet.'
};
const NO_MATCH: Record<'cve' | 'eol', string> = { cve: 'No CVE matches.', eol: 'No product matches.' };

/**
 * The note of the Vulnerabilities or End of life page when its page has no rows. total is the
 * server's count of what matches; filtered says a filter is set; firstPage is the address of the
 * first page with the same filters, cleared the page with none. "Not imported yet" only when
 * the unfiltered list is empty on the server.
 */
export function emptyNote(list: 'cve' | 'eol', total: number, filtered: boolean, firstPage: string, cleared: string): EmptyNote {
	if (total > 0) return { text: 'This page is past the last one.', href: firstPage, label: 'Go to the first page' };
	if (filtered) return { text: NO_MATCH[list], href: cleared, label: 'Clear the filters' };
	return { text: NOT_IMPORTED[list], href: '/imports', label: 'Go to Imports' };
}

/** The filters of the End of life list, as the address and the API carry them. */
export type EolFilters = { q: string; linked: '' | 'yes' | 'no' };

export function eolFiltersFromURL(url: URL): EolFilters {
	const l = url.searchParams.get('linked');
	return { q: url.searchParams.get('q') ?? '', linked: l === 'yes' || l === 'no' ? l : '' };
}

/** The query the end-of-life API takes: the same names as the address; empty values and page 1 are left out. */
export function eolParams(f: EolFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.linked) p.set('linked', f.linked);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function eolHref(f: EolFilters, page: number): string {
	const q = eolParams(f, page).toString();
	return q ? '/end-of-life?' + q : '/end-of-life';
}

/** How far ahead "Ends soon" looks. 90 days is the text's own rule, a display hint, not a limit on anything. */
const ENDS_SOON_DAYS = 90;
const DAY_MS = 86_400_000;

const dayNumber = (d: string) => Date.parse(d + 'T00:00:00Z') / DAY_MS;

/** A release's state on a day; today is "YYYY-MM-DD" and the function never reads the clock. */
export function releaseState(r: EolRelease, today: string): 'Supported' | 'End of life' | 'Ends soon' | 'Unknown' {
	if (r.is_eol || (r.eol_from && r.eol_from <= today)) return 'End of life';
	if (r.eol_from && dayNumber(r.eol_from) - dayNumber(today) <= ENDS_SOON_DAYS) return 'Ends soon';
	if (r.is_maintained) return 'Supported';
	return 'Unknown';
}
