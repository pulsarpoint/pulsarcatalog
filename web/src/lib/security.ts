/** The Security lists cards of the Imports page: five public lists, each with its last run and its button. */
import type { AffectedName, BackupRun, CpeMatch, EolRelease, ImportList, SecurityFeedName } from './types';

/** The sentence beside the section's title when the service imports the lists by itself. */
export const SECURITY_SCHEDULE = 'The service imports each list once a day.';

/** The sentence beside the section's title: the daily import, or that it is off on this machine (PC_SECURITY_SCHEDULE=off). */
export function securityScheduleLine(list: ImportList): string {
	return list.security_scheduled ? SECURITY_SCHEDULE : 'The daily import is off on this machine. Use Import now.';
}

/** A card: one list, where it comes from, its last run in one line, whether that run failed, and why "Import now" cannot be pressed ("" when it can). */
export type FeedCard = { feed: SecurityFeedName; title: string; from: string; line: string; failed: boolean; disabled: string };

const names: Record<SecurityFeedName, { title: string; from: string }> = {
	cvelist: { title: 'CVE list', from: 'cve.org, the archive of midnight UTC' },
	nvd: { title: 'NVD', from: 'nvd.nist.gov, the yearly files' },
	kev: { title: 'CISA KEV', from: 'Known exploited vulnerabilities' },
	epss: { title: 'EPSS', from: 'Probability of exploitation, FIRST' },
	eol: { title: 'End of life', from: 'endoflife.date' }
};

function runLine(run: BackupRun | null, when: (t: string) => string): string {
	if (!run) return 'Not imported yet.';
	if (run.running) return `Importing since ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
	if (!run.finished_at) return `The import of ${when(run.started_at)} was cut off by a stop of the service.`;
	if (run.error) {
		// the result of a failed run holds its longest wait for data, the figure a stall is judged by
		const wait = /longest wait for data ([\d,]+) ms/.exec(run.result);
		return `The import of ${when(run.started_at)} failed: ${run.error}.` + (wait ? ` The longest wait for data was ${wait[1]} ms.` : '');
	}
	return `Last run ${when(run.started_at)}: ${run.result}.`;
}

/** The cards in the server's order; when formats a time. No cards when the jobs are off. */
export function feedCards(list: ImportList, when: (t: string) => string): FeedCard[] {
	return list.security.map((f) => ({
		feed: f.feed,
		...names[f.feed],
		line: runLine(f.run, when),
		failed: !!f.run && !f.run.running && !!f.run.finished_at && !!f.run.error,
		disabled: f.run?.running ? 'This import is running.' : ''
	}));
}

/** The filters of the Vulnerabilities list, as the address and the API carry them. */
export type VulnFilters = { q: string; severity: string; kev: boolean; linked: boolean; product: string; cpe_part: string; cpe_vendor: string; cpe_product: string; sort: string };
export const emptyVulnFilters: VulnFilters = { q: '', severity: '', kev: false, linked: false, product: '', cpe_part: '', cpe_vendor: '', cpe_product: '', sort: '' };

/** The address's filters, with what the API would refuse dropped (cleanVulnFilters). */
export function vulnFiltersFromURL(url: URL): VulnFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return cleanVulnFilters({
		q: g('q'), severity: g('severity'), kev: g('kev') === '1', linked: g('linked') === '1', product: g('product'),
		cpe_part: g('cpe_part'), cpe_vendor: g('cpe_vendor'), cpe_product: g('cpe_product'), sort: g('sort')
	});
}

const SEVERITY_FILTERS = ['', 'critical', 'high', 'medium', 'low', 'none', 'unscored'];
const SORTS = ['', 'epss'];
const PARTS = ['a', 'o', 'h'];

/**
 * The filters without what the API refuses: an unknown severity or sort, a CPE vendor without a
 * product or the reverse (with their part), and a part that is none or comes without both.
 */
export function cleanVulnFilters(f: VulnFilters): VulnFilters {
	const out = { ...f };
	if (!SEVERITY_FILTERS.includes(out.severity)) out.severity = '';
	if (!SORTS.includes(out.sort)) out.sort = '';
	if (!out.cpe_vendor || !out.cpe_product) out.cpe_vendor = out.cpe_product = '';
	if (!out.cpe_vendor || !PARTS.includes(out.cpe_part)) out.cpe_part = '';
	return out;
}

/** The chip of an active CPE filter: vendor and product, and the part when it is set; "" when none. */
export function cpeChip(f: VulnFilters): string {
	if (!f.cpe_vendor) return '';
	const base = `${f.cpe_vendor} ${f.cpe_product}`;
	return f.cpe_part ? `${base} (${partLabel(f.cpe_part)})` : base;
}

/** The query the vulnerabilities API takes: the same names as the address; empty and false values are left out. */
export function vulnParams(f: VulnFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.severity) p.set('severity', f.severity);
	if (f.kev) p.set('kev', '1');
	if (f.linked) p.set('linked', '1');
	if (f.product) p.set('product', f.product);
	if (f.cpe_part) p.set('cpe_part', f.cpe_part);
	if (f.cpe_vendor) p.set('cpe_vendor', f.cpe_vendor);
	if (f.cpe_product) p.set('cpe_product', f.cpe_product);
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function vulnsHref(f: VulnFilters, page: number): string {
	const q = vulnParams(f, page).toString();
	return q ? '/vulnerabilities?' + q : '/vulnerabilities';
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
export function versionRange(m: CpeMatch): string {
	const r = bounds(m.start_including, m.start_excluding, m.end_including, m.end_excluding);
	if (r) return r;
	if (m.version === '-') return 'No version';
	if (m.version === '' || m.version === '*') return 'All versions';
	const v = unescapeCpe(m.version);
	const u = m.update === '' || m.update === '*' || m.update === '-' ? '' : unescapeCpe(m.update);
	return u ? `${v} ${u}` : v;
}

/** An "affected" statement's versions in words. */
export function affectedRange(a: AffectedName): string {
	const from = a.version === '*' || a.version === 'unspecified' ? '' : a.version;
	if (a.less_than || a.less_than_or_equal) return bounds(from, '', a.less_than_or_equal, a.less_than);
	return from || 'All versions';
}

/** The address of a CVE's page with its two pagers' pages (1 is left out). */
export function cveHref(id: string, mpage: number, apage: number): string {
	const p = new URLSearchParams();
	if (mpage > 1) p.set('mpage', String(mpage));
	if (apage > 1) p.set('apage', String(apage));
	const q = p.toString();
	return '/vulnerabilities/' + encodeURIComponent(id) + (q ? '?' + q : '');
}

/** A page number of the address ("" or junk is 1). */
export function pageParam(url: URL, name: string): number {
	const n = Number.parseInt(url.searchParams.get(name) ?? '', 10);
	return Number.isFinite(n) && n > 1 ? n : 1;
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
