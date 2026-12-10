/** The address builders and texts of the Vendors, Detections and Imports pages. */

export type VendorFilters = { q: string; source: string; retired: boolean; sort: string };
export type DetectionFilters = { q: string; method: string; source: string; evaluated: '' | '1' | '0' };

export const emptyVendorFilters: VendorFilters = { q: '', source: '', retired: false, sort: '' };
export const emptyDetectionFilters: DetectionFilters = { q: '', method: '', source: '', evaluated: '' };

function finish(path: string, p: URLSearchParams, page: number): string {
	if (page > 1) p.set('page', String(page));
	const q = p.toString();
	return q ? path + '?' + q : path;
}

/** The query the vendors API takes: the same names as the address. */
export function vendorParams(f: VendorFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.source) p.set('source', f.source);
	if (f.retired) p.set('retired', '1');
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function vendorsHref(f: VendorFilters, page: number): string {
	const p = vendorParams(f, 1);
	return finish('/vendors', p, page);
}

export function vendorFiltersFromURL(url: URL): VendorFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return { q: g('q'), source: g('source'), retired: g('retired') === '1', sort: g('sort') };
}

/** The query the detections API takes. */
export function detectionParams(f: DetectionFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.method) p.set('method', f.method);
	if (f.source) p.set('source', f.source);
	if (f.evaluated) p.set('evaluated', f.evaluated);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function detectionsHref(f: DetectionFilters, page: number): string {
	return finish('/detections', detectionParams(f, 1), page);
}

export function detectionFiltersFromURL(url: URL): DetectionFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const e = g('evaluated');
	return { q: g('q'), method: g('method'), source: g('source'), evaluated: e === '1' || e === '0' ? e : '' };
}

const STATUSES: Record<string, string> = {
	running: 'Running',
	failed: 'Failed',
	imported: 'Imported',
	merged: 'Merged',
	merge_failed: 'Merge failed'
};

/** Whether a status is a failure the page shows in red. */
export function importFailed(status: string): boolean {
	return status === 'merge_failed' || status === 'failed';
}

/** The running import among the newest imports of the sources, or null. */
export function runningImport<T extends { status: string }>(sources: { source: string; import: T | null }[], source: string): T | null {
	const i = sources.find((s) => s.source === source)?.import ?? null;
	return i && i.status === 'running' ? i : null;
}

/** A size in bytes as KB or MB with one decimal ("1.5 MB"); under 1 KB it is "N B". */
export function formatBytes(n: number): string {
	if (n < 1024) return n + ' B';
	if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
	return (n / (1024 * 1024)).toFixed(1) + ' MB';
}

export function importStatusLabel(status: string): string {
	return STATUSES[status] ?? status;
}

/** The report's lists, in the order and with the titles the Imports page shows. */
const SECTIONS: [string, string][] = [
	['joined_by_normalised_name', 'Joined by normalised name'],
	['collision_names', 'Names one source spells two ways'],
	['numbered_keys', 'Keys that got a number'],
	['service_named', 'Entries named by their service'],
	['identity_changed', 'Entries whose identity kind changed'],
	['new', 'New entries'],
	['retired', 'Retired entries'],
	['returned', 'Entries that came back'],
	['duplicate_service_keys', 'Service keys listed twice'],
	['vendors_joined_by_name', 'Vendors joined by name'],
	['vendors_joined_twice', 'Vendors joined twice'],
	['vendor_disagreements', 'Vendor disagreements'],
	['field_disagreements', 'Field disagreements'],
	['technology_on_two_providers', 'Technologies on two providers'],
	['vendor_lines_without_product', 'Vendor lines without a product'],
	['unknown_vendor_keys', 'Unknown vendor keys'],
	['unknown_categories', 'Unknown categories'],
	['registry_only_technologies', 'Technologies only the registry names'],
	['protocol_marks_without_product', 'Protocol marks without a product'],
	['rules_without_product', 'Rules without a product'],
	['rules_not_understood', 'Rules not understood'],
	['relations_without_target', 'Relations whose target is no entry'],
	['network_service_unknown_products', 'Network service linked products not found'],
	['duplicate_product_cpes', 'Duplicate product CPEs'],
	['duplicate_nmap_aliases', 'Duplicate Nmap aliases'],
	['nmap_ignored_but_mapped', 'Ignored Nmap entries that are now approved'],
	['records_not_read', 'Records the merge could not read']
];

/** How many lines of a report list the page shows: a display choice, not a data limit; the whole report is in the database. */
export const REPORT_LINES_SHOWN = 100;

/** One item of a report list as plain text. */
export function reportLine(item: unknown): string {
	if (item === null || item === undefined) return '—';
	if (Array.isArray(item)) return item.map(reportLine).join(' / ');
	if (typeof item === 'object') {
		return Object.entries(item as Record<string, unknown>)
			.map(([k, v]) => `${k}: ${reportLine(v)}`)
			.join(', ');
	}
	return String(item);
}

export type ReportSection = { title: string; count: number; lines: string[]; more: number };

/** One section per non-empty list of the report. */
export function reportSections(report: Record<string, unknown>): ReportSection[] {
	const out: ReportSection[] = [];
	for (const [key, title] of SECTIONS) {
		const list = report?.[key];
		if (!Array.isArray(list) || list.length === 0) continue;
		const shown = list.slice(0, REPORT_LINES_SHOWN);
		out.push({ title, count: list.length, lines: shown.map(reportLine), more: list.length - shown.length });
	}
	return out;
}

/** The commands that import each source (the README's), shown as text. */
export const IMPORT_COMMANDS: Record<string, string> = {
	wappalyzer: 'pulsarcatalog import wappalyzer   (or the button above)',
	registry: 'pulsarcatalog import registry -file FILE   (the service also polls the bucket every 5 minutes)',
	companycollect: 'pulsarcatalog import companycollect -dir DIR   (the service also pulls PC_COMPANYCOLLECT_DIR daily)',
	local: 'applied when the service starts, from the definitions/ folder built into it',
	nmap: 'pulsarcatalog import nmap [-ref COMMIT | -file FILE]   (or the button above)',
	merge: 'pulsarcatalog merge'
};

const num = (n: number) => n.toLocaleString('en-US');

/** An import's counts as up to four short lines: its records, the registry's address ranges, the merge's totals, and the icons it brought. */
export function importCounts(counts: Record<string, number> | null | undefined): string[] {
	const c = counts ?? {};
	const out: string[] = [];
	if (['added', 'changed', 'removed', 'unchanged'].some((k) => k in c)) {
		out.push(`Records: ${num(c.added ?? 0)} added, ${num(c.changed ?? 0)} changed, ${num(c.removed ?? 0)} removed, ${num(c.unchanged ?? 0)} unchanged`);
	}
	if ('ranges' in c) {
		const n = c.ranges_providers ?? 0;
		const skipped = c.ranges_skipped ?? 0;
		const dates = c.ranges_dates_unreadable ?? 0;
		const masked = c.ranges_masked ?? 0;
		let line =
			`Address ranges: ${num(c.ranges)} written for ${num(n)} ${n === 1 ? 'provider' : 'providers'} (the others unchanged), ` +
			`${num(skipped)} skipped${skipped > 0 ? ' (no CIDR)' : ''}`;
		if (dates > 0) line += `, ${num(dates)} ${dates === 1 ? 'date' : 'dates'} unreadable (stored empty)`;
		if (masked > 0) line += `, ${num(masked)} ${masked === 1 ? 'CIDR kept as its block' : 'CIDRs kept as their blocks'}`;
		out.push(line);
	}
	if (['products', 'vendors', 'services', 'detections', 'not_evaluated'].some((k) => k in c)) {
		out.push(
			`After the merge: ${num(c.products ?? 0)} entries, ${num(c.vendors ?? 0)} vendors, ${num(c.services ?? 0)} services, ` +
				`${num(c.detections ?? 0)} evaluated rules, ${num(c.not_evaluated ?? 0)} not evaluated`
		);
	}
	if ('icons' in c) out.push(`Icons: ${num(c.icons ?? 0)} named, ${num(c.icon_files_new ?? 0)} files new`);
	return out;
}

/** The Detections page's total: the rules that match, and how many of them no scanner evaluates. */
export function detectionsTotal(total: number, notEvaluated: number | undefined): string {
	const line = `${num(total)} ${total === 1 ? 'rule' : 'rules'}`;
	return notEvaluated && notEvaluated > 0 ? `${line}, ${num(notEvaluated)} of them not evaluated by a scanner` : line;
}

export type UnknownFilters = { q: string; place: string; sort: string };
export const emptyUnknownFilters: UnknownFilters = { q: '', place: '', sort: '' };

/** The places a client may name, as the API takes them, with the words the page shows. */
export const UNKNOWN_PLACES: { value: string; label: string }[] = [
	{ value: 'server_header', label: 'Server header' },
	{ value: 'powered_by', label: 'X-Powered-By header' },
	{ value: 'generator', label: 'Generator tag' },
	{ value: 'mail_greeting', label: 'Mail greeting' },
	{ value: 'browser_page', label: 'Browser page' }
];
export const UNKNOWN_SORTS: { value: string; label: string }[] = [
	{ value: '', label: 'Number of domains' },
	{ value: 'name', label: 'Name' },
	{ value: 'last_seen', label: 'Last seen' }
];

export function placeLabel(place: string): string {
	return UNKNOWN_PLACES.find((p) => p.value === place)?.label ?? place;
}

/** The query the unknown names API takes: the same names as the address. */
export function unknownParams(f: UnknownFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.place) p.set('place', f.place);
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function unknownHref(f: UnknownFilters, page: number): string {
	return finish('/unknown', unknownParams(f, 1), page);
}

/** A place or sort the page does not offer is dropped, so the address cannot name one. */
export function unknownFiltersFromURL(url: URL): UnknownFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const place = UNKNOWN_PLACES.some((p) => p.value === g('place')) ? g('place') : '';
	const sort = g('sort') && UNKNOWN_SORTS.some((s) => s.value === g('sort')) ? g('sort') : '';
	return { q: g('q'), place, sort };
}
