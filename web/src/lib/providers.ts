import { safeLink } from './entries';

/** The Providers pages: their lists' addresses, the answers' types and the rules' columns. */

export type ProviderSource = { version: string; imported_at: string };
export type ProviderTotals = { providers: number; services: number; active_ranges: number };

export type ProviderRow = {
	slug: string;
	display_name: string;
	category: string;
	country: string;
	service_count: number;
	/** the rules that are not removed; the removed ones are removed_rule_count */
	rule_count: number;
	removed_rule_count: number;
	/** the stored ranges whose status is active; missing_ranges those missing; feeds the collectors of the active ones */
	active_ranges: number;
	missing_ranges: number;
	feeds: string[];
	vendor_key: string | null;
};
export type ProviderList = {
	items: ProviderRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	filters: { categories: string[] };
	totals: ProviderTotals;
	source: ProviderSource | null;
};

export type EntryRef = { key: string; name: string };

export type ProviderServiceRow = {
	service_key: string;
	display_name: string;
	provider: { slug: string; name: string };
	service_types: string[];
	rule_count: number;
	removed_rule_count: number;
	active_ranges: number;
	removed: boolean;
	entry: EntryRef | null;
};
export type ProviderServiceList = {
	items: ProviderServiceRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	filters: { service_types: string[]; providers: { slug: string; name: string }[] };
	totals: ProviderTotals;
	source: ProviderSource | null;
};

/** One rule as the provider document has it: its kind's fields, its provenance and its lifecycle. */
export type ProviderRule = Record<string, unknown>;

export type ProviderService = {
	service_key: string;
	display_name: string;
	service_types: string[];
	traits: string[];
	technology: string;
	legacy_keys: string[];
	guidance: { help_url?: string; host_hint?: string; fix_text?: string; spf_include?: string } | null;
	removed_at: string;
	active_ranges: number;
	feeds: string[];
	/** the stored address ranges by status; null when the service has none */
	ranges: RangeCounts | null;
	rule_count: number;
	removed_rule_count: number;
	rules: Record<string, ProviderRule[]>;
	entry: EntryRef | null;
};
export type ProviderDetail = {
	slug: string;
	display_name: string;
	category: string;
	website: string;
	country: string;
	aliases: string[];
	provider_keys: string[];
	vendor_key: string | null;
	service_count: number;
	rule_count: number;
	removed_rule_count: number;
	active_ranges: number;
	ranges: RangeCounts;
	services: ProviderService[];
	source: ProviderSource | null;
};

export type ProviderFilters = { q: string; category: string; has_ranges: '' | '1' | '0'; sort: string };
export type ServiceFilters = { q: string; type: string; provider: string; sort: string };

export const emptyProviderFilters: ProviderFilters = { q: '', category: '', has_ranges: '', sort: '' };
export const emptyServiceFilters: ServiceFilters = { q: '', type: '', provider: '', sort: '' };

export const PROVIDER_SORTS = [
	{ value: '', label: 'Name' },
	{ value: 'services', label: 'Number of services' },
	{ value: 'rules', label: 'Number of rules' },
	{ value: 'ranges', label: 'Active address ranges' }
];
export const SERVICE_SORTS = [
	{ value: '', label: 'Name' },
	{ value: 'provider', label: 'Provider' },
	{ value: 'rules', label: 'Number of rules' },
	{ value: 'ranges', label: 'Active address ranges' }
];

function finish(p: URLSearchParams, page: number): URLSearchParams {
	if (page > 1) p.set('page', String(page));
	return p;
}

/** The query the providers API takes: the same names as the address. */
export function providerParams(f: ProviderFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.category) p.set('category', f.category);
	if (f.has_ranges) p.set('has_ranges', f.has_ranges);
	if (f.sort) p.set('sort', f.sort);
	return finish(p, page);
}

/** The query the services API takes: the address's, without the view. */
export function serviceParams(f: ServiceFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.type) p.set('type', f.type);
	if (f.provider) p.set('provider', f.provider);
	if (f.sort) p.set('sort', f.sort);
	return finish(p, page);
}

export function providersHref(f: ProviderFilters, page: number): string {
	const q = providerParams(f, page).toString();
	return q ? '/providers?' + q : '/providers';
}

/** The "All services" view is the same page with view=services, so no provider slug can hide it. */
export function providerServicesHref(f: ServiceFilters, page: number): string {
	const q = serviceParams(f, page).toString();
	return '/providers?view=services' + (q ? '&' + q : '');
}

export type ProvidersView = 'providers' | 'services' | 'ranges';

export function providersView(url: URL): ProvidersView {
	const v = url.searchParams.get('view');
	return v === 'services' || v === 'ranges' ? v : 'providers';
}

const known = (v: string, opts: { value: string }[]) => (opts.some((o) => o.value === v) ? v : '');

/** A sort or ranges value the page does not offer is dropped, so the address cannot name one. */
export function providerFiltersFromURL(url: URL): ProviderFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const r = g('has_ranges');
	return { q: g('q'), category: g('category'), has_ranges: r === '1' || r === '0' ? r : '', sort: known(g('sort'), PROVIDER_SORTS) };
}

export function serviceFiltersFromURL(url: URL): ServiceFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return { q: g('q'), type: g('type'), provider: g('provider'), sort: known(g('sort'), SERVICE_SORTS) };
}

export type RuleColumn = { field: string; label: string; mono?: boolean };
export type RuleKind = { key: string; label: string; columns: RuleColumn[] };

const confidence: RuleColumn = { field: 'confidence', label: 'Confidence' };
const note: RuleColumn = { field: 'note', label: 'Note' };

/** Every kind of rule the API answers, in the order the page shows them, with each kind's own fields. */
export const RULE_KINDS: RuleKind[] = [
	{
		key: 'dns_rules',
		label: 'DNS rules',
		columns: [
			{ field: 'record_type', label: 'Record type' },
			{ field: 'match_field', label: 'Match field' },
			{ field: 'matcher_type', label: 'Matcher' },
			{ field: 'pattern', label: 'Pattern', mono: true },
			confidence,
			{ field: 'priority', label: 'Priority' },
			note
		]
	},
	{
		key: 'http_rules',
		label: 'HTTP rules',
		columns: [
			{ field: 'http_part', label: 'Part' },
			{ field: 'header_name', label: 'Header' },
			{ field: 'matcher_type', label: 'Matcher' },
			{ field: 'pattern', label: 'Pattern', mono: true },
			{ field: 'path_scope', label: 'Path' },
			confidence,
			{ field: 'priority', label: 'Priority' },
			note
		]
	},
	{
		key: 'ptr_rules',
		label: 'Reverse DNS (PTR) rules',
		columns: [{ field: 'matcher_type', label: 'Matcher' }, { field: 'pattern', label: 'Pattern', mono: true }, confidence, note]
	},
	{
		key: 'certificate_identities',
		label: 'Certificate identities',
		columns: [{ field: 'identity_type', label: 'Identity type' }, { field: 'identity_value', label: 'Value', mono: true }, confidence, note]
	},
	{
		key: 'envfrom_rules',
		label: 'Envelope-from rules',
		columns: [{ field: 'matcher_type', label: 'Matcher' }, { field: 'pattern', label: 'Pattern', mono: true }, confidence, note]
	},
	{
		key: 'banner_rules',
		label: 'Mail greeting (banner) rules',
		columns: [
			{ field: 'protocol', label: 'Protocol' },
			{ field: 'pattern', label: 'Pattern', mono: true },
			confidence,
			{ field: 'priority', label: 'Priority' },
			note
		]
	},
	{
		key: 'probe_rules',
		label: 'Probe lookups',
		columns: [
			{ field: 'kind', label: 'Kind' },
			{ field: 'label', label: 'Label', mono: true },
			{ field: 'record_type', label: 'Record type' },
			{ field: 'purpose', label: 'Purpose' },
			confidence,
			note
		]
	},
	{ key: 'asns', label: 'Autonomous systems (ASNs)', columns: [{ field: 'asn', label: 'ASN' }, confidence, note] }
];

/** A rule's cells for its kind's columns: the value as text, a dash for an empty one. */
export function ruleCells(kind: RuleKind, rule: ProviderRule): string[] {
	return kind.columns.map((c) => {
		const v = rule[c.field];
		return v === undefined || v === null || v === '' ? '—' : String(v);
	});
}

/** The one sentence the Providers pages say about where their data comes from. */
export function sourceLine(src: ProviderSource | null, when: (t: string) => string = (t) => new Date(t).toLocaleString()): string {
	const head = 'Read-only. This data is imported from the provider bucket; ';
	if (!src) return head + 'nothing has been imported yet.';
	return head + `the last import was on ${when(src.imported_at)} (version ${src.version}).`;
}

/** A provider's rules in words: the active ones, and the removed ones apart ("45 active rules (2 removed)"). */
export function rulesTotal(active: number, removed: number): string {
	const line = `${active} active ${active === 1 ? 'rule' : 'rules'}`;
	return removed > 0 ? `${line} (${removed} removed)` : line;
}

/** A rules section's count: its active rows, then the removed ones ("(7) · 2 removed"), so the sections add up to the totals. */
export function ruleSectionCount(rules: ProviderRule[]): string {
	const removed = rules.filter((r) => r.status === 'removed').length;
	const line = `(${rules.length - removed})`;
	return removed > 0 ? `${line} · ${removed} removed` : line;
}

/**
 * One anchor per service, in order. The first service of a key has the plain anchor the services list
 * links to; a key the document lists again gets "service/<index>", which no plain anchor can be (the
 * key is URI-encoded, so it has no "/"). The anchors are also the services' keys in the page's loops.
 */
export function serviceAnchors(keys: string[]): string[] {
	const seen = new Set<string>();
	return keys.map((k, i) => {
		const plain = 'service-' + encodeURIComponent(k);
		if (seen.has(plain)) return 'service/' + i;
		seen.add(plain);
		return plain;
	});
}

/** Ranges by status; other is a status that is none of the three, shown as it is. */
export type RangeCounts = { active: number; missing: number; removed: number; other: number };

/** One address range with every field the provider document gives it; provider is there in the search across providers. */
export type RangeRow = {
	provider?: { slug: string; name: string };
	service_key: string;
	cidr: string;
	region: string;
	feed_tag: string;
	confidence: number;
	note: string;
	source: string;
	collector: string;
	source_url: string;
	source_version: string;
	status: string;
	first_seen: string;
	last_seen: string;
	missing_since: string;
	removed_at: string;
	removal_action: string;
	restored_at: string;
};

/** How the API read the search: an address, a block (net is the block it searched), text, or none (''). */
export type RangeQuery = { kind: '' | 'address' | 'block' | 'text'; net: string };

export type ProviderRangeList = {
	items: RangeRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	provider: { slug: string; name: string };
	totals: RangeCounts;
	/** what the provider's import could not take as written */
	import: { skipped: number; dates_unreadable: number; masked: number };
	query: RangeQuery;
	filters: { services: string[]; sources: string[] };
	source: ProviderSource | null;
};

export type RangeSearchList = {
	items: RangeRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	totals: RangeCounts;
	query: RangeQuery;
	filters: { providers: { slug: string; name: string }[]; services: string[]; sources: string[] };
	source: ProviderSource | null;
};

export type RangeFilters = { q: string; service: string; status: string; source: string; sort: string };
export type RangeSearchFilters = { q: string; provider: string; service: string; status: string; source: string; sort: string };

export const emptyRangeFilters: RangeFilters = { q: '', service: '', status: '', source: '', sort: '' };
export const emptyRangeSearchFilters: RangeSearchFilters = { q: '', provider: '', service: '', status: '', source: '', sort: '' };

export const RANGE_STATUSES = [
	{ value: '', label: 'Any status' },
	{ value: 'active', label: 'Active' },
	{ value: 'missing', label: 'Missing' },
	{ value: 'removed', label: 'Removed' }
];
export const RANGE_SORTS = [
	{ value: '', label: 'Address block' },
	{ value: 'service', label: 'Service' },
	{ value: 'first_seen', label: 'First seen (newest)' },
	{ value: 'last_seen', label: 'Last seen (newest)' },
	{ value: 'removed_at', label: 'Removed (newest)' }
];

/** A plain word, as the API takes a service key or a source in a filter; anything else is dropped. */
const wordRE = /^[A-Za-z0-9_.-]+$/;
const word = (v: string) => (wordRE.test(v) ? v : '');

/** The query a provider's ranges API takes: the address's, without the view. */
export function rangeParams(f: RangeFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.service) p.set('service', f.service);
	if (f.status) p.set('status', f.status);
	if (f.source) p.set('source', f.source);
	if (f.sort) p.set('sort', f.sort);
	return finish(p, page);
}

/** A provider's ranges are its page with view=ranges, so no slug can hide them. */
export function providerRangesHref(slug: string, f: RangeFilters, page: number): string {
	const q = rangeParams(f, page).toString();
	return '/providers/' + encodeURIComponent(slug) + '?view=ranges' + (q ? '&' + q : '');
}

export function providerView(url: URL): 'overview' | 'ranges' {
	return url.searchParams.get('view') === 'ranges' ? 'ranges' : 'overview';
}

export function rangeFiltersFromURL(url: URL): RangeFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return { q: g('q'), service: word(g('service')), status: known(g('status'), RANGE_STATUSES), source: word(g('source')), sort: known(g('sort'), RANGE_SORTS) };
}

/** The query the search across providers takes: the address's, without the view. */
export function rangeSearchParams(f: RangeSearchFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.provider) p.set('provider', f.provider);
	if (f.service) p.set('service', f.service);
	if (f.status) p.set('status', f.status);
	if (f.source) p.set('source', f.source);
	if (f.sort) p.set('sort', f.sort);
	return finish(p, page);
}

/** The "Address ranges" tab is the providers page with view=ranges. */
export function rangeSearchHref(f: RangeSearchFilters, page: number): string {
	const q = rangeSearchParams(f, page).toString();
	return '/providers?view=ranges' + (q ? '&' + q : '');
}

export function rangeSearchFiltersFromURL(url: URL): RangeSearchFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return {
		q: g('q'),
		provider: word(g('provider')),
		service: word(g('service')),
		status: known(g('status'), RANGE_STATUSES),
		source: word(g('source')),
		sort: known(g('sort'), RANGE_SORTS)
	};
}

/** The tabs of the providers page, each opening its list without filters. */
export function providerTabs(current: ProvidersView): { view: ProvidersView; label: string; href: string; current: boolean }[] {
	return [
		{ view: 'providers' as const, label: 'Providers', href: providersHref(emptyProviderFilters, 1) },
		{ view: 'services' as const, label: 'All services', href: providerServicesHref(emptyServiceFilters, 1) },
		{ view: 'ranges' as const, label: 'Address ranges', href: rangeSearchHref(emptyRangeSearchFilters, 1) }
	].map((t) => ({ ...t, current: t.view === current }));
}

const count = (n: number) => n.toLocaleString('en-US');

/** Ranges by status in words: "1,200 active · 1 missing · 0 removed", and "· 2 other" when a status is none of these. */
export function rangeCountsLine(c: RangeCounts): string {
	const line = `${count(c.active)} active · ${count(c.missing)} missing · ${count(c.removed)} removed`;
	return c.other > 0 ? `${line} · ${count(c.other)} other` : line;
}

/** A status the pages count by name, or "other": a status the document may carry that is none of the three. */
export function statusKind(status: string): 'active' | 'missing' | 'removed' | 'other' {
	return status === 'active' || status === 'missing' || status === 'removed' ? status : 'other';
}

/** The fields of a range the table's columns leave out, for its details: a dash for an empty one; link only for a web address. */
export function rangeDetails(r: RangeRow): { label: string; value: string; link: boolean }[] {
	const v = (s: string) => s || '—';
	return [
		{ label: 'Confidence', value: String(r.confidence), link: false },
		{ label: 'Note', value: v(r.note), link: false },
		{ label: 'Source URL', value: v(r.source_url), link: safeLink(r.source_url) },
		{ label: 'Source version', value: v(r.source_version), link: false },
		{ label: 'Missing since', value: v(r.missing_since), link: false },
		{ label: 'Removal', value: v(r.removal_action), link: false },
		{ label: 'Restored', value: v(r.restored_at), link: false }
	];
}

/** What a search looked for, as the API read it ('' without a search). */
export function rangeQueryLine(query: RangeQuery, typed: string): string {
	switch (query.kind) {
		case 'address':
			return 'Ranges that contain the address ' + query.net.replace(/\/(32|128)$/, '');
		case 'block':
			return `Ranges that contain the block ${query.net} or lie inside it`;
		case 'text':
			return `Ranges whose region or feed tag has “${typed.trim()}”`;
		default:
			return '';
	}
}
