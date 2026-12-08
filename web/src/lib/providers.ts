/** The Providers page: its two lists' addresses, the answers' types and the rules' columns. */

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
	active_ranges: number;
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

export function providersView(url: URL): 'providers' | 'services' {
	return url.searchParams.get('view') === 'services' ? 'services' : 'providers';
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
