/** The Entries list's state, kept in the address. */
export type EntryFilters = {
	q: string;
	source: string;
	method: string;
	category: string;
	vendor: string;
	cpe_part: string;
	cpe_vendor: string;
	cpe_product: string;
	has_service: boolean;
	no_vendor: boolean;
	no_detection: boolean;
	disagree: boolean;
	protocol: boolean;
	retired: boolean;
	sort: string;
	icon: string; // '' (any), 'yes' or 'no'
};

const TEXTS = ['q', 'source', 'method', 'category', 'vendor', 'cpe_part', 'cpe_vendor', 'cpe_product', 'icon'] as const;
const FLAGS = ['has_service', 'no_vendor', 'no_detection', 'disagree', 'protocol', 'retired'] as const;

export const emptyFilters: EntryFilters = {
	q: '', source: '', method: '', category: '', vendor: '', cpe_part: '', cpe_vendor: '', cpe_product: '',
	has_service: false, no_vendor: false, no_detection: false, disagree: false, protocol: false, retired: false,
	sort: '',
	icon: ''
};

export function hasCpeFilter(f: Pick<EntryFilters, 'cpe_part' | 'cpe_vendor' | 'cpe_product'>): boolean {
	return Boolean(f.cpe_part || f.cpe_vendor || f.cpe_product);
}

/** Builds a readable CPE 2.3 preview string from the active part/vendor/product filter. */
export function cpeFilterPreview(part: string, vendor: string, product: string): string {
	return `cpe:2.3:${part || '*'}:${vendor || '*'}:${product || '*'}:*:*:*:*:*:*:*:*`;
}

/**
 * The part the CPE filter sheet opens with. With no CPE filter it is application (a), the usual
 * choice; an active filter keeps its part, and an empty part there means any part.
 */
export function cpeSheetPart(part: string, vendor: string, product: string): string {
	return part || vendor || product ? part : 'a';
}

/** The query the API takes: the same names as the address. */
export function filtersToParams(f: EntryFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	for (const k of TEXTS) if (f[k]) p.set(k, f[k]);
	for (const k of FLAGS) if (f[k]) p.set(k, '1');
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

/** The address of the list with these filters on this page; "/" when nothing is set. */
export function entriesHref(f: EntryFilters, page: number): string {
	const q = filtersToParams(f, page).toString();
	return q ? '/?' + q : '/';
}

export function filtersFromURL(url: URL): EntryFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const f = { ...emptyFilters };
	for (const k of TEXTS) f[k] = g(k);
	for (const k of FLAGS) f[k] = g(k) === '1';
	f.sort = g('sort');
	return f;
}

export function pageFromURL(url: URL): number {
	const n = Number.parseInt(url.searchParams.get('page') ?? '', 10);
	return Number.isFinite(n) && n > 1 ? n : 1;
}

const METHODS: Record<string, string> = {
	cookies: 'Cookie',
	dom: 'Page element',
	js: 'JavaScript variable',
	headers: 'Response header',
	html: 'HTML',
	text: 'Page text',
	css: 'CSS',
	url: 'Address',
	xhr: 'Background request',
	meta: 'Meta tag',
	scriptSrc: 'Script address',
	scripts: 'Script content',
	dns: 'DNS record (Wappalyzer)',
	robots: 'robots.txt',
	certIssuer: 'Certificate issuer',
	probe: 'Probe',
	dns_record: 'DNS record',
	http: 'HTTP rule',
	ptr: 'Reverse DNS',
	asn: 'Network (ASN)',
	certificate: 'Certificate',
	envelope_from: 'Envelope sender',
	mail_banner: 'Mail greeting',
	dns_label: 'DNS name',
	server_regex: 'Server header (pattern)',
	powered_by_regex: 'X-Powered-By header (pattern)',
	generator_regex: 'Generator tag (pattern)'
};

export function methodLabel(method: string): string {
	return METHODS[method] ?? method;
}

/** The internal definitions are one thing to a person: the two sources built into the service (local, custom) and their one filter (internal). */
export const INTERNAL_DEFINITIONS = 'Internal definitions';

const SOURCES: Record<string, string> = {
	wappalyzer: 'Wappalyzer',
	registry: 'Provider registry',
	internal: INTERNAL_DEFINITIONS,
	local: INTERNAL_DEFINITIONS,
	custom: INTERNAL_DEFINITIONS,
	nmap: 'Nmap'
};

export function sourceLabel(source: string): string {
	return SOURCES[source] ?? source;
}

/** The labels of a row's sources, each once (a row from both built-in sources shows Internal definitions once). */
export function sourceLabels(sources: string[]): string[] {
	return [...new Set(sources.map(sourceLabel))];
}

/** The source filter's options: Any source, then the filters the server lists, in its order. */
export function sourceOptions(sources: string[]): { value: string; label: string }[] {
	return [{ value: '', label: 'Any source' }, ...sources.map((s) => ({ value: s, label: sourceLabel(s) }))];
}

export function ynLabel(v: boolean | null): string {
	return v === null ? '—' : v ? 'Yes' : 'No';
}

const DELIVERIES: Record<string, string> = {
	self_hosted: 'Self-hosted',
	managed_service: 'Managed service',
	hybrid: 'Hybrid',
	web_tech: 'Web tech',
	protocol: 'Protocol'
};

export function deliveryLabel(delivery: string): string {
	return DELIVERIES[delivery] ?? delivery;
}

/** A website is a link only when it is http or https. */
export function safeLink(url: string): boolean {
	return url.startsWith('http://') || url.startsWith('https://');
}

const FIELD_LABELS: Record<string, string> = {
	name: 'Name',
	description: 'Description',
	website: 'Website',
	saas: 'SaaS',
	oss: 'Open source',
	pricing: 'Pricing',
	cpe: 'CPE',
	icon: 'Icon',
	categories: 'Categories',
	country: 'Country',
	vendor: 'Vendor'
};

/** A field's name as a reader wants it; an unknown field keeps its name. */
export function fieldLabel(field: string): string {
	return FIELD_LABELS[field] ?? field;
}

/**
 * A field's value as text: true/false as Yes/No, category ids as their names from categoryNames
 * (an entry's category_names: id → name; the id alone when no name is known). Everything else as it is.
 */
export function fieldValueText(field: string, value: string, categoryNames: Record<string, string> = {}): string {
	if (field === 'saas' || field === 'oss') {
		if (value === 'true') return 'Yes';
		if (value === 'false') return 'No';
		return value;
	}
	if (field === 'categories') {
		return value
			.split(',')
			.map((s) => s.trim())
			.filter((s) => s !== '')
			.map((s) => (Object.hasOwn(categoryNames, s) ? categoryNames[s] : s))
			.join(', ');
	}
	return value;
}

/**
 * A relation's target as the entry page shows it: a link only when the target is an entry (it has
 * a key), else plain text; a category relation reads "category: <name>".
 */
export function relationTarget(r: {
	kind: string;
	target: string;
	target_key: string | null;
	target_name: string;
}): { href: string | null; text: string } {
	const name = r.target_name || r.target;
	if (r.kind === 'requiresCategory') return { href: null, text: 'category: ' + name };
	return { href: r.target_key ? '/entries/' + encodeURIComponent(r.target_key) : null, text: name };
}

/** The query that searches the living entries (the list's default) for a replacement; null for blank text. */
export function replacementSearch(text: string): URLSearchParams | null {
	const q = text.trim();
	return q ? new URLSearchParams({ q }) : null;
}

/** The entries a retired one can be replaced by: the found ones without itself. */
export function replacementChoices<T extends { key: string }>(rows: T[], self: string): T[] {
	return rows.filter((r) => r.key !== self);
}
