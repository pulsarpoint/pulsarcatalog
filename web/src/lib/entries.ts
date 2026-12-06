/** The Entries list's state, kept in the address. */
export type EntryFilters = {
	q: string;
	source: string;
	method: string;
	category: string;
	vendor: string;
	has_service: boolean;
	no_vendor: boolean;
	no_detection: boolean;
	disagree: boolean;
	protocol: boolean;
	retired: boolean;
	sort: string;
};

const TEXTS = ['q', 'source', 'method', 'category', 'vendor'] as const;
const FLAGS = ['has_service', 'no_vendor', 'no_detection', 'disagree', 'protocol', 'retired'] as const;

export const emptyFilters: EntryFilters = {
	q: '', source: '', method: '', category: '', vendor: '',
	has_service: false, no_vendor: false, no_detection: false, disagree: false, protocol: false, retired: false,
	sort: ''
};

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
	dns_label: 'DNS name'
};

export function methodLabel(method: string): string {
	return METHODS[method] ?? method;
}

const SOURCES: Record<string, string> = {
	wappalyzer: 'Wappalyzer',
	registry: 'Provider registry',
	companycollect: 'companycollect',
	pulsarprotect: 'PulsarProtect'
};

export function sourceLabel(source: string): string {
	return SOURCES[source] ?? source;
}

export function ynLabel(v: boolean | null): string {
	return v === null ? '—' : v ? 'Yes' : 'No';
}

/** A website is a link only when it is http or https. */
export function safeLink(url: string): boolean {
	return url.startsWith('http://') || url.startsWith('https://');
}
