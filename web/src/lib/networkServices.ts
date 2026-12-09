/** Types, vocabularies, formatters and URL helpers for the Network services pages. */

export type DefaultPort = {
	port: number;
	transport: string;
	tls: string;
};

export type Notice = {
	id: string;
	title: string;
	body: string;
	severity: string;
	published_at: string;
	url?: string;
};

export type NetworkServiceRow = {
	key: string;
	name: string;
	category: string;
	exposure: string;
	summary: string;
	nmap_names: string[];
	implicit_tls_names: string[];
	default_ports: DefaultPort[];
	products: string[];
	security_notes: string[];
	notices: Notice[];
	updated_at: string;
};

export type NetworkServiceList = {
	items: NetworkServiceRow[];
	page: number;
	has_more: boolean;
	total: number;
};

export type LinkedProduct = {
	key: string;
	name: string;
	exists: boolean;
	retired: boolean;
};

export type NetworkServiceDetail = NetworkServiceRow & {
	revision: string;
	linked_products: LinkedProduct[];
	edit_mark?: string;
	edited_by?: string;
	edited_at?: string;
};

export type NetworkServiceForm = {
	key?: string;
	revision?: string;
	name: string;
	category: string;
	exposure: string;
	summary: string;
	nmap_names: string[];
	implicit_tls_names: string[];
	default_ports: DefaultPort[];
	products: string[];
	security_notes: string[];
	notices: Notice[];
};

export type NetworkServiceSaveResult = {
	service: NetworkServiceDetail;
	published: number;
	busy?: boolean;
	note?: string;
};

export type NetworkServiceFilters = {
	q: string;
	category: string;
	exposure: string;
	sort: string;
};

export const emptyNetworkServiceFilters: NetworkServiceFilters = {
	q: '',
	category: '',
	exposure: '',
	sort: ''
};

export const NETWORK_SERVICE_CATEGORIES: { value: string; label: string }[] = [
	{ value: 'web', label: 'Web' },
	{ value: 'mail', label: 'Mail' },
	{ value: 'dns', label: 'DNS' },
	{ value: 'remote_access', label: 'Remote access' },
	{ value: 'database', label: 'Database' },
	{ value: 'cache_queue', label: 'Cache & queue' },
	{ value: 'file_sharing', label: 'File sharing' },
	{ value: 'directory', label: 'Directory' },
	{ value: 'messaging', label: 'Messaging' },
	{ value: 'monitoring', label: 'Monitoring' },
	{ value: 'infrastructure', label: 'Infrastructure' },
	{ value: 'other', label: 'Other' }
];

export const NETWORK_SERVICE_EXPOSURES: { value: string; label: string }[] = [
	{ value: 'avoid_public', label: 'Avoid public' },
	{ value: 'restricted', label: 'Restricted' },
	{ value: 'expected_public', label: 'Expected public' }
];

export const NETWORK_SERVICE_SORTS: { value: string; label: string }[] = [
	{ value: '', label: 'Name' },
	{ value: 'exposure', label: 'Exposure risk' },
	{ value: 'category', label: 'Category' }
];

export const TRANSPORTS = ['tcp', 'udp'] as const;
export const TLS_MODES: { value: string; label: string }[] = [
	{ value: 'none', label: 'Plaintext' },
	{ value: 'starttls', label: 'STARTTLS' },
	{ value: 'implicit', label: 'Implicit TLS' }
];
export const NOTICE_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;

export function categoryLabel(category: string): string {
	return NETWORK_SERVICE_CATEGORIES.find((c) => c.value === category)?.label ?? category;
}

export function exposureLabel(exposure: string): string {
	return NETWORK_SERVICE_EXPOSURES.find((e) => e.value === exposure)?.label ?? exposure;
}

export function exposureBadgeVariant(exposure: string): 'destructive' | 'secondary' | 'outline' {
	if (exposure === 'avoid_public') return 'destructive';
	if (exposure === 'restricted') return 'secondary';
	return 'outline';
}

export function formatPort(dp: DefaultPort): string {
	const base = `${dp.port}/${dp.transport}`;
	if (dp.tls === 'implicit') return `${base} (TLS)`;
	if (dp.tls === 'starttls') return `${base} (STARTTLS)`;
	return base;
}

/** Splits comma- or newline-separated tokens into trimmed, lowercase, deduplicated strings. */
export function parseTokens(raw: string): string[] {
	const seen = new Set<string>();
	const out: string[] = [];
	for (const part of raw.split(/[\n,]+/)) {
		const t = part.trim().toLowerCase();
		if (t && !seen.has(t)) {
			seen.add(t);
			out.push(t);
		}
	}
	return out;
}

/** Splits newline-separated lines into non-empty trimmed strings. */
export function parseLines(raw: string): string[] {
	return raw
		.split(/\r?\n/)
		.map((l) => l.trim())
		.filter((l) => l.length > 0);
}

export type PortInputValue = number | string | null | undefined;

/** Parses a bound numeric or text port input: empty/null/undefined returns port: null. */
export function parseOptionalPort(raw: PortInputValue): { port: number | null; error?: string } {
	if (raw === null || raw === undefined) return { port: null };
	let num: number;
	if (typeof raw === 'string') {
		const trimmed = raw.trim();
		if (trimmed === '') return { port: null };
		num = Number(trimmed);
	} else if (typeof raw === 'number') {
		num = raw;
	} else {
		return { port: null, error: 'Default port must be an integer between 1 and 65535.' };
	}
	if (!Number.isInteger(num) || num < 1 || num > 65535) {
		return { port: null, error: 'Default port must be an integer between 1 and 65535.' };
	}
	return { port: num };
}

export type CreateNetworkServiceInput = {
	key: string;
	name: string;
	category: string;
	exposure: string;
	summary: string;
	aliases: string;
	port: PortInputValue;
	transport: string;
	tls: string;
	notes: string;
};

/** Builds the POST /api/network-services payload from the create sheet inputs. */
export function buildCreateNetworkServiceForm(
	input: CreateNetworkServiceInput
): { form?: NetworkServiceForm; error?: string } {
	const key = input.key.trim().toLowerCase();
	const parsedPort = parseOptionalPort(input.port);
	if (parsedPort.error) {
		return { error: parsedPort.error };
	}
	const defaultPorts: DefaultPort[] =
		parsedPort.port === null ? [] : [{ port: parsedPort.port, transport: input.transport, tls: input.tls }];
	return {
		form: {
			key,
			name: input.name.trim(),
			category: input.category,
			exposure: input.exposure,
			summary: input.summary.trim(),
			nmap_names: parseTokens(input.aliases || key),
			implicit_tls_names: [],
			default_ports: defaultPorts,
			products: [],
			security_notes: parseLines(input.notes),
			notices: []
		}
	};
}

export function networkServiceParams(f: NetworkServiceFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.category) p.set('category', f.category);
	if (f.exposure) p.set('exposure', f.exposure);
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function networkServicesHref(f: NetworkServiceFilters, page: number): string {
	const p = networkServiceParams(f, page);
	const q = p.toString();
	return q ? '/network-services?' + q : '/network-services';
}

export function networkServiceFiltersFromURL(url: URL): NetworkServiceFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const category = NETWORK_SERVICE_CATEGORIES.some((c) => c.value === g('category')) ? g('category') : '';
	const exposure = NETWORK_SERVICE_EXPOSURES.some((e) => e.value === g('exposure')) ? g('exposure') : '';
	const sort = g('sort') && NETWORK_SERVICE_SORTS.some((s) => s.value === g('sort')) ? g('sort') : '';
	return { q: g('q'), category, exposure, sort };
}
