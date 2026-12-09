export type NmapEvidenceLine = {
	directive: string;
	service: string;
	product_name?: string;
	static_app_cpes: string[];
	dynamic_app_cpes: string[];
	has_os_or_hw_cpe?: boolean;
	line_count: number;
};

export type NmapEntry = {
	kind: 'cpe' | 'product_name';
	key: string;
	display_name: string;
	cpe_vendor: string;
	cpe_product: string;
	match_count: number;
	softmatch_count: number;
	services: string[];
	evidence_lines: NmapEvidenceLine[];
	single_cpe_names: string[];
	co_occurring_cpes: string[];
	lines_with_no_app_cpe: number;
	lines_with_dynamic_cpe: number;
	lines_with_multi_cpe: number;
	approved_product_key: string;
	approved_product_name: string;
	approved_via: '' | 'cpe' | 'nmap_alias';
	resolution:
		| 'approved'
		| 'inferred_cpe'
		| 'inferred_name'
		| 'contested'
		| 'ambiguous_evidence'
		| 'disagreement'
		| 'unmatched';
	inferred_product_key: string;
	inferred_product_name: string;
	resolution_detail: string;
	ignored: boolean;
	ignore_reason: string;
	ignore_note: string;
};

export type NmapSummary = {
	total: number;
	cpes: number;
	product_names: number;
	approved: number;
	inferred: number;
	needs_review: number;
	conflicts: number;
	unmatched: number;
	ignored: number;
	ignored_and_approved: number;
};

export type NmapEntryList = {
	items: NmapEntry[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	summary: NmapSummary;
	services: string[];
};

export type NmapFilters = {
	kind: string;
	resolution: string;
	ignored: string; // '' | 'only' | 'all'
	service: string;
	q: string;
	sort: string;
};

export type MapNmapPayload = {
	kind: 'cpe' | 'product_name';
	key: string;
	product_key: string;
	add_cpe?: string;
	add_aliases?: string[];
};

export type CreateProductFromNmapPayload = {
	kind: 'cpe' | 'product_name';
	key: string;
	definition: {
		name: string;
		description?: string;
		website?: string;
		cpe_vendor?: string;
		cpe_product?: string;
		nmap_aliases?: string[];
	};
};

export type NmapMutationResult = {
	entry: NmapEntry;
	product_key?: string;
	published: number;
	busy?: boolean;
	note?: string;
};

export const emptyNmapFilters: NmapFilters = {
	kind: '',
	resolution: '',
	ignored: '',
	service: '',
	q: '',
	sort: ''
};

export const IGNORE_REASONS: { value: string; label: string }[] = [
	{ value: 'generic_banner', label: 'Generic banner' },
	{ value: 'non_software', label: 'Non-software' },
	{ value: 'noise', label: 'Noise / niche' },
	{ value: 'bundled_component', label: 'Bundled component' }
];

export function nmapParams(f: NmapFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.kind) p.set('kind', f.kind);
	if (f.resolution) p.set('resolution', f.resolution);
	if (f.ignored) p.set('ignored', f.ignored);
	if (f.service) p.set('service', f.service);
	if (f.q) p.set('q', f.q);
	if (f.sort) p.set('sort', f.sort);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function nmapHref(f: NmapFilters, page: number): string {
	const q = nmapParams(f, page).toString();
	return q ? '/nmap-mappings?' + q : '/nmap-mappings';
}

export function nmapFiltersFromURL(url: URL): NmapFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	return {
		kind: g('kind'),
		resolution: g('resolution'),
		ignored: g('ignored'),
		service: g('service'),
		q: g('q'),
		sort: g('sort')
	};
}

const RESOLUTION_LABELS: Record<string, string> = {
	approved: 'Approved',
	inferred_cpe: 'Inferred via CPE',
	inferred_name: 'Suggested by name',
	contested: 'Contested',
	ambiguous_evidence: 'Ambiguous evidence',
	disagreement: 'CPE vs name disagreement',
	unmatched: 'Unmatched'
};

export function resolutionLabel(r: string): string {
	return RESOLUTION_LABELS[r] ?? r;
}

export function resolutionVariant(r: string): 'default' | 'secondary' | 'destructive' | 'outline' {
	switch (r) {
		case 'approved':
			return 'default';
		case 'contested':
		case 'disagreement':
			return 'destructive';
		case 'ambiguous_evidence':
		case 'inferred_cpe':
		case 'inferred_name':
			return 'secondary';
		default:
			return 'outline';
	}
}
