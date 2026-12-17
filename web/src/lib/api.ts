import type { WappalyzerForm, WappalyzerSettings } from './types';
import type { AcceptResult, BackupsView, CPEOptions, CveDetailNuclei, CveList, NameSuggestions, EolDetail, EolList, EntrySecurity, ListPage, ListsIndex, KeysView, NewKey, PublishTargetsView, DetectionList, EntryDetail, EntryList, ImportDetail, ImportList, Me, ProposalDetail, ProposalList, PublishedVersionList, SecurityFeedName, UnknownDetail, UnknownList, VendorDetail, VendorList, VulnSortPref } from './types';
import type { NucleiList, NucleiSources, NucleiTemplate } from './types';
import type { ProviderDetail, ProviderList, ProviderRangeList, ProviderServiceList, RangeSearchList } from './providers';
import type { NetworkServiceDetail, NetworkServiceForm, NetworkServiceList, NetworkServiceSaveResult } from './networkServices';
import type { CreateProductFromNmapPayload, MapNmapPayload, NmapEntry, NmapEntryList, NmapMutationResult } from './nmapMappings';
import type { TargetForm } from './publishing';
import type { TaskList } from './tasks';
import type { KeyForm } from './keys';

/** An error answer of the API ({error, code}), or a failed connection (status 0, code "network"). */
export class ApiError extends Error {
	status: number;
	code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
	}
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
	let res: Response;
	try {
		res = await fetch(path, {
			method,
			credentials: 'same-origin',
			headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
			body: body === undefined ? undefined : JSON.stringify(body),
			signal
		});
	} catch {
		throw new ApiError(0, 'network', 'The service cannot be reached.');
	}
	if (!res.ok) {
		let code = 'error';
		let message = `The service answered ${res.status}.`;
		try {
			const b = await res.json();
			if (typeof b?.code === 'string') code = b.code;
			if (typeof b?.error === 'string') message = b.error;
		} catch {
			// not JSON: keep the generic text
		}
		throw new ApiError(res.status, code, message);
	}
	if (res.status === 204) return undefined as T;
	return (await res.json()) as T;
}

export const api = {
	login: (username: string, password: string) => request<{ username: string }>('POST', '/api/login', { username, password }),
	logout: () => request<{ ok: boolean }>('POST', '/api/logout'),
	me: () => request<Me>('GET', '/api/me'),
	/** Pins the order as the user's default for the Vulnerabilities list. */
	pinVulnSort: (sort: VulnSortPref) => request<void>('PUT', '/api/me/prefs/vuln-sort', sort),
	unpinVulnSort: () => request<void>('DELETE', '/api/me/prefs/vuln-sort'),
	entries: (params: URLSearchParams) => {
		const q = params.toString();
		return request<EntryList>('GET', '/api/entries' + (q ? '?' + q : ''));
	},
	entryCPEOptions: (opts: { part: string; vendor: string; vendorQ?: string; productQ?: string; retired: boolean }) => {
		const p = new URLSearchParams();
		if (opts.part) p.set('part', opts.part);
		if (opts.vendor) p.set('vendor', opts.vendor);
		if (opts.vendorQ) p.set('vendor_q', opts.vendorQ);
		if (opts.productQ) p.set('product_q', opts.productQ);
		if (opts.retired) p.set('retired', '1');
		const q = p.toString();
		return request<CPEOptions>('GET', '/api/entries/cpe-options' + (q ? '?' + q : ''));
	},
	entry: (key: string) => request<EntryDetail>('GET', '/api/entries/' + encodeURIComponent(key)),
	/** target "" clears the replacement. */
	setReplacedBy: (key: string, target: string) =>
		request<{ ok: boolean }>('PUT', '/api/entries/' + encodeURIComponent(key) + '/replaced-by', { target }),
	entrySecurity: (key: string) => request<EntrySecurity>('GET', '/api/entries/' + encodeURIComponent(key) + '/security'),
	securityLists: () => request<ListsIndex>('GET', '/api/security-lists'),
	securityList: (key: string, query: string) => request<ListPage>('GET', '/api/security-lists/' + encodeURIComponent(key) + (query ? '?' + query : '')),
	endOfLife: () => request<EolList>('GET', '/api/end-of-life'),
	endOfLifeProduct: (name: string) => request<EolDetail>('GET', '/api/end-of-life/' + encodeURIComponent(name)),
	vendors: (params: URLSearchParams) => {
		const q = params.toString();
		return request<VendorList>('GET', '/api/vendors' + (q ? '?' + q : ''));
	},
	vulnerabilities: (params: URLSearchParams) => {
		const q = params.toString();
		return request<CveList>('GET', '/api/vulnerabilities' + (q ? '?' + q : ''));
	},
	/** Up to 10 vendors and 10 products for the typed text of the "Vendor or product" field. */
	vulnerabilityNames: (q: string, signal?: AbortSignal) => request<NameSuggestions>('GET', '/api/vulnerabilities/names?q=' + encodeURIComponent(q), undefined, signal),
	vulnerability: (id: string, params: URLSearchParams) => {
		const q = params.toString();
		return request<CveDetailNuclei>('GET', '/api/vulnerabilities/' + encodeURIComponent(id) + (q ? '?' + q : ''));
	},
	vendor: (key: string) => request<VendorDetail>('GET', '/api/vendors/' + encodeURIComponent(key)),
	providers: (params: URLSearchParams) => {
		const q = params.toString();
		return request<ProviderList>('GET', '/api/providers' + (q ? '?' + q : ''));
	},
	provider: (slug: string) => request<ProviderDetail>('GET', '/api/providers/' + encodeURIComponent(slug)),
	providerServices: (params: URLSearchParams) => {
		const q = params.toString();
		return request<ProviderServiceList>('GET', '/api/provider-services' + (q ? '?' + q : ''));
	},
	providerRanges: (slug: string, params: URLSearchParams) => {
		const q = params.toString();
		return request<ProviderRangeList>('GET', '/api/providers/' + encodeURIComponent(slug) + '/ranges' + (q ? '?' + q : ''));
	},
	providerRangesSearch: (params: URLSearchParams) => {
		const q = params.toString();
		return request<RangeSearchList>('GET', '/api/provider-ranges' + (q ? '?' + q : ''));
	},
	unknownNames: (params: URLSearchParams) => {
		const q = params.toString();
		return request<UnknownList>('GET', '/api/unknown-names' + (q ? '?' + q : ''));
	},
	proposals: (params: URLSearchParams) => {
		const q = params.toString();
		return request<ProposalList>('GET', '/api/proposals' + (q ? '?' + q : ''));
	},
	proposal: (id: string) => request<ProposalDetail>('GET', '/api/proposals/' + encodeURIComponent(id)),
	acceptProposal: (id: number) => request<AcceptResult>('POST', '/api/proposals/' + id + '/accept'),
	/** The reason is required; the agent reads it before it proposes again. */
	rejectProposal: (id: number, reason: string) => request<{ ok: boolean }>('POST', '/api/proposals/' + id + '/reject', { reason }),
	unknownName: (normalized: string) => request<UnknownDetail>('GET', '/api/unknown-names/' + encodeURIComponent(normalized)),
	detections: (params: URLSearchParams) => {
		const q = params.toString();
		return request<DetectionList>('GET', '/api/detections' + (q ? '?' + q : ''));
	},
	networkServices: (params: URLSearchParams) => {
		const q = params.toString();
		return request<NetworkServiceList>('GET', '/api/network-services' + (q ? '?' + q : ''));
	},
	networkService: (key: string) => request<NetworkServiceDetail>('GET', '/api/network-services/' + encodeURIComponent(key)),
	createNetworkService: (body: NetworkServiceForm) =>
		request<NetworkServiceSaveResult>('POST', '/api/network-services', body),
	updateNetworkService: (key: string, body: NetworkServiceForm) =>
		request<NetworkServiceSaveResult>('PUT', '/api/network-services/' + encodeURIComponent(key), body),
	imports: (params: URLSearchParams) => {
		const q = params.toString();
		return request<ImportList>('GET', '/api/imports' + (q ? '?' + q : ''));
	},
	importById: (id: string) => request<ImportDetail>('GET', '/api/imports/' + encodeURIComponent(id)),
	wappalyzerSettings: () => request<WappalyzerSettings>('GET', '/api/imports/wappalyzer/settings'),
	saveWappalyzerSettings: (body: WappalyzerForm) => request<{ ok: boolean }>('PUT', '/api/imports/wappalyzer/settings', body),
	testWappalyzer: (body: WappalyzerForm) => request<{ commit: string }>('POST', '/api/imports/wappalyzer/test', body),
	/** Starts the Wappalyzer import in the background; ref "" is the newest commit. 409 when one runs. */
	startWappalyzer: (ref: string) => request<{ id: number }>('POST', '/api/imports/wappalyzer', { ref }),
	publishedVersions: (params: URLSearchParams) => {
		const q = params.toString();
		return request<PublishedVersionList>('GET', '/api/published-versions' + (q ? '?' + q : ''));
	},
	/** opage is the page of old databases. */
	backups: (opage: number) => request<BackupsView>('GET', '/api/backups' + (opage > 1 ? '?opage=' + opage : '')),
	saveBackupSettings: (body: { enabled: boolean; every_hours: number; keep: number }) =>
		request<{ ok: boolean }>('PUT', '/api/backups/settings', body),
	/** Starts a backup in the background; 409 when a backup or a restore runs. */
	backUpNow: () => request<{ ok: boolean }>('POST', '/api/backups'),
	/** Starts a restore in the background; confirm is the name typed in again. */
	restore: (name: string, confirm: string) => request<{ ok: boolean }>('POST', '/api/backups/restore', { name, confirm }),
	deleteOldDatabase: (name: string, confirm: string) =>
		request<{ ok: boolean }>('DELETE', '/api/backups/old-databases/' + encodeURIComponent(name), { confirm }),
	publishTargets: (page: number) => request<PublishTargetsView>('GET', '/api/publish-targets' + (page > 1 ? '?page=' + page : '')),
	/** The keys are sent only here and never read back; on an edit, an empty key keeps the stored one. */
	addPublishTarget: (body: TargetForm) => request<{ ok: boolean; id: number }>('POST', '/api/publish-targets', body),
	savePublishTarget: (id: number, body: TargetForm) => request<{ ok: boolean }>('PUT', '/api/publish-targets/' + id, body),
	/** Removes the target from the list; nothing in its bucket is deleted. */
	removePublishTarget: (id: number) => request<{ ok: boolean }>('DELETE', '/api/publish-targets/' + id),
	/** Starts a push in the background (202); the page follows it. */
	pushPublishTarget: (id: number) => request<{ ok: boolean }>('POST', '/api/publish-targets/' + id + '/push'),
	pushAllPublishTargets: () => request<{ ok: boolean }>('POST', '/api/publish-targets/push'),
	/** "Publish" of a location's templates: what is pending is made and the templates pushed, in the background (202). */
	pushNucleiTarget: (id: number) => request<{ ok: boolean }>('POST', '/api/publish-targets/' + id + '/nuclei/push'),
	pushNucleiAll: () => request<{ ok: boolean }>('POST', '/api/publish-targets/nuclei/push'),
	/** The stored security set goes to every target (a make first, when one is needed). */
	pushSecurityAll: () => request<{ ok: boolean }>('POST', '/api/publish-targets/security/push'),
	/** "Publish" of a location's security data: the stored set is pushed and the parts on the target are checked. */
	pushSecurityTarget: (id: number) => request<{ ok: boolean }>('POST', '/api/publish-targets/' + id + '/security/push'),
	/** Raises the decisions' revision above the one a target marked ahead holds; its templates are then pushed. */
	publishNucleiAnyway: (id: number) => request<{ ok: boolean }>('POST', '/api/publish-targets/' + id + '/nuclei/publish-anyway'),
	/** Reads what the target's bucket holds and compares it with this database, in the background (202); it writes nothing. */
	checkPublishTarget: (id: number) => request<{ ok: boolean }>('POST', '/api/publish-targets/' + id + '/check'),
	tasks: (params: URLSearchParams) => {
		const q = params.toString();
		return request<TaskList>('GET', '/api/tasks' + (q ? '?' + q : ''));
	},
	keys: () => request<KeysView>('GET', '/api/keys'),
	/** The answer holds the key, once: it is never read back. */
	addKey: (body: KeyForm) => request<NewKey>('POST', '/api/keys', body),
	/** The key is refused from the next request on. */
	removeKey: (name: string) => request<{ ok: boolean }>('DELETE', '/api/keys/' + encodeURIComponent(name)),
	startNmap: (ref = '') => request<{ id: number }>('POST', '/api/imports/nmap', { ref }),
	/** Runs the registry check now (what the 5-minute poll runs); the Imports page shows its result. */
	startRegistry: () => request<{ ok: boolean }>('POST', '/api/imports/registry'),
	/** Starts one security list's import now; 409 when it runs already or the jobs are off. */
	startSecurity: (feed: SecurityFeedName) => request<{ ok: boolean }>('POST', '/api/imports/security/' + encodeURIComponent(feed)),
	/** Builds the names for search now ("Build now"); 409 when a build runs. */
	startSecurityNames: () => request<{ ok: boolean }>('POST', '/api/imports/security-names'),
	/** Merges the stored records now in a row of its own. */
	startMerge: () => request<{ id: number }>('POST', '/api/imports/merge'),
	nucleiTemplates: (params: URLSearchParams) => {
		const q = params.toString();
		return request<NucleiList>('GET', '/api/nuclei/templates' + (q ? '?' + q : ''));
	},
	/** path is the template's path in its source; each segment is encoded. */
	nucleiTemplate: (slug: string, path: string) =>
		request<NucleiTemplate>('GET', '/api/nuclei/templates/' + encodeURIComponent(slug) + '/' + path.split('/').map(encodeURIComponent).join('/')),
	/** body {slug, path, action, seen: {revision, fingerprint, reasons}}; action is allow, disallow or reset. */
	decideNuclei: (body: object) => request<{ ok: boolean }>('POST', '/api/nuclei/templates/decide', body),
	/** body {filter, action, seen: {revision, imports, count, reads}}; the answer says what was left out. */
	decideAllNuclei: (body: object) => request<{ done: number; left_out: number }>('POST', '/api/nuclei/templates/decide-all', body),
	nucleiSources: () => request<NucleiSources>('GET', '/api/nuclei/sources'),
	addNucleiSource: (body: object) => request<{ ok: boolean; id: number }>('POST', '/api/nuclei/sources', body),
	saveNucleiSource: (id: number, body: object) => request<{ ok: boolean }>('PUT', '/api/nuclei/sources/' + id, body),
	/** The same body as a save; nothing is written. */
	previewNucleiSource: (id: number, body: object) =>
		request<{ published_now: number; published_then: number }>('POST', '/api/nuclei/sources/' + id + '/preview', body),
	removeNucleiSource: (id: number) => request<{ ok: boolean }>('DELETE', '/api/nuclei/sources/' + id),
	/** body {confirm_commit?, newest?}; 202, the import runs in the background. */
	importNucleiSource: (id: number, body: { confirm_commit?: string; newest?: boolean } = {}) =>
		request<{ ok: boolean }>('POST', '/api/nuclei/sources/' + id + '/import', body),
	nmapEntries: (params: URLSearchParams) => {
		const q = params.toString();
		return request<NmapEntryList>('GET', '/api/nmap-entries' + (q ? '?' + q : ''));
	},
	nmapEntry: (kind: string, key: string) =>
		request<NmapEntry>('GET', '/api/nmap-entries/detail?kind=' + encodeURIComponent(kind) + '&key=' + encodeURIComponent(key)),
	mapNmapEntry: (body: MapNmapPayload) => request<NmapMutationResult>('POST', '/api/nmap-entries/map', body),
	unmapNmapEntry: (kind: string, key: string) =>
		request<NmapMutationResult>('POST', '/api/nmap-entries/unmap', { kind, key }),
	createProductFromNmap: (body: CreateProductFromNmapPayload) =>
		request<NmapMutationResult>('POST', '/api/nmap-entries/create-product', body),
	ignoreNmapEntry: (kind: string, key: string, reason: string, note: string) =>
		request<NmapMutationResult>('POST', '/api/nmap-entries/ignore', { kind, key, reason, note }),
	unignoreNmapEntry: (kind: string, key: string) =>
		request<NmapMutationResult>('POST', '/api/nmap-entries/unignore', { kind, key })
};
