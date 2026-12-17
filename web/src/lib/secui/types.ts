// The shapes of what the security views show, and the host an app gives them. Shared by the apps: do not edit a copy.
/**
 * The order of the Vulnerabilities list as the address, the API and a pinned sort carry it: the
 * first level (sort) and its direction (dir), and a second level (then) with its direction
 * (thendir), a column each: 'published', 'severity', 'epss' or 'cve' (the id). A direction is
 * 'desc' (the highest or newest first) or 'asc'.
 */
export type VulnSort = { sort: string; dir: string; then: string; thendir: string };

/** A catalogue product named in a CVE's row. */
export type CveProduct = { key: string; name: string };
/** One item of the vulnerabilities list. */
export type CveRow = {
	id: string;
	published_at: string | null;
	title: string;
	summary: string;
	severity: string;
	score: number | null;
	score_source: string;
	kev: boolean;
	epss: number | null;
	products: CveProduct[] | null;
	/** The strongest exploit evidence: 0 none, 1 unverified, 2 public, 3 weaponised, 4 exploited. */
	exploit_level: number;
};
export type CveSummary = { published: number; with_cpe: number; in_kev: number; linked: number; with_exploit: number };
/** A vendor filter's key and shown spelling. */
export type VendorLabel = { key: string; name: string };
/** A product filter's keys and shown spellings; vendor_key and vendor are "" for a product of no vendor. */
export type NameLabel = { vendor_key: string; vendor: string; product_key: string; product: string };
/**
 * The shown spellings of the list's name filters: the vendors in the filter's order, the product when one is set;
 * built is false while the names were never built (a name filter then finds nothing).
 */
export type FilterNames = { built: boolean; vendors: VendorLabel[]; product: NameLabel | null };
export type CveList = { items: CveRow[]; page: number; page_size: number; has_more: boolean; total: number; summary: CveSummary; names: FilterNames };
/** A vendor suggested for a typed text, with its CVE count. */
export type VendorHit = VendorLabel & { cves: number };
/** A product suggested for a typed text, with its CVE count. */
export type NameHit = NameLabel & { cves: number };
/** GET /api/vulnerabilities/names: whether the names were ever built, and up to 10 of each, both always present. */
export type NameSuggestions = { built: boolean; vendors: VendorHit[]; products: NameHit[] };
export type CvssView = { version: string; score: number; severity: string; vector: string };
/** The record's own score: source "cna" is the publisher's, "adp" an ADP's. */
export type RecordScoreView = CvssView & { source: 'cna' | 'adp' };
export type KevView = {
	vendor_project: string;
	product: string;
	name: string;
	date_added: string;
	due_date: string | null;
	ransomware: boolean;
	short_description: string;
	required_action: string;
	notes: string;
};
/** One CPE match row; version and update are in escaped CPE form ("" any, "-" not applicable). */
export type CpeMatch = {
	source: string;
	part: string;
	vendor: string;
	product: string;
	/** The keys the list's name filters take; "" when the name has none. */
	vendor_key: string;
	product_key: string;
	version: string;
	update: string;
	start_including: string;
	start_excluding: string;
	end_including: string;
	end_excluding: string;
	rest: string;
	owner: CveProduct | null;
	/** What the match applies only together with; null when it stands alone. */
	condition: Condition | null;
	/** The publisher's affected entry this generic name came from; null for a name of its own. */
	affected_entry: number | null;
	/** Not read since the last upgrade: the row may lack its conditions and its entry, so nothing about its applicability can be read from it. */
	pending: boolean;
};
/** A CPE name of a CVE that could not be read: the criteria as the source wrote it (cut to 512 bytes); vulnerable is false for a name that was only a requirement. */
export type CpeRefused = { source: string; container: string; vulnerable: boolean; criteria: string };
/** One name of a condition: a CPE name with its versions, in escaped CPE form. */
export type ConditionName = {
	part: string;
	vendor: string;
	product: string;
	version: string;
	update: string;
	start_including: string;
	start_excluding: string;
	end_including: string;
	end_excluding: string;
	rest: string;
};
/** Names that apply together; more counts the names left out. */
export type ConditionGroup = { names: ConditionName[]; more: number };
/** What a match applies only together with: every group must hold. */
export type Condition = { groups: ConditionGroup[]; unclear: boolean };
/** One "affected" statement of the record's publisher. */
export type AffectedName = {
	vendor: string;
	product: string;
	/** The keys the list's name filters take; "" when the name has none. */
	vendor_key: string;
	product_key: string;
	default_status: string;
	version: string;
	less_than: string;
	less_than_or_equal: string;
	version_type: string;
	status: string;
	/** "cna" is the record's publisher, "adp" an ADP container. */
	source: 'cna' | 'adp';
	entry_ord: number;
	container: string;
	platforms: string[];
	changes: { at: string; status: string }[];
	/** The record was not read since the last upgrade: its platforms and changes may be missing, not none. */
	pending: boolean;
};
/** One entry of an exploit list about a CVE; details is the entry as the list gave it, so any field may be missing or of another type. */
export type ExploitRow = {
	source: string;
	source_id: string;
	level: number;
	title: string;
	url: string;
	published: string | null;
	details: unknown;
};
/** CISA's SSVC assessment; a value CISA did not give is "". */
export type SsvcView = { exploitation: string; automatable: string; technical_impact: string; at: string | null };
/** When a list that feeds the level last ended well (null when never). */
export type ListRead = { list: string; checked_at: string | null };
export type CveSubList<T> = { items: T[]; page: number; has_more: boolean; total: number };
/** A CVE's page; N is the row of the app's own Nuclei list (an app without one leaves it out). */
export type CveDetailOf<N = unknown> = CveRow & {
	state: string;
	assigner: string;
	updated_at: string | null;
	cwes: string[] | null;
	record: RecordScoreView | null;
	nvd: CvssView | null;
	nvd_status: string;
	nvd_modified_at: string | null;
	kev_entry: KevView | null;
	epss_percentile: number | null;
	matches: CveSubList<CpeMatch>;
	affected: CveSubList<AffectedName>;
	/** The PoC-in-GitHub repositories, paged like matches and affected (page parameter gpage). */
	github: CveSubList<ExploitRow>;
	/** The templates of an app's own list that name the CVE (page parameter npage): a display only, never part of the level. */
	nuclei?: CveSubList<N>;
	ssvc: SsvcView | null;
	/** The sources that give the level: kev, ssvc, exploitdb, metasploit, pocgithub. */
	exploit_sources: string[];
	/** Every source's rows but PoC-in-GitHub, which is the sub-list github. */
	exploits: ExploitRow[];
	lists_read: ListRead[];
	/** The record was not read since the last upgrade: what is shown of it may be incomplete, whether or not it has rows. */
	record_pending: boolean;
	/** The NVD's item was not read since the last upgrade: its CPE match rows are left out until it is imported again (a backend without it leaves it out). */
	nvd_pending?: boolean;
	/** The CPE names that could not be read: the first ones (at most 20) and how many there are. */
	refused: { items: CpeRefused[]; total: number };
};
export type CveDetail = CveDetailOf;

/** One release cycle of an endoflife.date product; dates are "YYYY-MM-DD" or null. */
export type EolRelease = {
	cycle: string;
	label: string;
	release_date: string | null;
	eol_from: string | null;
	eoas_from: string | null;
	is_eol: boolean;
	is_maintained: boolean;
	is_lts: boolean;
	latest: string;
	latest_date: string | null;
};
/** One item of the end-of-life list. */
export type EolProduct = {
	name: string;
	label: string;
	category: string;
	link: string;
	releases: number;
	/** The releases that are supported today (UTC): not end of life, and a date ahead or no date and marked maintained; a backend that does not count them leaves it out, and the view its columns and status. */
	supported?: number;
	/** The releases whose support is not known: not end of life, no date, not marked maintained. Left out: none. */
	unknown?: number;
	/** The soonest end date after today among those, "YYYY-MM-DD"; null when none has one; left out with supported. */
	next_eol?: string | null;
	cpes: string[];
	products: CveProduct[] | null;
};
/** The End of life list: every product, by name. */
export type EolList = { items: EolProduct[]; total: number; page?: number; page_size?: number; has_more?: boolean };
/** One end-of-life product's page. */
export type EolDetail = { product: EolProduct; releases: EolRelease[] };

/** One value of a facet with how many rows hold it (a faceted filter's menu item). */
export type Facet = { value: string; label: string; count?: number };

/** The security lists with a table; the End of life list is the eighth key of the index and has a page of its own. */
export type ListKey = 'cvelist' | 'nvd' | 'kev' | 'epss' | 'exploitdb' | 'metasploit' | 'pocgithub';
/** One row of the index of the lists (GET .../security-lists): rows counts the list, imported_at is null when it never was. */
export type ListSummary = { key: string; rows: number; version: string; imported_at: string | null };
export type ListsIndex = { lists: ListSummary[] };
/** A row of a list's table: the JSON keys of its columns; a missing value is null. */
export type ListRow = Record<string, string | number | boolean | null>;
/** A facet value as the server counts it, over the whole list. */
export type ListFacetCount = { value: string; count: number };
/** One page of a list's table (GET .../security-lists/{key}). */
export type ListPage = { items: ListRow[]; page: number; page_size: number; has_more: boolean; total: number; facets: Record<string, ListFacetCount[]> };

/** What differs between the apps; each view takes it as the prop host. */
export interface SecuiHost {
	paths: {
		vulns: string; // the list's own address, e.g. '/vulnerabilities'
		cve(id: string): string; // a CVE's page
		eol: string; // the End of life list
		eolProduct(name: string): string; // one End of life product
		product?(key: string): string; // a catalogue product's page; absent = product names are plain text
		lists: string; // where the security lists are imported/synced (empty-state links)
		listsLabel: string; // that link's text, e.g. 'Imports'
		securityLists: string; // the index of the security lists, e.g. '/security-lists'
		securityList(key: string): string; // one list's table
	};
	api: {
		vulnNames(text: string, signal?: AbortSignal): Promise<NameSuggestions>;
		pinVulnSort(sort: VulnSort): Promise<void>;
		unpinVulnSort(): Promise<void>;
	};
	/** The app's own words for a list with nothing loaded, when they differ from "The CVE list has not been imported yet." and the like. */
	notLoaded?: string;
	reloadMe(): Promise<void>; // after a pin/unpin: load "me" again so `pinned` updates
	errorText(e: unknown): string; // the app's way to turn a failed request into a text
}
