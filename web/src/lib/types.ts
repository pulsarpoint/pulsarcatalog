import type { NmapEntry } from './nmapMappings';
import type { Task } from './tasks';

// The shapes of the API's answers. Field names are those of internal/api and internal/store/lists.go.

export type VendorRef = { key: string; name: string };
export type Category = { id: number; name: string };

export type EntryRow = {
	key: string;
	name: string;
	name_from: string; // "service" when the name is a service's display name
	vendor: VendorRef | null;
	categories: string[];
	saas: boolean | null;
	oss: boolean | null;
	protocol: boolean;
	delivery: string;
	sources: string[];
	methods: Record<string, number>;
	detection_count: number;
	service_count: number;
	disagreement_count: number;
	first_seen: string;
	retired: boolean;
	retired_at: string | null;
	replaced_by?: VendorRef | null; // a retired entry's replacement
	icon: string; // the file name of its icon, or ''
	icon_sha256: string; // the stored icon file, '' when there is none
};

export type EntryFilterValues = { sources: string[]; methods: string[]; categories: Category[] };

export type CPEPartOption = { value: string; label: string; count: number };
export type CPEOption = { value: string; count: number };
export type CPEOptions = { parts: CPEPartOption[]; vendors: CPEOption[]; products: CPEOption[] };

export type EntryList = {
	items: EntryRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	filters: EntryFilterValues;
};

export type NameSource = { name: string; source: string };
export type AliasSource = { alias: string; source: string };
export type FieldValue = { field: string; source: string; value: string; wins: boolean };

export type Service = {
	key: string;
	display_name: string;
	service_types: string[];
	traits: string[];
	legacy_keys: string[];
	guidance: Record<string, unknown> | null; // help_url, host_hint, fix_text, spf_include
	range_count: number;
	range_feeds: string[];
};

/** target_key is the key of the target entry (null when none, always for requiresCategory); target_name is what to show. */
export type Relation = {
	kind: string;
	target: string;
	target_key: string | null;
	target_name: string;
	confidence: number | null;
	version: string;
};

export type Rule = {
	fingerprint: string;
	service_key: string;
	source: string;
	method: string;
	subject: string;
	matcher_type: string;
	pattern: string;
	constraints: unknown;
	attributes: unknown;
	confidence: number | null;
	version_capture: string;
	raw: string;
	record_kind: string;
	record_key: string;
};
export type RuleGroup = { method: string; rules: Rule[] };
export type Detections = { evaluated: RuleGroup[]; not_evaluated: RuleGroup[] };

export type SourceRecord = { source: string; kind: string; key: string; document: unknown };

export type ReplacedByEvent = { target: VendorRef | null; by: string; at: string };

export type EntryDetail = {
	key: string;
	name: string;
	name_from: string;
	description: string;
	website: string;
	icon: string;
	icon_sha256: string; // the stored icon file, '' when there is none
	saas: boolean | null;
	oss: boolean | null;
	protocol: boolean;
	delivery: string;
	pricing: string[];
	cpe_vendor: string;
	cpe_product: string;
	sources: string[];
	methods: Record<string, number>;
	detection_count: number;
	service_count: number;
	disagreement_count: number;
	first_seen: string;
	retired: boolean;
	retired_at: string | null;
	vendor: VendorRef | null;
	/** the living product that replaced this retired one */
	replaced_by: VendorRef | null;
	/** every set and clear of it, oldest first */
	replaced_by_log: ReplacedByEvent[];
	names: NameSource[];
	aliases: AliasSource[];
	cpes: string[];
	nmap_aliases: string[];
	nmap_entries: NmapEntry[];
	categories: Category[];
	/** id → name of every category id in any source's categories field value (an id with no category is left out) */
	category_names: Record<string, string>;
	fields: FieldValue[];
	services: Service[];
	relations: Relation[];
	detections: Detections;
	records: SourceRecord[];
};

/** The order a user pinned for the Vulnerabilities list (the list's sort, dir, then and thendir; then and thendir empty with one level). */
export type VulnSortPref = { sort: string; dir: string; then: string; thendir: string };
/** The signed-in user: the name and the preferences (GET /api/me); the sign-in answers the name alone. */
export type Me = { username: string; prefs: { vuln_sort: VulnSortPref | null } };

export type VendorRow = {
	key: string;
	name: string;
	website: string;
	country: string;
	sources: string[];
	product_count: number;
	retired: boolean;
	icon: string; // the file name of its logo, or ''
	icon_sha256: string; // the stored logo file, '' when there is none
};
export type VendorList = {
	items: VendorRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	filters: { sources: string[] }; // the source filters, as the server takes them
};
export type VendorProduct = { key: string; name: string; detection_count: number; service_count: number; retired: boolean };
export type VendorDetail = {
	key: string;
	name: string;
	description: string;
	website: string;
	country: string;
	icon: string;
	icon_sha256: string; // the stored logo file, '' when there is none
	cpe_vendors: string[];
	provider_keys: string[];
	aliases: string[];
	sources: string[];
	retired: boolean;
	retired_at: string | null;
	fields: FieldValue[];
	products: VendorProduct[];
};

export type DetectionRow = {
	fingerprint: string;
	product: { key: string; name: string };
	service_key: string;
	source: string;
	method: string;
	subject: string;
	matcher_type: string;
	pattern: string;
	confidence: number | null;
	version_capture: string;
	evaluated: boolean;
};
export type DetectionList = {
	items: DetectionRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	not_evaluated: number; // how many of the total no scanner evaluates
	filters: { methods: string[]; sources: string[] };
};

export type ImportView = {
	id: number;
	version: string;
	status: string;
	started_at: string;
	finished_at: string | null;
	imported_by: string;
	counts: Record<string, number>;
	warning_count: number;
	error: string; // why it failed; "" when it did not
};
export type ImportItem = ImportView & { source: string };
export type SecurityFeedName = 'cvelist' | 'nvd' | 'kev' | 'epss' | 'eol' | 'exploitdb' | 'metasploit' | 'pocgithub';
/** A security list: its last run (null when never run; while running, result is the step it is at). */
export type SecurityFeed = { feed: SecurityFeedName; run: BackupRun | null; version: string; imported_at: string | null; counts: Record<string, number>; checked_at: string | null };
export type ImportList = {
	items: ImportItem[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	sources: { source: string; import: ImportView | null }[];
	/** The registry poll: whether its bucket is set up (never its address) and its last check (null when never). */
	registry: { configured: boolean; check: BackupRun | null };
	/** The eight security lists, or none when the jobs are off on this process. */
	security: SecurityFeed[];
	/** Whether the service imports the lists by itself once a day (false with PC_SECURITY_SCHEDULE=off: only Import now). */
	security_scheduled: boolean;
	/** The names the Vulnerabilities page searches, built from the CVE list and NVD. */
	security_names: SecurityNames;
};
/**
 * The names for search: the build's last run (null when it never ran; while running, result is its
 * step) and the last build (built false and built_at null when never built; counts {} then).
 */
export type SecurityNames = {
	run: BackupRun | null;
	built: boolean;
	cvelist_version: string;
	nvd_version: string;
	built_at: string | null;
	counts: Record<string, number>;
};
export type ImportDetail = ImportItem & { report: Record<string, unknown>; warnings: string[] };

/** A version's icons as the server counted them: names (products + vendors) and distinct files. */
export type IconCounts = { names: number; products: number; vendors: number; files: number };
/** icons is null for a version made before its icons were counted. */
export type PublishedVersion = { version: number; created_at: string; bytes: number; left_out: number; icons: IconCounts | null };
export type PublishedVersionList = { items: PublishedVersion[]; page: number; page_size: number; has_more: boolean; total: number };

export type UnknownRow = {
	name: string;
	normalized: string;
	clients: string[];
	places: string[];
	domains: number;
	first_seen: string;
	last_seen: string;
};
export type UnknownList = {
	items: UnknownRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
};
export type UnknownClient = {
	client: string;
	name: string;
	places: string[];
	domains: number;
	first_seen: string;
	last_seen: string;
	sample: string;
	received_at: string;
};
export type UnknownDetail = { normalized: string; clients: UnknownClient[] };

export type ProposalRow = {
	id: number;
	kind: 'definition' | 'replacement';
	product_key: string; // "" for a new product
	name: string; // a definition's product name
	replaced_by: string; // a replacement's living entry
	reason: string;
	source_url: string;
	proposed_by: string; // the agent key's name
	created_at: string;
	state: 'open' | 'accepted' | 'rejected';
	decided_by: string;
	decided_at: string | null;
	reject_reason: string;
	imported_from: string; // the client whose switch sent it; "" for one made here
};
export type ProposalList = {
	items: ProposalRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
};
export type ProposalDetail = ProposalRow & {
	normalized_name: string;
	definition: string;
	seen_definition: string; // the product's own definition when it was proposed; "" when it had none
	seen_mark: string;
	imported_id: number | null;
	stale: boolean; // open, and the product changed since: an accept is refused
};
/** The answer of an accept: the new published version (0: none), a note when publishing failed, and busy when another publish is running and includes the accept. */
export type AcceptResult = { ok: boolean; published: number; note?: string; busy?: boolean };

/** A backup's or a restore's last run; null when it never ran. While a restore runs, result is its step. */
export type BackupRun = {
	started_at: string;
	finished_at: string | null; // null while running, or when a stop cut it off
	running: boolean;
	result: string;
	error: string;
};
export type BackupSettings = { enabled: boolean; every_hours: number; keep: number; updated_by: string; updated_at: string | null };
export type RestoreRow = { restored_from: string; restored_at: string; restored_by: string; previous_database: string };
export type Dump = { name: string; kind: 'scheduled' | 'manual' | 'before-restore'; at: string; bytes: number };
export type OldDatabase = { name: string; bytes: number };
/** GET /api/backups: never the bucket's address, only whether it is set. */
export type BackupsView = {
	configured: boolean;
	blocked: string; // why the backup bucket may not be used now (it is a publish target's); "" when it may
	settings: BackupSettings;
	last_run: BackupRun | null;
	restore: { run: BackupRun | null; last: RestoreRow | null };
	items: Dump[];
	items_error: string;
	old_databases: OldDatabase[];
	old_databases_page: number;
	old_databases_more: boolean;
};

/** A publish target as GET /api/publish-targets shows it: never a key, only whether the keys open on this machine. */
export type PublishTarget = {
	id: number;
	name: string;
	endpoint: string;
	region: string;
	bucket: string;
	prefix: string;
	credentials: 'set' | 'unreadable';
	pushed_version: number; // 0: none yet
	pushed_at: string | null;
	last_error: string;
	running: boolean; // a push of it runs now
	icons_pushed: number; // of the newest version's icon objects (NewestVersion.icon_objects), how many it holds
	catalogue: KindCheck<CatalogueRemote>;
	nuclei: NucleiDelivery & KindCheck<TemplatesRemote>;
	security: SecurityDelivery & KindCheck<SecurityRemote>;
	check_task: Task | null; // the location's running or last check
};
/** The nine states of a location's kind, as the service works them out. */
export type TargetState = 'in_sync' | 'behind' | 'newer' | 'incomplete' | 'differs' | 'never' | 'failed' | 'unchecked' | 'check_failed';
/** What the last check of a kind found, with the state worked out from it and the kind's last publish task. */
export type KindCheck<R> = {
	state: TargetState;
	reason: string;
	checked_at: string | null; // null: never checked
	files: number; // files the check compared
	missing: number; // of them absent or of another size
	remote: R | null; // the summary of the pointer S3 holds; null when none was read
	task: Task | null; // the running publish of the kind for the location, else its last one
};
export type CatalogueRemote = { version: number; sha256: string; bytes: number; created_at: string };
export type TemplatesRemote = { revision: number; made_at: string; archives: number; templates: number; bytes: number };
/** What a publish of the templates would write now: the decisions' revision and what its archives hold. */
export type TemplatesLocal = { revision: number; archives: number; templates: number; bytes: number };
/** One list of a security set: its version and when it was imported (an empty version: not in the set). */
export type SetFeed = { feed: SecurityFeedName; version: string; imported_at: string | null };
export type SecurityRemote = { format: string; made_at: string; parts: number; bytes: number; rows: number; feeds: SetFeed[] };
/**
 * What a target holds of the security set. The times are left out when there is none; made_at, parts and bytes are those of the
 * set the target was last left holding (made_at left out, and zeros, when there is none or its pointer does not parse).
 */
export type SecurityDelivery = {
	pushed_at?: string; // when its pointer was last written
	verified_at?: string; // when its parts were last checked
	made_at?: string; // when the set it holds was made
	parts: number;
	bytes: number;
	error: string; // the last security push's failure; "" when it worked
	cleanup_failed: number; // the old parts its last cleanup could not delete
	pending: boolean; // the stored set is not the one it holds
	running: boolean; // a security push of it runs now
};
/**
 * The stored security set: made_at is left out when none is stored (or it cannot be read); waits is why a make waits ("" when
 * it can run or none is needed), due whether a make is due, error the last make's error ("" when the last make did not fail);
 * the left-out counts are the rows not read since the last upgrade.
 */
export type SecuritySet = {
	made_at?: string;
	parts: number;
	bytes: number;
	rows: number;
	waits: string;
	due: boolean;
	error: string; // the last make's error; "" when it did not fail
	left_out_records: number; // records of the CVE list
	left_out_nvd: number; // items of the NVD
	feeds?: SetFeed[]; // the lists of the stored set, in order
};
/** What a target holds of the Nuclei templates. */
export type NucleiDelivery = {
	revision: number; // the decisions' revision it holds (0: nothing yet)
	pushed_at: string | null; // when its pointer was written
	error: string; // the last template push's failure; "" when it worked
	ahead: number; // the revision of a pointer found above this database's (0: none): nothing is written until "Publish anyway"
	cleanup_failed: number; // the old archives its last cleanup could not delete
	pending: boolean; // a push would write another pointer now
	running: boolean; // a template push of it runs now
};
/** The newest published version (null before the first); icons is how many icon files it has. */
export type NewestVersion = {
	version: number;
	created_at: string;
	bytes: number;
	sha256: string;
	icons: IconCounts | null; // null when made before its icons were counted
	icon_objects: number; // the icon objects a target must hold for it
};
/** GET /api/publish-targets: machine_key is whether this machine has its secret key (without it no target can be saved). */
export type PublishTargetsView = {
	machine_key: boolean;
	waiting_for: string[]; // the targets whose first check after the start the first make waits for
	nuclei_revision: number; // the decisions' revision of the Nuclei templates in this database
	newest: NewestVersion | null;
	items: PublishTarget[];
	security_set: SecuritySet; // the stored security set
	makes: { security: Task | null; templates: Task | null }; // the makes that run now
	templates_local: TemplatesLocal | null; // what a publish of the templates would write now; null when there is nothing to publish
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
};

/** An API key as GET /api/keys answers it: never the key or its hash. */
export type ApiKey = {
	name: string;
	role: string;
	created_at: string;
};

export type KeysView = { items: ApiKey[] };

/** The answer of POST /api/keys: the only one that holds the key. */
export type NewKey = ApiKey & { key: string };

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
export type CveDetail = CveRow & {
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
	/** The Nuclei templates that name the CVE (page parameter npage): a display only, never part of the level. */
	nuclei: CveSubList<CveNucleiRow>;
	ssvc: SsvcView | null;
	/** The sources that give the level: kev, ssvc, exploitdb, metasploit, pocgithub. */
	exploit_sources: string[];
	/** Every source's rows but PoC-in-GitHub, which is the sub-list github. */
	exploits: ExploitRow[];
	lists_read: ListRead[];
	/** The record was not read since the last upgrade: what is shown of it may be incomplete, whether or not it has rows. */
	record_pending: boolean;
	/** The CPE names that could not be read: the first ones (at most 20) and how many there are. */
	refused: { items: CpeRefused[]; total: number };
};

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
/** An end-of-life product linked to a catalogue product, with its releases. */
export type EntryEol = { name: string; label: string; link: string; releases: EolRelease[] };
/** What a catalogue entry's page shows about security. */
export type EntrySecurity = { cves: number; kev: number; newest: CveRow[]; eol: EntryEol[]; exploits: number };
/** One item of the end-of-life list. */
export type EolProduct = {
	name: string;
	label: string;
	category: string;
	link: string;
	releases: number;
	cpes: string[];
	products: CveProduct[] | null;
};
export type EolList = { items: EolProduct[]; page: number; page_size: number; has_more: boolean; total: number };
/** One end-of-life product's page. */
export type EolDetail = { product: EolProduct; releases: EolRelease[] };

type WappalyzerSource = {
	repository: string;
	branch: string;
	auto_sync_enabled: boolean;
	sync_interval_minutes: number;
};

export type WappalyzerForm = WappalyzerSource & { github_token: string; remove_token: boolean };

export type WappalyzerSettings = WappalyzerSource & {
	token_configured: boolean;
	token_unreadable: boolean;
	can_save_token: boolean;
	commit: string;
	check: BackupRun | null;
};

// The Nuclei templates: the answers of /api/nuclei/…
export type NucleiState = 'published' | 'held' | 'disallowed' | 'workflow';

/** A template file as the list shows it: the facts, never the content. */
export type NucleiRow = {
	source_id: number;
	slug: string;
	path: string;
	id: string;
	name: string;
	severity: string; // '' when the template names none
	runs: string[];
	tags: string[];
	state: NucleiState;
	reasons: string[];
	check_changed_at: string;
	changed_in_read: boolean;
	signature_line: boolean;
	verified: boolean;
};

/** A template of a CVE's card: the list's row with the name of its source and whether that source publishes. */
export type CveNucleiRow = NucleiRow & { source_name: string; publishing: boolean };

export type NucleiSourceRef = { id: number; slug: string; name: string; publishing: boolean };

/** One page of the list; revision, imports and reads are what a decision on the list is bound to. */
export type NucleiList = {
	items: NucleiRow[];
	page: number;
	page_size: number;
	has_more: boolean;
	total: number;
	counts: Record<string, number>;
	revision: number;
	imports: number;
	reads: Record<string, string>; // by source id; '' for a source with no read
	sources: NucleiSourceRef[];
};

export type NucleiDecision = { kind: 'allow' | 'disallow'; by: string; at: string };
export type NucleiAlso = { slug: string; path: string };
export type NucleiHelper = { path: string; present: boolean };

export type NucleiTemplate = NucleiRow & {
	fingerprint: string;
	info: Record<string, unknown>;
	content?: string; // absent when content_binary
	content_binary: boolean;
	helpers: NucleiHelper[];
	decision: NucleiDecision | null;
	kinds: string[];
	also_in: NucleiAlso[];
	source_url: string; // '' when there is no link
	revision: number;
};

/** What a decision is bound to: the template's page shows {revision, fingerprint, reasons}, the list {revision, imports, count, reads}. */
export type NucleiSeen = {
	revision: number;
	fingerprint?: string;
	reasons?: string[];
	imports?: number;
	count?: number;
	reads?: Record<string, string>;
};

export type NucleiRead = {
	commit: string;
	folder: string;
	helper_folders: string[];
	ignore_tags: string[];
	ignore_files: string[];
	read_at: string;
	counts: Record<string, number>;
};

export type NucleiSource = {
	id: number;
	slug: string;
	name: string;
	repository: string;
	branch: string;
	folder: string;
	auto_import: boolean;
	publishing: boolean;
	default_publish: boolean;
	runs_mode: 'hold_listed' | 'hold_unlisted';
	runs: string[];
	hold_tags: string[];
	hold_folders: string[];
	helper_folders: string[];
	licence_note: string;
	token: 'none' | 'set' | 'unreadable';
	imported_commit: string;
	imported_at: string | null;
	has_data: boolean;
	waiting: boolean;
	read: NucleiRead | null;
	run: BackupRun | null;
	stopped: { commit: string; report: Record<string, unknown> } | null;
	counts: Record<string, number>;
	updated_by: string;
	updated_at: string;
};

export type NucleiSources = { sources: NucleiSource[]; machine_key: boolean; revision: number };
