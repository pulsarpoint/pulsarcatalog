/** The texts, checks and address of the Publishing page (the publish targets). */
import { formatBytes } from './lists';
import { feedTitle } from './security';
import { progressLine, taskOutcomeLine, type Task } from './tasks';
import type { CatalogueRemote, KindCheck, PublishTarget, PublishTargetsView, SecurityRemote, SecuritySet, SetFeed, TargetState, TemplatesRemote } from './types';

/** The three things a location publishes, always; in the order the page shows them. */
export const TARGET_KINDS = ['catalogue', 'nuclei', 'security'] as const;
export type TargetKind = (typeof TARGET_KINDS)[number];

export function kindLabel(kind: TargetKind): string {
	return kind === 'catalogue' ? 'Catalogue' : kind === 'nuclei' ? 'Nuclei templates' : 'Security data';
}

/** The accessible name of a row's Publish button (its visible text is "Publish"). */
export function publishLabel(kind: TargetKind, name: string): string {
	const what = kind === 'catalogue' ? 'the catalogue' : kind === 'nuclei' ? 'Nuclei templates' : 'security data';
	return `Publish: ${what} to ${name}`;
}

/** The first paragraph of the page: what is made and where it goes. */
export const INTRO_NOTE =
	'Every version of the catalogue is made in this service’s database and published to each target below, each on its own: ' +
	'v1/icons/<sha256>.svg|.png (each icon file once, named by its content), then v1/versions/<n>.json.gz and v1/latest.json (under the prefix, when one is set). ' +
	'Publish also lists the target’s icon files and uploads any that is missing.';

/** What the Targets card says when there is no target. */
export const EMPTY_TARGETS = 'No target yet: versions are kept in the database and published when one is added.';

/** The one line the page shows when the machine has no secret key: no target can be saved. */
export const NO_SECRET_KEY =
	'This machine has no secret key (PC_SECRET_KEY in the service’s .env; the deploy makes it), so no publish target can be added or saved, and nothing is published.';

/** What every target holds, beside the catalogue (the page's header). */
export const NUCLEI_LAYOUT_NOTE =
	'Each target also gets v1/nuclei/archives/<sha256>.tar.gz and v1/nuclei/latest.json, published on their own; old archives that no pointer names are deleted from it.';

/** What every target holds of the security data, and when its parts are checked (the page's header). */
export const SECURITY_NOTE =
	'Each target also gets v1/security/latest.json and v1/security/parts/<sha256>.jsonl.gz (the CVE list, NVD, CISA KEV, EPSS, the exploit lists and end-of-life, about 150 parts). ' +
	'Once a day, and whenever Publish is pressed on its Security data row, the parts on the target are checked and a missing one is put back.';

/** The note of the sheet, adding and editing: what a target takes and what its key must be allowed to do. */
export const TARGET_KEY_NOTE =
	'A target takes the catalogue, the Nuclei templates and the security data. Its key must be allowed to read, write and list under the prefix, and to delete under v1/nuclei/archives/ and v1/security/parts/ (without the delete, old archives and old parts stay and are counted here).';

/** The removal's confirmation: what the target's bucket keeps. */
export const REMOVE_TARGET_TEXT =
	'The target leaves this list and is no longer published to. Its bucket keeps every file it holds, v1/latest.json, the templates under v1/nuclei/ and the security data under v1/security/ among them: ' +
	'readers of that bucket keep reading the last version, the last templates and the last security data published there until the files are deleted in the store itself.';

/** The title of the "Publish anyway" confirmation. */
export function publishAnywayTitle(t: PublishTarget): string {
	return `Publish the templates to ${t.name} anyway`;
}

/**
 * The paragraphs of the "Publish anyway" confirmation of a target that holds newer decisions than this database (revision):
 * what it replaces, what may run again, and what to look at first.
 */
export function publishAnywayText(t: PublishTarget, revision: number): string[] {
	return [
		`This target holds templates published from newer decisions (revision ${t.nuclei.ahead}) than this database has (${revision}): ` +
			'the database was most likely restored from an older backup.',
		'Publishing anyway replaces the decisions the target holds with this database’s decisions. ' +
			'A template disallowed after the backup was taken may be published again and run against hosts.',
		'Look at the decisions on the Nuclei templates page first, and disallow again what must not run.'
	];
}

/** The form of a target as typed. The keys are never filled in from a target: empty on an edit keeps the stored ones. */
export type TargetForm = {
	name: string;
	endpoint: string;
	region: string;
	bucket: string;
	prefix: string;
	access_key: string;
	secret_key: string;
};

export function emptyForm(): TargetForm {
	return { name: '', endpoint: '', region: 'auto', bucket: '', prefix: '', access_key: '', secret_key: '' };
}

export function targetForm(t: PublishTarget): TargetForm {
	return {
		name: t.name, endpoint: t.endpoint, region: t.region, bucket: t.bucket, prefix: t.prefix,
		access_key: '',
		secret_key: ''
	};
}

const CONTROL = /[\u0000-\u001f\u007f]/;

function endpointError(text: string): string {
	const e = text.trim().replace(/\/+$/, '');
	let u: URL;
	try {
		u = new URL(e);
	} catch {
		return 'bad';
	}
	if (u.protocol !== 'https:' && u.protocol !== 'http:') return 'bad';
	if (!u.host || u.username || u.password || u.search || u.hash) return 'bad';
	if (u.pathname !== '/' && u.pathname !== '') return 'bad';
	// URL drops a lone "?" or "#": the text itself must not hold them
	if (/[?#]/.test(e) || CONTROL.test(e)) return 'bad';
	return '';
}

function prefixError(text: string): string {
	const p = text.trim().replace(/^\/+|\/+$/g, '');
	if (p === '') return '';
	if (p.includes('\\') || CONTROL.test(p)) return 'bad';
	return p.split('/').some((part) => part === '' || part === '.' || part === '..') ? 'bad' : '';
}

/**
 * Why the form cannot be saved; "" when it can. A new target needs both keys, and so does an edit of one whose keys do not
 * open on this machine (bothKeys); another edit needs none. The service checks the same again.
 */
export function formError(f: TargetForm, isNew: boolean, bothKeys = false): string {
	if (!f.name.trim() || CONTROL.test(f.name)) return 'Give the target a name.';
	if (endpointError(f.endpoint)) return 'The endpoint is the store’s address, such as https://<account>.r2.cloudflarestorage.com: http or https, a host, no path.';
	const b = f.bucket.trim();
	if (!b || /[/\\\s]/.test(b)) return 'The bucket is its name alone, without slashes or spaces.';
	if (/\s/.test(f.region.trim())) return 'The region is one word, such as auto (R2) or us-east-1; empty is auto.';
	if (prefixError(f.prefix)) return 'The prefix is folder names joined by slashes, without empty parts, ".", ".." or backslashes.';
	if (isNew && (!f.access_key.trim() || !f.secret_key.trim())) return 'A new target needs its access key and its secret key.';
	if (bothKeys && (!f.access_key.trim() || !f.secret_key.trim())) return 'Its keys do not decrypt with this machine’s key: enter both again.';
	return '';
}

/** What the key fields of the sheet say after their name: nothing for a new target. */
export function keyLabel(t: PublishTarget | null): string {
	if (!t) return '';
	return t.credentials === 'unreadable' ? '(enter both again)' : '(set; leave empty to keep it)';
}

/** The body of POST /api/publish-targets and PUT /api/publish-targets/{id}. */
export function targetBody(f: TargetForm): TargetForm {
	return {
		name: f.name.trim(),
		endpoint: f.endpoint.trim().replace(/\/+$/, ''),
		region: f.region.trim(),
		bucket: f.bucket.trim(),
		prefix: f.prefix.trim(),
		access_key: f.access_key.trim(),
		secret_key: f.secret_key.trim()
	};
}

/** Whether the page offers Add: only when the machine has its secret key. */
export function canAdd(v: Pick<PublishTargetsView, 'machine_key'>): boolean {
	return v.machine_key;
}

export function credentialsLine(t: PublishTarget): string {
	return t.credentials === 'set'
		? 'Keys set.'
		: 'Enter both keys again: they do not decrypt with this machine’s key (a database restored onto another machine). It is not published until then.';
}

/** Whether the page keeps looking again: a publish, a check or a make runs, or the first make waits for a check. */
export function keepLooking(v: Pick<PublishTargetsView, 'items' | 'waiting_for' | 'makes'>): boolean {
	return anyRunning(v) || anyTaskRunning(v) || (v.waiting_for?.length ?? 0) > 0;
}

/** Whether a push (of the catalogue, of the templates or of the security data) runs: the page then looks again every few seconds. */
export function anyRunning(v: Pick<PublishTargetsView, 'items'>): boolean {
	return v.items.some((t) => t.running || t.nuclei.running || t.security.running);
}

const num = (x: number) => x.toLocaleString('en-US');
const counted = (n: number, one: string, many: string) => `${num(n)} ${n === 1 ? one : many}`;

/**
 * The stored security set in one line (the page's header): when it was made and its size, or why there is none; the last make's
 * error, when it failed, in place of when a newer one is made or why it waits; at formats a time.
 */
export function securitySetLine(v: SecuritySet, at: (s: string) => string): string {
	if (!v.made_at) {
		if (v.error) return `Security data: no set yet — the last make failed: ${v.error}.`;
		return v.waits ? 'Security data: no set yet — ' + v.waits + '.' : 'Security data: no set yet; one is made at the next tick.';
	}
	let line = `Security data: set of ${at(v.made_at)} · ${counted(v.parts, 'part', 'parts')}, ${formatBytes(v.bytes)}, ${counted(v.rows, 'row', 'rows')}`;
	if (v.error) line += `; the last make failed: ${v.error}`;
	else if (v.due) line += '; a newer one is made at the next tick';
	else if (v.waits) line += `; a newer one waits: ${v.waits}`;
	return line;
}

/** The rows the stored set left out as not read since the last upgrade, in one sentence; '' when there are none. */
export function securityLeftOut(v: SecuritySet): string {
	const parts: string[] = [];
	if (v.left_out_records > 0) parts.push(counted(v.left_out_records, 'CVE record', 'CVE records'));
	if (v.left_out_nvd > 0) parts.push(counted(v.left_out_nvd, 'NVD item', 'NVD items'));
	if (parts.length === 0) return '';
	const one = parts.length === 1 && v.left_out_records + v.left_out_nvd === 1;
	return `${parts.join(' and ')} ${one ? 'was' : 'were'} not read since the last upgrade; what they say about affected software is left out of the set.`;
}

/** The page's address with its page of targets. */
export function publishingHref(page: number): string {
	return page > 1 ? '/publishing?page=' + page : '/publishing';
}

/** The line naming the targets whose first check after the start the first make waits for; "" when none. */
export function waitingLine(names: string[]): string {
	if (names.length === 0) return '';
	return `The first version after the start waits for the first check of ${names.join(', ')}. Remove it to go on without its check.`;
}

/** How many times the page looks again after a push was started, even before it shows as running (3 s apart). */
export const POLLS_AFTER_PUSH = 5;

/** Whether the page looks again now, and how many looks after a started push are left. */
export function nextPoll(running: boolean, left: number): { poll: boolean; left: number } {
	if (running) return { poll: true, left };
	if (left > 0) return { poll: true, left: left - 1 };
	return { poll: false, left: 0 };
}

const STATE_LABELS: Record<TargetState, string> = {
	in_sync: 'In sync',
	behind: 'Behind',
	newer: 'Newer on S3',
	incomplete: 'Incomplete',
	differs: 'Differs',
	never: 'Never published',
	failed: 'Failed',
	unchecked: 'Not checked yet',
	check_failed: 'Could not check'
};

/** The text of a state; a state the service has not sent reads as not checked yet. */
export function stateLabel(state: TargetState | undefined): string {
	return (state && STATE_LABELS[state]) || STATE_LABELS.unchecked;
}

/** How a state is coloured: in sync is ok, a difference warns, a failure is bad, an unknown state is muted. */
export function stateTone(state: TargetState | undefined): 'ok' | 'warn' | 'bad' | 'muted' {
	switch (state) {
		case 'in_sync':
			return 'ok';
		case 'behind':
		case 'incomplete':
		case 'newer':
		case 'differs':
		case 'never':
			return 'warn';
		case 'failed':
		case 'check_failed':
			return 'bad';
		default:
			return 'muted';
	}
}

/** Whether a task, when there is one, runs. */
export const taskRunning = (t: Task | null | undefined): boolean => t?.status === 'running';
const running = taskRunning;

/**
 * The words in a row's badge: the kind's running publish with its progress, else the running make that feeds the kind
 * (making), else a running check of the location, else the state.
 */
export function rowHeadline(k: KindCheck<unknown> | undefined, making: Task | null | undefined, checking = false): string {
	if (running(k?.task)) return ['Publishing…', progressLine(k!.task!)].filter(Boolean).join(' ');
	if (making && running(making)) {
		const what = making.kind === 'make-templates' ? 'The templates are being made' : 'The security set is being made';
		const progress = progressLine(making);
		return progress ? `${what}: ${progress}` : what;
	}
	if (checking) return 'Checking…';
	return stateLabel(k?.state);
}

/** The make a kind's row shows while it runs: the security set for the security data, the templates for the templates. */
export function makeOf(kind: TargetKind, makes: PublishTargetsView['makes'] | undefined): Task | null {
	if (kind === 'security') return makes?.security ?? null;
	if (kind === 'nuclei') return makes?.templates ?? null;
	return null;
}

/** Whether text is a time that can be shown: a pointer written by hand may carry none, and a bad one must not read "Invalid Date". */
const timeOk = (s: string | null | undefined): s is string => !!s && !Number.isNaN(Date.parse(s));

function setLine(made: string | undefined, parts: number, bytes: number, at: (s: string) => string): string {
	const rest = `${num(parts)} ${parts === 1 ? 'part' : 'parts'} · ${formatBytes(bytes)}`;
	return timeOk(made) ? `set of ${at(made)} · ${rest}` : rest;
}

/** When a location last wrote the kind's pointer, from where the list carries it; null when never. */
export function pushedAtOf(kind: TargetKind, t: PublishTarget): string | null {
	return (kind === 'catalogue' ? t.pushed_at : kind === 'nuclei' ? t.nuclei?.pushed_at : t.security?.pushed_at) ?? null;
}

/**
 * What S3 holds, in one line; '' when nothing was read, `nothing` for a bucket that was read and holds none. pushedAt, when
 * given, is when this service last published the kind there.
 */
export function onS3Line(kind: TargetKind, k: KindCheck<unknown> | undefined, at: (s: string) => string, pushedAt?: string | null): string {
	if (!k) return '';
	if (!k.remote) return k.state === 'never' ? 'On S3: nothing' : '';
	let line: string;
	if (kind === 'catalogue') {
		const r = k.remote as CatalogueRemote;
		line = `On S3: version ${r.version}` + (timeOk(r.created_at) ? ` · made ${at(r.created_at)}` : '');
	} else if (kind === 'nuclei') {
		const r = k.remote as TemplatesRemote;
		line = `On S3: revision ${r.revision} · ${counted(r.archives, 'archive', 'archives')} · ${counted(r.templates, 'template', 'templates')} · ${formatBytes(r.bytes)}`;
	} else {
		const r = k.remote as SecurityRemote;
		line = 'On S3: ' + setLine(r.made_at, r.parts, r.bytes, at);
	}
	return timeOk(pushedAt) ? `${line} · published ${at(pushedAt)}` : line;
}

/** What this database would publish, in the same shape; '' when in sync (the same thing) or when it holds none. */
export function hereLine(
	kind: TargetKind,
	k: KindCheck<unknown> | undefined,
	view: Pick<PublishTargetsView, 'newest' | 'nuclei_revision' | 'security_set' | 'templates_local'>,
	at: (s: string) => string
): string {
	if (k?.state === 'in_sync') return '';
	if (kind === 'catalogue') return view.newest ? `Here: version ${view.newest.version} · made ${at(view.newest.created_at)}` : '';
	if (kind === 'nuclei') {
		const l = view.templates_local;
		if (l) return `Here: revision ${l.revision} · ${counted(l.archives, 'archive', 'archives')} · ${counted(l.templates, 'template', 'templates')} · ${formatBytes(l.bytes)}`;
		return view.nuclei_revision > 0 ? `Here: revision ${view.nuclei_revision}` : '';
	}
	const s = view.security_set;
	if (s?.made_at) return 'Here: ' + setLine(s.made_at, s.parts, s.bytes, at);
	const why = s?.error ? `the last make failed: ${s.error}` : (s?.waits ?? '');
	return 'Here: no set made yet' + (why ? ` — ${why}` : '');
}

/** The lists of a security set, a line each in the set's order: its name, version and import time, or that it is not in the set. */
export function feedLines(feeds: SetFeed[], at: (s: string) => string): string[] {
	return feeds.map((f) => {
		const name = feedTitle(f.feed);
		if (!f.version) return `${name}: not in this set`;
		return `${name} ${f.version}` + (f.imported_at ? ` · imported ${at(f.imported_at)}` : '');
	});
}

/** The summary of the lists' details: how many of them the set holds. */
export function feedsSummary(feeds: SetFeed[]): string {
	const n = feeds.filter((f) => f.version).length;
	return `${n} ${n === 1 ? 'list' : 'lists'} in this set`;
}

/** Why a row is not in sync, where the service or the count says so; '' when there is nothing to add to the state. */
export function reasonLine(k: KindCheck<unknown> | undefined): string {
	if (!k) return '';
	if (k.state === 'incomplete') return `${num(k.missing)} of ${num(k.files)} files are missing or of another size`;
	if (k.state === 'differs' || k.state === 'failed' || k.state === 'check_failed') return k.reason ?? '';
	return '';
}

/** When the location was last checked: the oldest of the kinds that were checked (a kind not checked says so on its own row), or that none was, or that a check runs. */
export function checkedLine(t: PublishTarget, at: (s: string) => string): string {
	if (running(t.check_task)) return 'Checking…';
	const times = [t.catalogue?.checked_at, t.nuclei?.checked_at, t.security?.checked_at].filter(timeOk);
	if (times.length === 0) return 'Not checked against S3 yet';
	const oldest = times.reduce((a, b) => (new Date(b).getTime() < new Date(a).getTime() ? b : a));
	return `Checked against S3 ${at(oldest)}`;
}

/** The text of a task's result or error without the location's name the row is already of ("r2: published version 20"). */
function ownText(text: string, name: string): string {
	return name && text.startsWith(name + ': ') ? text.slice(name.length + 2) : text;
}

/**
 * The kind's last finished task in one line, so that a press always leaves something on the row: what it did, when, by whom
 * and its result; a failure or an interruption as the Tasks page says it. '' while it runs, or when there is none.
 */
export function lastTaskLine(k: KindCheck<unknown> | undefined, at: (s: string) => string): string {
	const t = k?.task;
	if (!t || t.status === 'running') return '';
	if (t.status === 'failed' || t.status === 'interrupted') return taskOutcomeLine({ ...t, error: ownText(t.error, t.target_name) }, at);
	const head = `${t.status === 'done' ? 'Published' : 'Nothing to do'} ${at(t.finished_at ?? t.started_at)} by ${t.started_by}`;
	const text = ownText(t.result, t.target_name);
	return text ? `${head} — ${text}` : head;
}

/** Whether a check of any location runs: "Publish all" then waits for it. */
export const anyCheckRunning = (v: Pick<PublishTargetsView, 'items'>): boolean => (v.items ?? []).some((t) => running(t.check_task));

/** Whether any task runs: a publish of a kind, a check of a location or a make; the page then looks again every 2 s. */
export function anyTaskRunning(v: Pick<PublishTargetsView, 'items' | 'makes'>): boolean {
	return (
		running(v.makes?.security) ||
		running(v.makes?.templates) ||
		(v.items ?? []).some((t) => running(t.catalogue?.task) || running(t.nuclei?.task) || running(t.security?.task) || running(t.check_task))
	);
}
