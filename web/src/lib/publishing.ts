/** The texts, checks and address of the Publishing page (the publish targets). */
import { formatBytes } from './lists';
import type { NewestVersion, PublishTarget, PublishTargetsView, SecuritySet } from './types';

/** The three things a location publishes; the names the API uses (the switch's route), in the order the page shows them. */
export const TARGET_KINDS = ['catalogue', 'nuclei', 'security'] as const;
export type TargetKind = (typeof TARGET_KINDS)[number];

export function kindLabel(kind: TargetKind): string {
	return kind === 'catalogue' ? 'Catalogue' : kind === 'nuclei' ? 'Nuclei templates' : 'Security data';
}

/** Whether the kind is switched on at the target. */
export function kindOn(t: PublishTarget, kind: TargetKind): boolean {
	return kind === 'catalogue' ? t.enabled : kind === 'nuclei' ? t.nuclei.on : t.security.on;
}

/** Whether any target of the page has the kind on (the "to all" button of the kind). */
export function anyOn(v: Pick<PublishTargetsView, 'items'>, kind: TargetKind): boolean {
	return v.items.some((t) => kindOn(t, kind));
}

/** What the confirmation of switching the kind on says; '' when it is sent at once (the catalogue). */
export function switchOnNote(kind: TargetKind): string {
	return kind === 'nuclei' ? NUCLEI_SHEET_NOTE : kind === 'security' ? SECURITY_NOTE : '';
}

/** The one line the page shows when the machine has no secret key: no target can be saved. */
export const NO_SECRET_KEY =
	'This machine has no secret key (PC_SECRET_KEY in the service’s .env; the deploy makes it), so no publish target can be added, saved or switched on, and none is pushed.';

/** What a target that takes the Nuclei templates holds, beside the catalogue (the page's header). */
export const NUCLEI_LAYOUT_NOTE =
	'A target whose Nuclei templates are on gets v1/nuclei/archives/<sha256>.tar.gz and v1/nuclei/latest.json, pushed on their own; old archives that no pointer names are deleted from it.';

/** The note in the confirmation of switching the Nuclei templates on: the key's delete right, and what switching it off does. */
export const NUCLEI_SHEET_NOTE =
	'A target that takes the templates is also written v1/nuclei/; its key then needs to delete under v1/nuclei/archives/ (without it, old archives stay and are counted here). ' +
	'Switching this off stops sending. What the target already holds stays there, and later decisions do not reach it.';

/** The note in the confirmation of switching the security data on: what is written, what the key needs, and what switching it off does. */
export const SECURITY_NOTE =
	'A target that takes the security data is also written v1/security/latest.json and v1/security/parts/<sha256>.jsonl.gz (the CVE list, NVD, CISA KEV, EPSS, the exploit lists and end-of-life, about 150 parts); ' +
	'its key then needs to list and delete under v1/security/parts/ (without the delete, old parts stay and are counted here). ' +
	'Once a day, and whenever "Publish security data now" is pressed, the parts on the target are checked and a missing one is put back. ' +
	'Switching this off stops the pushes and deletes nothing.';

/** The removal's confirmation: what the target's bucket keeps. */
export const REMOVE_TARGET_TEXT =
	'The target leaves this list and is no longer pushed to. Its bucket keeps every file it holds, v1/latest.json, the templates under v1/nuclei/ and the security data under v1/security/ among them: ' +
	'readers of that bucket keep reading the last version, the last templates and the last security data pushed there until the files are deleted in the store itself.';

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
		: 'Enter both keys again: they do not decrypt with this machine’s key (a database restored onto another machine). It is not pushed until then.';
}

/** What the target holds against the newest version, in one line; at formats a time. */
export function stateLine(t: PublishTarget, newest: NewestVersion | null, at: (s: string) => string): string {
	if (t.running) return 'Pushing now…';
	if (!t.enabled) return t.pushed_version ? `Off. The target still holds version ${t.pushed_version}; newer versions do not reach it.` : 'Off';
	const toPush = newest ? `version ${newest.version} is to be pushed.` : 'no version is made yet.';
	if (!t.pushed_version) return 'Nothing pushed yet; ' + toPush;
	if (newest && t.pushed_version >= newest.version) {
		return `Holds version ${t.pushed_version}, the newest` + (t.pushed_at ? ` (pushed ${at(t.pushed_at)}).` : '.');
	}
	return `Holds version ${t.pushed_version}; ` + toPush;
}

/** How many of the newest version's icon files the target holds, in one line ('' without a version or icons). */
export function iconsLine(t: PublishTarget, newest: NewestVersion | null): string {
	if (!newest || !newest.icon_objects) return '';
	const n = (x: number) => x.toLocaleString('en-US');
	if (t.icons_pushed >= newest.icon_objects) return `Icon files: all ${n(newest.icon_objects)} pushed.`;
	return `Icon files: ${n(t.icons_pushed)} of ${n(newest.icon_objects)} pushed.`;
}

/** Whether the page keeps looking again: a push runs, or the first make waits for a check. */
export function keepLooking(v: Pick<PublishTargetsView, 'items' | 'waiting_for'>): boolean {
	return anyRunning(v) || v.waiting_for.length > 0;
}

/** Whether a push (of the catalogue, of the templates or of the security data) runs: the page then looks again every few seconds. */
export function anyRunning(v: Pick<PublishTargetsView, 'items'>): boolean {
	return v.items.some((t) => t.running || t.nuclei.running || t.security.running);
}

/**
 * What the target holds of the Nuclei templates, in one line; revision is this database's, at formats a time. A target that is
 * off (or takes no templates) and holds a revision keeps it: the line says so, and that later decisions do not reach it.
 */
export function nucleiTargetLine(t: PublishTarget, revision: number, at: (s: string) => string): string {
	const n = t.nuclei;
	if (!n.on) {
		if (n.revision <= 0) return 'Templates: off';
		const pushed = n.pushed_at ? `, pushed ${at(n.pushed_at)}` : '';
		return `Templates: off. The target still holds revision ${n.revision}${pushed}; later decisions do not reach it.`;
	}
	if (n.ahead) {
		return `Templates: the target holds newer decisions (revision ${n.ahead}) than this database (${revision}). Nothing is written until you confirm.`;
	}
	const held = n.revision ? `revision ${n.revision} on the target` : 'nothing on the target yet';
	let line: string;
	if (n.error) line = `Templates: ${held}; the last push failed: ${n.error}`;
	else if (n.pending) line = `Templates: ${held}, ` + (n.revision === revision ? `a change of revision ${revision} waiting` : `revision ${revision} waiting`);
	else line = `Templates: revision ${n.revision}` + (n.pushed_at ? `, pushed ${at(n.pushed_at)}` : '');
	if (n.cleanup_failed > 0) line += `, ${n.cleanup_failed} old archive${n.cleanup_failed === 1 ? '' : 's'} could not be deleted`;
	return line;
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

/**
 * What the target holds of the security data, in one line; at formats a time. A target that is off
 * and holds a set (or was pushed, though the set it holds cannot be read) keeps it: the line says so, and that newer sets do
 * not reach it; it is plain "off" only when it was never pushed. Its error is never in this line:
 * securityErrorLine says it on its own.
 */
export function securityTargetLine(t: PublishTarget, at: (s: string) => string): string {
	const s = t.security;
	const held = s.made_at ? `set of ${at(s.made_at)} (${counted(s.parts, 'part', 'parts')}, ${formatBytes(s.bytes)})` : '';
	if (!s.on) {
		if (!held) {
			if (!s.pushed_at) return 'Security data: off';
			return `Security data: off. The target still holds what was pushed ${at(s.pushed_at)}; newer sets do not reach it.`;
		}
		const pushed = s.pushed_at ? `, pushed ${at(s.pushed_at)}` : '';
		return `Security data: off. The target still holds the ${held}${pushed}; newer sets do not reach it.`;
	}
	if (s.running) return 'Security data: being pushed now';
	if (!s.pushed_at) return 'Security data: not pushed yet';
	let line = held ? `Security data: ${held}, pushed ${at(s.pushed_at)}` : `Security data: pushed ${at(s.pushed_at)}`;
	if (s.pending) line += ' · a newer set waits to be pushed';
	if (s.verified_at) line += ` · parts checked ${at(s.verified_at)}`;
	if (s.cleanup_failed > 0) line += ` · ${counted(s.cleanup_failed, 'old part', 'old parts')} could not be deleted`;
	return line;
}

/** The last security push's failure of a target that takes the security data, on its own line; '' when there is none. */
export function securityErrorLine(t: PublishTarget): string {
	return t.security.on && t.security.error ? `Security data: the last push failed: ${t.security.error}` : '';
}

/** The page's address with its page of targets. */
export function publishingHref(page: number): string {
	return page > 1 ? '/publishing?page=' + page : '/publishing';
}

/** The line naming the targets whose first check after the start the first make waits for; "" when none. */
export function waitingLine(names: string[]): string {
	if (names.length === 0) return '';
	return `The first version after the start waits for the first check of ${names.join(', ')}. Switch its catalogue off or remove it to go on without its check.`;
}

/** How many times the page looks again after a push was started, even before it shows as running (3 s apart). */
export const POLLS_AFTER_PUSH = 5;

/** Whether the page looks again now, and how many looks after a started push are left. */
export function nextPoll(running: boolean, left: number): { poll: boolean; left: number } {
	if (running) return { poll: true, left };
	if (left > 0) return { poll: true, left: left - 1 };
	return { poll: false, left: 0 };
}
