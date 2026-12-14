/** The texts, checks and address of the Publishing page (the publish targets). */
import type { NewestVersion, PublishTarget, PublishTargetsView } from './types';

/** The one line the page shows when the machine has no secret key: no target can be saved. */
export const NO_SECRET_KEY =
	'This machine has no secret key (PC_SECRET_KEY in the service’s .env; the deploy makes it), so no publish target can be added or saved, and none is pushed.';

/** What a target that takes the Nuclei templates holds, beside the catalogue (the page's header). */
export const NUCLEI_LAYOUT_NOTE =
	'A target that takes the Nuclei templates also gets v1/nuclei/archives/<sha256>.tar.gz and v1/nuclei/latest.json, pushed on their own; old archives that no pointer names are deleted from it.';

/** The note beside the sheet's "Nuclei templates" checkbox: the key's delete right, and what switching it off does. */
export const NUCLEI_SHEET_NOTE =
	'A target that takes the templates is also written v1/nuclei/; its key then needs to delete under v1/nuclei/archives/ (without it, old archives stay and are counted here). ' +
	'Switching this off stops sending. What the target already holds stays there, and later decisions do not reach it.';

/** The removal's confirmation: what the target's bucket keeps. */
export const REMOVE_TARGET_TEXT =
	'The target leaves this list and is no longer pushed to. Its bucket keeps every file it holds, v1/latest.json and the templates under v1/nuclei/ among them: ' +
	'readers of that bucket keep reading the last version and the last templates pushed there until the files are deleted in the store itself.';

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
	enabled: boolean;
	nuclei: boolean; // the target takes the Nuclei templates
	access_key: string;
	secret_key: string;
};

export function emptyForm(): TargetForm {
	return { name: '', endpoint: '', region: 'auto', bucket: '', prefix: '', enabled: true, nuclei: false, access_key: '', secret_key: '' };
}

export function targetForm(t: PublishTarget): TargetForm {
	return {
		name: t.name, endpoint: t.endpoint, region: t.region, bucket: t.bucket, prefix: t.prefix, enabled: t.enabled, nuclei: t.nuclei.on, access_key: '',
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
		enabled: f.enabled,
		nuclei: f.nuclei,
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
	if (!t.enabled) return t.pushed_version ? `Switched off; holds version ${t.pushed_version}.` : 'Switched off; nothing pushed.';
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

/** Whether a push (of the catalogue or of the templates) runs: the page then looks again every few seconds. */
export function anyRunning(v: Pick<PublishTargetsView, 'items'>): boolean {
	return v.items.some((t) => t.running || t.nuclei.running);
}

/**
 * What the target holds of the Nuclei templates, in one line; revision is this database's, at formats a time. A target that is
 * off (or takes no templates) and holds a revision keeps it: the line says so, and that later decisions do not reach it.
 */
export function nucleiTargetLine(t: PublishTarget, revision: number, at: (s: string) => string): string {
	const n = t.nuclei;
	if (!t.enabled || !n.on) {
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

/** The page's address with its page of targets. */
export function publishingHref(page: number): string {
	return page > 1 ? '/publishing?page=' + page : '/publishing';
}

/** The line naming the targets whose first check after the start the first make waits for; "" when none. */
export function waitingLine(names: string[]): string {
	if (names.length === 0) return '';
	return `The first version after the start waits for the first check of ${names.join(', ')}. Switch it off or remove it to go on without its check.`;
}

/** How many times the page looks again after a push was started, even before it shows as running (3 s apart). */
export const POLLS_AFTER_PUSH = 5;

/** Whether the page looks again now, and how many looks after a started push are left. */
export function nextPoll(running: boolean, left: number): { poll: boolean; left: number } {
	if (running) return { poll: true, left };
	if (left > 0) return { poll: true, left: left - 1 };
	return { poll: false, left: 0 };
}
