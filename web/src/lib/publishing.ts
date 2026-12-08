/** The texts, checks and address of the Publishing page (the publish targets). */
import type { NewestVersion, PublishTarget, PublishTargetsView } from './types';

/** The one line the page shows when the machine has no secret key: no target can be saved. */
export const NO_SECRET_KEY =
	'This machine has no secret key (PC_SECRET_KEY in the service’s .env; the deploy makes it), so no publish target can be added or saved, and none is pushed.';

/** The form of a target as typed. The keys are never filled in from a target: empty on an edit keeps the stored ones. */
export type TargetForm = {
	name: string;
	endpoint: string;
	region: string;
	bucket: string;
	prefix: string;
	enabled: boolean;
	access_key: string;
	secret_key: string;
};

export function emptyForm(): TargetForm {
	return { name: '', endpoint: '', region: 'auto', bucket: '', prefix: '', enabled: true, access_key: '', secret_key: '' };
}

export function targetForm(t: PublishTarget): TargetForm {
	return { name: t.name, endpoint: t.endpoint, region: t.region, bucket: t.bucket, prefix: t.prefix, enabled: t.enabled, access_key: '', secret_key: '' };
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

/** Why the form cannot be saved; "" when it can. A new target needs both keys; an edit needs none. The service checks the same again. */
export function formError(f: TargetForm, isNew: boolean): string {
	if (!f.name.trim() || CONTROL.test(f.name)) return 'Give the target a name.';
	if (endpointError(f.endpoint)) return 'The endpoint is the store’s address, such as https://<account>.r2.cloudflarestorage.com: http or https, a host, no path.';
	const b = f.bucket.trim();
	if (!b || /[/\\\s]/.test(b)) return 'The bucket is its name alone, without slashes or spaces.';
	if (/\s/.test(f.region.trim())) return 'The region is one word, such as auto (R2) or us-east-1; empty is auto.';
	if (prefixError(f.prefix)) return 'The prefix is folder names joined by slashes, without empty parts, ".", ".." or backslashes.';
	if (isNew && (!f.access_key.trim() || !f.secret_key.trim())) return 'A new target needs its access key and its secret key.';
	return '';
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
		: 'Enter the keys again: they do not decrypt with this machine’s key (a database restored onto another machine). It is not pushed until then.';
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

/** Whether a push runs: the page then looks again every few seconds. */
export function anyRunning(v: Pick<PublishTargetsView, 'items'>): boolean {
	return v.items.some((t) => t.running);
}

/** The page's address with its page of targets. */
export function publishingHref(page: number): string {
	return page > 1 ? '/publishing?page=' + page : '/publishing';
}
