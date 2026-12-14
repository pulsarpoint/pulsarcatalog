/** The Nuclei templates pages: filters, labels, links, the form of a source and the lines that describe what happened. */
import type { NucleiList, NucleiSeen, NucleiSource, NucleiTemplate } from './types';

const num = (n: number) => n.toLocaleString('en-US');
const plural = (n: number, one: string, many: string) => `${num(n)} ${n === 1 ? one : many}`;
const short = (commit: string) => commit.slice(0, 7);

/** The filters and the order of the templates list, as the address and the API carry them. '' is no filter, or the default order. */
export type NucleiFilters = {
	source: string; state: string; reason: string; severity: string; runs: string; tag: string; folder: string; cve: string; q: string;
	changed: boolean; sort: string; dir: string;
};

const STATES = ['published', 'held', 'disallowed', 'workflow'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical', 'unknown'];
const RUNS = ['http', 'dns', 'file', 'tcp', 'headless', 'ssl', 'websocket', 'whois', 'code', 'javascript', 'workflows'];
const CVE = /^CVE-[0-9]{4}-[0-9]{4,}$/;

/** The address's filters, with what the API would refuse dropped; the API's defaults (id ascending, changed newest first) are written as no value. */
export function nucleiFiltersFromURL(url: URL): NucleiFilters {
	const g = (k: string) => url.searchParams.get(k) ?? '';
	const only = (v: string, allowed: string[]) => (allowed.includes(v) ? v : '');
	const cve = g('cve').toUpperCase();
	const sort = only(g('sort'), ['id', 'changed']);
	let dir = only(g('dir'), ['asc', 'desc']);
	if (dir === (sort === 'changed' ? 'desc' : 'asc')) dir = '';
	return {
		source: g('source'), state: only(g('state'), STATES), reason: g('reason'), severity: only(g('severity'), SEVERITIES),
		runs: only(g('runs'), RUNS), tag: g('tag'), folder: g('folder'), cve: CVE.test(cve) ? cve : '', q: g('q'),
		changed: g('changed') === '1', sort: sort === 'id' ? '' : sort, dir
	};
}

/** The API's query (and the address's) for the filters and a page. */
export function nucleiParams(f: NucleiFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	for (const k of ['source', 'state', 'reason', 'severity', 'runs', 'tag', 'folder', 'cve', 'q'] as const) {
		if (f[k]) p.set(k, f[k]);
	}
	if (f.changed) p.set('changed', '1');
	if (f.sort) p.set('sort', f.sort);
	if (f.dir) p.set('dir', f.dir);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function nucleiHref(f: NucleiFilters, page: number): string {
	const q = nucleiParams(f, page).toString();
	return q ? '/nuclei/templates?' + q : '/nuclei/templates';
}

const segments = (path: string) => path.split('/').map(encodeURIComponent).join('/');

/** The page of a template; each segment of the path is encoded and the slashes stay. */
export function templateHref(slug: string, path: string): string {
	return `/nuclei/templates/${encodeURIComponent(slug)}/${segments(path)}`;
}

/** The text of a template's state; publishing is whether its source publishes. */
export function stateLabel(state: string, publishing: boolean): string {
	switch (state) {
		case 'published':
			return publishing ? 'Published' : 'Would be published (source not publishing)';
		case 'held':
			return 'Held';
		case 'disallowed':
			return 'Disallowed';
		case 'workflow':
			return 'Workflow, not published';
		default:
			return state;
	}
}

export function signatureLabel(present: boolean): string {
	return present ? 'Signature line present · not verified' : 'No signature line';
}

/** The text of one reason code; names maps a source's slug to its name. A code this version does not know is shown as it is. */
export function reasonLabel(code: string, names: Record<string, string> = {}): string {
	const colon = code.indexOf(':');
	const kind = colon < 0 ? code : code.slice(0, colon);
	const arg = colon < 0 ? '' : code.slice(colon + 1);
	switch (kind) {
		case 'runs':
			return `runs ${arg}`;
		case 'tag':
			return `tag ${arg}`;
		case 'folder':
			return `in ${arg}`;
		case 'ignore-tag':
			return `on the source's ignore list (tag ${arg})`;
		case 'ignore-file':
			return "on the source's ignore list";
		case 'unknown-key':
			return `has a key this version does not know (${arg})`;
		case 'id-shared':
			return 'its id is used by more than one file';
		case 'id-in': {
			const name = names[arg] ?? arg;
			return `${name} already has this id`;
		}
		case 'helper-missing':
			return `names a helper file that is not there (${arg})`;
		case 'changed':
			return 'changed since allowed';
		case 'new-reason':
			return `a new reason since allowed: ${reasonLabel(arg, names)}`;
		case 'other-file':
			return 'another file with this id was allowed';
		case 'new':
			return 'new';
		default:
			return code;
	}
}

/** A link a template names about itself: the url when it is http or https, else ''. */
export function referenceLink(url: string): string {
	try {
		const u = new URL(url);
		return u.protocol === 'http:' || u.protocol === 'https:' ? url : '';
	} catch {
		return '';
	}
}

/** What a decision on the list is bound to, as the list answered it. */
export function seenOfList(list: NucleiList): NucleiSeen {
	return { revision: list.revision, imports: list.imports, count: list.total, reads: list.reads };
}

/** What a decision on a template is bound to: its kinds are the reasons a person saw. */
export function seenOfTemplate(t: NucleiTemplate): NucleiSeen {
	return { revision: t.revision, fingerprint: t.fingerprint, reasons: t.kinds };
}

/** What a decision on a list did. */
export function decidedLine(action: string, done: number, leftOut: number): string {
	const past = action === 'allow' ? 'allowed' : action === 'disallow' ? 'disallowed' : 'reset';
	const head = done === 0 ? `Nothing ${past}.` : `${plural(done, 'template', 'templates')} ${past}.`;
	return leftOut === 0 ? head : `${head} ${num(leftOut)} left out: workflows, ids used by files that differ, and templates someone disallowed.`;
}

/** What a preview of the rules says about how many templates are published. */
export function previewLine(now: number, then: number): string {
	if (now === then) return 'Nothing changes in what is published.';
	return then < now
		? `${plural(now - then, 'template', 'templates')} would stop being published.`
		: `${plural(then - now, 'template', 'templates')} would start being published.`;
}

/** The form of a source as typed. The lists are text: tags split at commas and white space, folders one per line. */
export type SourceForm = {
	isNew: boolean;
	slug: string;
	name: string;
	repository: string;
	branch: string;
	folder: string;
	auto_import: boolean;
	publishing: boolean;
	default_publish: boolean;
	runs_mode: string;
	runs: string[];
	hold_tags: string;
	hold_folders: string;
	helper_folders: string;
	licence_note: string;
	/** Never filled in from a source: typed to replace the stored token. */
	github_token: string;
	remove_token: boolean;
};

/** The form of a new source starts as the WordPress source does (the design: importing, trusting and distributing are three choices); or of an existing one (its token is never in it). */
export function sourceForm(s?: NucleiSource): SourceForm {
	if (!s) {
		return {
			isNew: true, slug: '', name: '', repository: '', branch: 'main', folder: '', auto_import: false, publishing: false,
			default_publish: false, runs_mode: 'hold_unlisted', runs: ['http'], hold_tags: '', hold_folders: '', helper_folders: 'helpers/',
			licence_note: '', github_token: '', remove_token: false
		};
	}
	return {
		isNew: false, slug: s.slug, name: s.name, repository: s.repository, branch: s.branch, folder: s.folder, auto_import: s.auto_import,
		publishing: s.publishing, default_publish: s.default_publish, runs_mode: s.runs_mode, runs: [...s.runs],
		hold_tags: s.hold_tags.join('\n'), hold_folders: s.hold_folders.join('\n'), helper_folders: s.helper_folders.join('\n'),
		licence_note: s.licence_note, github_token: '', remove_token: false
	};
}

const words = (t: string) => t.split(/[\s,]+/).filter((w) => w !== '');
const lines = (t: string) => t.split('\n').map((l) => l.trim()).filter((l) => l !== '');
const SLUG = /^[a-z0-9][a-z0-9-]{0,39}$/;

/** Why the form cannot be saved; '' when it can. The service checks the same again. */
export function sourceFormError(f: SourceForm): string {
	if (!f.name.trim()) return 'Give the source a name.';
	if (f.isNew && !SLUG.test(f.slug)) return 'The slug is lower-case letters, digits and hyphens, 1 to 40, and starts with a letter or a digit.';
	if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(f.repository.trim())) return 'The repository is owner/name on GitHub.';
	if (!f.branch.trim()) return 'Give the branch.';
	if (f.folder !== '' && !f.folder.endsWith('/')) return 'A folder ends with a slash, such as nuclei-templates/.';
	if (lines(f.helper_folders).some((p) => !p.endsWith('/'))) return 'A helper folder ends with a slash, such as helpers/.';
	if (lines(f.hold_folders).some((p) => p.startsWith('/'))) return 'A folder to hold does not start with a slash.';
	if (f.github_token.trim() && f.remove_token) return 'Replace the token or remove it, not both.';
	return '';
}

/**
 * The body of an add, a save or a preview: every setting. A save and a preview of an existing source
 * carry seenRevision (the sources answer's revision) and no slug, which the API refuses to change.
 * github_token goes only when typed, remove_token only when asked, never both.
 */
export function sourceBody(f: SourceForm, seenRevision?: number): Record<string, unknown> {
	const body: Record<string, unknown> = {};
	if (f.isNew) body.slug = f.slug;
	Object.assign(body, {
		name: f.name.trim(), repository: f.repository.trim(), branch: f.branch.trim(), folder: f.folder, auto_import: f.auto_import,
		publishing: f.publishing, default_publish: f.default_publish, runs_mode: f.runs_mode, runs: f.runs,
		hold_tags: words(f.hold_tags), hold_folders: lines(f.hold_folders), helper_folders: lines(f.helper_folders), licence_note: f.licence_note
	});
	const token = f.github_token.trim();
	if (token) body.github_token = token;
	else if (f.remove_token) body.remove_token = true;
	if (!f.isNew && seenRevision !== undefined) body.seen_revision = seenRevision;
	return body;
}

/** What the last import of a source did; when formats a time. */
export function importLine(s: NucleiSource, when: (t: string) => string = (t) => new Date(t).toLocaleString()): string {
	const commit = s.read ? short(s.read.commit) : '';
	const run = s.run;
	if (!run) return s.read ? `Read ${when(s.read.read_at)}, commit ${commit}.` : 'Never imported.';
	if (run.running) return `Importing since ${when(run.started_at)}.`;
	if (!run.finished_at) return `The import of ${when(run.started_at)} was cut off by a stop of the service.`;
	if (run.error) return `The import of ${when(run.started_at)} failed: ${run.error}.` + (commit ? ` The templates stay at commit ${commit}.` : '');
	return `Last import ${when(run.started_at)}${commit ? `, commit ${commit}` : ''}${run.result ? ': ' + run.result : ''}.`;
}

/** The text for a source that waits after a restore: it has its commit and no templates. '' for any other. */
export function waitingLine(s: NucleiSource): string {
	return s.waiting ? `Restored from a backup without its templates (commit ${short(s.imported_commit)}). Import now to read them again.` : '';
}
