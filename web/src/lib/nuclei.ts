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

/** The first line of a CVE's templates card. */
export const CVE_TEMPLATES_NOTE = 'Checks that exist for this CVE. A template may only read a version; it says nothing about whether an exploit is public.';

const CARD_TAGS = ['passive', 'intrusive', 'kev', 'vkev'];

/** The badges of a template on a CVE's card: what its author claims and the tags worth a glance (tags matched without regard to case, shown in lower case). */
export function cveTemplateBadges(t: { verified: boolean; tags: string[] }): string[] {
	const have = new Set(t.tags.map((x) => x.toLowerCase()));
	return [...(t.verified ? ['verified by its author'] : []), ...CARD_TAGS.filter((x) => have.has(x))];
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

/** The filters of a decision on a list, in the shape the server decodes (q is the search, changed a boolean; every key present). */
export function filterBody(f: NucleiFilters) {
	const { source, state, reason, severity, runs, tag, folder, cve, q, changed, sort, dir } = f;
	return { source, state, reason, severity, runs, tag, folder, cve, q, changed, sort, dir };
}

/** The filters in force as words, for a confirmation; names maps a source's slug to its name. */
export function filterWords(f: NucleiFilters, names: Record<string, string>): string {
	const parts: string[] = [];
	if (f.source) parts.push(`source ${names[f.source] ?? f.source}`);
	if (f.state) parts.push(`state ${f.state}`);
	if (f.reason) parts.push(`reason ${f.reason}`);
	if (f.severity) parts.push(`severity ${f.severity}`);
	if (f.runs) parts.push(`runs ${f.runs}`);
	if (f.tag) parts.push(`tag ${f.tag}`);
	if (f.folder) parts.push(`folder ${f.folder}`);
	if (f.cve) parts.push(f.cve);
	if (f.q) parts.push(`text "${f.q}"`);
	if (f.changed) parts.push('changed in the last import');
	return parts.length ? parts.join(', ') : 'all templates';
}

/** What "Allow these" leaves out; on the disallowed list the person undoes those disallows on purpose. */
export function allowLeavesOut(f: NucleiFilters): string {
	return f.state === 'disallowed'
		? 'Workflows and ids used by files that differ are left out.'
		: 'Workflows, ids used by files that differ, and templates someone disallowed are left out.';
}

/** A sortable column's header: its order now, where a press goes (page 1) and what it does. */
export function nucleiSortHead(f: NucleiFilters, col: 'id' | 'changed'): { order: 'ascending' | 'descending' | 'none'; href: string; hint: string } {
	const here = (f.sort === 'changed') === (col === 'changed');
	if (col === 'id') {
		const order = !here ? 'none' : f.dir === 'desc' ? 'descending' : 'ascending';
		const turn = order === 'ascending';
		return { order, href: nucleiHref({ ...f, sort: '', dir: turn ? 'desc' : '' }, 1), hint: turn ? 'Highest id first' : 'Lowest id first' };
	}
	const order = !here ? 'none' : f.dir === 'asc' ? 'ascending' : 'descending';
	const turn = order === 'descending';
	return { order, href: nucleiHref({ ...f, sort: 'changed', dir: turn ? 'asc' : '' }, 1), hint: turn ? 'Oldest change first' : 'Newest change first' };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The report of a stopped import as lines of text (the counts, and how many published templates would leave the targets) and the listed paths with their reasons; more is how many paths the report does not list. */
export function stoppedReport(report: Record<string, unknown>): { lines: string[]; paths: { path: string; why: string }[]; more: number } {
	const c = isObject(report.counts) ? report.counts : {};
	const n = (k: string) => (typeof c[k] === 'number' ? (c[k] as number) : 0);
	const lines: string[] = [];
	const add = (k: string, text: (v: string) => string) => {
		if (n(k) > 0) lines.push(text(num(n(k))));
	};
	add('templates', (v) => `${v} templates`);
	add('new', (v) => `${v} new`);
	add('changed_check', (v) => `${v} changed in what they run`);
	add('changed_info', (v) => `${v} changed in what they say`);
	add('gone', (v) => `${v} gone`);
	add('rejected', (v) => `${v} rejected` + (n('rejected_kept') > 0 ? `, ${num(n('rejected_kept'))} of them templates that were kept before` : ''));
	add('helpers', (v) => `${v} helper files`);
	// counted when the import stopped (a report stored before that has none); 0 for a source that does not publish
	if (typeof report.published_leaving === 'number') {
		const leaving = report.published_leaving;
		lines.push(leaving > 0 ? `${plural(leaving, 'published template', 'published templates')} would leave the targets` : 'No published template would leave the targets');
	}
	const paths: { path: string; why: string }[] = [];
	if (Array.isArray(report.rejected)) {
		for (const r of report.rejected) {
			if (isObject(r) && typeof r.path === 'string' && typeof r.why === 'string') paths.push({ path: r.path, why: r.why });
		}
	}
	const total = typeof report.rejected_total === 'number' ? report.rejected_total : 0;
	return { lines, paths, more: Math.max(0, total - paths.length) };
}

/** Allow is offered unless the template is a workflow or an allow already publishes it; a held template with an allow that no longer matches can be allowed again. */
export function canAllow(t: NucleiTemplate): boolean {
	return t.state !== 'workflow' && !(t.state === 'published' && t.decision?.kind === 'allow');
}

export function canDisallow(t: NucleiTemplate): boolean {
	return t.decision?.kind !== 'disallow';
}

export function canReset(t: NucleiTemplate): boolean {
	return t.decision !== null;
}

/** The first sentence of the removal of a source: what leaves with it (nothing is published while the source does not publish). */
export function removeLine(publishing: boolean, published: number): string {
	if (!publishing) return 'No templates of this source are published now.';
	return `${num(published)} published ${published === 1 ? 'template leaves' : 'templates leave'} with it.`;
}

/**
 * Whether a refused write makes the page load again what it showed: a 409 says what the person looked at changed (or, for
 * a source, that something else holds it). A 409 with the code "busy" (an import is being written) does not: nothing changed,
 * nothing was written, and the page keeps what it shows and the text of the answer, so the same request can be sent again.
 */
export function looksAgain(e: { status: number; code: string }): boolean {
	return e.status === 409 && e.code !== 'busy';
}
