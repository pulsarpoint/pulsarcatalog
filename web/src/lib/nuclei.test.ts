import { describe, expect, it } from 'vitest';
import {
	allowLeavesOut,
	CVE_TEMPLATES_NOTE,
	cveTemplateBadges,
	canAllow,
	canDisallow,
	canReset,
	removeLine,
	decidedLine,
	filterBody,
	filterWords,
	looksAgain,
	nucleiSortHead,
	stoppedReport,
	importLine,
	nucleiFiltersFromURL,
	nucleiHref,
	nucleiParams,
	previewLine,
	reasonLabel,
	referenceLink,
	seenOfList,
	seenOfTemplate,
	signatureLabel,
	sourceBody,
	sourceForm,
	sourceFormError,
	stateLabel,
	templateHref,
	waitingLine
} from './nuclei';
import type { NucleiList, NucleiSource, NucleiTemplate } from './types';

const url = (q: string) => new URL('http://x/nuclei/templates' + q);

describe('the labels', () => {
	it('names a state, and a published one of a source that does not publish', () => {
		expect(stateLabel('published', true)).toBe('Published');
		expect(stateLabel('published', false)).toBe('Would be published (source not publishing)');
		expect(stateLabel('held', true)).toBe('Held');
		expect(stateLabel('disallowed', false)).toBe('Disallowed');
		expect(stateLabel('workflow', true)).toBe('Workflow, not published');
		expect(stateLabel('other', true)).toBe('other');
	});

	it('names the signature line', () => {
		expect(signatureLabel(true)).toBe('Signature line present · not verified');
		expect(signatureLabel(false)).toBe('No signature line');
	});

	it.each([
		['runs:code', 'runs code'],
		['tag:intrusive', 'tag intrusive'],
		['folder:dast/', 'in dast/'],
		['ignore-tag:dos', "on the source's ignore list (tag dos)"],
		['ignore-file', "on the source's ignore list"],
		['unknown-key:x', 'has a key this version does not know (x)'],
		['id-shared', 'its id is used by more than one file'],
		['id-in:official', 'official already has this id'],
		['helper-missing:p', 'names a helper file that is not there (p)'],
		['changed', 'changed since allowed'],
		['new-reason:tag:intrusive', 'a new reason since allowed: tag intrusive'],
		['other-file', 'another file with this id was allowed'],
		['new', 'new'],
		['something-else', 'something-else']
	])('gives %s the text %s', (code, text) => {
		expect(reasonLabel(code)).toBe(text);
	});

	it('names the source of id-in by its name, or by its slug', () => {
		expect(reasonLabel('id-in:official', { official: 'Official' })).toBe('Official already has this id');
		expect(reasonLabel('id-in:wordpress', { official: 'Official' })).toBe('wordpress already has this id');
	});

	it('describes what a preview changes', () => {
		expect(previewLine(11950, 0)).toBe('11,950 templates would stop being published.');
		expect(previewLine(0, 11950)).toBe('11,950 templates would start being published.');
		expect(previewLine(5, 5)).toBe('Nothing changes in what is published.');
		expect(previewLine(2, 1)).toBe('1 template would stop being published.');
		expect(previewLine(1, 2)).toBe('1 template would start being published.');
	});

	it('says what a decision on a list did', () => {
		expect(decidedLine('allow', 12, 0)).toBe('12 templates allowed.');
		expect(decidedLine('allow', 12, 3)).toBe(
			'12 templates allowed. 3 left out: workflows, ids used by files that differ, and templates someone disallowed.'
		);
		expect(decidedLine('disallow', 1, 0)).toBe('1 template disallowed.');
		expect(decidedLine('allow', 0, 3)).toBe(
			'Nothing allowed. 3 left out: workflows, ids used by files that differ, and templates someone disallowed.'
		);
		expect(decidedLine('reset', 2000, 0)).toBe('2,000 templates reset.');
	});
});

describe('the links', () => {
	it('encodes each segment of a path and keeps the slashes', () => {
		expect(templateHref('official', 'http/a b/x.yaml')).toBe('/nuclei/templates/official/http/a%20b/x.yaml');
		expect(templateHref('official', 'a?b/c#d.yaml')).toBe('/nuclei/templates/official/a%3Fb/c%23d.yaml');
	});

	it('returns only http and https references', () => {
		expect(referenceLink('https://example.com/a?b=1')).toBe('https://example.com/a?b=1');
		expect(referenceLink('http://example.com/')).toBe('http://example.com/');
		expect(referenceLink('javascript:alert(1)')).toBe('');
		expect(referenceLink('data:text/html,<b>')).toBe('');
		expect(referenceLink('/relative/path')).toBe('');
		expect(referenceLink('ftp://example.com/')).toBe('');
		expect(referenceLink('not a url')).toBe('');
		expect(referenceLink('')).toBe('');
	});
});

describe('the filters', () => {
	it('reads none from an address with none, with the defaults', () => {
		expect(nucleiFiltersFromURL(url(''))).toEqual({
			source: '', state: '', reason: '', severity: '', runs: '', tag: '', folder: '', cve: '', q: '', changed: false, sort: '', dir: ''
		});
	});

	it('round-trips through the parameters', () => {
		const q =
			'?source=official&state=held&reason=runs%3Acode&severity=high&runs=http&tag=wp&folder=http%2F&cve=CVE-2024-0001&q=x&changed=1&sort=changed&dir=asc';
		const f = nucleiFiltersFromURL(url(q));
		expect(f).toEqual({
			source: 'official', state: 'held', reason: 'runs:code', severity: 'high', runs: 'http', tag: 'wp', folder: 'http/',
			cve: 'CVE-2024-0001', q: 'x', changed: true, sort: 'changed', dir: 'asc'
		});
		expect(nucleiParams(f, 1).toString()).toBe(q.slice(1));
		expect(nucleiFiltersFromURL(url('?' + nucleiParams(f, 3).toString()))).toEqual(f);
		expect(nucleiParams(f, 3).get('page')).toBe('3');
		expect(nucleiParams(f, 1).has('page')).toBe(false);
	});

	it('drops what the API would refuse', () => {
		const f = nucleiFiltersFromURL(url('?state=bogus&severity=urgent&runs=smtp&cve=nope&sort=name&dir=up&changed=yes'));
		expect(f).toEqual(nucleiFiltersFromURL(url('')));
	});

	it('keeps every accepted name, and upper-cases a CVE', () => {
		for (const s of ['published', 'held', 'disallowed', 'workflow']) expect(nucleiFiltersFromURL(url('?state=' + s)).state).toBe(s);
		for (const s of ['info', 'low', 'medium', 'high', 'critical', 'unknown']) expect(nucleiFiltersFromURL(url('?severity=' + s)).severity).toBe(s);
		for (const r of ['http', 'dns', 'file', 'tcp', 'headless', 'ssl', 'websocket', 'whois', 'code', 'javascript', 'workflows']) {
			expect(nucleiFiltersFromURL(url('?runs=' + r)).runs).toBe(r);
		}
		expect(nucleiFiltersFromURL(url('?cve=cve-2024-12345')).cve).toBe('CVE-2024-12345');
		expect(nucleiFiltersFromURL(url('?cve=CVE-2024-123')).cve).toBe('');
		// the defaults (id ascending, changed newest first) are written as no value
		expect(nucleiFiltersFromURL(url('?sort=id&dir=desc'))).toMatchObject({ sort: '', dir: 'desc' });
		expect(nucleiFiltersFromURL(url('?sort=changed&dir=desc'))).toMatchObject({ sort: 'changed', dir: '' });
		expect(nucleiFiltersFromURL(url('?sort=id&dir=asc'))).toMatchObject({ sort: '', dir: '' });
	});

	it('writes the address of a page', () => {
		const none = nucleiFiltersFromURL(url(''));
		expect(nucleiHref(none, 1)).toBe('/nuclei/templates');
		expect(nucleiHref({ ...none, state: 'held' }, 2)).toBe('/nuclei/templates?state=held&page=2');
	});
});

describe('what a decision is bound to', () => {
	it('takes the list as it is', () => {
		const list = { revision: 4, imports: 2, total: 99, reads: { '1': '', '2': 'abc' }, items: [], counts: {} } as unknown as NucleiList;
		expect(seenOfList(list)).toEqual({ revision: 4, imports: 2, count: 99, reads: { '1': '', '2': 'abc' } });
	});

	it("takes a template's kinds as its reasons", () => {
		const t = { revision: 7, fingerprint: 'f', kinds: ['runs:code'], reasons: ['runs:code', 'new'] } as unknown as NucleiTemplate;
		expect(seenOfTemplate(t)).toEqual({ revision: 7, fingerprint: 'f', reasons: ['runs:code'] });
	});
});

const source = (over: Partial<NucleiSource> = {}): NucleiSource => ({
	id: 2, slug: 'wordpress', name: 'WordPress', repository: 'o/r', branch: 'main', folder: 'nuclei-templates/', auto_import: true,
	publishing: true, default_publish: true, runs_mode: 'hold_unlisted', runs: ['http'], hold_tags: ['dos'], hold_folders: ['dast/'],
	helper_folders: ['helpers/'], licence_note: 'MIT', token: 'set', imported_commit: '', imported_at: null, has_data: false,
	waiting: false, read: null, run: null, stopped: null, counts: {}, updated_by: 'a', updated_at: '2026-12-14T00:00:00Z', ...over
});

describe('the form of a source', () => {
	it('starts as the WordPress source does: importing, trusting and distributing are three choices a person makes', () => {
		const f = sourceForm();
		expect(f.isNew).toBe(true);
		expect(f.slug).toBe('');
		expect(f.name).toBe('');
		expect(f.repository).toBe('');
		expect(f.branch).toBe('main');
		expect(f.folder).toBe('');
		expect(f.auto_import).toBe(false);
		expect(f.publishing).toBe(false);
		expect(f.default_publish).toBe(false);
		expect(f.runs_mode).toBe('hold_unlisted');
		expect(f.runs).toEqual(['http']);
		expect(f.hold_tags).toBe('');
		expect(f.hold_folders).toBe('');
		expect(f.helper_folders).toBe('helpers/');
		expect(f.github_token).toBe('');
		expect(f.remove_token).toBe(false);
	});

	it('is filled from a source, without its token', () => {
		const f = sourceForm(source());
		expect(f).toMatchObject({ isNew: false, slug: 'wordpress', name: 'WordPress', hold_tags: 'dos', hold_folders: 'dast/', helper_folders: 'helpers/', github_token: '' });
		expect(f.runs).toEqual(['http']);
	});

	it('checks the fields', () => {
		const ok = { ...sourceForm(), slug: 'a-1', name: 'A', repository: 'o/r' };
		expect(sourceFormError(ok)).toBe('');
		expect(sourceFormError({ ...ok, name: '  ' })).toBe('Give the source a name.');
		expect(sourceFormError({ ...ok, slug: 'Official' })).toBe('The slug is lower-case letters, digits and hyphens, 1 to 40, and starts with a letter or a digit.');
		expect(sourceFormError({ ...ok, slug: '' })).toContain('The slug');
		expect(sourceFormError({ ...ok, repository: 'nope' })).toBe('The repository is owner/name on GitHub.');
		expect(sourceFormError({ ...ok, branch: '' })).toBe('Give the branch.');
		expect(sourceFormError({ ...ok, folder: 'nuclei-templates' })).toBe('A folder ends with a slash, such as nuclei-templates/.');
		expect(sourceFormError({ ...ok, helper_folders: 'helpers/\nbad' })).toBe('A helper folder ends with a slash, such as helpers/.');
		expect(sourceFormError({ ...ok, github_token: 't', remove_token: true })).toBe('Replace the token or remove it, not both.');
	});

	it('does not check the slug of an existing source', () => {
		expect(sourceFormError({ ...sourceForm(source()), slug: 'Whatever' })).toBe('');
	});

	it('sends a new source with every setting and no token it did not get', () => {
		const f = { ...sourceForm(), slug: 'a', name: ' A ', repository: ' o/r ', hold_tags: 'dos, intrusive\nxss', helper_folders: '' };
		const b = sourceBody(f);
		expect(b).toEqual({
			slug: 'a', name: 'A', repository: 'o/r', branch: 'main', folder: '', auto_import: false, publishing: false, default_publish: false,
			runs_mode: 'hold_unlisted', runs: ['http'], hold_tags: ['dos', 'intrusive', 'xss'], hold_folders: [], helper_folders: [], licence_note: ''
		});
		expect(b).not.toHaveProperty('github_token');
		expect(b).not.toHaveProperty('remove_token');
		expect(b).not.toHaveProperty('seen_revision');
	});

	it('sends a token only when typed, a removal only when asked, never both', () => {
		const f = sourceForm(source());
		expect(sourceBody(f, 5)).not.toHaveProperty('github_token');
		expect(sourceBody(f, 5)).not.toHaveProperty('remove_token');
		expect(sourceBody({ ...f, github_token: ' ghp_x ' }, 5)).toMatchObject({ github_token: 'ghp_x' });
		expect(sourceBody({ ...f, remove_token: true }, 5)).toMatchObject({ remove_token: true });
		const both = sourceBody({ ...f, github_token: 'x', remove_token: true }, 5) as Record<string, unknown>;
		expect('github_token' in both && 'remove_token' in both).toBe(false);
	});

	it('sends no slug for an existing source, and its seen revision', () => {
		const b = sourceBody(sourceForm(source()), 9) as Record<string, unknown>;
		expect(b).not.toHaveProperty('slug');
		expect(b.seen_revision).toBe(9);
		expect(b).toMatchObject({ hold_folders: ['dast/'], helper_folders: ['helpers/'], licence_note: 'MIT', auto_import: true });
	});
});

describe('what a source did', () => {
	const when = (t: string) => t.replace('T', ' ').replace('Z', '');
	const run = { started_at: '2026-12-14T03:00:00Z', finished_at: '2026-12-14T03:01:00Z', running: false, result: '12 new, 3 changed', error: '' };
	const read = { commit: '0123456789abcdef', folder: '', helper_folders: [], ignore_tags: [], ignore_files: [], read_at: '2026-12-14T03:01:00Z', counts: {} };

	it('says it was never imported', () => {
		expect(importLine(source(), when)).toBe('Never imported.');
	});

	it('says what the last import did', () => {
		expect(importLine(source({ run, read }), when)).toBe('Last import 2026-12-14 03:00:00, commit 0123456: 12 new, 3 changed.');
		expect(importLine(source({ run: { ...run, result: '' }, read }), when)).toBe('Last import 2026-12-14 03:00:00, commit 0123456.');
	});

	it('says a running, failed or cut-off import', () => {
		expect(importLine(source({ run: { ...run, running: true, finished_at: null, result: '' } }), when)).toBe('Importing since 2026-12-14 03:00:00.');
		expect(importLine(source({ run: { ...run, error: 'GitHub refused', result: '' }, read }), when)).toBe(
			'The import of 2026-12-14 03:00:00 failed: GitHub refused. The templates stay at commit 0123456.'
		);
		expect(importLine(source({ run: { ...run, finished_at: null } }), when)).toBe('The import of 2026-12-14 03:00:00 was cut off by a stop of the service.');
	});

	it('says what was read when no run is kept', () => {
		expect(importLine(source({ read }), when)).toBe('Read 2026-12-14 03:01:00, commit 0123456.');
	});

	it('says a source waits after a restore', () => {
		expect(waitingLine(source())).toBe('');
		expect(waitingLine(source({ waiting: true, imported_commit: '0123456789abcdef' }))).toBe(
			'Restored from a backup without its templates (commit 0123456). Import now to read them again.'
		);
	});
});


const noFilters = nucleiFiltersFromURL(url(''));

describe('the filter of a decision on a list', () => {
	it('is the list filters in the shape the server decodes: q, changed a boolean, every key present', () => {
		const f = nucleiFiltersFromURL(url('?source=official&state=held&q=wp&changed=1&sort=changed&dir=asc'));
		expect(filterBody(f)).toEqual({
			source: 'official', state: 'held', reason: '', severity: '', runs: '', tag: '', folder: '', cve: '', q: 'wp', changed: true,
			sort: 'changed', dir: 'asc'
		});
		expect(filterBody(noFilters).changed).toBe(false);
	});
	it('says the filter in words, naming the source by its name', () => {
		expect(filterWords(noFilters, {})).toBe('all templates');
		const f = nucleiFiltersFromURL(url('?source=official&state=held&severity=high&runs=http&tag=wp&folder=http/&cve=cve-2024-0001&q=x&changed=1&reason=tag:intrusive'));
		expect(filterWords(f, { official: 'Official' })).toBe(
			'source Official, state held, reason tag:intrusive, severity high, runs http, tag wp, folder http/, CVE-2024-0001, text "x", changed in the last import'
		);
		expect(filterWords(nucleiFiltersFromURL(url('?source=gone')), {})).toBe('source gone');
	});
	it('says what an allow leaves out, except on the disallowed list', () => {
		expect(allowLeavesOut(noFilters)).toBe('Workflows, ids used by files that differ, and templates someone disallowed are left out.');
		expect(allowLeavesOut(nucleiFiltersFromURL(url('?state=disallowed')))).toBe('Workflows and ids used by files that differ are left out.');
	});
});

describe('the sort head', () => {
	it('orders by id first, turns round on a press, and returns to page 1', () => {
		expect(nucleiSortHead(noFilters, 'id')).toEqual({ order: 'ascending', href: '/nuclei/templates?dir=desc', hint: 'Highest id first' });
		const d = nucleiFiltersFromURL(url('?dir=desc&state=held'));
		expect(nucleiSortHead(d, 'id')).toMatchObject({ order: 'descending', href: '/nuclei/templates?state=held', hint: 'Lowest id first' });
		expect(nucleiSortHead(noFilters, 'changed')).toMatchObject({ order: 'none', href: '/nuclei/templates?sort=changed', hint: 'Newest change first' });
		const c = nucleiFiltersFromURL(url('?sort=changed'));
		expect(nucleiSortHead(c, 'changed')).toMatchObject({ order: 'descending', href: '/nuclei/templates?sort=changed&dir=asc', hint: 'Oldest change first' });
	});
});

describe('the report of a stopped import', () => {
	it('reads counts and paths as text, whatever else the report holds', () => {
		const r = stoppedReport({
			commit: 'abc',
			counts: { templates: 10, new: 1, changed_check: 2, changed_info: 0, gone: 3, rejected: 4, rejected_kept: 1, helpers: 5 },
			rejected: [{ path: 'a.yaml', why: 'too big' }, { path: 5, why: 'x' }, 'junk'],
			rejected_total: 4
		});
		expect(r.lines).toEqual(['10 templates', '1 new', '2 changed in what they run', '3 gone', '4 rejected, 1 of them templates that were kept before', '5 helper files']);
		expect(r.paths).toEqual([{ path: 'a.yaml', why: 'too big' }]);
		expect(r.more).toBe(3);
	});
	it('survives an empty report', () => {
		expect(stoppedReport({})).toEqual({ lines: [], paths: [], more: 0 });
	});
	it('says how many published templates would leave the targets', () => {
		expect(stoppedReport({ published_leaving: 2 }).lines).toEqual(['2 published templates would leave the targets']);
		expect(stoppedReport({ published_leaving: 1 }).lines).toEqual(['1 published template would leave the targets']);
		expect(stoppedReport({ published_leaving: 0 }).lines).toEqual(['No published template would leave the targets']);
		expect(stoppedReport({ published_leaving: '3' }).lines).toEqual([]); // a report stored before it was counted has none
	});
});


const tpl = (state: string, decision: 'allow' | 'disallow' | null) =>
	({ state, decision: decision ? { kind: decision, by: 'a', at: '' } : null }) as unknown as NucleiTemplate;

describe('which decisions a template page offers', () => {
	it('allows unless it is a workflow or already published by an allow', () => {
		expect(canAllow(tpl('held', 'allow'))).toBe(true); // an allow that no longer matches: look again and allow again
		expect(canAllow(tpl('published', 'allow'))).toBe(false);
		expect(canAllow(tpl('published', null))).toBe(true);
		expect(canAllow(tpl('disallowed', 'disallow'))).toBe(true);
		expect(canAllow(tpl('held', null))).toBe(true);
		expect(canAllow(tpl('workflow', null))).toBe(false);
	});
	it('disallows unless it is disallowed by a person; resets only with a decision', () => {
		expect(canDisallow(tpl('disallowed', 'disallow'))).toBe(false);
		expect(canDisallow(tpl('held', 'allow'))).toBe(true);
		expect(canDisallow(tpl('held', null))).toBe(true);
		expect(canReset(tpl('held', null))).toBe(false);
		expect(canReset(tpl('held', 'allow'))).toBe(true);
	});
});

describe('the first sentence of the removal of a source', () => {
	it('counts the published templates when the source publishes', () => {
		expect(removeLine(true, 16)).toBe('16 published templates leave with it.');
		expect(removeLine(true, 1)).toBe('1 published template leaves with it.');
		expect(removeLine(true, 0)).toBe('0 published templates leave with it.');
	});
	it('says none is published when it does not', () => {
		expect(removeLine(false, 16)).toBe('No templates of this source are published now.');
	});
});

describe('a CVE’s templates card', () => {
	it('says what a template may do, and no more', () => {
		expect(CVE_TEMPLATES_NOTE).toBe('Checks that exist for this CVE. A template may only read a version; it says nothing about whether an exploit is public.');
	});
	it('badges what the author claims and the four tags, in lower case', () => {
		expect(cveTemplateBadges({ verified: false, tags: ['cve', 'wp'] })).toEqual([]);
		expect(cveTemplateBadges({ verified: true, tags: [] })).toEqual(['verified by its author']);
		expect(cveTemplateBadges({ verified: true, tags: ['CVE', 'KEV', 'Passive'] })).toEqual(['verified by its author', 'passive', 'kev']);
		expect(cveTemplateBadges({ verified: false, tags: ['vkev', 'Intrusive', 'passive', 'PASSIVE'] })).toEqual(['passive', 'intrusive', 'vkev']);
	});
});

describe('what a refused write makes a page do', () => {
	it('loads again what it saw when it is stale (or another 409 says what changed)', () => {
		expect(looksAgain({ status: 409, code: 'conflict' })).toBe(true);
	});
	it('keeps what it shows while an import is being written: the same request can be sent again', () => {
		expect(looksAgain({ status: 409, code: 'busy' })).toBe(false);
	});
	it('keeps it for any other answer', () => {
		for (const [status, code] of [[400, 'bad_request'], [404, 'not_found'], [500, 'internal'], [0, 'network']] as const) {
			expect(looksAgain({ status, code })).toBe(false);
		}
	});
});
