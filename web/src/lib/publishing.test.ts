import { describe, expect, it } from 'vitest';
import {
	TARGET_KINDS, anyCheckRunning, pushedAtOf, kindLabel, publishLabel, stateLabel, stateTone, rowHeadline, onS3Line, hereLine, checkedLine, lastTaskLine, anyTaskRunning, feedLines, feedsSummary, reasonLine,
	EMPTY_TARGETS, INTRO_NOTE, NO_SECRET_KEY, NUCLEI_LAYOUT_NOTE, POLLS_AFTER_PUSH, REMOVE_TARGET_TEXT, SECURITY_NOTE, TARGET_KEY_NOTE, anyRunning, securityLeftOut, securitySetLine,
	publishAnywayText, publishAnywayTitle, canAdd, keepLooking, credentialsLine, emptyForm, formError, keyLabel, nextPoll,
	publishingHref, targetBody, targetForm, waitingLine
} from './publishing';
import type { KindCheck, NucleiDelivery, PublishTarget, PublishTargetsView, SecurityDelivery, SecuritySet, SecurityRemote, SetFeed, TemplatesRemote } from './types';
import type { Task } from './tasks';

const delivery = (d: Partial<NucleiDelivery> = {}): NucleiDelivery & KindCheck<TemplatesRemote> => ({
	revision: 12,
	pushed_at: '2026-12-08T10:00:00Z',
	error: '',
	ahead: 0,
	cleanup_failed: 0,
	pending: false,
	running: false,
	...kc(),
	...d
});

const secDelivery = (d: Partial<SecurityDelivery> = {}): SecurityDelivery & KindCheck<SecurityRemote> => ({
	pushed_at: '2026-12-06T10:00:00Z',
	verified_at: '2026-12-06T11:00:00Z',
	made_at: '2026-12-06T09:00:00Z',
	parts: 150,
	bytes: 52428800,
	error: '',
	cleanup_failed: 0,
	pending: false,
	running: false,
	...kc(),
	...d
});
const secSet = (s: Partial<SecuritySet> = {}): SecuritySet => ({
	made_at: '2026-12-06T09:00:00Z',
	parts: 150,
	bytes: 52428800,
	rows: 1234567,
	waits: '',
	due: false,
	error: '',
	left_out_records: 0,
	left_out_nvd: 0,
	...s
});

const kc = <R,>(k: Partial<KindCheck<R>> = {}): KindCheck<R> => ({
	state: 'in_sync', reason: '', checked_at: '2026-12-17T17:00:00Z', files: 10, missing: 0, remote: null, task: null, ...k
});
const task = (t: Partial<Task> = {}): Task => ({
	id: 9, kind: 'publish-security', target_id: 1, target_name: 'r2', started_by: 'owner', status: 'running', step: 'Parts', done: 40, total: 149,
	result: '', error: '', repeats: 0, started_at: '2026-12-17T17:30:00Z', finished_at: null, ...t
});
const FEEDS = ['cvelist', 'nvd', 'kev', 'epss', 'eol', 'exploitdb', 'metasploit', 'pocgithub'] as const;
const feeds = (): SetFeed[] => FEEDS.map((feed) => ({ feed, version: 'v-' + feed, imported_at: '2026-12-17T08:00:00Z' }));

const target = (t: Partial<PublishTarget> = {}): PublishTarget => ({
	id: 1,
	name: 'r2',
	endpoint: 'https://acc.r2.cloudflarestorage.com',
	region: 'auto',
	bucket: 'catalog',
	prefix: '',
	credentials: 'set',
	pushed_version: 3,
	pushed_at: '2026-12-08T10:00:00Z',
	last_error: '',
	running: false,
	icons_pushed: 7019,
	catalogue: kc(),
	nuclei: { ...delivery({ revision: 0, pushed_at: null }), ...kc() },
	security: { parts: 0, bytes: 0, error: '', cleanup_failed: 0, pending: false, running: false, ...kc() },
	check_task: null,
	...t
});
const view = (v: Partial<PublishTargetsView> = {}): PublishTargetsView => ({
	machine_key: true,
	waiting_for: [],
	nuclei_revision: 12,
	newest: {
		version: 3, created_at: '2026-12-08T09:59:00Z', bytes: 878444, sha256: 'ab'.repeat(32),
		icons: { names: 7153, products: 7021, vendors: 132, files: 7151 }, icon_objects: 7151
	},
	items: [target()],
	security_set: secSet(),
	makes: { security: null, templates: null },
	templates_local: { revision: 12, archives: 2, templates: 4100, bytes: 5242880 },
	page: 1,
	page_size: 50,
	has_more: false,
	total: 1,
	...v
});
const at = (s: string) => s.slice(0, 16).replace('T', ' ');

describe('the target form', () => {
	it('never fills in the keys of a target', () => {
		const f = targetForm(target());
		expect(f.access_key).toBe('');
		expect(f.secret_key).toBe('');
		expect(f).toEqual({ name: 'r2', endpoint: 'https://acc.r2.cloudflarestorage.com', region: 'auto', bucket: 'catalog', prefix: '', access_key: '', secret_key: '' });
		expect(emptyForm()).toEqual({ name: '', endpoint: '', region: 'auto', bucket: '', prefix: '', access_key: '', secret_key: '' });
	});
	it('takes a whole target', () => {
		const ok = { ...emptyForm(), name: 'r2', endpoint: 'https://acc.r2.cloudflarestorage.com', bucket: 'catalog', access_key: 'a', secret_key: 's' };
		expect(formError(ok, true)).toBe('');
		expect(formError({ ...ok, endpoint: 'http://10.0.0.5:9000/', prefix: '/catalog/prod/' }, true)).toBe('');
		expect(formError({ ...ok, region: '' }, true)).toBe('');
	});
	it('refuses what the service refuses', () => {
		const ok = { ...emptyForm(), name: 'r2', endpoint: 'https://s3.example', bucket: 'catalog', access_key: 'a', secret_key: 's' };
		for (const bad of [
			{ name: ' ' },
			{ endpoint: '' },
			{ endpoint: 's3.example' },
			{ endpoint: 'ftp://s3.example' },
			{ endpoint: 'https://s3.example/bucket' },
			{ endpoint: 'https://key:secret@s3.example' },
			{ endpoint: 'https://s3.example?x=1' },
			{ bucket: '' },
			{ bucket: 'a/b' },
			{ bucket: 'a b' },
			{ region: 'eu west' },
			{ prefix: 'a//b' },
			{ prefix: 'a/../b' },
			{ prefix: './a' },
			{ prefix: 'a\\b' }
		]) {
			expect(formError({ ...ok, ...bad }, true), JSON.stringify(bad)).not.toBe('');
		}
	});
	it('asks a new target for both keys, an edit for none', () => {
		const ok = { ...emptyForm(), name: 'r2', endpoint: 'https://s3.example', bucket: 'catalog' };
		expect(formError({ ...ok, access_key: 'a' }, true)).toContain('key');
		expect(formError({ ...ok, secret_key: 's' }, true)).toContain('key');
		expect(formError(ok, false)).toBe('');
		expect(formError({ ...ok, secret_key: 's' }, false)).toBe('');
	});
	it('sends the fields trimmed and empty keys as empty, without a switch', () => {
		const f = { ...emptyForm(), name: ' r2 ', endpoint: ' https://s3.example/ ', region: ' auto ', bucket: ' catalog ', prefix: ' pc ' };
		expect(targetBody(f)).toEqual({
			name: 'r2', endpoint: 'https://s3.example', region: 'auto', bucket: 'catalog', prefix: 'pc', access_key: '', secret_key: ''
		});
	});
	it('has no switch in the form, in an edit or in the body', () => {
		for (const o of [emptyForm(), targetForm(target({ nuclei: delivery(), security: secDelivery() })), targetBody(emptyForm())]) {
			expect(o).not.toHaveProperty('enabled');
			expect(o).not.toHaveProperty('nuclei');
			expect(o).not.toHaveProperty('security');
		}
	});
});

describe('the three kinds', () => {
	it('are the catalogue, the templates and the security data, in this order', () => {
		expect([...TARGET_KINDS]).toEqual(['catalogue', 'nuclei', 'security']);
		expect(TARGET_KINDS.map(kindLabel)).toEqual(['Catalogue', 'Nuclei templates', 'Security data']);
	});
	it('each has one button, which reads Publish, named by the kind and the target', () => {
		expect(publishLabel('catalogue', 'r2')).toBe('Publish: the catalogue to r2');
		expect(publishLabel('nuclei', 'r2')).toBe('Publish: Nuclei templates to r2');
		expect(publishLabel('security', 'r2')).toBe('Publish: security data to r2');
	});
});

describe('the machine without its secret key', () => {
	it('offers no Add and says why', () => {
		expect(canAdd(view())).toBe(true);
		expect(canAdd(view({ machine_key: false }))).toBe(false);
		expect(NO_SECRET_KEY).toContain('PC_SECRET_KEY');
		expect(NO_SECRET_KEY).toBe(
			'This machine has no secret key (PC_SECRET_KEY in the service’s .env; the deploy makes it), so no publish target can be added or saved, and nothing is published.'
		);
	});
	it('words the credentials', () => {
		expect(credentialsLine(target())).toBe('Keys set.');
		expect(credentialsLine(target({ credentials: 'unreadable' }))).toContain('Enter both keys again');
	});
	it('asks for both keys of a target whose keys do not open, and none of one whose keys are set', () => {
		expect(keyLabel(null)).toBe('');
		expect(keyLabel(target())).toBe('(set; leave empty to keep it)');
		expect(keyLabel(target({ credentials: 'unreadable' }))).toBe('(enter both again)');
		const f = { ...targetForm(target()), access_key: 'a' };
		expect(formError(f, false, true)).toContain('both');
		expect(formError({ ...f, secret_key: 's' }, false, true)).toBe('');
		expect(formError(f, false, false)).toBe('');
	});
});

describe('a target state', () => {
	it('keeps looking while a push runs or the first make waits for a check', () => {
		expect(keepLooking(view())).toBe(false);
		expect(keepLooking(view({ items: [target({ running: true })] }))).toBe(true);
		expect(keepLooking(view({ waiting_for: ['slow'] }))).toBe(true);
		expect(keepLooking(view({ items: [target({ security: secDelivery({ running: true }) })] }))).toBe(true);
	});
	it('knows when a push runs', () => {
		expect(anyRunning(view())).toBe(false);
		expect(anyRunning(view({ items: [target(), target({ id: 2, running: true })] }))).toBe(true);
		expect(anyRunning(view({ items: [target({ nuclei: delivery({ running: true }) })] }))).toBe(true);
		expect(anyRunning(view({ items: [target({ security: secDelivery({ running: true }) })] }))).toBe(true);
		expect(anyRunning(view({ items: [target({ security: secDelivery() })] }))).toBe(false);
	});
	it('names the targets the first make waits for', () => {
		expect(waitingLine([])).toBe('');
		expect(waitingLine(['slow'])).toBe(
			'The first version after the start waits for the first check of slow. Remove it to go on without its check.'
		);
		expect(waitingLine(['a', 'b'])).toContain('of a, b.');
	});
	it('looks again a few times after a push was started, even before it shows as running', () => {
		expect(POLLS_AFTER_PUSH).toBeGreaterThan(1);
		expect(nextPoll(false, 0)).toEqual({ poll: false, left: 0 });
		expect(nextPoll(false, 3)).toEqual({ poll: true, left: 2 });
		expect(nextPoll(true, 0)).toEqual({ poll: true, left: 0 });
		expect(nextPoll(true, 2)).toEqual({ poll: true, left: 2 });
	});
	it('builds the page address', () => {
		expect(publishingHref(1)).toBe('/publishing');
		expect(publishingHref(2)).toBe('/publishing?page=2');
	});
});

describe('the templates texts', () => {
	it('says in the confirmation what Publish anyway does', () => {
		const text = publishAnywayText(target({ nuclei: delivery({ ahead: 15 }) }), 12).join(' ');
		expect(text).toContain('newer decisions (revision 15) than this database has (12)');
		expect(text).toContain('replaces the decisions the target holds with this database’s decisions');
		expect(text).toContain('A template disallowed after the backup was taken may be published again');
		expect(text).toContain('Look at the decisions on the Nuclei templates page first');
		expect(publishAnywayTitle(target({ name: 'r2' }))).toBe('Publish the templates to r2 anyway');
	});
	it('says what every target holds beside the catalogue', () => {
		expect(NUCLEI_LAYOUT_NOTE).toBe(
			'Each target also gets v1/nuclei/archives/<sha256>.tar.gz and v1/nuclei/latest.json, published on their own; old archives that no pointer names are deleted from it.'
		);
	});
	it('says what the key of a target must be allowed to do', () => {
		expect(TARGET_KEY_NOTE).toBe(
			'A target takes the catalogue, the Nuclei templates and the security data. Its key must be allowed to read, write and list under the prefix, and to delete under v1/nuclei/archives/ and v1/security/parts/ (without the delete, old archives and old parts stay and are counted here).'
		);
	});
	it('says what a removal leaves in the bucket', () => {
		expect(REMOVE_TARGET_TEXT).toContain('v1/latest.json');
		expect(REMOVE_TARGET_TEXT).toContain('v1/nuclei/');
		expect(REMOVE_TARGET_TEXT).toBe(
			'The target leaves this list and is no longer published to. Its bucket keeps every file it holds, v1/latest.json, the templates under v1/nuclei/ and the security data under v1/security/ among them: ' +
				'readers of that bucket keep reading the last version, the last templates and the last security data published there until the files are deleted in the store itself.'
		);
		expect(REMOVE_TARGET_TEXT).toContain('until the files are deleted in the store itself');
	});
});

describe('the security set line', () => {
	it('says no set is made yet, and why it waits', () => {
		const none = { made_at: undefined, parts: 0, bytes: 0, rows: 0 };
		expect(securitySetLine(secSet({ ...none, waits: 'the names for search were never built' }), at)).toBe(
			'Security data: no set yet — the names for search were never built.'
		);
		expect(securitySetLine(secSet({ ...none, waits: 'the names for search were never built', due: true }), at)).toBe(
			'Security data: no set yet — the names for search were never built.'
		);
		expect(securitySetLine(secSet({ ...none, due: true }), at)).toBe('Security data: no set yet; one is made at the next tick.');
		expect(securitySetLine(secSet({ ...none }), at)).toBe('Security data: no set yet; one is made at the next tick.');
	});
	it('says the stored set, its size and its rows', () => {
		expect(securitySetLine(secSet(), at)).toBe('Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows');
		expect(securitySetLine(secSet({ parts: 1, bytes: 900, rows: 1 }), at)).toBe('Security data: set of 2026-12-06 09:00 · 1 part, 900 B, 1 row');
		expect(securitySetLine(secSet({ parts: 2, bytes: 900, rows: 2 }), at)).toBe('Security data: set of 2026-12-06 09:00 · 2 parts, 900 B, 2 rows');
	});
	it('says a newer set is made at the next tick, or why it waits', () => {
		expect(securitySetLine(secSet({ due: true }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows; a newer one is made at the next tick'
		);
		expect(securitySetLine(secSet({ waits: 'an import of the list nvd is running or did not finish' }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows; a newer one waits: an import of the list nvd is running or did not finish'
		);
		expect(securitySetLine(secSet({ due: true, waits: 'x' }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows; a newer one is made at the next tick'
		);
	});
	it('says the last make failed, in place of when a newer one is made', () => {
		expect(securitySetLine(secSet({ due: true, error: 'security set: the disk is full' }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows; the last make failed: security set: the disk is full'
		);
		expect(securitySetLine(secSet({ waits: 'x', error: 'security set: the disk is full' }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 · 150 parts, 50.0 MB, 1,234,567 rows; the last make failed: security set: the disk is full'
		);
		expect(securitySetLine(secSet({ made_at: undefined, parts: 0, bytes: 0, rows: 0, due: true, error: 'security set: the disk is full' }), at)).toBe(
			'Security data: no set yet — the last make failed: security set: the disk is full.'
		);
	});
});

describe('the security left-out line', () => {
	const rest = ' since the last upgrade; what they say about affected software is left out of the set.';
	it('says nothing when nothing is left out', () => {
		expect(securityLeftOut(secSet())).toBe('');
	});
	it('counts the CVE records alone', () => {
		expect(securityLeftOut(secSet({ left_out_records: 1 }))).toBe('1 CVE record was not read' + rest);
		expect(securityLeftOut(secSet({ left_out_records: 2 }))).toBe('2 CVE records were not read' + rest);
		expect(securityLeftOut(secSet({ left_out_records: 12345 }))).toBe('12,345 CVE records were not read' + rest);
	});
	it('counts the NVD items alone', () => {
		expect(securityLeftOut(secSet({ left_out_nvd: 1 }))).toBe('1 NVD item was not read' + rest);
		expect(securityLeftOut(secSet({ left_out_nvd: 3 }))).toBe('3 NVD items were not read' + rest);
	});
	it('counts both', () => {
		expect(securityLeftOut(secSet({ left_out_records: 1, left_out_nvd: 1 }))).toBe('1 CVE record and 1 NVD item were not read' + rest);
		expect(securityLeftOut(secSet({ left_out_records: 2, left_out_nvd: 1 }))).toBe('2 CVE records and 1 NVD item were not read' + rest);
		expect(securityLeftOut(secSet({ left_out_records: 1, left_out_nvd: 1000 }))).toBe('1 CVE record and 1,000 NVD items were not read' + rest);
	});
});

describe('the security note', () => {
	it('says what is written and when the parts are checked, naming the button Publish', () => {
		expect(SECURITY_NOTE).toBe(
			'Each target also gets v1/security/latest.json and v1/security/parts/<sha256>.jsonl.gz (the CVE list, NVD, CISA KEV, EPSS, the exploit lists and end-of-life, about 150 parts). Once a day, and whenever Publish is pressed on its Security data row, the parts on the target are checked and a missing one is put back.'
		);
		expect(SECURITY_NOTE).not.toContain('Publish security data now');
	});
});

describe('the page\'s own texts', () => {
	it('says what an empty list means', () => {
		expect(EMPTY_TARGETS).toBe('No target yet: versions are kept in the database and published when one is added.');
	});
	it('says the catalogue is published to each target below', () => {
		expect(INTRO_NOTE).toContain('published to each target below');
		expect(INTRO_NOTE).not.toContain('is on');
		expect(INTRO_NOTE).not.toContain('Push now');
	});
});

describe('the states', () => {
	it('has the nine texts', () => {
		expect(stateLabel('in_sync')).toBe('In sync');
		expect(stateLabel('behind')).toBe('Behind');
		expect(stateLabel('newer')).toBe('Newer on S3');
		expect(stateLabel('incomplete')).toBe('Incomplete');
		expect(stateLabel('differs')).toBe('Differs');
		expect(stateLabel('never')).toBe('Never published');
		expect(stateLabel('failed')).toBe('Failed');
		expect(stateLabel('unchecked')).toBe('Not checked yet');
		expect(stateLabel('check_failed')).toBe('Could not check');
	});
	it('has a tone for each', () => {
		expect(stateTone('in_sync')).toBe('ok');
		for (const s of ['behind', 'incomplete', 'newer', 'differs', 'never'] as const) expect(stateTone(s)).toBe('warn');
		expect(stateTone('failed')).toBe('bad');
		expect(stateTone('check_failed')).toBe('bad');
		expect(stateTone('unchecked')).toBe('muted');
	});
	it('does not throw on a state the service has not sent', () => {
		expect(stateLabel(undefined)).toBe('Not checked yet');
		expect(stateTone(undefined)).toBe('muted');
	});
});

describe('the headline of a row', () => {
	it('is the state', () => {
		expect(rowHeadline(kc({ state: 'behind' }), null)).toBe('Behind');
		expect(rowHeadline(undefined, null)).toBe('Not checked yet');
	});
	it('says a publish runs, with its progress', () => {
		expect(rowHeadline(kc({ task: task() }), null)).toBe('Publishing… Parts 40 of 149');
		expect(rowHeadline(kc({ task: task({ total: 0, done: 0, step: '' }) }), null)).toBe('Publishing…');
	});
	it('says a make runs', () => {
		expect(rowHeadline(kc(), task({ kind: 'make-security-set', step: 'Rows', done: 3, total: 8 }))).toBe('The security set is being made: Rows 3 of 8');
		expect(rowHeadline(kc(), task({ kind: 'make-templates', step: 'Templates', done: 0, total: 0 }))).toBe('The templates are being made: Templates');
	});
	it('says a check runs', () => {
		expect(rowHeadline(kc({ state: 'behind' }), null, true)).toBe('Checking…');
	});
	it('does not show a finished task over the state', () => {
		expect(rowHeadline(kc({ state: 'behind', task: task({ status: 'done' }) }), null)).toBe('Behind');
	});
});

describe('what S3 holds', () => {
	it('is a line per kind', () => {
		expect(onS3Line('catalogue', kc({ remote: { version: 4, sha256: 'x', bytes: 1, created_at: '2026-12-17T17:00:00Z' } }), at)).toBe('On S3: version 4 · made 2026-12-17 17:00');
		expect(onS3Line('nuclei', kc({ remote: { revision: 3, made_at: 'x', archives: 12, templates: 412, bytes: 5242880 } }), at)).toBe(
			'On S3: revision 3 · 12 archives · 412 templates · 5.0 MB'
		);
		expect(onS3Line('security', kc({ remote: { format: 'pulsarcatalog-security/v2', made_at: '2026-12-17T17:31:00Z', parts: 149, bytes: 152043520, rows: 5, feeds: feeds() } }), at)).toBe(
			'On S3: set of 2026-12-17 17:31 · 149 parts · 145.0 MB'
		);
	});
	it('says nothing when none was ever published', () => {
		expect(onS3Line('catalogue', kc({ state: 'never' }), at)).toBe('On S3: nothing');
	});
	it('leaves the line out when nothing was read', () => {
		expect(onS3Line('catalogue', kc({ state: 'unchecked' }), at)).toBe('');
		expect(onS3Line('security', kc({ state: 'check_failed' }), at)).toBe('');
		expect(onS3Line('security', undefined, at)).toBe('');
	});
});

describe('the lists of a set', () => {
	it('has a line per list, in order', () => {
		const lines = feedLines(feeds(), at);
		expect(lines).toHaveLength(8);
		expect(lines[0]).toBe('CVE list v-cvelist · imported 2026-12-17 08:00');
		expect(lines[7]).toBe('PoC-in-GitHub v-pocgithub · imported 2026-12-17 08:00');
	});
	it('says a list is not in the set', () => {
		const f = feeds();
		f[1] = { feed: 'nvd', version: '', imported_at: null };
		expect(feedLines(f, at)[1]).toBe('NVD: not in this set');
	});
	it('counts the lists in the set', () => {
		expect(feedsSummary(feeds())).toBe('8 lists in this set');
		expect(feedsSummary(feeds().slice(0, 1))).toBe('1 list in this set');
		expect(feedsSummary([{ feed: 'nvd', version: '', imported_at: null }])).toBe('0 lists in this set');
	});
});

describe('what is here', () => {
	const v = view();
	it('is empty when in sync', () => {
		for (const kind of TARGET_KINDS) expect(hereLine(kind, kc(), v, at)).toBe('');
	});
	it('says what this database holds when it differs', () => {
		expect(hereLine('catalogue', kc({ state: 'behind' }), v, at)).toBe('Here: version 3 · made 2026-12-08 09:59');
		expect(hereLine('nuclei', kc({ state: 'behind' }), v, at)).toBe('Here: revision 12 · 2 archives · 4,100 templates · 5.0 MB');
		expect(hereLine('nuclei', kc({ state: 'behind' }), view({ templates_local: null }), at)).toBe('Here: revision 12');
		expect(hereLine('security', kc({ state: 'newer' }), v, at)).toBe('Here: set of 2026-12-06 09:00 · 150 parts · 50.0 MB');
	});
	it('is empty when nothing is held here', () => {
		expect(hereLine('catalogue', kc({ state: 'never' }), view({ newest: null }), at)).toBe('');
		expect(hereLine('nuclei', kc({ state: 'never' }), view({ nuclei_revision: 0, templates_local: null }), at)).toBe('');
		expect(hereLine('security', kc({ state: 'in_sync' }), view({ security_set: secSet({ made_at: undefined }) }), at)).toBe('');
	});
});

describe('the reason of a row', () => {
	it('is the service\'s text for differs, failed and could not check', () => {
		expect(reasonLine(kc({ state: 'differs', reason: 'S3 holds another file as version 3' }))).toBe('S3 holds another file as version 3');
		expect(reasonLine(kc({ state: 'failed', reason: 'denied' }))).toBe('denied');
		expect(reasonLine(kc({ state: 'check_failed', reason: 'cannot list' }))).toBe('cannot list');
	});
	it('counts the missing files of an incomplete one', () => {
		expect(reasonLine(kc({ state: 'incomplete', files: 7151, missing: 3 }))).toBe('3 of 7,151 files are missing or of another size');
	});
	it('is empty otherwise', () => {
		expect(reasonLine(kc({ state: 'behind', reason: 'x' }))).toBe('');
		expect(reasonLine(undefined)).toBe('');
	});
});

describe('the check line of a location', () => {
	const t = (a: string | null, b: string | null, c: string | null, check_task: Task | null = null) =>
		target({ catalogue: kc({ checked_at: a }), nuclei: { ...delivery(), ...kc({ checked_at: b }) }, security: { ...secDelivery(), ...kc({ checked_at: c }) }, check_task });
	it('names the oldest check', () => {
		expect(checkedLine(t('2026-12-17T17:00:00Z', '2026-12-17T16:00:00Z', '2026-12-17T18:00:00Z'), at)).toBe('Checked against S3 2026-12-17 16:00');
	});
	it('says none was made', () => {
		expect(checkedLine(t(null, null, null), at)).toBe('Not checked against S3 yet');
	});
	it('names the oldest of the kinds that were checked; one not checked says so on its own row', () => {
		expect(checkedLine(t('2026-12-17T17:00:00Z', null, '2026-12-17T18:00:00Z'), at)).toBe('Checked against S3 2026-12-17 17:00');
	});
	it('says a check runs', () => {
		expect(checkedLine(t(null, null, null, task({ kind: 'check' })), at)).toBe('Checking…');
	});
});

describe('the last task of a row', () => {
	it('is empty while it runs or when there is none', () => {
		expect(lastTaskLine(kc({ task: task() }), at)).toBe('');
		expect(lastTaskLine(kc(), at)).toBe('');
		expect(lastTaskLine(undefined, at)).toBe('');
	});
	it('says a publish that was done, by whom, and drops the location\'s name from its result', () => {
		const t = task({ status: 'done', started_by: 'look', result: 'r2: published version 20', finished_at: '2026-12-17T17:41:00Z' });
		expect(lastTaskLine(kc({ task: t }), at)).toBe('Published 2026-12-17 17:41 by look — published version 20');
	});
	it('says a publish that had nothing to do, and a scheduled one', () => {
		const t = task({ status: 'nothing', started_by: 'schedule', result: 'no security set is made yet; nothing published', finished_at: '2026-12-17T17:36:00Z' });
		expect(lastTaskLine(kc({ task: t }), at)).toBe('Nothing to do 2026-12-17 17:36 by schedule — no security set is made yet; nothing published');
	});
	it('says a failure', () => {
		expect(lastTaskLine(kc({ task: task({ status: 'failed', error: 'denied', finished_at: '2026-12-17T17:40:00Z' }) }), at)).toBe('Failed 2026-12-17 17:40 — denied');
		expect(lastTaskLine(kc({ task: task({ status: 'failed', error: 'r2: denied', finished_at: '2026-12-17T17:40:00Z' }) }), at)).toBe('Failed 2026-12-17 17:40 — denied');
	});
	it('says an interruption', () => {
		expect(lastTaskLine(kc({ task: task({ status: 'interrupted', finished_at: '2026-12-17T17:40:00Z' }) }), at)).toBe('Interrupted 2026-12-17 17:40');
	});
});

describe('when it was published, on the On S3 line', () => {
	const cat = kc({ remote: { version: 4, sha256: 'x', bytes: 1, created_at: '2026-12-17T17:00:00Z' } });
	it('is appended when the kind has a time', () => {
		expect(onS3Line('catalogue', cat, at, '2026-12-17T17:05:00Z')).toBe('On S3: version 4 · made 2026-12-17 17:00 · published 2026-12-17 17:05');
		expect(onS3Line('catalogue', cat, at, null)).toBe('On S3: version 4 · made 2026-12-17 17:00');
	});
	it('leaves out a time the pointer does not carry', () => {
		const bad = kc({ remote: { version: 4, sha256: 'x', bytes: 1, created_at: '' } });
		expect(onS3Line('catalogue', bad, at)).toBe('On S3: version 4');
		const sec = kc({ remote: { format: 'f', made_at: 'nonsense', parts: 2, bytes: 1048576, rows: 5, feeds: feeds() } });
		expect(onS3Line('security', sec, at)).toBe('On S3: 2 parts · 1.0 MB');
	});
	it('is read from where the list carries it', () => {
		const t = target({ pushed_at: 'c', nuclei: { ...delivery({ pushed_at: 'n' }), ...kc() }, security: { ...secDelivery({ pushed_at: 's' }), ...kc() } });
		expect([pushedAtOf('catalogue', t), pushedAtOf('nuclei', t), pushedAtOf('security', t)]).toEqual(['c', 'n', 's']);
	});
});

describe('security data with no set here', () => {
	it('says so, with the reason the header gives', () => {
		const v = (s: Partial<SecuritySet>) => view({ security_set: secSet({ made_at: undefined, ...s }) });
		expect(hereLine('security', kc({ state: 'never' }), v({ waits: 'the names for search were never built' }), at)).toBe(
			'Here: no set made yet — the names for search were never built'
		);
		expect(hereLine('security', kc({ state: 'never' }), v({ error: 'the disk is full' }), at)).toBe('Here: no set made yet — the last make failed: the disk is full');
		expect(hereLine('security', kc({ state: 'never' }), v({}), at)).toBe('Here: no set made yet');
	});
});

describe('whether a check runs anywhere', () => {
	it('is true while any location is checked', () => {
		expect(anyCheckRunning(view({ items: [target(), target({ id: 2, check_task: task({ kind: 'check' }) })] }))).toBe(true);
		expect(anyCheckRunning(view({ items: [target({ check_task: task({ kind: 'check', status: 'done' }) })] }))).toBe(false);
	});
});

describe('whether a task runs', () => {
	it('is false for nothing running', () => {
		expect(anyTaskRunning(view())).toBe(false);
		expect(anyTaskRunning(view({ items: [target({ catalogue: kc({ task: task({ status: 'done' }) }) })] }))).toBe(false);
	});
	it('is true for a publish of any kind, a check or a make', () => {
		expect(anyTaskRunning(view({ items: [target({ catalogue: kc({ task: task() }) })] }))).toBe(true);
		expect(anyTaskRunning(view({ items: [target({ nuclei: { ...delivery(), ...kc({ task: task() }) } })] }))).toBe(true);
		expect(anyTaskRunning(view({ items: [target({ security: { ...secDelivery(), ...kc({ task: task() }) } })] }))).toBe(true);
		expect(anyTaskRunning(view({ items: [target({ check_task: task({ kind: 'check' }) })] }))).toBe(true);
		expect(anyTaskRunning(view({ makes: { security: task({ kind: 'make-security-set' }), templates: null } }))).toBe(true);
		expect(anyTaskRunning(view({ makes: { security: null, templates: task({ kind: 'make-templates' }) } }))).toBe(true);
	});
	it('does not throw when the fields are missing', () => {
		const bare = { items: [{ id: 1 }], waiting_for: [] } as unknown as PublishTargetsView;
		expect(anyTaskRunning(bare)).toBe(false);
	});
});
