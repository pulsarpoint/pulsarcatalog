import { describe, expect, it } from 'vitest';
import {
	TARGET_KINDS, anyOn, kindLabel, kindOn, switchOnNote,
	NO_SECRET_KEY, NUCLEI_LAYOUT_NOTE, NUCLEI_SHEET_NOTE, POLLS_AFTER_PUSH, REMOVE_TARGET_TEXT, SECURITY_NOTE, anyRunning, securityErrorLine, securityLeftOut, securitySetLine,
	securityTargetLine, publishAnywayText, publishAnywayTitle, canAdd, keepLooking, credentialsLine, emptyForm, formError, iconsLine, keyLabel, nextPoll, nucleiTargetLine,
	publishingHref, stateLine, targetBody, targetForm, waitingLine
} from './publishing';
import type { NucleiDelivery, PublishTarget, PublishTargetsView, SecurityDelivery, SecuritySet } from './types';

const delivery = (d: Partial<NucleiDelivery> = {}): NucleiDelivery => ({
	on: true,
	revision: 12,
	pushed_at: '2026-12-08T10:00:00Z',
	error: '',
	ahead: 0,
	cleanup_failed: 0,
	pending: false,
	running: false,
	...d
});

const secDelivery = (d: Partial<SecurityDelivery> = {}): SecurityDelivery => ({
	on: true,
	pushed_at: '2026-12-06T10:00:00Z',
	verified_at: '2026-12-06T11:00:00Z',
	made_at: '2026-12-06T09:00:00Z',
	parts: 150,
	bytes: 52428800,
	error: '',
	cleanup_failed: 0,
	pending: false,
	running: false,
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

const target = (t: Partial<PublishTarget> = {}): PublishTarget => ({
	id: 1,
	name: 'r2',
	endpoint: 'https://acc.r2.cloudflarestorage.com',
	region: 'auto',
	bucket: 'catalog',
	prefix: '',
	enabled: true,
	credentials: 'set',
	pushed_version: 3,
	pushed_at: '2026-12-08T10:00:00Z',
	last_error: '',
	running: false,
	icons_pushed: 7019,
	nuclei: delivery({ on: false, revision: 0, pushed_at: null }),
	security: { on: false, parts: 0, bytes: 0, error: '', cleanup_failed: 0, pending: false, running: false },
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
	it('are on by their own switch', () => {
		const t = target({ enabled: false, nuclei: delivery(), security: secDelivery({ on: false }) });
		expect(kindOn(t, 'catalogue')).toBe(false);
		expect(kindOn(t, 'nuclei')).toBe(true);
		expect(kindOn(t, 'security')).toBe(false);
		expect(kindOn(target(), 'catalogue')).toBe(true);
	});
	it('are on for all when one target has the kind on', () => {
		const v = view({ items: [target({ enabled: false }), target({ id: 2, nuclei: delivery(), security: secDelivery() })] });
		expect(anyOn(v, 'catalogue')).toBe(true);
		expect(anyOn(v, 'nuclei')).toBe(true);
		expect(anyOn(v, 'security')).toBe(true);
		const none = view({ items: [target({ enabled: false })] });
		for (const k of TARGET_KINDS) expect(anyOn(none, k)).toBe(false);
		expect(anyOn(view({ items: [] }), 'catalogue')).toBe(false);
	});
	it('say what switching on does: nothing for the catalogue, the notes for the others', () => {
		expect(switchOnNote('catalogue')).toBe('');
		expect(switchOnNote('nuclei')).toBe(NUCLEI_SHEET_NOTE);
		expect(switchOnNote('security')).toBe(SECURITY_NOTE);
	});
});

describe('the machine without its secret key', () => {
	it('offers no Add and says why', () => {
		expect(canAdd(view())).toBe(true);
		expect(canAdd(view({ machine_key: false }))).toBe(false);
		expect(NO_SECRET_KEY).toContain('PC_SECRET_KEY');
		expect(NO_SECRET_KEY).toContain('added, saved or switched on');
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
	it('says what the target holds against the newest version', () => {
		expect(stateLine(target(), view().newest, at)).toBe('Holds version 3, the newest (pushed 2026-12-08 10:00).');
		expect(stateLine(target({ pushed_version: 2 }), view().newest, at)).toBe('Holds version 2; version 3 is to be pushed.');
		expect(stateLine(target({ pushed_version: 0, pushed_at: null }), view().newest, at)).toBe('Nothing pushed yet; version 3 is to be pushed.');
		expect(stateLine(target({ pushed_version: 0, pushed_at: null }), null, at)).toBe('Nothing pushed yet; no version is made yet.');
		expect(stateLine(target({ enabled: false, pushed_version: 7 }), view().newest, at)).toBe('Off. The target still holds version 7; newer versions do not reach it.');
		expect(stateLine(target({ enabled: false, pushed_version: 0, pushed_at: null }), view().newest, at)).toBe('Off');
		expect(stateLine(target({ running: true }), view().newest, at)).toBe('Pushing now…');
	});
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
			'The first version after the start waits for the first check of slow. Switch its catalogue off or remove it to go on without its check.'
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

describe('the icons line', () => {
	it('says how many of the newest version\'s icon files a target holds', () => {
		expect(iconsLine(target(), view().newest)).toBe('Icon files: 7,019 of 7,151 pushed.');
		expect(iconsLine(target({ icons_pushed: 7151 }), view().newest)).toBe('Icon files: all 7,151 pushed.');
		expect(iconsLine(target({ icons_pushed: 0 }), view().newest)).toBe('Icon files: 0 of 7,151 pushed.');
	});
	it('says nothing without a version or without icons', () => {
		expect(iconsLine(target(), null)).toBe('');
		expect(iconsLine(target(), { ...view().newest!, icon_objects: 0 })).toBe('');
	});
});

describe('the templates line', () => {
	const t = (d: Partial<NucleiDelivery> = {}) => target({ nuclei: delivery(d) });
	it('says the target takes no templates', () => {
		expect(nucleiTargetLine(target(), 12, at)).toBe('Templates: off');
	});
	it('is off by the templates switch alone', () => {
		expect(nucleiTargetLine(target({ enabled: false, nuclei: delivery() }), 12, at)).toBe('Templates: revision 12, pushed 2026-12-08 10:00');
	});
	it('says what a target that is off still holds', () => {
		expect(nucleiTargetLine(target({ nuclei: delivery({ on: false }) }), 14, at)).toBe(
			'Templates: off. The target still holds revision 12, pushed 2026-12-08 10:00; later decisions do not reach it.'
		);
		expect(nucleiTargetLine(target({ nuclei: delivery({ on: false, revision: 1, pushed_at: null }) }), 14, at)).toBe(
			'Templates: off. The target still holds revision 1; later decisions do not reach it.'
		);
		expect(nucleiTargetLine(target({ nuclei: delivery({ on: false, revision: 0, pushed_at: null }) }), 14, at)).toBe('Templates: off');
	});
	it('says the revision the target holds and when it was pushed', () => {
		expect(nucleiTargetLine(t(), 12, at)).toBe('Templates: revision 12, pushed 2026-12-08 10:00');
	});
	it('says a newer revision waits', () => {
		expect(nucleiTargetLine(t({ revision: 11, pending: true }), 12, at)).toBe('Templates: revision 11 on the target, revision 12 waiting');
		expect(nucleiTargetLine(t({ revision: 0, pushed_at: null, pending: true }), 12, at)).toBe('Templates: nothing on the target yet, revision 12 waiting');
		expect(nucleiTargetLine(t({ pending: true }), 12, at)).toBe('Templates: revision 12 on the target, a change of revision 12 waiting');
	});
	it('says the target holds newer decisions', () => {
		expect(nucleiTargetLine(t({ ahead: 15, error: 'x' }), 12, at)).toBe(
			'Templates: the target holds newer decisions (revision 15) than this database (12). Nothing is written until you confirm.'
		);
	});
	it('says the error', () => {
		expect(nucleiTargetLine(t({ revision: 11, pending: true, error: 'publish: writing failed' }), 12, at)).toBe(
			'Templates: revision 11 on the target; the last push failed: publish: writing failed'
		);
		expect(nucleiTargetLine(t({ revision: 0, pushed_at: null, pending: true, error: 'boom' }), 12, at)).toBe(
			'Templates: nothing on the target yet; the last push failed: boom'
		);
	});
	it('counts the old archives that could not be deleted', () => {
		expect(nucleiTargetLine(t({ cleanup_failed: 2 }), 12, at)).toBe(
			'Templates: revision 12, pushed 2026-12-08 10:00, 2 old archives could not be deleted'
		);
		expect(nucleiTargetLine(t({ cleanup_failed: 1 }), 12, at)).toBe('Templates: revision 12, pushed 2026-12-08 10:00, 1 old archive could not be deleted');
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
	it('says beside the checkbox what the key needs and what switching off does', () => {
		expect(NUCLEI_SHEET_NOTE).toContain('delete under v1/nuclei/archives/');
		expect(NUCLEI_SHEET_NOTE).toContain(
			'Switching this off stops sending. What the target already holds stays there, and later decisions do not reach it.'
		);
	});
	it('says what a target that takes the templates holds', () => {
		expect(NUCLEI_LAYOUT_NOTE).toContain('v1/nuclei/latest.json');
		expect(NUCLEI_LAYOUT_NOTE).toContain('v1/nuclei/archives/<sha256>.tar.gz');
		expect(NUCLEI_LAYOUT_NOTE).toContain('deleted');
	});
	it('says what a removal leaves in the bucket', () => {
		expect(REMOVE_TARGET_TEXT).toContain('v1/latest.json');
		expect(REMOVE_TARGET_TEXT).toContain('v1/nuclei/');
		expect(REMOVE_TARGET_TEXT).toBe(
			'The target leaves this list and is no longer pushed to. Its bucket keeps every file it holds, v1/latest.json, the templates under v1/nuclei/ and the security data under v1/security/ among them: ' +
				'readers of that bucket keep reading the last version, the last templates and the last security data pushed there until the files are deleted in the store itself.'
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

describe('a target\'s security line', () => {
	const t = (d: Partial<SecurityDelivery> = {}) => target({ security: secDelivery(d) });
	it('is never empty, and takes the security switch alone', () => {
		expect(securityTargetLine(target(), at)).toBe('Security data: off');
		expect(securityTargetLine(t({ on: false, pushed_at: undefined, made_at: undefined, parts: 0, bytes: 0, error: 'boom' }), at)).toBe('Security data: off');
		expect(securityTargetLine(target({ enabled: false, security: secDelivery({ verified_at: undefined }) }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00'
		);
	});
	it('says a push runs', () => {
		expect(securityTargetLine(t({ running: true, pending: true, error: 'boom' }), at)).toBe('Security data: being pushed now');
	});
	it('says nothing is pushed yet', () => {
		const never = { pushed_at: undefined, verified_at: undefined, made_at: undefined, parts: 0, bytes: 0 };
		expect(securityTargetLine(t(never), at)).toBe('Security data: not pushed yet');
		expect(securityTargetLine(t({ ...never, error: 'boom' }), at)).toBe('Security data: not pushed yet');
	});
	it('says the set it holds and when it was pushed', () => {
		expect(securityTargetLine(t({ verified_at: undefined }), at)).toBe('Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00');
		expect(securityTargetLine(t({ made_at: undefined, verified_at: undefined }), at)).toBe('Security data: pushed 2026-12-06 10:00');
		expect(securityTargetLine(t({ verified_at: undefined, parts: 1, bytes: 900 }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (1 part, 900 B), pushed 2026-12-06 10:00'
		);
	});
	it('says a target that is switched off is off, and what it still holds', () => {
		const off = (d: Partial<SecurityDelivery> = {}) => target({ security: secDelivery({ on: false, ...d }) });
		expect(securityTargetLine(off({ pending: true }), at)).toBe(
			'Security data: off. The target still holds the set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00; newer sets do not reach it.'
		);
		expect(securityTargetLine(off({ pushed_at: undefined }), at)).toBe(
			'Security data: off. The target still holds the set of 2026-12-06 09:00 (150 parts, 50.0 MB); newer sets do not reach it.'
		);
		expect(securityTargetLine(off({ pushed_at: undefined, verified_at: undefined, made_at: undefined, parts: 0, bytes: 0 }), at)).toBe('Security data: off');
		// pushed, but what it holds is not a set this release reads (no made_at)
		expect(securityTargetLine(off({ verified_at: undefined, made_at: undefined, parts: 0, bytes: 0 }), at)).toBe(
			'Security data: off. The target still holds what was pushed 2026-12-06 10:00; newer sets do not reach it.'
		);
		expect(securityTargetLine(off({ running: true }), at)).toBe(
			'Security data: off. The target still holds the set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00; newer sets do not reach it.'
		);
	});
	it('says a newer set waits, when the parts were checked, and the old parts not deleted', () => {
		expect(securityTargetLine(t({ verified_at: undefined, pending: true }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00 · a newer set waits to be pushed'
		);
		expect(securityTargetLine(t(), at)).toBe('Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00 · parts checked 2026-12-06 11:00');
		expect(securityTargetLine(t({ verified_at: undefined, cleanup_failed: 1 }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00 · 1 old part could not be deleted'
		);
		expect(securityTargetLine(t({ pending: true, cleanup_failed: 1234 }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00 · a newer set waits to be pushed · parts checked 2026-12-06 11:00 · 1,234 old parts could not be deleted'
		);
	});
	it('never puts the error in the line, and says it on its own', () => {
		expect(securityTargetLine(t({ verified_at: undefined, error: 'push: writing failed' }), at)).toBe(
			'Security data: set of 2026-12-06 09:00 (150 parts, 50.0 MB), pushed 2026-12-06 10:00'
		);
		expect(securityErrorLine(t({ error: 'push: writing failed' }))).toBe('Security data: the last push failed: push: writing failed');
		expect(securityErrorLine(t())).toBe('');
		expect(securityErrorLine(t({ on: false, error: 'push: writing failed' }))).toBe('');
	});
});

describe('the security note', () => {
	it('says beside the checkbox what is written, what the key needs and what switching off does', () => {
		expect(SECURITY_NOTE).toBe(
			'A target that takes the security data is also written v1/security/latest.json and v1/security/parts/<sha256>.jsonl.gz (the CVE list, NVD, CISA KEV, EPSS, the exploit lists and end-of-life, about 150 parts); its key then needs to list and delete under v1/security/parts/ (without the delete, old parts stay and are counted here). Once a day, and whenever "Publish security data now" is pressed, the parts on the target are checked and a missing one is put back. Switching this off stops the pushes and deletes nothing.'
		);
	});
});
