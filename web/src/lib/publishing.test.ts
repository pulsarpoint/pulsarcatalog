import { describe, expect, it } from 'vitest';
import {
	NO_SECRET_KEY, NUCLEI_LAYOUT_NOTE, NUCLEI_SHEET_NOTE, POLLS_AFTER_PUSH, REMOVE_TARGET_TEXT, anyRunning, publishAnywayText, publishAnywayTitle, canAdd, keepLooking, credentialsLine, emptyForm, formError, iconsLine, keyLabel, nextPoll, nucleiTargetLine,
	publishingHref, stateLine, targetBody, targetForm, waitingLine
} from './publishing';
import type { NucleiDelivery, PublishTarget, PublishTargetsView } from './types';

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
		expect(f).toEqual({
			name: 'r2', endpoint: 'https://acc.r2.cloudflarestorage.com', region: 'auto', bucket: 'catalog', prefix: '', enabled: true,
			nuclei: false, access_key: '', secret_key: ''
		});
		expect(targetForm(target({ nuclei: delivery() })).nuclei).toBe(true);
		expect(emptyForm()).toEqual({
			name: '', endpoint: '', region: 'auto', bucket: '', prefix: '', enabled: true, nuclei: false, access_key: '', secret_key: ''
		});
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
	it('sends the fields trimmed and empty keys as empty', () => {
		const f = { ...emptyForm(), name: ' r2 ', endpoint: ' https://s3.example/ ', region: ' auto ', bucket: ' catalog ', prefix: ' pc ', enabled: false,
			nuclei: true };
		expect(targetBody(f)).toEqual({
			name: 'r2', endpoint: 'https://s3.example', region: 'auto', bucket: 'catalog', prefix: 'pc', enabled: false, nuclei: true, access_key: '',
			secret_key: ''
		});
	});
});

describe('the machine without its secret key', () => {
	it('offers no Add and says why', () => {
		expect(canAdd(view())).toBe(true);
		expect(canAdd(view({ machine_key: false }))).toBe(false);
		expect(NO_SECRET_KEY).toContain('PC_SECRET_KEY');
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
		expect(stateLine(target({ enabled: false, pushed_version: 2 }), view().newest, at)).toBe('Switched off; holds version 2.');
		expect(stateLine(target({ running: true }), view().newest, at)).toBe('Pushing now…');
	});
	it('keeps looking while a push runs or the first make waits for a check', () => {
		expect(keepLooking(view())).toBe(false);
		expect(keepLooking(view({ items: [target({ running: true })] }))).toBe(true);
		expect(keepLooking(view({ waiting_for: ['slow'] }))).toBe(true);
	});
	it('knows when a push runs', () => {
		expect(anyRunning(view())).toBe(false);
		expect(anyRunning(view({ items: [target(), target({ id: 2, running: true })] }))).toBe(true);
		expect(anyRunning(view({ items: [target({ nuclei: delivery({ running: true }) })] }))).toBe(true);
	});
	it('names the targets the first make waits for', () => {
		expect(waitingLine([])).toBe('');
		expect(waitingLine(['slow'])).toBe(
			'The first version after the start waits for the first check of slow. Switch it off or remove it to go on without its check.'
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
	it('says what a target that is off still holds', () => {
		expect(nucleiTargetLine(target({ enabled: false, nuclei: delivery() }), 14, at)).toBe(
			'Templates: off. The target still holds revision 12, pushed 2026-12-08 10:00; later decisions do not reach it.'
		);
		expect(nucleiTargetLine(target({ nuclei: delivery({ on: false, revision: 1, pushed_at: null }) }), 14, at)).toBe(
			'Templates: off. The target still holds revision 1; later decisions do not reach it.'
		);
		expect(nucleiTargetLine(target({ enabled: false, nuclei: delivery({ revision: 0, pushed_at: null }) }), 14, at)).toBe('Templates: off');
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
		expect(REMOVE_TARGET_TEXT).toContain('until the files are deleted in the store itself');
	});
});
