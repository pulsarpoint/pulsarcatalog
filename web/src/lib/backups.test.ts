import { describe, expect, it } from 'vitest';
import {
	NOT_CONFIGURED, anyRunning, backupsHref, confirmError, isDirty, kindLabel, lastRestoreLine, reseedSettings, runLine, settingsBody, settingsError, settingsForm
} from './backups';
import type { BackupRun, BackupsView } from './types';

const run = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-08T03:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });

describe('the settings form', () => {
	it('starts from the saved settings', () => {
		expect(settingsForm({ enabled: true, every_hours: 24, keep: 30, updated_by: '', updated_at: null })).toEqual({
			enabled: true,
			every_hours: '24',
			keep: '30'
		});
	});
	it('takes whole numbers of at least 1', () => {
		expect(settingsError({ enabled: true, every_hours: '24', keep: '30' })).toBe('');
		expect(settingsError({ enabled: false, every_hours: '1', keep: '1' })).toBe('');
		for (const bad of ['0', '-1', '1.5', '', ' ', 'x', '1e3', '2147483648']) {
			expect(settingsError({ enabled: true, every_hours: bad, keep: '30' })).not.toBe('');
			expect(settingsError({ enabled: true, every_hours: '24', keep: bad })).not.toBe('');
		}
	});
	it('sends numbers', () => {
		expect(settingsBody({ enabled: false, every_hours: ' 6 ', keep: '3' })).toEqual({ enabled: false, every_hours: 6, keep: 3 });
	});
});

describe('the typed name of both dialogs', () => {
	it('must be the name exactly', () => {
		const n = '20261208T030000Z-scheduled.dump';
		expect(confirmError(n, n)).toBe('');
		for (const typed of ['', '20261208T030000Z-scheduled', ' ' + n, n + ' ', n.toUpperCase()]) {
			expect(confirmError(typed, n)).not.toBe('');
		}
		expect(confirmError('pc_before_20261208t030000', 'pc_before_20261208t030000')).toBe('');
		expect(confirmError('pc', 'pc_before_20261208t030000')).not.toBe('');
	});
});

describe('the page texts', () => {
	it('says the backup is not set up and how', () => {
		expect(NOT_CONFIGURED).toContain('PC_BACKUP_S3_');
	});
	it('labels the kinds', () => {
		expect(kindLabel('scheduled')).toBe('Scheduled');
		expect(kindLabel('manual')).toBe('Manual');
		expect(kindLabel('before-restore')).toBe('Before a restore');
		expect(kindLabel('other')).toBe('other');
	});
	it('words a run', () => {
		const at = (s: string) => s.slice(0, 16).replace('T', ' ');
		expect(runLine(null, at)).toBe('Never ran.');
		expect(runLine(run({ running: true, result: 'downloading x.dump' }), at)).toBe('Running since 2026-12-08 03:00: downloading x.dump');
		expect(runLine(run({ running: true }), at)).toBe('Running since 2026-12-08 03:00.');
		expect(runLine(run({ finished_at: '2026-12-08T03:01:00Z', result: 'wrote x.dump' }), at)).toBe('Finished 2026-12-08 03:01: wrote x.dump');
		expect(runLine(run({ finished_at: '2026-12-08T03:01:00Z', error: 'pg_dump failed (exit status 1)' }), at)).toBe(
			'Failed 2026-12-08 03:01: pg_dump failed (exit status 1)'
		);
		expect(runLine(run({}), at)).toBe('Started 2026-12-08 03:00 and did not finish: the service stopped.');
	});
	it('words the last restore', () => {
		const at = (s: string) => s.slice(0, 16).replace('T', ' ');
		expect(
			lastRestoreLine({ restored_from: 'x.dump', restored_at: '2026-12-08T04:00:00Z', restored_by: 'owner', previous_database: 'pc_before_20261208t040000' }, at)
		).toBe('Restored from x.dump at 2026-12-08 04:00 by owner; the previous database is kept as pc_before_20261208t040000.');
	});
	it('knows when something runs', () => {
		const v = { last_run: null, restore: { run: null, last: null } } as unknown as BackupsView;
		expect(anyRunning(v)).toBe(false);
		expect(anyRunning({ ...v, last_run: run({ running: true }) })).toBe(true);
		expect(anyRunning({ ...v, restore: { run: run({ running: true }), last: null } })).toBe(true);
	});
	it('builds the page address', () => {
		expect(backupsHref(1)).toBe('/backups');
		expect(backupsHref(3)).toBe('/backups?opage=3');
	});
});

describe('the settings form follows the server', () => {
	const saved = { enabled: true, every_hours: 24, keep: 30, updated_by: '', updated_at: null };
	const changed = { enabled: false, every_hours: 6, keep: 3, updated_by: 'other', updated_at: '2026-12-08T04:00:00Z' };
	it('takes the server settings when nothing was typed', () => {
		expect(reseedSettings(settingsForm(saved), saved, changed)).toEqual(settingsForm(changed));
	});
	it('keeps what was typed', () => {
		const typed = { enabled: true, every_hours: '12', keep: '30' };
		expect(reseedSettings(typed, saved, changed)).toEqual(typed);
	});
	it('counts only the fields the form has', () => {
		expect(isDirty({ enabled: true, every_hours: '24', keep: '30' }, saved)).toBe(false);
		expect(isDirty({ enabled: false, every_hours: '24', keep: '30' }, saved)).toBe(true);
	});
});
