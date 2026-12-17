import { describe, expect, it } from 'vitest';
import { duration, progressLine, taskKindLabel, taskOutcomeLine, taskStatusLabel, tasksFilters, tasksHref, type Task } from './tasks';

const task = (t: Partial<Task> = {}): Task => ({
	id: 5,
	kind: 'publish-security',
	target_id: 1,
	target_name: 'r2',
	started_by: 'schedule',
	status: 'running',
	step: 'Parts',
	done: 40,
	total: 149,
	result: '',
	error: '',
	repeats: 0,
	started_at: '2026-12-17T17:30:00Z',
	finished_at: null,
	...t
});
const at = (s: string) => s.slice(11, 16);

describe('the labels of a task', () => {
	it('names every kind', () => {
		expect(taskKindLabel('publish-catalogue')).toBe('Publish catalogue');
		expect(taskKindLabel('publish-templates')).toBe('Publish Nuclei templates');
		expect(taskKindLabel('publish-security')).toBe('Publish security data');
		expect(taskKindLabel('check')).toBe('Check against S3');
		expect(taskKindLabel('make-security-set')).toBe('Make security set');
		expect(taskKindLabel('make-templates')).toBe('Make Nuclei templates');
	});
	it('names every status', () => {
		expect(taskStatusLabel('running')).toBe('Running');
		expect(taskStatusLabel('done')).toBe('Done');
		expect(taskStatusLabel('nothing')).toBe('Nothing to do');
		expect(taskStatusLabel('failed')).toBe('Failed');
		expect(taskStatusLabel('interrupted')).toBe('Interrupted');
	});
});

describe('the progress line', () => {
	it('counts of a total', () => expect(progressLine(task())).toBe('Parts 40 of 149'));
	it('counts without a total', () => expect(progressLine(task({ total: 0 }))).toBe('Parts 40'));
	it('is the step alone when nothing is counted', () => expect(progressLine(task({ total: 0, done: 0, step: 'Checking what the target holds' }))).toBe('Checking what the target holds'));
	it('is empty when the task does not run', () => {
		expect(progressLine(task({ status: 'done', finished_at: '2026-12-17T17:41:00Z' }))).toBe('');
		expect(progressLine(task({ status: 'failed' }))).toBe('');
	});
});

describe('the outcome line', () => {
	const fin = { finished_at: '2026-12-17T17:41:00Z' };
	it('says a failure with its error', () => {
		expect(taskOutcomeLine(task({ status: 'failed', error: 'denied', finished_at: '2026-12-17T17:40:00Z' }), at)).toBe('Failed 17:40 — denied');
	});
	it('says a failure that repeated', () => {
		expect(taskOutcomeLine(task({ status: 'failed', error: 'denied', repeats: 2, finished_at: '2026-12-17T17:40:00Z' }), at)).toBe(
			'Failed 17:40 — denied, repeated 2 times'
		);
	});
	it('says done and nothing with their result', () => {
		expect(taskOutcomeLine(task({ status: 'done', result: '149 parts', ...fin }), at)).toBe('Done 17:41 — 149 parts');
		expect(taskOutcomeLine(task({ status: 'nothing', result: 'already in sync', ...fin }), at)).toBe('Nothing to do 17:41 — already in sync');
		expect(taskOutcomeLine(task({ status: 'done', ...fin }), at)).toBe('Done 17:41');
	});
	it('says an interruption', () => {
		expect(taskOutcomeLine(task({ status: 'interrupted', finished_at: '2026-12-17T17:40:00Z' }), at)).toBe('Interrupted 17:40');
	});
	it('says nothing of a running task', () => {
		expect(taskOutcomeLine(task(), at)).toBe('');
	});
});

describe('the duration', () => {
	it('counts to now while running', () => {
		expect(duration(task(), new Date('2026-12-17T17:30:42Z'))).toBe('42 s');
		expect(duration(task(), new Date('2026-12-17T17:33:05Z'))).toBe('3 min 5 s');
	});
	it('counts to the end when finished', () => {
		expect(duration(task({ status: 'done', finished_at: '2026-12-17T18:32:00Z' }), new Date('2027-01-01T00:00:00Z'))).toBe('1 h 2 min');
		expect(duration(task({ status: 'done', finished_at: '2026-12-17T17:30:00Z' }), new Date())).toBe('0 s');
	});
});

describe('the address of the page', () => {
	it('is bare without a filter', () => expect(tasksHref({})).toBe('/tasks'));
	it('carries each filter', () => {
		expect(tasksHref({ target: 3 })).toBe('/tasks?target=3');
		expect(tasksHref({ kind: 'publish-security' })).toBe('/tasks?kind=publish-security');
		expect(tasksHref({ status: 'failed' })).toBe('/tasks?status=failed');
		expect(tasksHref({ target: 3, kind: 'check', status: 'done', page: 2 })).toBe('/tasks?target=3&kind=check&status=done&page=2');
	});
	it('leaves out page 1 and empty values', () => {
		expect(tasksHref({ page: 1 })).toBe('/tasks');
		expect(tasksHref({ kind: '', status: '', page: 2 })).toBe('/tasks?page=2');
	});
});

describe('the filters of the Tasks address', () => {
	const f = (q: string) => tasksFilters(new URLSearchParams(q));
	it('keeps the valid ones', () => {
		expect(f('target=3&kind=check&status=failed')).toEqual({ target: 3, kind: 'check', status: 'failed' });
	});
	it('drops a target, kind or status that is not valid', () => {
		expect(f('target=abc&kind=nope&status=lost')).toEqual({ target: 0, kind: '', status: '' });
		expect(f('target=-2')).toEqual({ target: 0, kind: '', status: '' });
		expect(f('target=1.5')).toEqual({ target: 0, kind: '', status: '' });
		expect(f('')).toEqual({ target: 0, kind: '', status: '' });
	});
});
