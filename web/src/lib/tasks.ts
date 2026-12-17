/** The texts and the address of a task (a publish, a check or a make), as GET /api/tasks and the Publishing page show it. */

export type TaskKindName = 'publish-catalogue' | 'publish-templates' | 'publish-security' | 'check' | 'make-security-set' | 'make-templates';
export type TaskStatus = 'running' | 'done' | 'nothing' | 'failed' | 'interrupted';

/** A task as the service answers it; finished_at is null while it runs. */
export interface Task {
	id: number;
	kind: TaskKindName;
	target_id: number;
	target_name: string;
	started_by: string; // a user's name, `schedule` or `cli`
	status: TaskStatus;
	step: string;
	done: number;
	total: number;
	result: string;
	error: string;
	repeats: number;
	started_at: string;
	finished_at: string | null;
}

/** GET /api/tasks: a page of tasks, the running ones first. */
export type TaskList = { items: Task[]; page: number; page_size: number; has_more: boolean; total: number };

const KIND_LABELS: Record<TaskKindName, string> = {
	'publish-catalogue': 'Publish catalogue',
	'publish-templates': 'Publish Nuclei templates',
	'publish-security': 'Publish security data',
	check: 'Check against S3',
	'make-security-set': 'Make security set',
	'make-templates': 'Make Nuclei templates'
};

export function taskKindLabel(kind: TaskKindName): string {
	return KIND_LABELS[kind] ?? kind;
}

const STATUS_LABELS: Record<TaskStatus, string> = {
	running: 'Running',
	done: 'Done',
	nothing: 'Nothing to do',
	failed: 'Failed',
	interrupted: 'Interrupted'
};

export function taskStatusLabel(s: TaskStatus): string {
	return STATUS_LABELS[s] ?? s;
}

const num = (n: number) => n.toLocaleString('en-US');

/** What a running task is doing: its step with how far it is; '' when it does not run. */
export function progressLine(t: Task): string {
	if (t.status !== 'running') return '';
	const count = t.total > 0 ? `${num(t.done)} of ${num(t.total)}` : t.done > 0 ? num(t.done) : '';
	return [t.step, count].filter(Boolean).join(' ');
}

/** How a finished task ended, in one line; at formats a time. '' while it runs. */
export function taskOutcomeLine(t: Task, at: (s: string) => string): string {
	if (t.status === 'running') return '';
	const when = at(t.finished_at ?? t.started_at);
	const head = `${taskStatusLabel(t.status)} ${when}`;
	if (t.status === 'interrupted') return head;
	const text = t.status === 'failed' ? t.error : t.result;
	let line = text ? `${head} — ${text}` : head;
	if (t.status === 'failed' && t.repeats > 0) line += `, repeated ${t.repeats === 1 ? 'once' : t.repeats + ' times'}`;
	return line;
}

/** How long the task took, or has taken so far (now is the clock). */
export function duration(t: Task, now: Date): string {
	const end = t.finished_at ? new Date(t.finished_at) : now;
	const s = Math.max(0, Math.floor((end.getTime() - new Date(t.started_at).getTime()) / 1000));
	if (s < 60) return `${s} s`;
	if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
	return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

/** The Tasks page's address with its filters and page. */
export function tasksHref(f: { target?: number; kind?: string; status?: string; page?: number }): string {
	const q = new URLSearchParams();
	if (f.target) q.set('target', String(f.target));
	if (f.kind) q.set('kind', f.kind);
	if (f.status) q.set('status', f.status);
	if (f.page && f.page > 1) q.set('page', String(f.page));
	const s = q.toString();
	return s ? '/tasks?' + s : '/tasks';
}

const KINDS = Object.keys(KIND_LABELS) as TaskKindName[];
const STATUSES = Object.keys(STATUS_LABELS) as TaskStatus[];

/** The filters of the Tasks page's address that are valid; a target that is no whole number above 0, or a kind or status that does not exist, is dropped. */
export function tasksFilters(p: URLSearchParams): { target: number; kind: TaskKindName | ''; status: TaskStatus | '' } {
	const t = p.get('target') ?? '';
	const kind = p.get('kind') ?? '';
	const status = p.get('status') ?? '';
	return {
		target: /^[1-9]\d{0,9}$/.test(t) ? Number(t) : 0,
		kind: KINDS.includes(kind as TaskKindName) ? (kind as TaskKindName) : '',
		status: STATUSES.includes(status as TaskStatus) ? (status as TaskStatus) : ''
	};
}
