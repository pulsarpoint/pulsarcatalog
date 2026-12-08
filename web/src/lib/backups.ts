/** The texts, checks and address of the Backups page. */
import type { BackupRun, BackupSettings, BackupsView, RestoreRow } from './types';

/** The one line the page shows when the service has no backup bucket. */
export const NOT_CONFIGURED =
	'The backup bucket is not set (PC_BACKUP_S3_* in the service’s .env), so no backup is taken. The settings below are kept for when it is.';

/** The settings form as typed: the numbers are the text of their fields. */
export type SettingsForm = { enabled: boolean; every_hours: string; keep: string };

export function settingsForm(s: BackupSettings): SettingsForm {
	return { enabled: s.enabled, every_hours: String(s.every_hours), keep: String(s.keep) };
}

/** Whether the form differs from the settings it was filled from. */
export function isDirty(f: SettingsForm, from: BackupSettings): boolean {
	const s = settingsForm(from);
	return f.enabled !== s.enabled || f.every_hours !== s.every_hours || f.keep !== s.keep;
}

/**
 * The form after the server's settings changed from `from` to `next` (a Save, another admin, a
 * restore): the new settings when nothing was typed, what was typed otherwise.
 */
export function reseedSettings(f: SettingsForm, from: BackupSettings, next: BackupSettings): SettingsForm {
	return isDirty(f, from) ? f : settingsForm(next);
}

// the column is a 32-bit integer
const MAX = 2147483647;

function wholeAtLeastOne(text: string): boolean {
	const t = text.trim();
	return /^[0-9]+$/.test(t) && Number(t) >= 1 && Number(t) <= MAX;
}

/** Why the form cannot be saved; "" when it can. */
export function settingsError(f: SettingsForm): string {
	if (!wholeAtLeastOne(f.every_hours)) return 'Every how many hours: a whole number of at least 1.';
	if (!wholeAtLeastOne(f.keep)) return 'How many dumps to keep: a whole number of at least 1.';
	return '';
}

/** The body of PUT /api/backups/settings. */
export function settingsBody(f: SettingsForm): { enabled: boolean; every_hours: number; keep: number } {
	return { enabled: f.enabled, every_hours: Number(f.every_hours.trim()), keep: Number(f.keep.trim()) };
}

/** Why the name typed in a dialog does not confirm it; "" when it is the name, exactly. */
export function confirmError(typed: string, name: string): string {
	return typed === name ? '' : 'Type the name exactly as it is shown.';
}

const KINDS: Record<string, string> = { scheduled: 'Scheduled', manual: 'Manual', 'before-restore': 'Before a restore' };

export function kindLabel(kind: string): string {
	return KINDS[kind] ?? kind;
}

/** A run in one line; at formats a time. */
export function runLine(r: BackupRun | null, at: (t: string) => string): string {
	if (!r) return 'Never ran.';
	if (r.running) return `Running since ${at(r.started_at)}` + (r.result ? `: ${r.result}` : '.');
	if (!r.finished_at) return `Started ${at(r.started_at)} and did not finish: the service stopped.`;
	if (r.error) return `Failed ${at(r.finished_at)}: ${r.error}`;
	return `Finished ${at(r.finished_at)}` + (r.result ? `: ${r.result}` : '.');
}

export function lastRestoreLine(r: RestoreRow, at: (t: string) => string): string {
	return `Restored from ${r.restored_from} at ${at(r.restored_at)} by ${r.restored_by}; the previous database is kept as ${r.previous_database}.`;
}

/** Whether a backup or a restore runs: the page then looks again every few seconds. */
export function anyRunning(v: Pick<BackupsView, 'last_run' | 'restore'>): boolean {
	return !!v.last_run?.running || !!v.restore.run?.running;
}

/** The page's address with the page of old databases. */
export function backupsHref(opage: number): string {
	return opage > 1 ? '/backups?opage=' + opage : '/backups';
}
