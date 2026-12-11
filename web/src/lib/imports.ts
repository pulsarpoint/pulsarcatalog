/** The cards and the actions of the Imports page: the sources imported from outside, and the merge apart from them. */
import type { BackupRun, ImportList, ImportView } from './types';

/** Why "Import now" of the registry cannot be pressed on a machine without the registry bucket. */
export const REGISTRY_NOT_SET =
	'The registry bucket is not set up on this machine (it comes with the deploy’s settings), so the registry cannot be imported.';

/** The poll of the registry, said beside its button. */
export const REGISTRY_POLL = 'The service also checks the registry every 5 minutes.';

export type ImportAction = 'wappalyzer' | 'nmap' | 'registry' | 'merge';

/** A button: disabled says why it cannot be pressed, "" when it can. */
export type Action = { action: ImportAction; label: string; disabled: string };

/** A card: one source imported from outside, its newest import and its button. */
export type ImportCard = { source: 'wappalyzer' | 'registry' | 'nmap'; title: string; import: ImportView | null; action: Action };

function newest(list: ImportList, source: string): ImportView | null {
	return list.sources.find((s) => s.source === source)?.import ?? null;
}

function running(list: ImportList, source: string): boolean {
	return newest(list, source)?.status === 'running';
}

/** The page's cards: Wappalyzer, the provider registry and Nmap, in that order. The internal definitions are no import, and the merge is no source. */
export function importCards(list: ImportList): ImportCard[] {
	let registry = '';
	if (!list.registry.configured) registry = REGISTRY_NOT_SET;
	else if (list.registry.check?.running) registry = 'The registry check is running.';
	return [
		{
			source: 'wappalyzer', title: 'Wappalyzer', import: newest(list, 'wappalyzer'),
			action: { action: 'wappalyzer', label: 'Import the newest commit', disabled: running(list, 'wappalyzer') ? 'A Wappalyzer import is running.' : '' }
		},
		{ source: 'registry', title: 'Provider registry', import: newest(list, 'registry'), action: { action: 'registry', label: 'Import now', disabled: registry } },
		{
			source: 'nmap', title: 'Nmap', import: newest(list, 'nmap'),
			action: { action: 'nmap', label: 'Import the newest commit', disabled: running(list, 'nmap') ? 'An Nmap import is running.' : '' }
		}
	];
}

/** "Merge now", in the page's header. */
export function mergeAction(list: ImportList): Action {
	return { action: 'merge', label: 'Merge now', disabled: running(list, 'merge') ? 'A merge is running.' : '' };
}

/** The newest merge in one line: running, when and by whom, and its failure. */
export function mergeLine(m: ImportView | null, when: (t: string) => string): string {
	if (!m) return 'No merge has been run from here yet.';
	if (m.status === 'running') return `Merging since ${when(m.started_at)}, started by ${m.imported_by}.`;
	if (m.status === 'merge_failed' || m.status === 'failed') {
		return `The merge of ${when(m.started_at)} by ${m.imported_by} failed${m.error ? ': ' + m.error : ''}.`;
	}
	return `Last merge ${when(m.started_at)} by ${m.imported_by}.`;
}

/** The newest merge of the answer. */
export function newestMerge(list: ImportList): ImportView | null {
	return newest(list, 'merge');
}

/** The registry check's last run in one line; when formats a time. */
export function registryCheckLine(check: BackupRun | null, when: (t: string) => string): string {
	if (!check) return 'Never checked yet.';
	if (check.running) return `Checking since ${when(check.started_at)}.`;
	if (check.error) return `The check of ${when(check.started_at)} failed: ${check.error}.`;
	if (!check.finished_at) return `The check of ${when(check.started_at)} was cut off by a stop of the service.`;
	return `Last checked ${when(check.started_at)}: ${check.result}.`;
}

/** Whether the page looks again every few seconds: an import, a merge, the registry check, a security list or the names build runs. */
export function anyRunning(list: ImportList): boolean {
	return (
		list.sources.some((s) => s.import?.status === 'running') ||
		!!list.registry.check?.running ||
		list.security.some((f) => f.run?.running) ||
		!!list.security_names.run?.running
	);
}
