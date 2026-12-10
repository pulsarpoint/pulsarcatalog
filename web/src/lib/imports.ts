/** The texts and the actions of the Imports page: every source shows its state and what a person can do with it here. */
import type { BackupRun, ImportList } from './types';

/** Why "Import now" of the registry cannot be pressed on a machine without the registry bucket. */
export const REGISTRY_NOT_SET =
	'The registry bucket is not set up on this machine (it comes with the deploy’s settings), so the registry cannot be imported.';

/** The local definitions have no action: they come with the service. */
export const LOCAL_NOTE =
	'PulsarCatalog’s own definitions, built into the service. They are applied when the service starts, so a change to them comes with a deploy.';

/** The files of the source key companycollect have no action: they are PulsarCatalog’s own, and a person is never shown that key. */
export const COMPANYCOLLECT_NOTE =
	'PulsarCatalog’s own technology, vendor and logo files, built into the service. They are applied when the service starts, so a change to them comes with a deploy.';

/** The poll of the registry, said beside its button. */
export const REGISTRY_POLL = 'The service also checks the registry every 5 minutes.';

export type ImportAction = 'wappalyzer' | 'nmap' | 'registry' | 'merge';

/** A source's action: a button (disabled says why it cannot be pressed, "" when it can) or a note. */
export type SourceAction = { kind: 'button'; action: ImportAction; label: string; disabled: string } | { kind: 'note'; text: string };

function running(list: ImportList, source: string): boolean {
	return list.sources.find((s) => s.source === source)?.import?.status === 'running';
}

/** What the source's card offers. */
export function sourceAction(source: string, list: ImportList): SourceAction {
	switch (source) {
		case 'wappalyzer':
			return { kind: 'button', action: 'wappalyzer', label: 'Import the newest commit', disabled: running(list, source) ? 'A Wappalyzer import is running.' : '' };
		case 'nmap':
			return { kind: 'button', action: 'nmap', label: 'Import the newest commit', disabled: running(list, source) ? 'An Nmap import is running.' : '' };
		case 'merge':
			return { kind: 'button', action: 'merge', label: 'Merge now', disabled: running(list, source) ? 'A merge is running.' : '' };
		case 'registry': {
			let disabled = '';
			if (!list.registry.configured) disabled = REGISTRY_NOT_SET;
			else if (list.registry.check?.running) disabled = 'The registry check is running.';
			return { kind: 'button', action: 'registry', label: 'Import now', disabled };
		}
		case 'local':
			return { kind: 'note', text: LOCAL_NOTE };
		case 'companycollect':
			return { kind: 'note', text: COMPANYCOLLECT_NOTE };
		default:
			return { kind: 'note', text: '' };
	}
}

/** The registry check's last run in one line; when formats a time. */
export function registryCheckLine(check: BackupRun | null, when: (t: string) => string): string {
	if (!check) return 'Never checked yet.';
	if (check.running) return `Checking since ${when(check.started_at)}.`;
	if (check.error) return `The check of ${when(check.started_at)} failed: ${check.error}.`;
	if (!check.finished_at) return `The check of ${when(check.started_at)} was cut off by a stop of the service.`;
	return `Last checked ${when(check.started_at)}: ${check.result}.`;
}

/** Whether the page looks again every few seconds: an import, a merge or the registry check runs. */
export function anyRunning(list: ImportList): boolean {
	return list.sources.some((s) => s.import?.status === 'running') || !!list.registry.check?.running;
}
