/** The Security lists cards of the Imports page: five public lists, each with its last run and its button. */
import type { BackupRun, ImportList, SecurityFeedName } from './types';

/** The sentence beside the section's title. */
export const SECURITY_SCHEDULE = 'The service imports each list once a day.';

/** A card: one list, where it comes from, its last run in one line, and why "Import now" cannot be pressed ("" when it can). */
export type FeedCard = { feed: SecurityFeedName; title: string; from: string; line: string; disabled: string };

const names: Record<SecurityFeedName, { title: string; from: string }> = {
	cvelist: { title: 'CVE list', from: 'cve.org, the archive of midnight UTC' },
	nvd: { title: 'NVD', from: 'nvd.nist.gov, the yearly files' },
	kev: { title: 'CISA KEV', from: 'Known exploited vulnerabilities' },
	epss: { title: 'EPSS', from: 'Probability of exploitation, FIRST' },
	eol: { title: 'End of life', from: 'endoflife.date' }
};

function runLine(run: BackupRun | null, when: (t: string) => string): string {
	if (!run) return 'Not imported yet.';
	if (run.running) return `Importing since ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
	if (run.error) return `The import of ${when(run.started_at)} failed: ${run.error}.`;
	if (!run.finished_at) return `The import of ${when(run.started_at)} was cut off by a stop of the service.`;
	return `Last run ${when(run.started_at)}: ${run.result}.`;
}

/** The cards in the server's order; when formats a time. No cards when the jobs are off. */
export function feedCards(list: ImportList, when: (t: string) => string): FeedCard[] {
	return list.security.map((f) => ({
		feed: f.feed,
		...names[f.feed],
		line: runLine(f.run, when),
		disabled: f.run?.running ? 'This import is running.' : ''
	}));
}
