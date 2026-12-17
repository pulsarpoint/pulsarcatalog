/** The Security lists cards of the Imports page: eight public lists, each with its last run and its button. */
import type { BackupRun, ImportList, SecurityFeedName } from './types';

/** The sentence beside the section's title when the service imports the lists by itself. */
export const SECURITY_SCHEDULE = 'The service checks the CVE list and NVD every hour, and imports the other lists once a day.';

/** The sentence beside the section's title: the automatic import schedule, or that it is off on this machine (PC_SECURITY_SCHEDULE=off). */
export function securityScheduleLine(list: ImportList): string {
	return list.security_scheduled ? SECURITY_SCHEDULE : 'The automatic import is off on this machine. Use Import now.';
}

/** A card: one list, where it comes from, its last run in one line, whether that run failed, and why "Import now" cannot be pressed ("" when it can). */
export type FeedCard = { feed: SecurityFeedName; title: string; from: string; line: string; failed: boolean; disabled: string };

const names: Record<SecurityFeedName, { title: string; from: string }> = {
	cvelist: { title: 'CVE list', from: 'cve.org, midnight archive and hourly deltas' },
	nvd: { title: 'NVD', from: 'nvd.nist.gov, yearly files and modified feed' },
	kev: { title: 'CISA KEV', from: 'Known exploited vulnerabilities' },
	epss: { title: 'EPSS', from: 'Probability of exploitation, FIRST' },
	eol: { title: 'End of life', from: 'endoflife.date' },
	exploitdb: { title: 'Exploit-DB', from: 'Public exploits, exploit-database on GitLab' },
	metasploit: { title: 'Metasploit', from: 'Modules of the Metasploit Framework' },
	pocgithub: { title: 'PoC-in-GitHub', from: 'Repositories that claim a proof of concept' }
};

/** A list's name as the cards have it. */
export function feedTitle(feed: SecurityFeedName): string {
	return names[feed]?.title ?? feed;
}

/** The words of a card's line: for a list's import, or for the names' build. */
type RunWords = { never: string; doing: string; noun: string };
const IMPORT_WORDS: RunWords = { never: 'Not imported yet.', doing: 'Importing', noun: 'import' };
const BUILD_WORDS: RunWords = { never: 'Not built yet.', doing: 'Building', noun: 'build' };

function runLine(run: BackupRun | null, when: (t: string) => string, w: RunWords): string {
	if (!run) return w.never;
	if (run.running) return `${w.doing} since ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
	if (!run.finished_at) return `The ${w.noun} of ${when(run.started_at)} was cut off by a stop of the service.`;
	if (run.error) {
		// the result of a failed run holds its longest wait for data, the figure a stall is judged by
		const wait = /longest wait for data ([\d,]+) ms/.exec(run.result);
		return `The ${w.noun} of ${when(run.started_at)} failed: ${run.error}.` + (wait ? ` The longest wait for data was ${wait[1]} ms.` : '');
	}
	return `Last run ${when(run.started_at)}${run.result ? ': ' + run.result : ''}.`;
}

const runFailed = (run: BackupRun | null) => !!run && !run.running && !!run.finished_at && !!run.error;

/** The cards in the server's order; when formats a time. No cards when the jobs are off. */
export function feedCards(list: ImportList, when: (t: string) => string): FeedCard[] {
	return list.security.map((f) => ({
		feed: f.feed,
		...names[f.feed],
		line: runLine(f.run, when, IMPORT_WORDS) + (f.checked_at ? ` Last read ${when(f.checked_at)}.` : ''),
		failed: runFailed(f.run),
		disabled: f.run?.running ? 'This import is running.' : ''
	}));
}

/** The "Names for search" card: what it is built from, its last build in one line (what it counted, or its step while it runs), whether that failed, and why "Build now" cannot be pressed ("" when it can). */
export type NamesCard = { title: string; from: string; line: string; failed: boolean; disabled: string };

export function namesCard(list: ImportList, when: (t: string) => string): NamesCard {
	const run = list.security_names.run;
	return {
		title: 'Names for search',
		from: 'Built from the CVE list and NVD',
		line: runLine(run, when, BUILD_WORDS),
		failed: runFailed(run),
		disabled: run?.running ? 'The build is running.' : ''
	};
}

export type SortOrder = 'ascending' | 'descending' | 'none';
