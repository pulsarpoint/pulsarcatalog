import { describe, expect, it } from 'vitest';
import { SECURITY_SCHEDULE, feedCards } from './security';
import type { BackupRun, ImportList, SecurityFeed, SecurityFeedName } from './types';

const run = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });
const feed = (name: SecurityFeedName, r: BackupRun | null): SecurityFeed => ({ feed: name, run: r, version: '', imported_at: null, counts: {} });
const list = (security: SecurityFeed[]): ImportList => ({
	items: [], page: 1, page_size: 50, has_more: false, total: 0, sources: [], registry: { configured: true, check: null }, security
});
const at = (t: string) => t.slice(11, 16);

describe('the security list cards', () => {
	it('are the five lists in the server’s order, with their titles and sources', () => {
		const cards = feedCards(list(['cvelist', 'nvd', 'kev', 'epss', 'eol'].map((n) => feed(n as SecurityFeedName, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(['cvelist', 'nvd', 'kev', 'epss', 'eol']);
		expect(cards.map((c) => c.title)).toEqual(['CVE list', 'NVD', 'CISA KEV', 'EPSS', 'End of life']);
		expect(cards.map((c) => c.from)).toEqual([
			'cve.org, the archive of midnight UTC',
			'nvd.nist.gov, the yearly files',
			'Known exploited vulnerabilities',
			'Probability of exploitation, FIRST',
			'endoflife.date'
		]);
	});
	it('say each state in the registry check’s wording, and disable only the running one', () => {
		const cards = feedCards(
			list([
				feed('cvelist', null),
				feed('nvd', run({ running: true })),
				feed('kev', run({ finished_at: '2026-12-10T10:01:00Z', error: 'the download broke' })),
				feed('epss', run({})),
				feed('eol', run({ finished_at: '2026-12-10T10:01:00Z', result: '412 products' }))
			]),
			at
		);
		expect(cards.map((c) => c.line)).toEqual([
			'Not imported yet.',
			'Importing since 10:00.',
			'The import of 10:00 failed: the download broke.',
			'The import of 10:00 was cut off by a stop of the service.',
			'Last run 10:00: 412 products.'
		]);
		expect(cards.map((c) => c.disabled)).toEqual(['', 'This import is running.', '', '', '']);
	});
	it('show the step a running import is at', () => {
		const [c] = feedCards(list([feed('nvd', run({ running: true, result: 'year 2019 of 2026' }))]), at);
		expect(c.line).toBe('Importing since 10:00: year 2019 of 2026.');
	});
	it('are none when the jobs are off', () => {
		expect(feedCards(list([]), at)).toEqual([]);
	});
	it('say how often the service imports', () => {
		expect(SECURITY_SCHEDULE).toBe('The service imports each list once a day.');
	});
});
