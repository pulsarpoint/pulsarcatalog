import { describe, expect, it } from 'vitest';
import { SECURITY_SCHEDULE, feedCards, namesCard, securityScheduleLine } from './security';
import type { BackupRun, ImportList, SecurityFeed, SecurityFeedName, SecurityNames } from './types';

const run = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });
const feed = (name: SecurityFeedName, r: BackupRun | null): SecurityFeed => ({ feed: name, run: r, version: '', imported_at: null, counts: {}, checked_at: null });
const neverBuilt: SecurityNames = { run: null, built: false, cvelist_version: '', nvd_version: '', built_at: null, counts: {} };
const list = (security: SecurityFeed[], names: SecurityNames = neverBuilt): ImportList => ({
	items: [], page: 1, page_size: 50, has_more: false, total: 0, sources: [], registry: { configured: true, check: null }, security, security_scheduled: true,
	security_names: names
});
const at = (t: string) => t.slice(11, 16);

describe('the security list cards', () => {
	it('are the eight lists in the server’s order, with their titles and sources', () => {
		const all: SecurityFeedName[] = ['cvelist', 'nvd', 'kev', 'epss', 'eol', 'exploitdb', 'metasploit', 'pocgithub'];
		const cards = feedCards(list(all.map((n) => feed(n, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(all);
		expect(cards.map((c) => c.title)).toEqual(['CVE list', 'NVD', 'CISA KEV', 'EPSS', 'End of life', 'Exploit-DB', 'Metasploit', 'PoC-in-GitHub']);
		expect(cards.map((c) => c.from)).toEqual([
			'cve.org, midnight archive and hourly deltas',
			'nvd.nist.gov, yearly files and modified feed',
			'Known exploited vulnerabilities',
			'Probability of exploitation, FIRST',
			'endoflife.date',
			'Public exploits, exploit-database on GitLab',
			'Modules of the Metasploit Framework',
			'Repositories that claim a proof of concept'
		]);
	});
	it('include the three exploit lists, each with a card', () => {
		const names: SecurityFeedName[] = ['exploitdb', 'metasploit', 'pocgithub'];
		const cards = feedCards(list(names.map((n) => feed(n, null))), at);
		expect(cards.map((c) => c.feed)).toEqual(names);
		expect(cards.map((c) => c.title)).toEqual(['Exploit-DB', 'Metasploit', 'PoC-in-GitHub']);
		expect(cards.every((c) => c.from !== '')).toBe(true);
	});
	it('end with when the list was last read well, whenever that is known, and not otherwise', () => {
		const read = (r: BackupRun | null, checked: string | null) => ({ ...feed('kev', r), checked_at: checked });
		const [ok, failed, never, running] = feedCards(
			list([
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries' }), '2026-12-10T10:01:00Z'),
				read(run({ finished_at: '2026-12-11T11:01:00Z', error: 'the download broke' }), '2026-12-10T10:01:00Z'),
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries' }), null),
				read(run({ running: true }), '2026-12-09T09:00:00Z')
			]),
			at
		);
		expect(ok.line).toBe('Last run 10:00: 412 entries. Last read 10:01.');
		expect(failed.line).toBe('The import of 10:00 failed: the download broke. Last read 10:01.');
		expect(never.line).toBe('Last run 10:00: 412 entries.');
		expect(running.line).toBe('Importing since 10:00. Last read 09:00.');
		expect(never.line).not.toContain('Last read');
	});
	it('give the last read a sentence of its own after the longest wait for data, and after a run cut off or none', () => {
		const read = (r: BackupRun | null) => ({ ...feed('kev', r), checked_at: '2026-12-10T10:01:00Z' });
		const [ok, failed, cut, none] = feedCards(
			list([
				read(run({ finished_at: '2026-12-10T10:01:00Z', result: '412 entries; longest wait for data 307 ms' })),
				read(run({ finished_at: '2026-12-11T11:01:00Z', error: 'the download broke', result: 'longest wait for data 1,307 ms' })),
				read(run({})),
				read(null)
			]),
			at
		);
		expect(ok.line).toBe('Last run 10:00: 412 entries; longest wait for data 307 ms. Last read 10:01.');
		expect(failed.line).toBe('The import of 10:00 failed: the download broke. The longest wait for data was 1,307 ms. Last read 10:01.');
		expect(cut.line).toBe('The import of 10:00 was cut off by a stop of the service. Last read 10:01.');
		expect(none.line).toBe('Not imported yet. Last read 10:01.');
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
	it('mark only a failed run as failed', () => {
		const cards = feedCards(
			list([
				feed('kev', run({ finished_at: '2026-12-10T10:01:00Z', error: 'the download broke' })),
				feed('epss', run({ error: 'the run before broke' })),
				feed('eol', run({ finished_at: '2026-12-10T10:01:00Z', result: '412 products' })),
				feed('nvd', null)
			]),
			at
		);
		expect(cards.map((c) => c.failed)).toEqual([true, false, false, false]);
	});
	it('say a failed run’s longest wait for data, which its result holds', () => {
		const [c] = feedCards(
			list([feed('nvd', run({ finished_at: '2026-12-10T10:01:00Z', error: 'nvd 2019: no bytes came for 7.12s: the download stalled', result: 'longest wait for data 7,120 ms' }))]),
			at
		);
		expect(c.line).toBe('The import of 10:00 failed: nvd 2019: no bytes came for 7.12s: the download stalled. The longest wait for data was 7,120 ms.');
	});
	it('say a run with no end was cut off, never an error it carries from the run before', () => {
		const [c] = feedCards(list([feed('kev', run({ error: 'the run before broke' }))]), at);
		expect(c.line).toBe('The import of 10:00 was cut off by a stop of the service.');
	});
	it('show the step a running import is at', () => {
		const [c] = feedCards(list([feed('nvd', run({ running: true, result: 'year 2019 of 2026' }))]), at);
		expect(c.line).toBe('Importing since 10:00: year 2019 of 2026.');
	});
	it('are none when the jobs are off', () => {
		expect(feedCards(list([]), at)).toEqual([]);
	});
	it('say how often the service imports', () => {
		expect(SECURITY_SCHEDULE).toBe('The service checks the CVE list and NVD every hour, and imports the other lists once a day.');
		expect(securityScheduleLine(list([]))).toBe('The service checks the CVE list and NVD every hour, and imports the other lists once a day.');
	});
	it('say when the automatic import is off on this machine', () => {
		expect(securityScheduleLine({ ...list([]), security_scheduled: false })).toBe('The automatic import is off on this machine. Use Import now.');
	});
});

describe('the names for search card', () => {
	const card = (names: SecurityNames) => namesCard(list([], names), at);
	it('says it was never built', () => {
		expect(card(neverBuilt)).toEqual({ title: 'Names for search', from: 'Built from the CVE list and NVD', line: 'Not built yet.', failed: false, disabled: '' });
	});
	it('shows the step a running build is at, and cannot be started again', () => {
		const c = card({ ...neverBuilt, run: run({ running: true, result: 'reading the names' }) });
		expect(c.line).toBe('Building since 10:00: reading the names.');
		expect(c.disabled).toBe('The build is running.');
		expect(c.failed).toBe(false);
	});
	it('says a failed build in the failed style', () => {
		const c = card({ ...neverBuilt, run: run({ finished_at: '2026-12-10T10:01:00Z', error: 'the disk is full' }) });
		expect(c.line).toBe('The build of 10:00 failed: the disk is full.');
		expect(c.failed).toBe(true);
		expect(c.disabled).toBe('');
	});
	it('says a build cut off by a stop', () => {
		expect(card({ ...neverBuilt, run: run({}) }).line).toBe('The build of 10:00 was cut off by a stop of the service.');
	});
	it('says what the last build counted', () => {
		const c = card({
			run: run({ finished_at: '2026-12-10T10:01:00Z', result: '1,501,825 pairs, 209,738 names, 55,879 vendors' }),
			built: true, cvelist_version: 'a', nvd_version: 'b', built_at: '2026-12-10T10:01:00Z', counts: { vendors: 55879, names: 209738, pairs: 1501825 }
		});
		expect(c.line).toBe('Last run 10:00: 1,501,825 pairs, 209,738 names, 55,879 vendors.');
		expect(c.failed).toBe(false);
	});
	it('says a run that built nothing without a colon', () => {
		expect(card({ ...neverBuilt, run: run({ finished_at: '2026-12-10T10:01:00Z' }) }).line).toBe('Last run 10:00.');
	});
});
