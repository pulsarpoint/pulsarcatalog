import { describe, expect, it } from 'vitest';
import { sourceLabel } from './entries';
import { REGISTRY_NOT_SET, anyRunning, importCards, mergeAction, mergeLine, registryCheckLine } from './imports';
import type { BackupRun, ImportList, ImportView, SecurityFeed } from './types';

const imp = (status: string, over: Partial<ImportView> = {}): ImportView => ({
	id: 7, version: 'v', status, started_at: '2026-12-10T10:00:00Z', finished_at: null, imported_by: 'owner', counts: {}, warning_count: 0, error: '', ...over
});
const check = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });

// the sources as GET /api/imports gives them: never the internal definitions
function list(over: { sources?: Record<string, ImportView | null>; configured?: boolean; check?: BackupRun | null; security?: SecurityFeed[]; names?: BackupRun | null } = {}): ImportList {
	const names = ['wappalyzer', 'registry', 'nmap', 'merge'];
	return {
		items: [], page: 1, page_size: 50, has_more: false, total: 0,
		sources: names.map((source) => ({ source, import: over.sources?.[source] ?? null })),
		registry: { configured: over.configured ?? true, check: over.check ?? null },
		security: over.security ?? [],
		security_scheduled: true,
		security_names: { run: over.names ?? null, built: false, cvelist_version: '', nvd_version: '', built_at: null, counts: {} }
	};
}

const at = (t: string) => t.slice(11, 16);

describe('the cards of the Imports page', () => {
	it('are Wappalyzer, the provider registry and Nmap, in that order, each with its button', () => {
		const cards = importCards(list());
		expect(cards.map((c) => c.source)).toEqual(['wappalyzer', 'registry', 'nmap']);
		expect(cards.map((c) => c.title)).toEqual(['Wappalyzer', 'Provider registry', 'Nmap']);
		expect(cards.map((c) => c.action)).toEqual([
			{ action: 'wappalyzer', label: 'Import the newest commit', disabled: '' },
			{ action: 'registry', label: 'Import now', disabled: '' },
			{ action: 'nmap', label: 'Import the newest commit', disabled: '' }
		]);
	});
	it('have no card for the internal definitions or the merge, even when the answer had them', () => {
		const l = list();
		l.sources.push({ source: 'local', import: imp('merged') }, { source: 'custom', import: imp('merged') });
		expect(importCards(l).map((c) => c.source)).toEqual(['wappalyzer', 'registry', 'nmap']);
	});
	it('say in plain words why a button cannot be pressed', () => {
		expect(importCards(list({ sources: { wappalyzer: imp('running') } }))[0].action.disabled).toBe('A Wappalyzer import is running.');
		expect(importCards(list({ sources: { nmap: imp('running') } }))[2].action.disabled).toBe('An Nmap import is running.');
		expect(importCards(list({ configured: false }))[1].action.disabled).toBe(REGISTRY_NOT_SET);
		expect(importCards(list({ check: check({ running: true }) }))[1].action.disabled).toBe('The registry check is running.');
		expect(importCards(list({ sources: { wappalyzer: imp('failed') } }))[0].action.disabled).toBe('');
	});
	it('carry each source’s newest import', () => {
		const w = imp('merged');
		expect(importCards(list({ sources: { wappalyzer: w } }))[0].import).toBe(w);
	});
});

describe('Merge now', () => {
	it('is apart from the cards, with its state', () => {
		expect(mergeAction(list())).toEqual({ action: 'merge', label: 'Merge now', disabled: '' });
		expect(mergeAction(list({ sources: { merge: imp('running') } }))).toMatchObject({ disabled: 'A merge is running.' });
		expect(mergeLine(null, at)).toBe('No merge has been run from here yet.');
		expect(mergeLine(imp('running'), at)).toBe('Merging since 10:00, started by owner.');
		expect(mergeLine(imp('merged', { finished_at: '2026-12-10T10:01:00Z' }), at)).toBe('Last merge 10:00 by owner.');
		expect(mergeLine(imp('merge_failed', { finished_at: '2026-12-10T10:01:00Z', error: 'the merge broke' }), at)).toBe(
			'The merge of 10:00 by owner failed: the merge broke.'
		);
	});
});

describe('the words of the Imports page', () => {
	it('never name the old key or a command line', () => {
		const l = list({ configured: false });
		const texts = [...importCards(l).flatMap((c) => [c.title, c.action.label, c.action.disabled]), mergeAction(l).label, REGISTRY_NOT_SET];
		for (const t of texts) {
			expect(t).not.toMatch(/companycollect/i);
			expect(t).not.toMatch(/pulsarcatalog |make |ssh |docker |-dir|-file|PC_[A-Z_]+/);
		}
		expect(sourceLabel('custom')).not.toMatch(/companycollect/i);
	});
});

describe('the registry check', () => {
	it('says when it last ran and what it found', () => {
		expect(registryCheckLine(null, at)).toBe('Never checked yet.');
		expect(registryCheckLine(check({ running: true }), at)).toBe('Checking since 10:00.');
		expect(registryCheckLine(check({ finished_at: '2026-12-10T10:01:00Z', result: 'no new run' }), at)).toBe('Last checked 10:00: no new run.');
		expect(registryCheckLine(check({ finished_at: '2026-12-10T10:01:00Z', error: 'the bucket did not answer' }), at)).toBe(
			'The check of 10:00 failed: the bucket did not answer.'
		);
		expect(registryCheckLine(check({}), at)).toBe('The check of 10:00 was cut off by a stop of the service.');
	});
});

describe('the page looks again', () => {
	it('while an import, a merge or the registry check runs', () => {
		expect(anyRunning(list())).toBe(false);
		expect(anyRunning(list({ sources: { nmap: imp('running') } }))).toBe(true);
		expect(anyRunning(list({ sources: { merge: imp('running') } }))).toBe(true);
		expect(anyRunning(list({ check: check({ running: true }) }))).toBe(true);
	});
	it('while a security list imports', () => {
		const feed = (running: boolean): SecurityFeed => ({ feed: 'kev', run: check({ running }), version: '', imported_at: null, counts: {}, checked_at: null });
		expect(anyRunning(list({ security: [feed(false)] }))).toBe(false);
		expect(anyRunning(list({ security: [feed(false), feed(true)] }))).toBe(true);
	});
	it('while the names for search build', () => {
		expect(anyRunning(list({ names: check({ finished_at: '2026-12-10T10:01:00Z' }) }))).toBe(false);
		expect(anyRunning(list({ names: check({ running: true, result: 'reading the names' }) }))).toBe(true);
	});
});
