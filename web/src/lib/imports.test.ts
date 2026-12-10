import { describe, expect, it } from 'vitest';
import { sourceLabel } from './entries';
import { COMPANYCOLLECT_NOTE, LOCAL_NOTE, REGISTRY_NOT_SET, anyRunning, registryCheckLine, sourceAction } from './imports';
import type { BackupRun, ImportList, ImportView } from './types';

const imp = (status: string): ImportView => ({
	id: 7, version: 'v', status, started_at: '2026-12-10T10:00:00Z', finished_at: null, imported_by: 'owner', counts: {}, warning_count: 0
});
const check = (r: Partial<BackupRun>): BackupRun => ({ started_at: '2026-12-10T10:00:00Z', finished_at: null, running: false, result: '', error: '', ...r });

function list(over: { sources?: Record<string, ImportView | null>; configured?: boolean; check?: BackupRun | null } = {}): ImportList {
	const names = ['wappalyzer', 'registry', 'companycollect', 'local', 'nmap', 'merge'];
	return {
		items: [], page: 1, page_size: 50, has_more: false, total: 0,
		sources: names.map((source) => ({ source, import: over.sources?.[source] ?? null })),
		registry: { configured: over.configured ?? true, check: over.check ?? null }
	};
}

const at = (t: string) => t.slice(11, 16);

describe('each source of the Imports page', () => {
	it('has a button for the imports a person starts', () => {
		expect(sourceAction('wappalyzer', list())).toEqual({ kind: 'button', action: 'wappalyzer', label: 'Import the newest commit', disabled: '' });
		expect(sourceAction('nmap', list())).toEqual({ kind: 'button', action: 'nmap', label: 'Import the newest commit', disabled: '' });
		expect(sourceAction('registry', list())).toEqual({ kind: 'button', action: 'registry', label: 'Import now', disabled: '' });
		expect(sourceAction('merge', list())).toEqual({ kind: 'button', action: 'merge', label: 'Merge now', disabled: '' });
	});
	it('says in plain words why a button cannot be pressed', () => {
		expect(sourceAction('wappalyzer', list({ sources: { wappalyzer: imp('running') } }))).toMatchObject({ disabled: 'A Wappalyzer import is running.' });
		expect(sourceAction('nmap', list({ sources: { nmap: imp('running') } }))).toMatchObject({ disabled: 'An Nmap import is running.' });
		expect(sourceAction('merge', list({ sources: { merge: imp('running') } }))).toMatchObject({ disabled: 'A merge is running.' });
		expect(sourceAction('registry', list({ configured: false }))).toMatchObject({ disabled: REGISTRY_NOT_SET });
		expect(sourceAction('registry', list({ check: check({ running: true }) }))).toMatchObject({ disabled: 'The registry check is running.' });
		expect(sourceAction('wappalyzer', list({ sources: { wappalyzer: imp('failed') } }))).toMatchObject({ disabled: '' });
	});
	it('has no action for what is built into the service', () => {
		expect(sourceAction('local', list())).toEqual({ kind: 'note', text: LOCAL_NOTE });
		expect(sourceAction('companycollect', list())).toEqual({ kind: 'note', text: COMPANYCOLLECT_NOTE });
		expect(LOCAL_NOTE).toMatch(/applied when the service starts/);
		expect(COMPANYCOLLECT_NOTE).toMatch(/PulsarCatalog’s own/);
		expect(COMPANYCOLLECT_NOTE).toMatch(/built into the service/);
	});
	it('never names companycollect to a person: the files are PulsarCatalog’s own', () => {
		expect(sourceLabel('companycollect')).toBe('Own catalogue files');
		expect(COMPANYCOLLECT_NOTE).not.toMatch(/companycollect/i);
	});
	it('shows no command line anywhere', () => {
		const texts = ['wappalyzer', 'registry', 'companycollect', 'local', 'nmap', 'merge'].flatMap((s) => {
			const a = sourceAction(s, list({ configured: false }));
			return a.kind === 'note' ? [a.text] : [a.label, a.disabled];
		});
		texts.push(REGISTRY_NOT_SET);
		for (const t of texts) {
			expect(t).not.toMatch(/pulsarcatalog |make |ssh |docker |-dir|-file|PC_COMPANYCOLLECT_DIR/);
		}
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
});
