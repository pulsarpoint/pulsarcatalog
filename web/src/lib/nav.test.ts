import { describe, expect, it } from 'vitest';
import { active, nav } from './nav';

describe('the navigation', () => {
	it('lists every page once, Keys after Backups', () => {
		expect(nav.map((n) => n.href)).toEqual(['/', '/vendors', '/providers', '/detections', '/unknown', '/proposals', '/imports', '/publishing', '/backups', '/keys']);
		expect(nav.find((n) => n.href === '/keys')?.label).toBe('Keys');
	});
	it('marks the page shown', () => {
		expect(active('/keys', '/keys')).toBe(true);
		expect(active('/keys', '/backups')).toBe(false);
		expect(active('/', '/')).toBe(true);
		expect(active('/', '/entries/nginx')).toBe(true);
		expect(active('/', '/keys')).toBe(false);
	});
});
