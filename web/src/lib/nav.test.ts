import { describe, expect, it } from 'vitest';
import { active, activeHref, breadcrumbFor, nav, navGroups } from './nav';

describe('the navigation', () => {
	it('lists every page once across five groups, Tasks after Publishing, Keys after Backups', () => {
		expect(navGroups.map((g) => g.label)).toEqual(['Catalogue', 'Curation', 'Security', 'Nuclei', 'Operations']);
		expect(nav.map((n) => n.href)).toEqual([
			'/',
			'/vendors',
			'/providers',
			'/network-services',
			'/detections',
			'/unknown',
			'/nmap-mappings',
			'/proposals',
			'/vulnerabilities',
			'/end-of-life',
			'/security-lists',
			'/nuclei/templates',
			'/nuclei/sources',
			'/imports',
			'/publishing',
			'/tasks',
			'/backups',
			'/keys'
		]);
		expect(nav.find((n) => n.href === '/keys')?.label).toBe('Keys');
	});

	it('marks the page shown', () => {
		expect(active('/keys', '/keys')).toBe(true);
		expect(active('/keys', '/backups')).toBe(false);
		expect(active('/', '/')).toBe(true);
		expect(active('/', '/entries/nginx')).toBe(true);
		expect(active('/', '/keys')).toBe(false);
		expect(activeHref('/vendors/cloudflare')).toBe('/vendors');
		expect(activeHref('/providers/aws')).toBe('/providers');
		expect(activeHref('/network-services/redis')).toBe('/network-services');
		expect(activeHref('/proposals/42')).toBe('/proposals');
		expect(activeHref('/imports/7')).toBe('/imports');
		expect(activeHref('/vulnerabilities/CVE-2024-6387')).toBe('/vulnerabilities');
		expect(activeHref('/end-of-life/nginx')).toBe('/end-of-life');
		expect(activeHref('/nuclei/templates/official/http/x.yaml')).toBe('/nuclei/templates');
		expect(activeHref('/nuclei/sources')).toBe('/nuclei/sources');
		expect(activeHref('/login')).toBeNull();
	});

	it('builds breadcrumbs for list and detail pages', () => {
		expect(breadcrumbFor('/')).toEqual([{ label: 'Entries' }]);
		expect(breadcrumbFor('/publishing')).toEqual([{ label: 'Publishing' }]);
		expect(breadcrumbFor('/tasks')).toEqual([{ label: 'Tasks' }]);
		expect(breadcrumbFor('/entries/nginx')).toEqual([
			{ label: 'Entries', href: '/' },
			{ label: 'nginx' }
		]);
		expect(breadcrumbFor('/entries/c%2B%2B')).toEqual([
			{ label: 'Entries', href: '/' },
			{ label: 'c++' }
		]);
		expect(breadcrumbFor('/vendors/google')).toEqual([
			{ label: 'Vendors', href: '/vendors' },
			{ label: 'google' }
		]);
		expect(breadcrumbFor('/providers/cloudflare')).toEqual([
			{ label: 'Providers', href: '/providers' },
			{ label: 'cloudflare' }
		]);
		expect(breadcrumbFor('/network-services/redis')).toEqual([
			{ label: 'Network services', href: '/network-services' },
			{ label: 'redis' }
		]);
		expect(breadcrumbFor('/proposals/42')).toEqual([
			{ label: 'Proposals', href: '/proposals' },
			{ label: 'Proposal #42' }
		]);
		expect(breadcrumbFor('/end-of-life/nginx')).toEqual([
			{ label: 'End of life', href: '/end-of-life' },
			{ label: 'nginx' }
		]);
		expect(breadcrumbFor('/security-lists/pocgithub')).toEqual([
			{ label: 'Security lists', href: '/security-lists' },
			{ label: 'PoC on GitHub' }
		]);
		expect(breadcrumbFor('/vulnerabilities/CVE-2024-6387')).toEqual([
			{ label: 'Vulnerabilities', href: '/vulnerabilities' },
			{ label: 'CVE-2024-6387' }
		]);
		expect(breadcrumbFor('/nuclei/templates/official/http/cves/2024/x.yaml')).toEqual([
			{ label: 'Templates', href: '/nuclei/templates' },
			{ label: 'http/cves/2024/x.yaml' }
		]);
		expect(breadcrumbFor('/nuclei/templates/official/a%20b/x.yaml')).toEqual([
			{ label: 'Templates', href: '/nuclei/templates' },
			{ label: 'a b/x.yaml' }
		]);
		expect(breadcrumbFor('/nuclei/sources')).toEqual([{ label: 'Sources' }]);
		expect(breadcrumbFor('/imports/7')).toEqual([
			{ label: 'Imports', href: '/imports' },
			{ label: 'Import #7' }
		]);
	});
});
