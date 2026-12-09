import { describe, expect, it } from 'vitest';
import { emptyNmapFilters, nmapFiltersFromURL, nmapHref, resolutionLabel, resolutionVariant } from './nmapMappings';

describe('nmapMappings helpers', () => {
	it('round-trips filters through URL params', () => {
		const f = { ...emptyNmapFilters, kind: 'cpe', resolution: 'needs_review', ignored: 'all', service: 'ssh', q: 'openssh', sort: 'name' };
		const href = nmapHref(f, 3);
		const url = new URL('http://localhost' + href);
		expect(nmapFiltersFromURL(url)).toEqual(f);
		expect(url.searchParams.get('page')).toBe('3');
	});

	it('maps resolutions to readable labels and variants', () => {
		expect(resolutionLabel('inferred_cpe')).toBe('Inferred via CPE');
		expect(resolutionLabel('ambiguous_evidence')).toBe('Ambiguous evidence');
		expect(resolutionVariant('contested')).toBe('destructive');
		expect(resolutionVariant('approved')).toBe('default');
	});
});
