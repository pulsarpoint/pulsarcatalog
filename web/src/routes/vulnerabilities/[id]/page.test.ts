import { beforeEach, describe, expect, it, vi } from 'vitest';

const { vulnerability } = vi.hoisted(() => ({ vulnerability: vi.fn() }));
vi.mock('#lib/api.js', async (orig) => ({ ...(await orig<typeof import('#lib/api.js')>()), api: { vulnerability } }));

import { load } from './+page';

const run = (q: string) =>
	(load as unknown as (e: unknown) => Promise<unknown>)({ params: { id: 'CVE-2024-6387' }, url: new URL('http://x/vulnerabilities/CVE-2024-6387' + q) });

describe('a CVE page’s load', () => {
	beforeEach(() => vulnerability.mockReset().mockResolvedValue({ id: 'CVE-2024-6387' }));

	it('asks for the templates’ page from npage', async () => {
		await run('?npage=3');
		expect(vulnerability.mock.calls[0][1].toString()).toBe('npage=3');
	});
	it('asks for every pager’s page, and leaves 1 out', async () => {
		await run('?mpage=2&apage=3&gpage=4&npage=5');
		const p = vulnerability.mock.calls[0][1] as URLSearchParams;
		expect([p.get('mpage'), p.get('apage'), p.get('gpage'), p.get('npage')]).toEqual(['2', '3', '4', '5']);
		await run('?npage=1&npage=x');
		expect((vulnerability.mock.calls[1][1] as URLSearchParams).has('npage')).toBe(false);
	});
});
