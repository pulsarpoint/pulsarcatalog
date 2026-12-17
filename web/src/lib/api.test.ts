import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from './api';

afterEach(() => vi.unstubAllGlobals());

describe('api client', () => {
	it('turns a 401 answer into an ApiError with its code', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: 'sign in first', code: 'unauthorized' }), { status: 401 })));
		const err = await api.me().catch((e) => e);
		expect(err).toBeInstanceOf(ApiError);
		expect(err).toMatchObject({ status: 401, code: 'unauthorized', message: 'sign in first' });
	});
	it('turns a network failure into code network', async () => {
		vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('failed'); }));
		const err = await api.me().catch((e) => e);
		expect(err).toMatchObject({ status: 0, code: 'network' });
	});
	it('sends the sign-in as JSON with the cookie', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ username: 'a' }), { status: 200 }));
		vi.stubGlobal('fetch', f);
		await api.login('a', 'b');
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe('/api/login');
		expect(init).toMatchObject({ method: 'POST', credentials: 'same-origin', body: JSON.stringify({ username: 'a', password: 'b' }) });
	});
	it('sends the replacement as a PUT with the target, an empty target to clear', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
		vi.stubGlobal('fetch', f);
		await api.setReplacedBy('old key', 'new');
		await api.setReplacedBy('old key', '');
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toBe('/api/entries/old%20key/replaced-by');
		expect(init).toMatchObject({ method: 'PUT', body: JSON.stringify({ target: 'new' }) });
		expect((f.mock.calls[1] as unknown as [string, RequestInit])[1].body).toBe(JSON.stringify({ target: '' }));
	});
	it('lists, makes and removes keys', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200 }));
		vi.stubGlobal('fetch', f);
		await api.keys();
		await api.addKey({ name: 'pp-prod', role: 'client' });
		await api.removeKey('pp prod');
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls[0][0]).toBe('/api/keys');
		expect(calls[0][1]).toMatchObject({ method: 'GET' });
		expect(calls[1][0]).toBe('/api/keys');
		expect(calls[1][1]).toMatchObject({ method: 'POST', body: JSON.stringify({ name: 'pp-prod', role: 'client' }) });
		expect(calls[2][0]).toBe('/api/keys/pp%20prod');
		expect(calls[2][1]).toMatchObject({ method: 'DELETE' });
	});
	it('starts the registry check and the merge with a POST', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 202 }));
		vi.stubGlobal('fetch', f);
		await api.startRegistry();
		await api.startMerge();
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls[0][0]).toBe('/api/imports/registry');
		expect(calls[0][1]).toMatchObject({ method: 'POST' });
		expect(calls[1][0]).toBe('/api/imports/merge');
		expect(calls[1][1]).toMatchObject({ method: 'POST' });
	});
	it('asks for name suggestions with the escaped text, and starts the names build with a POST', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ vendors: [], products: [] }), { status: 200 }));
		vi.stubGlobal('fetch', f);
		await api.vulnerabilityNames('a&b c');
		await api.startSecurityNames();
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls[0][0]).toBe('/api/vulnerabilities/names?q=a%26b%20c');
		expect(calls[0][1]).toMatchObject({ method: 'GET' });
		expect(calls[1][0]).toBe('/api/imports/security-names');
		expect(calls[1][1]).toMatchObject({ method: 'POST' });
	});
	it('publishes the templates of one target, of all, and anyway, with a POST', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 202 }));
		vi.stubGlobal('fetch', f);
		await api.pushNucleiTarget(3);
		await api.pushNucleiAll();
		await api.publishNucleiAnyway(3);
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls.map((c) => c[0])).toEqual([
			'/api/publish-targets/3/nuclei/push', '/api/publish-targets/nuclei/push', '/api/publish-targets/3/nuclei/publish-anyway'
		]);
		for (const c of calls) expect(c[1]).toMatchObject({ method: 'POST' });
	});
	it('publishes the security data of one target with a POST', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 202 }));
		vi.stubGlobal('fetch', f);
		await api.pushSecurityTarget(3);
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls.map((c) => c[0])).toEqual(['/api/publish-targets/3/security/push']);
		expect(calls[0][1]).toMatchObject({ method: 'POST' });
	});
	it('switches a kind of a target with a PUT, and publishes the security data to all with a POST', async () => {
		const f = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
		vi.stubGlobal('fetch', f);
		await api.switchPublishTarget(3, 'security', true);
		await api.pushSecurityAll();
		const calls = f.mock.calls as unknown as [string, RequestInit][];
		expect(calls[0][0]).toBe('/api/publish-targets/3/switches/security');
		expect(calls[0][1]).toMatchObject({ method: 'PUT', body: '{"on":true}' });
		expect(calls[1][0]).toBe('/api/publish-targets/security/push');
		expect(calls[1][1]).toMatchObject({ method: 'POST' });
	});
	it('says the refusal of a target that does not take the security data', async () => {
		const msg = 'This target does not take the security data: switch it on, with its Security data, to publish it there.';
		vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ error: msg, code: 'conflict' }), { status: 409 })));
		const err = await api.pushSecurityTarget(3).catch((e) => e);
		expect(err).toBeInstanceOf(ApiError);
		expect(err).toMatchObject({ status: 409, code: 'conflict', message: msg });
	});
});
