import { describe, expect, it } from 'vitest';
import { ApiError } from './api';
import { EMPTY_LINES, ONCE, ROLES, emptyKeyForm, keyBody, keyFormError, makeKey, removeLines, roleLabel } from './keys';

describe('the key form', () => {
	it('starts empty, as a client key', () => {
		expect(emptyKeyForm()).toEqual({ name: '', role: 'client' });
	});
	it('takes what key-add takes', () => {
		for (const name of ['pp-prod', 'a', 'bot.1', 'x_y', '0', 'a'.repeat(40), ' pp-prod ']) {
			expect(keyFormError({ name, role: 'client' })).toBe('');
			expect(keyFormError({ name, role: 'agent' })).toBe('');
		}
	});
	it('refuses what key-add refuses', () => {
		for (const name of ['', ' ', 'PP', 'pp prod', '-x', '.x', 'a/b', 'a'.repeat(41), 'ž']) {
			expect(keyFormError({ name, role: 'client' })).toMatch(/^The name/);
		}
		expect(keyFormError({ name: 'x', role: 'admin' })).toMatch(/^Choose/);
		expect(keyFormError({ name: 'x', role: '' })).toMatch(/^Choose/);
	});
	it('sends the name trimmed and the role', () => {
		expect(keyBody({ name: '  pp-prod ', role: 'agent' })).toEqual({ name: 'pp-prod', role: 'agent' });
	});
});

describe('the texts', () => {
	it('names both roles with what each may do', () => {
		expect(ROLES.map((r) => r.value)).toEqual(['client', 'agent']);
		expect(roleLabel('client')).toBe('Client');
		expect(roleLabel('agent')).toBe('Agent');
		expect(roleLabel('other')).toBe('other');
		const [client, agent] = ROLES;
		expect(client.description).toContain('PulsarProtect');
		expect(client.description).toContain('unknown');
		expect(agent.description).toContain('propos');
		expect(EMPTY_LINES.join(' ')).toContain('A client key is for a PulsarProtect installation.');
		expect(EMPTY_LINES.join(' ')).toContain('An agent key is for an agent');
	});
	it('says the key is shown once', () => {
		expect(ONCE).toContain('cannot be shown again');
	});
	it('says what stops working on a removal', () => {
		const lines = removeLines({ name: 'pp-prod', role: 'client', created_at: '2026-12-08T10:00:00Z' }).join(' ');
		expect(lines).toContain('pp-prod');
		expect(lines).toContain('refused');
		expect(removeLines({ name: 'bot', role: 'agent', created_at: '2026-12-08T10:00:00Z' }).join(' ')).toContain('MCP');
	});
});

describe('Make key', () => {
	const made = { name: 'pp-prod', role: 'client', created_at: '2026-12-08T10:00:00Z', key: 'k'.repeat(43) };
	it('answers the key made', async () => {
		expect(await makeKey(async () => made, async () => undefined)).toEqual({ made, saveError: '', reloadError: '' });
	});
	it('says why a key was not made', async () => {
		const r = await makeKey(async () => {
			throw new ApiError(409, 'conflict', 'A key named pp-prod exists: remove it first or choose another name.');
		}, async () => undefined);
		expect(r).toEqual({ made: null, saveError: 'A key named pp-prod exists: remove it first or choose another name.', reloadError: '' });
	});
	it('keeps the key made when the list cannot be read again, and says only that', async () => {
		const r = await makeKey(async () => made, async () => {
			throw new ApiError(0, 'network', 'The service cannot be reached.');
		});
		expect(r.made).toEqual(made);
		expect(r.saveError).toBe('');
		expect(r.reloadError).toBe('The key was made, but the list could not be read again: The service cannot be reached. Reload the page.');
	});
});
