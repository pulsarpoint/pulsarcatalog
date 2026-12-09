import { describe, expect, it } from 'vitest';
import {
	buildCreateNetworkServiceForm,
	categoryLabel,
	emptyNetworkServiceFilters,
	exposureBadgeVariant,
	exposureLabel,
	formatPort,
	networkServiceFiltersFromURL,
	networkServicesHref,
	parseLines,
	parseOptionalPort,
	parseTokens
} from './networkServices';

describe('networkServices helpers', () => {
	it('builds and parses filter URLs while dropping unknown values', () => {
		expect(networkServicesHref(emptyNetworkServiceFilters, 1)).toBe('/network-services');
		expect(
			networkServicesHref({ q: '6379', category: 'cache_queue', exposure: 'avoid_public', sort: 'exposure' }, 2)
		).toBe('/network-services?q=6379&category=cache_queue&exposure=avoid_public&sort=exposure&page=2');

		const parsed = networkServiceFiltersFromURL(
			new URL('http://localhost/network-services?q=rdp&category=remote_access&exposure=bogus&sort=exposure')
		);
		expect(parsed).toEqual({ q: 'rdp', category: 'remote_access', exposure: '', sort: 'exposure' });
	});

	it('formats labels, badges, ports, and token lists', () => {
		expect(categoryLabel('remote_access')).toBe('Remote access');
		expect(exposureLabel('avoid_public')).toBe('Avoid public');
		expect(exposureBadgeVariant('avoid_public')).toBe('destructive');
		expect(exposureBadgeVariant('restricted')).toBe('secondary');
		expect(exposureBadgeVariant('expected_public')).toBe('outline');
		expect(formatPort({ port: 443, transport: 'tcp', tls: 'implicit' })).toBe('443/tcp (TLS)');
		expect(formatPort({ port: 587, transport: 'tcp', tls: 'starttls' })).toBe('587/tcp (STARTTLS)');
		expect(formatPort({ port: 6379, transport: 'tcp', tls: 'none' })).toBe('6379/tcp');
		expect(parseTokens('Redis, redis-server\n redis ')).toEqual(['redis', 'redis-server']);
		expect(parseLines(' First note \n\nSecond note\n')).toEqual(['First note', 'Second note']);
	});

	it('handles numeric, null, empty, and invalid bound default-port values when creating a service', () => {
		expect(parseOptionalPort(null)).toEqual({ port: null });
		expect(parseOptionalPort(undefined)).toEqual({ port: null });
		expect(parseOptionalPort('')).toEqual({ port: null });
		expect(parseOptionalPort('  ')).toEqual({ port: null });
		expect(parseOptionalPort(4222)).toEqual({ port: 4222 });
		expect(parseOptionalPort('6379')).toEqual({ port: 6379 });
		expect(parseOptionalPort(0).error).toBeTruthy();
		expect(parseOptionalPort(65536).error).toBeTruthy();
		expect(parseOptionalPort(42.5).error).toBeTruthy();
		expect(parseOptionalPort(Number.NaN).error).toBeTruthy();
		expect(parseOptionalPort('abc').error).toBeTruthy();

		// Svelte binds <input type="number"> to a number after entry.
		const withPort = buildCreateNetworkServiceForm({
			key: 'NATS',
			name: ' NATS ',
			category: 'cache_queue',
			exposure: 'avoid_public',
			summary: 'Messaging system.',
			aliases: '',
			port: 4222,
			transport: 'tcp',
			tls: 'starttls',
			notes: 'Keep off public internet.'
		});
		expect(withPort.error).toBeUndefined();
		expect(withPort.form).toEqual({
			key: 'nats',
			name: 'NATS',
			category: 'cache_queue',
			exposure: 'avoid_public',
			summary: 'Messaging system.',
			nmap_names: ['nats'],
			implicit_tls_names: [],
			default_ports: [{ port: 4222, transport: 'tcp', tls: 'starttls' }],
			products: [],
			security_notes: ['Keep off public internet.'],
			notices: []
		});

		// Svelte binds <input type="number"> to null after clearing it.
		const clearedPort = buildCreateNetworkServiceForm({
			key: 'nats',
			name: 'NATS',
			category: 'cache_queue',
			exposure: 'avoid_public',
			summary: 'Messaging system.',
			aliases: 'nats, nats-server',
			port: null,
			transport: 'tcp',
			tls: 'none',
			notes: ''
		});
		expect(clearedPort.error).toBeUndefined();
		expect(clearedPort.form?.default_ports).toEqual([]);
		expect(clearedPort.form?.nmap_names).toEqual(['nats', 'nats-server']);
	});
});
