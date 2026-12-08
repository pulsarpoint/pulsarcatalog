import { describe, expect, it } from 'vitest';
import {
	acceptMessage, prettyDefinition, proposalFiltersFromURL, proposalParams, proposalsHref, proposalSubject, rejectReasonError, stateLabel
} from './proposals';

describe('proposal addresses', () => {
	it('builds the address and reads it back', () => {
		const f = { q: 'exim & co', state: 'open' };
		const href = proposalsHref(f, 2);
		expect(href).toBe('/proposals?q=exim+%26+co&state=open&page=2');
		expect(proposalFiltersFromURL(new URL('http://x' + href))).toEqual(f);
		expect(proposalsHref({ q: '', state: '' }, 1)).toBe('/proposals');
		expect(proposalParams({ q: '', state: 'rejected' }, 3).toString()).toBe('state=rejected&page=3');
	});
	it('drops a state the page does not offer', () => {
		expect(proposalFiltersFromURL(new URL('http://x/proposals?state=maybe')).state).toBe('');
	});
});

describe('proposal texts', () => {
	it('labels states', () => {
		expect(stateLabel('open')).toBe('Open');
		expect(stateLabel('accepted')).toBe('Accepted');
		expect(stateLabel('rejected')).toBe('Rejected');
		expect(stateLabel('odd')).toBe('odd');
	});
	it('says what a proposal is about', () => {
		expect(proposalSubject({ kind: 'definition', product_key: 'exim', name: 'Exim', replaced_by: '' })).toBe('Exim (exim)');
		expect(proposalSubject({ kind: 'definition', product_key: '', name: 'Foo', replaced_by: '' })).toBe('Foo (new product)');
		expect(proposalSubject({ kind: 'replacement', product_key: 'gone', name: '', replaced_by: 'nginx' })).toBe('gone replaced by nginx');
	});
	it('needs a reason to reject', () => {
		expect(rejectReasonError('')).not.toBe('');
		expect(rejectReasonError('  \n')).not.toBe('');
		expect(rejectReasonError('a reseller page')).toBe('');
	});
	it('pretty-prints a definition and keeps text that is not JSON', () => {
		expect(prettyDefinition('{"name":"Exim","aliases":["exim4"]}')).toBe('{\n  "name": "Exim",\n  "aliases": [\n    "exim4"\n  ]\n}');
		expect(prettyDefinition('{oops')).toBe('{oops');
		expect(prettyDefinition('')).toBe('');
	});
	it('words the answer of an accept', () => {
		expect(acceptMessage({ ok: true, published: 7 })).toBe('Accepted; version 7 is made, and its push to the publish targets runs.');
		expect(acceptMessage({ ok: true, published: 0 })).toBe('Accepted; no new version was made.');
		expect(acceptMessage({ ok: true, published: 0, note: 'accepted; publishing will be retried' })).toBe(
			'Accepted; making the version failed and will be retried.'
		);
		expect(acceptMessage({ ok: true, published: 0, busy: true, note: 'accepted; another publish is running and includes it' })).toBe(
			'Accepted; another publish is running and includes it.'
		);
	});
});
