/** The texts and checks of the Keys page (the API keys of clients and agents). */
import { ApiError } from './api';
import type { ApiKey, NewKey } from './types';

export type KeyForm = { name: string; role: string };

/** The roles, with what a key of each may do: what the service's routes let it do, nothing more. */
export const ROLES: { value: 'client' | 'agent'; label: string; description: string }[] = [
	{
		value: 'client',
		label: 'Client',
		description:
			'For a PulsarProtect installation. It sends its unknown names (software it found that the catalogue does not know) and, once, at its switch to this service, the proposals it had.'
	},
	{
		value: 'agent',
		label: 'Agent',
		description:
			'For an agent on the MCP server (/api/mcp). It reads the entries, the unknown names and the proposals, and proposes definitions and replacements; it changes nothing itself: a person accepts or rejects each proposal.'
	}
];

/** What the page says when there is no key yet. */
export const EMPTY_LINES = [
	'No key yet. A key lets a program use this service’s API without signing in; it never opens this admin and never manages keys.',
	...ROLES.map((r) => `${r.value === 'agent' ? 'An' : 'A'} ${r.value} key is ${r.description[0].toLowerCase()}${r.description.slice(1)}`),
	'Neither reads the published catalogue: readers read it from a publish target’s bucket with a key of that bucket.'
];

/** The sentence beside a key just made. */
export const ONCE = 'Copy the key now: it cannot be shown again. Only its hash is stored; a lost key is removed and a new one made.';

export function emptyKeyForm(): KeyForm {
	return { name: '', role: 'client' };
}

// the CLI's and the service's rule (internal/store/keys.go keyNameRule)
const NAME = /^[a-z0-9][a-z0-9._-]{0,39}$/;

/** Why the form cannot be sent; "" when it can. The service checks the same again. */
export function keyFormError(f: KeyForm): string {
	if (!NAME.test(f.name.trim())) {
		return 'The name is 1 to 40 characters of a-z, 0-9, dots, underscores and hyphens, starting with a letter or a digit.';
	}
	if (f.role !== 'client' && f.role !== 'agent') return 'Choose client or agent.';
	return '';
}

/** The body of POST /api/keys. */
export function keyBody(f: KeyForm): KeyForm {
	return { name: f.name.trim(), role: f.role };
}

export function roleLabel(role: string): string {
	return ROLES.find((r) => r.value === role)?.label ?? role;
}

/** What the confirmation of a removal says: what stops working. */
export function removeLines(k: ApiKey): string[] {
	const use =
		k.role === 'agent'
			? 'The agent that uses it is refused on the MCP server from its next request on.'
			: 'The PulsarProtect installation that uses it is refused from its next request on: its unknown names are no longer sent.';
	return [`The key ${k.name} is deleted at once. ${use}`, 'It cannot be brought back: a new key is made instead, and the program is given that one.'];
}

/** What Make key ended in: the key made (null when none), why it was not made, and why the list was not reloaded. */
export type MakeResult = { made: NewKey | null; saveError: string; reloadError: string };

/**
 * Makes the key with add, then reloads the page's data with reload. A reload that fails does not undo the key: the key is
 * still answered (to be shown once) and only reloadError says that the list was not read again.
 */
export async function makeKey(add: () => Promise<NewKey>, reload: () => Promise<unknown>): Promise<MakeResult> {
	let made: NewKey;
	try {
		made = await add();
	} catch (e) {
		return { made: null, saveError: e instanceof ApiError ? e.message : 'The key could not be made.', reloadError: '' };
	}
	try {
		await reload();
	} catch (e) {
		const why = e instanceof ApiError ? e.message + ' ' : '';
		return { made, saveError: '', reloadError: `The key was made, but the list could not be read again: ${why}Reload the page.` };
	}
	return { made, saveError: '', reloadError: '' };
}
