/** The address builders and texts of the Proposals pages. */
import type { AcceptResult, ProposalRow } from './types';

export type ProposalFilters = { q: string; state: string };
export const emptyProposalFilters: ProposalFilters = { q: '', state: '' };

/** The states the list filters by, as the API takes them, with the words the page shows. */
export const PROPOSAL_STATES: { value: string; label: string }[] = [
	{ value: '', label: 'All' },
	{ value: 'open', label: 'Open' },
	{ value: 'accepted', label: 'Accepted' },
	{ value: 'rejected', label: 'Rejected' }
];

/** The query the proposals API takes: the same names as the address. */
export function proposalParams(f: ProposalFilters, page: number): URLSearchParams {
	const p = new URLSearchParams();
	if (f.q) p.set('q', f.q);
	if (f.state) p.set('state', f.state);
	if (page > 1) p.set('page', String(page));
	return p;
}

export function proposalsHref(f: ProposalFilters, page: number): string {
	const q = proposalParams(f, page).toString();
	return q ? '/proposals?' + q : '/proposals';
}

/** A state the page does not offer is dropped, so the address cannot name one. */
export function proposalFiltersFromURL(url: URL): ProposalFilters {
	const state = url.searchParams.get('state') ?? '';
	return { q: url.searchParams.get('q') ?? '', state: PROPOSAL_STATES.some((s) => s.value === state) ? state : '' };
}

export function stateLabel(state: string): string {
	return PROPOSAL_STATES.find((s) => s.value === state && s.value !== '')?.label ?? state;
}

/** What a proposal is about, in one line. */
export function proposalSubject(p: Pick<ProposalRow, 'kind' | 'product_key' | 'name' | 'replaced_by'>): string {
	if (p.kind === 'replacement') return `${p.product_key} replaced by ${p.replaced_by}`;
	return p.product_key ? `${p.name} (${p.product_key})` : `${p.name} (new product)`;
}

/** Why the reason typed cannot reject the proposal; "" when it can. */
export function rejectReasonError(reason: string): string {
	return reason.trim() ? '' : 'Give a reason. The agent reads it before it proposes again.';
}

/** A definition as indented JSON; text that is not JSON is shown as it is. */
export function prettyDefinition(text: string): string {
	if (!text) return '';
	try {
		return JSON.stringify(JSON.parse(text), null, 2);
	} catch {
		return text;
	}
}

/** The line the page shows after an accept. */
export function acceptMessage(r: AcceptResult): string {
	if (r.busy) return 'Accepted; another publish is running and includes it.';
	if (r.note) return 'Accepted; making the version failed and will be retried.';
	return r.published > 0 ? `Accepted; version ${r.published} is made, and its push to the publish targets runs.` : 'Accepted; no new version was made.';
}
