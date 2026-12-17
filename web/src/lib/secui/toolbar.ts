// What the toolbar's parts decide, kept out of the components so they can be tested.
import type { Facet } from './types';
import { emptyVulnFilters, type VulnFilters } from './vulns';

/**
 * The choice a faceted filter's menu leads to when `value` is turned on or off. Several choices: the
 * options that stay chosen, in the options' order (the address does not depend on the order of the
 * clicks). Single: turning a value on makes it the only one, turning the chosen one off clears it.
 */
export function facetChoice(options: { value: string }[], selected: string[], value: string, on: boolean, single = false): string[] {
	if (single) return on ? [value] : [];
	return options.filter((o) => (o.value === value ? on : selected.includes(o.value))).map((o) => o.value);
}

/** The count line of a toolbar: "<shown> of <total> <many>" while a filter hides rows, else "<total> <one|many>". */
export function countText(shown: number, total: number, one: string, many: string, ofTotal = true): string {
	const n = (v: number) => v.toLocaleString('en-US');
	if (ofTotal) return `${n(shown)} of ${n(total)} ${total === 1 ? one : many}`;
	return `${n(total)} ${total === 1 ? one : many}`;
}

/** Is the search, any filter or a vendor/product name chip of the Vulnerabilities list set? The sort is no filter. */
export function vulnsFiltered(f: VulnFilters): boolean {
	return f.q !== '' || f.severity !== '' || f.exploit !== '' || f.kev || f.linked || f.product !== '' || f.vendors.length > 0 || f.vproduct !== '';
}

/** What Reset leads to: no search, filter or chip, the sort kept. */
export function vulnsReset(f: VulnFilters): VulnFilters {
	return { ...emptyVulnFilters, sort: f.sort, dir: f.dir, then: f.then, thendir: f.thendir };
}

/**
 * What a table does when its address (as a link, `href`) is read again. `own` is the address the table
 * itself navigated to (typing, a facet, Reset) and has not yet seen arrive. Own arrival: nothing is
 * cancelled, and the field follows the address's `q` only when no typing is pending. Any other arrival
 * (a Previous/Next link, a header sort, Back, another list in the reused component): the pending typing
 * timer is cancelled and the field shows the address's `q`.
 */
export function addressChange(href: string, own: string | undefined, q: string, written: string, pending: boolean): { own: string | undefined; cancel: boolean; text: string | null } {
	if (href === own) return { own: undefined, cancel: false, text: !pending && q !== written ? q : null };
	return { own: undefined, cancel: pending, text: q };
}

/**
 * A facet's options with the chosen values the options do not have (an old link, `status=Deferred` on a
 * set that has none) added after them: the raw value as its label, a count of 0 when the other options
 * are counted, so that it shows why no row matches and can be unticked.
 */
export function withSelected(options: Facet[], selected: string[]): Facet[] {
	const counted = options.some((o) => o.count !== undefined);
	const extra = selected.filter((v, i) => !options.some((o) => o.value === v) && selected.indexOf(v) === i);
	return [...options, ...extra.map((v) => ({ value: v, label: v === '' ? '(none)' : v, ...(counted ? { count: 0 } : {}) }))];
}
