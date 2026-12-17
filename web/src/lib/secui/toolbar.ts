// What the toolbar's parts decide, kept out of the components so they can be tested.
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
