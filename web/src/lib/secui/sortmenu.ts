// What a sortable column header (SortMenuHead) needs to know, whatever the list: where its column
// stands in the sort and which sort each menu item leads to. The lists work these out themselves.

/** Where a column stands in a sort: level 1 (first), 2 (second) or 0 (not in it), and its direction there. */
export type HeadState = { level: 0 | 1 | 2; dir: 'asc' | 'desc' | '' };

/** The sort each item of a column's menu leads to; null leaves the item out. */
export type SortItems<S> = { asc: S; desc: S; thenBy: S | null; remove: S | null };

/** The aria-label of a column's menu button: its label, its state in words, "sort options". */
export function headLabel(label: string, state: HeadState): string {
	const way = state.dir === 'asc' ? 'ascending' : 'descending';
	if (state.level === 1) return label + ': sorted ' + way + ' — sort options';
	if (state.level === 2) return label + ': second level, ' + way + ' — sort options';
	return label + ': not sorted — sort options';
}
