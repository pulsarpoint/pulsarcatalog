// What a sortable column header (SortMenuHead) needs to know, whatever the list: where its column
// stands in the sort and which sort each menu item leads to. The lists work these out themselves.

/** Where a column stands in a sort: level 1 (first), 2 (second) or 0 (not in it), and its direction there. */
export type HeadState = { level: 0 | 1 | 2; dir: 'asc' | 'desc' | '' };

/** The sort each item of a column's menu leads to; null leaves the item out. */
export type SortItems<S> = { asc: S; desc: S; thenBy: S | null; remove: S | null };

/** The aria-label of a column's menu button: its label, its state in words, "pinned as your default" for the pinned first level, "sort options". */
export function headLabel(label: string, state: HeadState, pinned = false): string {
	const way = state.dir === 'asc' ? 'ascending' : 'descending';
	if (state.level === 1) return label + ': sorted ' + way + (pinned ? ' — pinned as your default' : '') + ' — sort options';
	if (state.level === 2) return label + ': second level, ' + way + ' — sort options';
	return label + ': not sorted — sort options';
}

/** The order of a two-level table: a column and a direction ('asc' or 'desc') each, the second level's column empty when there is none. */
export type TwoLevelSort = { sort: string; dir: string; then: string; thendir: string };

const dirOf = (d: string): 'asc' | 'desc' => (d === 'desc' ? 'desc' : 'asc');

/** Where a column stands in a sort that is already normal (its columns exist, no second level equal to the first). */
export function headStateOf(n: TwoLevelSort, col: string): HeadState {
	if (n.sort === col) return { level: 1, dir: dirOf(n.dir) };
	if (n.then === col) return { level: 2, dir: dirOf(n.thendir) };
	return { level: 0, dir: '' };
}

/**
 * The sort each item of a column's menu leads to, from a sort that is already normal: asc and desc
 * (the second level's direction on the second-level column, else the column becomes the first level
 * and a second level that is it goes), thenBy (a column not in the sort: its second level, ascending),
 * remove (the second-level column leaves; the first-level column hands over to the second level; null
 * otherwise).
 */
export function menuItemsOf(n: TwoLevelSort, col: string): SortItems<TwoLevelSort> {
	const st = headStateOf(n, col);
	const first = (dir: 'asc' | 'desc'): TwoLevelSort => {
		const drop = n.then === col;
		return { sort: col, dir, then: drop ? '' : n.then, thendir: drop ? '' : n.thendir };
	};
	const dirTo = (dir: 'asc' | 'desc'): TwoLevelSort => (st.level === 2 ? { ...n, thendir: dir } : first(dir));
	let remove: TwoLevelSort | null = null;
	if (st.level === 2) remove = { ...n, then: '', thendir: '' };
	else if (st.level === 1 && n.then) remove = { sort: n.then, dir: n.thendir, then: '', thendir: '' };
	const thenBy: TwoLevelSort | null = st.level === 0 ? { ...n, then: col, thendir: 'asc' } : null;
	return { asc: dirTo('asc'), desc: dirTo('desc'), thenBy, remove };
}
