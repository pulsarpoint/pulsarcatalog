/** Icons in the admin: a version's icon line, the address of an icon file, and the Icon filter. An entry has an icon, a vendor a logo. */
import type { IconCounts } from './types';

const n = (v: number) => v.toLocaleString('en-US');
const plural = (v: number, one: string, many: string) => `${n(v)} ${v === 1 ? one : many}`;

/** A version's icons: the names by kind and the files, as the server counted them. */
export function iconCountsLine(c: IconCounts | null): string {
	if (!c) return 'icons not counted (made before they were counted)';
	if (c.names === 0) return 'no icons';
	return (
		`${plural(c.names, 'icon', 'icons')} named (${plural(c.products, 'product', 'products')}, ${plural(c.vendors, 'vendor', 'vendors')}) ` +
		`in ${plural(c.files, 'file', 'files')}`
	);
}

/** The address of a stored icon file ('' when there is none: the page shows a placeholder). */
export function iconURL(sha256: string): string {
	return sha256 ? '/api/icons/' + sha256 : '';
}

/** The Icon filter's choices, as the lists take them (icon=yes|no). */
export const ICON_FILTERS: { value: '' | 'yes' | 'no'; label: string }[] = [
	{ value: '', label: 'Any' },
	{ value: 'yes', label: 'Has one' },
	{ value: 'no', label: 'Has none' }
];

/** The file of an entry's icon or a vendor's logo, in one line for its page. */
export function iconNameLine(kind: 'icon' | 'logo', name: string, sha256: string): string {
	const word = kind === 'icon' ? 'Icon' : 'Logo';
	if (!name) return `No ${kind}`;
	return sha256 ? `${word}: ${name}` : `${word}: ${name} (no file is stored for it)`;
}
