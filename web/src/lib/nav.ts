/** The pages of the navigation, in order. */
export const nav: { href: string; label: string }[] = [
	{ href: '/', label: 'Entries' },
	{ href: '/vendors', label: 'Vendors' },
	{ href: '/providers', label: 'Providers' },
	{ href: '/detections', label: 'Detections' },
	{ href: '/unknown', label: 'Unknown names' },
	{ href: '/proposals', label: 'Proposals' },
	{ href: '/imports', label: 'Imports' },
	{ href: '/publishing', label: 'Publishing' },
	{ href: '/backups', label: 'Backups' },
	{ href: '/keys', label: 'Keys' }
];

/** Whether href is the page at pathname; the entries' list is also active on an entry's page. */
export function active(href: string, pathname: string): boolean {
	return href === '/' ? pathname === '/' || pathname.startsWith('/entries') : pathname.startsWith(href);
}
