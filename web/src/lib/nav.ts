import type { Component } from 'svelte';
import { listTitle } from './secui/lists';
import ArchiveIcon from '@lucide/svelte/icons/archive';
import Building2Icon from '@lucide/svelte/icons/building-2';
import CalendarClockIcon from '@lucide/svelte/icons/calendar-clock';
import CircleQuestionMarkIcon from '@lucide/svelte/icons/circle-question-mark';
import DownloadIcon from '@lucide/svelte/icons/download';
import FileDiffIcon from '@lucide/svelte/icons/file-diff';
import GitBranchIcon from '@lucide/svelte/icons/git-branch';
import KeyRoundIcon from '@lucide/svelte/icons/key-round';
import Link2Icon from '@lucide/svelte/icons/link-2';
import FlaskConicalIcon from '@lucide/svelte/icons/flask-conical';
import NetworkIcon from '@lucide/svelte/icons/network';
import PackageIcon from '@lucide/svelte/icons/package';
import RadarIcon from '@lucide/svelte/icons/radar';
import ServerIcon from '@lucide/svelte/icons/server';
import TableIcon from '@lucide/svelte/icons/table';
import ShieldAlertIcon from '@lucide/svelte/icons/shield-alert';
import ListChecksIcon from '@lucide/svelte/icons/list-checks';
import UploadIcon from '@lucide/svelte/icons/upload';

/** One link in the dashboard sidebar. */
export type NavEntry = {
	href: string;
	label: string;
	// Lucide icons are typed per icon; any component fits.
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	icon: Component<any>;
	/** Extra path prefixes that highlight this entry. */
	also?: string[];
};

/** One labelled group of sidebar links. */
export type NavGroup = {
	label: string;
	entries: NavEntry[];
};

/** One step of the top-bar breadcrumb; the last one is the current page. */
export type Crumb = { label: string; href?: string };

/** The one definition of PulsarCatalog's navigation: sidebar groups, active entry and breadcrumbs all read it. */
export const navGroups: NavGroup[] = [
	{
		label: 'Catalogue',
		entries: [
			{ href: '/', label: 'Entries', icon: PackageIcon, also: ['/entries'] },
			{ href: '/vendors', label: 'Vendors', icon: Building2Icon },
			{ href: '/providers', label: 'Providers', icon: ServerIcon },
			{ href: '/network-services', label: 'Network services', icon: NetworkIcon },
			{ href: '/detections', label: 'Detections', icon: RadarIcon }
		]
	},
	{
		label: 'Curation',
		entries: [
			{ href: '/unknown', label: 'Unknown names', icon: CircleQuestionMarkIcon },
			{ href: '/nmap-mappings', label: 'Nmap mappings', icon: Link2Icon },
			{ href: '/proposals', label: 'Proposals', icon: FileDiffIcon }
		]
	},
	{
		label: 'Security',
		entries: [
			{ href: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlertIcon },
			{ href: '/end-of-life', label: 'End of life', icon: CalendarClockIcon },
			{ href: '/security-lists', label: 'Security lists', icon: TableIcon }
		]
	},
	{
		label: 'Nuclei',
		entries: [
			{ href: '/nuclei/templates', label: 'Templates', icon: FlaskConicalIcon },
			{ href: '/nuclei/sources', label: 'Sources', icon: GitBranchIcon }
		]
	},
	{
		label: 'Operations',
		entries: [
			{ href: '/imports', label: 'Imports', icon: DownloadIcon },
			{ href: '/publishing', label: 'Publishing', icon: UploadIcon },
			{ href: '/tasks', label: 'Tasks', icon: ListChecksIcon },
			{ href: '/backups', label: 'Backups', icon: ArchiveIcon },
			{ href: '/keys', label: 'Keys', icon: KeyRoundIcon }
		]
	}
];

/** Every page of the navigation, in order. */
export const nav: NavEntry[] = navGroups.flatMap((g) => g.entries);

const matches = (path: string, prefix: string) =>
	prefix === '/' ? path === '/' : path === prefix || path.startsWith(prefix + '/');

function match(pathname: string): { entry: NavEntry; prefix: string } | null {
	let best: { entry: NavEntry; prefix: string } | null = null;
	for (const entry of nav) {
		for (const prefix of [entry.href, ...(entry.also ?? [])]) {
			if (matches(pathname, prefix) && (!best || prefix.length > best.prefix.length)) {
				best = { entry, prefix };
			}
		}
	}
	return best;
}

/** The href of the nav entry to highlight for a path, or null when none matches. */
export function activeHref(pathname: string): string | null {
	return match(pathname)?.entry.href ?? null;
}

/** Whether href is the page at pathname; the entries' list is also active on an entry's page. */
export function active(href: string, pathname: string): boolean {
	return activeHref(pathname) === href;
}

function decodeSegment(seg: string): string {
	try {
		return decodeURIComponent(seg);
	} catch {
		return seg;
	}
}

/** The top-bar breadcrumb for a path: the section, plus the item on detail pages. */
export function breadcrumbFor(pathname: string): Crumb[] {
	const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
	const m = match(path);
	if (!m) return [{ label: 'PulsarCatalog' }];

	const rest = path.slice(m.prefix.length).replace(/^\/+/, '');
	if (!rest) return [{ label: m.entry.label }];

	if (m.prefix === '/nuclei/templates') {
		// slug/path: the crumb is the path, as the source's own folders name it
		const [, ...path] = rest.split('/');
		const label = path.map(decodeSegment).join('/');
		return [{ label: m.entry.label, href: m.entry.href }, { label: label || decodeSegment(rest) }];
	}

	const id = decodeSegment(rest.split('/')[0]);
	let item = id;
	if (m.prefix === '/proposals') item = `Proposal #${id}`;
	else if (m.prefix === '/imports') item = `Import #${id}`;
	else if (m.prefix === '/security-lists') item = listTitle(id);

	return [{ label: m.entry.label, href: m.entry.href }, { label: item }];
}
