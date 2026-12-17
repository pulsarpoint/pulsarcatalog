import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const dir = dirname(fileURLToPath(import.meta.url));

// What a file of this folder may import: svelte, SvelteKit's $app/navigation and $app/state,
// lucide icons, the shadcn primitives through $ui, and paths inside the folder. A test file may
// also import vitest and node's own modules.
function allowed(spec: string, test: boolean, from = ''): boolean {
	if (spec === 'svelte' || spec.startsWith('svelte/')) return true;
	if (spec === '$app/navigation' || spec === '$app/state') return true;
	if (spec.startsWith('@lucide/svelte/')) return true;
	if (/^\$ui\/[a-z-]+$/.test(spec)) return true;
	if (spec.startsWith('./')) {
		// a relative path must stay inside the folder (from: the importing file's folder, relative to it)
		const root = resolve('/r');
		const target = resolve(root, from, spec);
		return target === root || target.startsWith(root + sep);
	}
	if (test && (spec === 'vitest' || spec.startsWith('node:'))) return true;
	return false;
}

function specifiers(text: string): string[] {
	const out: string[] = [];
	for (const re of [/\b(?:import|export)\b[^'"`;]*?\bfrom\s*['"]([^'"]+)['"]/g, /\bimport\s*['"]([^'"]+)['"]/g, /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g]) {
		for (const m of text.matchAll(re)) out.push(m[1]);
	}
	return out;
}

describe('the imports of the secui folder', () => {
	it('are only the ones the apps share', () => {
		const files = readdirSync(dir, { recursive: true, withFileTypes: true })
			.filter((e) => e.isFile() && /\.(ts|js|mjs|svelte)$/.test(e.name) && e.name !== 'imports.test.ts') // this file holds import lines as sample text
			.map((e) => join(e.parentPath, e.name).slice(dir.length + 1));
		expect(files.length).toBeGreaterThan(0);
		const bad: string[] = [];
		for (const f of files) {
			for (const spec of specifiers(readFileSync(join(dir, f), 'utf8'))) {
				if (!allowed(spec, f.endsWith('.test.ts'), dirname(f))) bad.push(f + ': ' + spec);
			}
		}
		expect(bad).toEqual([]);
	});
	it('reads the specifiers of a file', () => {
		const text = "import a from 'svelte';\nimport {\n\tb\n} from '#lib/x.js';\nimport type { C } from './types';\nexport type { D } from '../y';\nimport '$ui/z';";
		expect(specifiers(text)).toEqual(['svelte', '#lib/x.js', './types', '../y', '$ui/z']);
		expect(allowed('#lib/x.js', false) || allowed('../y', false) || allowed('vitest', false)).toBe(false);
	});
	it('keeps a relative import inside the folder', () => {
		expect(allowed('./x', false)).toBe(true);
		expect(allowed('./sub/x', false)).toBe(true);
		expect(allowed('./../x', false)).toBe(false);
		expect(allowed('./a/../../x', false)).toBe(false);
		expect(allowed('./../secui/x', false)).toBe(false); // leaves the folder, even if it returns to a folder of the same name
		expect(allowed('./x', false, 'sub')).toBe(true);
		expect(allowed('../x', false, 'sub')).toBe(false); // '../' is not './'
		expect(allowed('./../../x', false, 'sub')).toBe(false);
	});
});
