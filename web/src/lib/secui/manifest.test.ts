import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const dir = dirname(fileURLToPath(import.meta.url));

const TEXT =
	'secui: the folder does not match its manifest (in PulsarCatalog run "pnpm secui:manifest"; in PulsarProtect copy the folder again, never edit it)';

// the same rule as web/scripts/secui-manifest.mjs: every file but the manifest, sorted by path
function actual(): Map<string, string> {
	const files = readdirSync(dir, { recursive: true, withFileTypes: true })
		.filter((e) => e.isFile() && e.name !== 'MANIFEST.sha256' && e.name !== '.DS_Store')
		.map((e) => join(e.parentPath, e.name).slice(dir.length + 1).split('\\').join('/'))
		.sort();
	return new Map(files.map((f) => [f, createHash('sha256').update(readFileSync(join(dir, f))).digest('hex')]));
}

function listed(): Map<string, string> {
	const out = new Map<string, string>();
	for (const line of readFileSync(join(dir, 'MANIFEST.sha256'), 'utf8').split('\n')) {
		if (line === '') continue;
		const m = /^([0-9a-f]{64} {2})(.+)$/.exec(line);
		if (m) out.set(m[2], m[1].slice(0, 64));
	}
	return out;
}

describe('the secui manifest', () => {
	it('lists every file of the folder with its hash', () => {
		const now = actual();
		const was = listed();
		const differ = [...now.keys()].filter((f) => was.has(f) && was.get(f) !== now.get(f));
		const missing = [...was.keys()].filter((f) => !now.has(f));
		const extra = [...now.keys()].filter((f) => !was.has(f));
		const problems = [
			...differ.map((f) => 'differs: ' + f),
			...missing.map((f) => 'missing: ' + f),
			...extra.map((f) => 'extra: ' + f)
		];
		expect(problems, TEXT).toEqual([]);
	});
});
