// Writes src/lib/secui/MANIFEST.sha256: one line per file of the folder except the manifest itself,
// "<sha256 hex>  <path relative to the folder>", sorted by path, LF endings. Plain Node, no dependency.
// Run it with `pnpm secui:manifest` after any change in the folder.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'lib', 'secui');
const files = readdirSync(dir, { recursive: true, withFileTypes: true })
	.filter((e) => e.isFile() && e.name !== 'MANIFEST.sha256' && e.name !== '.DS_Store')
	.map((e) => join(e.parentPath, e.name).slice(dir.length + 1).split('\\').join('/'))
	.sort();
const lines = files.map((f) => createHash('sha256').update(readFileSync(join(dir, f))).digest('hex') + '  ' + f);
writeFileSync(join(dir, 'MANIFEST.sha256'), lines.join('\n') + '\n');
console.log('secui: ' + files.length + ' files in MANIFEST.sha256');
