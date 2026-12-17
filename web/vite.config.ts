/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// `make web-dev` talks to a running `pulsarcatalog serve` (PC_LISTEN 127.0.0.1:9020).
// $ui: the shadcn primitives, as the shared security views (src/lib/secui) import them (tsconfig.json has its paths)
export default defineConfig({
	resolve: { alias: { $ui: fileURLToPath(new URL('./src/lib/components/ui', import.meta.url)) } },
	test: { include: ['src/**/*.test.ts'] },
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Runes mode for the project, except for libraries.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// Embedded into the Go binary (internal/webui); every route is client-rendered from index.html.
			adapter: adapter({
				pages: '../internal/webui/dist',
				assets: '../internal/webui/dist',
				fallback: 'index.html',
				precompress: false,
				strict: true
			})
		})
	],
	server: {
		port: 5175,
		strictPort: true,
		proxy: { '/api': { target: 'http://127.0.0.1:9020', changeOrigin: false } }
	}
});
