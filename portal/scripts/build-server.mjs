// The server bundles, in ONE esbuild call with splitting, so code the entries share is emitted once as a chunk.
// Run by `npm run build` after `astro build`; output is ESM under dist/, and every entry is loaded by its path:
//   dist/server/listen.mjs         the listener (boot.ts); `node ./dist/server/listen.mjs`
//   dist/server/registrar.mjs      the registrar; listen.mjs imports it at runtime (kept external, so it stays its own entry)
//   dist/server/config.mjs         the config CLI (`node dist/server/config.mjs render|check|gen-secrets|check-ory`)
//   dist/server/manifest-lint.mjs  the manifest lint CLI
//   dist/otel.mjs                  the OpenTelemetry bootstrap, `NODE_OPTIONS=--import ./dist/otel.mjs`
// Shared code lands in dist/server/<name>-<hash>.mjs, beside the entries (the grep of `just boot` for `sharp` covers it).
// isomorphic-dompurify (jsdom) is the one external; ./entry.mjs is Astro's SSR bundle and ./registrar.mjs the entry above.
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';

const root = new URL('..', import.meta.url);

export const serverBuildOptions = {
  absWorkingDir: fileURLToPath(root),
  entryPoints: {
    'server/listen': 'src/server/boot.ts',
    'server/registrar': 'src/server/registrar.ts',
    'server/config': 'src/server/config-cli.ts',
    'server/manifest-lint': 'src/server/manifest-lint-cli.ts',
    otel: 'src/server/otel.mjs',
  },
  outdir: 'dist',
  // Chunks sit beside the entries: the externals ./entry.mjs and ./registrar.mjs are import paths esbuild leaves as written, so the
  // module that imports them (a chunk, since boot.ts loads listen.ts lazily) must be in dist/server.
  chunkNames: 'server/[name]-[hash]',
  outExtension: { '.js': '.mjs' },
  bundle: true,
  splitting: true,
  format: 'esm',
  platform: 'node',
  external: ['isomorphic-dompurify', './entry.mjs', './registrar.mjs'],
  // CommonJS packages inside the bundle call require(); give them one.
  banner: { js: 'import{createRequire}from"node:module";const require=createRequire(import.meta.url);' },
};

if (process.argv[1] === fileURLToPath(import.meta.url)) await build(serverBuildOptions);
