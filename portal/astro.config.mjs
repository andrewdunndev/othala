import { defineConfig } from 'astro/config';
import node from '@astrojs/node';

// Astro 6: Node standalone SSR — the portal ships as a container that serves
// itself, with no separate web server in front of the Node process.
//
// `output: 'server'` ships SSR-by-default. Pages opt OUT of SSR with
// `export const prerender = true`. Static assets and prerendered HTML
// land in `dist/client/`; the SSR build emits `dist/server/entry.mjs`.
//
// D-listener (CU1 item 4): standalone mode's entry.mjs EXPORTS a Node
// `handler` (the adapter declares exports ['handler','startServer','options'])
// but also AUTO-BINDS its own server on import. `src/server/listen.ts`
// (bundled into dist by the build, behind boot.ts) sets ASTRO_NODE_AUTOSTART=disabled before
// importing entry.mjs — which makes the adapter's start() a no-op — then
// serves the exported `handler` on the PUBLIC port and stands up a SEPARATE
// internal-network admin listener (PORTAL_ADMIN_BIND_HOST) (http.createServer) in the same process. Only
// listen.mjs binds sockets. The admin port never delegates to `handler`, so
// the two muxes stay disjoint. (Middleware mode would also export a bare
// handler; standalone is kept because the rest of the build/runtime tooling
// already targets it and the autostart switch is a clean, documented hook.)
//
// We do NOT use Astro's Sessions API. Identity sessions live in the
// Kratos cookie on `.dunn.dev`, not in any Astro-managed store.

// security.allowedDomains — HOST-AGNOSTIC by design. We pass a single empty
// pattern `[{}]`, which matchPattern() treats as a match-anything wildcard
// (an undefined hostname/protocol/port/pathname each short-circuits to true,
// see @astrojs/internal-helpers matchHostname/matchPattern). This makes the
// node adapter (trustProxy:true) TRUST whatever host Caddy forwards in
// X-Forwarded-Host and resolve `Astro.url.origin` to it.
//
// The `{}` wildcard does NOT disable the origin check. Astro's checkOrigin
// (core/app/origin-check.ts) refuses an unsafe form POST whose Sec-Fetch-Site
// is cross-site or same-site, or, without Sec-Fetch-Site, whose Origin differs
// from `url.origin`, the real forwarded host here. Same-origin POSTs pass; e2e
// F2/F3/H1-H3 pin the 403.
//
// NOTE: an EMPTY list `[]` is NOT equivalent — validateHost/
// validateForwardedHeaders bail when allowedDomains.length === 0, the host
// falls back to "localhost", and every legitimate same-origin POST then 403s.
// The list must contain the wildcard entry.
const allowedDomains = [{}];

export default defineConfig({
  output: 'server',
  // The dev toolbar is dev-only (production builds never ship it); off here so it never overlays the page in previews.
  devToolbar: { enabled: false },
  // trustProxy: Caddy sets X-Forwarded-For; with trustProxy the adapter
  // resolves ctx.clientAddress from XFF rather than the raw TCP socket
  // (which is always the Caddy container IP, collapsing all users to one
  // rate-limit bucket).
  // DOS-3: default bodySizeLimit is 1 GiB; cap at 256 KiB (262144 bytes) so a
  // flood of large POST bodies cannot exhaust heap before rate-limiting fires.
  adapter: node({ mode: 'standalone', trustProxy: true, bodySizeLimit: 262144 }),
  integrations: [],
  // The build bundles every dependency into dist/, so the image prunes to the one package that cannot be bundled:
  // jsdom, which isomorphic-dompurify loads, reads its own xhr-sync-worker.js from disk at run time. `astro dev` and
  // the tests' dev server keep node_modules external: Vite cannot inline CommonJS ones there.
  vite: {
    plugins: [{ name: 'bundle-server', config: (_, { command }) => (command === 'build' ? { ssr: { noExternal: true, external: ['isomorphic-dompurify'] } } : {}) }],
  },
  image: { endpoint: { route: '/_image', entrypoint: './src/server/no-image-endpoint.ts' } },
  security: {
    // Host-agnostic wildcard — see the allowedDomains comment above. Keeps
    // checkOrigin meaningful behind a trustProxy reverse proxy WITHOUT baking
    // any host into the image.
    allowedDomains,
  },
});
