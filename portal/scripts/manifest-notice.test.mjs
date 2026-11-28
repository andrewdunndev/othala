// Invariant: a file the loaders drop is named with its reason in the admin notice; a clean catalog shows nothing.

import { test, beforeAll, afterAll, vi } from 'vitest';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { getViteConfig } from 'astro/config';
import { createServer } from 'vite';

// ws: false keeps Vite from binding its fixed HMR websocket port (24678), which parallel files collide on. beforeAll starts a real Vite dev server and compiles Astro components cold; that exceeds the 10s default hook limit on a
// loaded host, so this file raises its own limits (the global config stays at the defaults).
vi.setConfig({ hookTimeout: 60_000, testTimeout: 30_000 });

let server, AstroContainer, Notice, manifests, ctx, tiles;

beforeAll(async () => {
  const inline = await getViteConfig({ server: { middlewareMode: true } })({ command: 'serve', mode: 'test' });
  server = await createServer({ ...inline, server: { middlewareMode: true, ws: false }, appType: 'custom', logLevel: 'silent' });
  ({ experimental_AstroContainer: AstroContainer } = await server.ssrLoadModule('astro/container'));
  Notice = (await server.ssrLoadModule('/src/components/ManifestNotice.astro')).default;
  manifests = await server.ssrLoadModule('/src/lib/manifests.ts');
  ctx = await server.ssrLoadModule('/src/lib/admin-context.ts');
  tiles = await server.ssrLoadModule('/src/lib/tiles.ts');
});

afterAll(async () => {
  manifests?.setContentDir(undefined);
  if (server) await server.close();
});

const GOOD = 'presentation:\n  name: Good\n  url: https://good.example.test\n  access: [staff]\n';

async function render(files) {
  const root = mkdtempSync(join(tmpdir(), 'notice-'));
  const dir = join(root, 'apps');
  mkdirSync(dir);
  try {
    for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
    manifests.setContentDir(root);
    manifests.invalidateManifestCache();
    const health = ctx.adminHealth(tiles.loadTiles());
    const container = await AstroContainer.create();
    return await container.renderToString(Notice, { props: { health } });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test('a dropped manifest and a rejected sidecar are listed with their reasons', async () => {
  const html = await render({
    'good.yaml': GOOD,
    'broken.yaml': 'oidc: [unclosed\n',
    'open.yaml': 'presentation:\n  name: Open\n  access: [everyone]\n',
    'good.svg': '<html></html>',
  });
  assert.match(html, /<code[^>]*>broken\.yaml<\/code>/);
  assert.match(html, /<code[^>]*>open\.yaml<\/code>: [^<]*identity group/);
  assert.match(html, /<code[^>]*>good\.svg<\/code>: [^<]*&lt;svg&gt; root/);
});

test('a clean catalog renders nothing', async () => {
  assert.equal((await render({ 'good.yaml': GOOD, 'good.svg': '<svg viewBox="0 0 1 1"></svg>' })).trim(), '');
});

test('a parse failure lists one line of the error, not the source excerpt', async () => {
  const html = await render({ 'good.yaml': GOOD, 'broken.yaml': 'oidc: [unclosed\n' });
  assert.doesNotMatch(html, /unclosed/);
});
