// Invariant: a client that keeps no cookies is sent into a flow (login, recovery, verification) at most once, then gets
// an error page it can leave by a click. Kratos answers its flow fetch 403 (CSRF cookie missing), and bouncing back to
// Kratos looped forever.

import { describe, test, beforeAll, afterAll, afterEach, vi } from 'vitest';
import assert from 'node:assert/strict';
import { getViteConfig } from 'astro/config';
import { createServer } from 'vite';

vi.setConfig({ hookTimeout: 60_000, testTimeout: 30_000 });

const FLOWS = ['login', 'recovery', 'verification'];

let server;
let container;
let pages;
let ErrorPage;

beforeAll(async () => {
  const inline = await getViteConfig({ server: { middlewareMode: true } })({ command: 'serve', mode: 'test' });
  // the page's dev branches (no flow redirect, static preview) would hide the redirect decision under test
  server = await createServer({ ...inline, define: { 'import.meta.env.DEV': false }, server: { middlewareMode: true, ws: false }, appType: 'custom', logLevel: 'silent' });
  const { experimental_AstroContainer: AstroContainer } = await server.ssrLoadModule('astro/container');
  pages = {};
  for (const flow of FLOWS) pages[flow] = (await server.ssrLoadModule(`/src/pages/auth/${flow}.astro`)).default;
  ErrorPage = (await server.ssrLoadModule('/src/pages/auth/error.astro')).default;
  container = await AstroContainer.create();
});

afterAll(async () => {
  if (server) await server.close();
});

afterEach(() => vi.unstubAllGlobals());

const FLOW_ID = '8d1b5c3e-0000-4000-8000-000000000001';

// Kratos as the portal sees it: a flow fetch without the anti-CSRF cookie is the documented security_csrf_violation 403.
function stubKratos() {
  vi.stubGlobal('fetch', async (input, init) => {
    const req = new Request(input, init);
    const { pathname } = new URL(req.url);
    if (/^\/self-service\/[a-z]+\/flows$/.test(pathname) && !/(^|;\s*)csrf_token_/.test(req.headers.get('cookie') ?? '')) {
      return Response.json({ error: { id: 'security_csrf_violation', code: 403, status: 'Forbidden' } }, { status: 403 });
    }
    return Response.json({ error: { code: 404 } }, { status: 404 });
  });
  vi.spyOn(console, 'error').mockImplementation(() => {});
}

// What a client does with no cookie jar, keeping nothing between requests; Kratos's own hop answers with a fresh flow id.
async function followCookieless(flow) {
  const seen = [];
  let path = `/auth/${flow}`;
  for (let hop = 0; hop < 12; hop++) {
    seen.push(path);
    if (path.startsWith(`/self-service/${flow}/browser`)) {
      path = `/auth/${flow}?flow=${FLOW_ID}`;
      continue;
    }
    const page = path.startsWith('/auth/error') ? ErrorPage : pages[flow];
    const res = await container.renderToResponse(page, { request: new Request(`http://localhost${path}`) });
    const next = res.headers.get('location');
    if (!next) return { res, seen };
    path = next;
  }
  return { res: null, seen };
}

describe.each(FLOWS)('/auth/%s', (flow) => {
  const intoFlow = (seen) => seen.filter((p) => p.startsWith(`/self-service/${flow}/browser`)).length;

  test('a cookieless client is sent into the flow once, then stops at an error page', async () => {
    stubKratos();
    const { res, seen } = await followCookieless(flow);
    assert.ok(intoFlow(seen) <= 1, `a cookieless client was sent into the ${flow} flow ${intoFlow(seen)} times: ${seen.join(' -> ')}`);
    assert.ok(res, `the redirects never ended: ${seen.join(' -> ')}`);
    assert.equal(res.status, 410);
    assert.match(await res.text(), /href="\/auth\/login"[^>]*>Start again/);
  });

  test('a client that holds the CSRF cookie is still sent back for a fresh flow', async () => {
    const request = new Request(`http://localhost/auth/${flow}?flow=${FLOW_ID}`, { headers: { cookie: 'csrf_token_abc=stale' } });
    vi.stubGlobal('fetch', async () => Response.json({ error: { id: 'security_csrf_violation' } }, { status: 403 }));
    const res = await container.renderToResponse(pages[flow], { request });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), `/self-service/${flow}/browser`);
  });
});
