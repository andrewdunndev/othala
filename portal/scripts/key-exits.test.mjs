// Invariant: a signed-in account with neither a passkey nor a password is always shown a way to add one: the login page
// sends it to Settings, and once the settings window has passed both pages name the exits instead of an ask it cannot answer.

import { describe, test, beforeAll, afterAll, afterEach, vi } from 'vitest';
import assert from 'node:assert/strict';
import { getViteConfig } from 'astro/config';
import { createServer } from 'vite';
import { identity, session, whoamiIdentity, withPasskey, withTotp } from '../src/lib/test-builders.ts';

vi.setConfig({ hookTimeout: 60_000, testTimeout: 30_000 });
process.env.CSRF_SECRET ??= 'test-secret-must-be-at-least-32-chars-long!!';

let server;
let AstroContainer;
const pages = {};

beforeAll(async () => {
  const inline = await getViteConfig({ server: { middlewareMode: true } })({ command: 'serve', mode: 'test' });
  // The image keeps the shipped policy at POLICY_DIR; here it is this checkout's.
  const policy = {
    name: 'checkout-policy',
    enforce: 'pre',
    transform: (code, id) => (id.endsWith('/src/lib/constants.ts') ? code.replace("'/usr/share/othala'", JSON.stringify(new URL('../..', import.meta.url).pathname)) : undefined),
  };
  server = await createServer({ ...inline, plugins: [...(inline.plugins ?? []), policy], define: { 'import.meta.env.DEV': false }, server: { middlewareMode: true, ws: false }, appType: 'custom', logLevel: 'silent' });
  ({ experimental_AstroContainer: AstroContainer } = await server.ssrLoadModule('astro/container'));
  for (const [name, path] of Object.entries({ login: 'auth/login', settings: 'auth/settings', home: 'index' })) {
    pages[name] = (await server.ssrLoadModule(`/src/pages/${path}.astro`)).default;
  }
});

afterAll(async () => {
  if (server) await server.close();
});

afterEach(() => vi.unstubAllGlobals());

const input = (group, name, type, value) => ({ type: 'input', group, attributes: { name, type, value, node_type: 'input' }, messages: [], meta: {} });
const CSRF = input('default', 'csrf_token', 'hidden', 't');
const PASSWORD = [input('password', 'identifier', 'text'), input('password', 'password', 'password'), input('password', 'method', 'submit', 'password')];
const PASSKEY = [input('passkey', 'passkey_login_trigger', 'button', '')];
const CONFIRM = { id: 1010003, type: 'info', text: 'Please confirm this action by verifying that it is you.' };

const loginFlow = (nodes, over = {}) => ({ id: 'f', type: 'browser', requested_aal: 'aal1', refresh: false, ui: { action: '/x', method: 'POST', nodes: [CSRF, ...nodes], messages: [] }, ...over });
const settingsFlow = {
  id: 'f', type: 'browser', state: 'show_form',
  ui: { action: '/x', method: 'POST', messages: [], nodes: [CSRF, input('password', 'password', 'password'), input('password', 'method', 'submit', 'password'), input('passkey', 'passkey_register_trigger', 'button', '')] },
};

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** Render a page as `who` sees it; `who` null is signed out, `lookup` the status of the admin identity read. */
async function visit(page, path, { who = null, flow, age = 0, lookup = 200 } = {}) {
  vi.stubGlobal('fetch', async (req) => {
    const { pathname } = new URL(String(req?.url ?? req));
    if (pathname.startsWith('/admin/identities/')) return json(lookup, lookup === 200 ? who : { error: { code: lookup } });
    if (pathname === '/sessions/whoami') {
      return who ? json(200, session('aal1', ['code_recovery'], { identity: whoamiIdentity(who), authenticated_at: new Date(Date.now() - age * 60_000) })) : json(401, { error: { code: 401 } });
    }
    return flow ? json(200, flow) : json(404, { error: { code: 404 } });
  });
  vi.spyOn(console, 'error').mockImplementation(() => {});
  const container = await AstroContainer.create();
  const res = await container.renderToResponse(pages[page], { request: new Request(`http://localhost${path}`, { headers: { cookie: 'ory_kratos_session=x; csrf_token_a=b' } }) });
  return { status: res.status, to: res.headers.get('location'), html: await res.text() };
}

const bare = identity({ id: 'id-1', password: false });
const SECOND_STEP = '/self-service/login/browser?aal=aal2&#38;refresh=true&#38;return_to=%2Fauth%2Fsettings';
const EXIT = 'data-testid="key-exits"';

function assertExits(html, { secondFactor }) {
  assert.ok(html.includes(EXIT), 'the exits are shown');
  const block = html.slice(html.indexOf(EXIT), html.indexOf('</form>', html.indexOf(EXIT)));
  assert.match(block, /Sign out here, then get a new code by email\./);
  assert.match(block, /Ask a household admin for a setup link\. It works without signing out\./);
  assert.match(block, /<form method="POST"[^>]*action="\/auth\/logout"/);
  assert.match(block, /name="csrf_token" value="[^"]{20,}"/);
  assert.equal(block.includes('Use your authenticator app or security key'), secondFactor);
  assert.equal(/href="([^"]*)"/.exec(block)?.[1].replaceAll('&amp;', '&#38;'), secondFactor ? SECOND_STEP : undefined);
}

describe('/auth/login with no flow', () => {
  test.each([
    ['no passkey or password', bare, '/auth/settings'],
    ['no passkey or password, an authenticator app', withTotp(bare), '/auth/settings'],
    ['credentials the read did not carry', { ...identity({ id: 'id-1' }), credentials: undefined }, '/auth/settings'],
    ['a password', identity({ id: 'id-1' }), '/self-service/login/browser?return_to=%2Fx'],
    ['a passkey', withPasskey(bare), '/self-service/login/browser?return_to=%2Fx'],
    ['a password and an authenticator app', withTotp(identity({ id: 'id-1' })), '/self-service/login/browser?aal=aal2&return_to=%2Fx'],
    ['no session', null, '/self-service/login/browser?return_to=%2Fx'],
  ])('a live session, account with %s', async (_label, who, to) => {
    assert.deepEqual(await visit('login', '/auth/login?return_to=/x', { who }).then((r) => [r.status, r.to]), [302, to]);
  });

  test('a failed identity read keeps the plain flow', async () => {
    assert.equal((await visit('login', '/auth/login?return_to=/x', { who: bare, lookup: 500 })).to, '/self-service/login/browser?return_to=%2Fx');
  });

  test('an asked-for second step is not diverted, so settings\' own aal2 ask cannot loop', async () => {
    assert.equal((await visit('login', '/auth/login?aal=aal2', { who: withTotp(bare) })).to, '/self-service/login/browser?aal=aal2');
    const totp = loginFlow([input('totp', 'totp_code', 'text'), input('totp', 'method', 'submit', 'totp')], { requested_aal: 'aal2' });
    const { status, html } = await visit('login', '/auth/login?flow=f', { who: withTotp(bare), flow: totp });
    assert.equal(status, 200);
    assert.match(html, /name="totp_code"/);
  });
});

describe('/auth/login flows', () => {
  const link = '<a href="/auth/recovery">Get a code by email</a>';

  test('an ordinary sign-in offers a code by email outside the closed password section', async () => {
    const { html } = await visit('login', '/auth/login?flow=f', { flow: loginFlow([...PASSKEY, ...PASSWORD]) });
    assert.ok(html.includes(link));
    assert.ok(html.indexOf(link) > html.lastIndexOf('</details>'), 'outside the disclosure');
    assert.ok(!html.includes(EXIT));
  });

  test('a refresh and a second step do not offer it', async () => {
    const refresh = loginFlow(PASSWORD, { refresh: true });
    const aal2 = loginFlow([input('totp', 'totp_code', 'text')], { requested_aal: 'aal2' });
    for (const flow of [refresh, aal2]) {
      const { html } = await visit('login', '/auth/login?flow=f', { who: withTotp(identity({ id: 'id-1' })), flow });
      assert.match(html, /name="(password|totp_code)"/);
      assert.ok(!html.includes(link));
      assert.ok(!html.includes(EXIT));
    }
  });

  test.each([['no second factor', bare, false], ['an authenticator app', withTotp(bare), true]])(
    'a refresh with no method shows the exits: %s',
    async (_label, who, secondFactor) => {
      const flow = loginFlow([], { refresh: true });
      flow.ui.messages = [CONFIRM];
      const { status, html } = await visit('login', '/auth/login?flow=f', { who, flow, age: 6 });
      assert.equal(status, 200);
      assertExits(html, { secondFactor });
      assert.match(html, /<h1[^>]*>Sign in again<\/h1>/);
      assert.ok(!html.includes(CONFIRM.text), 'no ask it cannot answer');
      assert.ok(!html.includes('Use the passkey on this device'));
    },
  );

  test('a refresh with no method and an unreadable identity still names the two exits that need no lookup', async () => {
    const { html } = await visit('login', '/auth/login?flow=f', { who: withTotp(bare), flow: loginFlow([], { refresh: true }), lookup: 500 });
    assertExits(html, { secondFactor: false });
  });
});

describe('/auth/settings', () => {
  const open = (who, opts) => visit('settings', '/auth/settings?flow=f', { who, flow: settingsFlow, ...opts }).then((r) => r.html);
  const SENTENCE = 'Your apps open once you add a passkey or a password.';
  const REAUTH = 'data-testid="reauth-notice"';
  const ADD_PASSKEY = 'name="passkey_register_trigger"';
  const PASSWORD_FIELD = 'name="password"';

  test.each([['no second factor', bare, false], ['an authenticator app', withTotp(bare), true]])(
    'past the window with no passkey or password, the exits replace what Kratos would refuse: %s',
    async (_label, who, secondFactor) => {
      const html = await open(who, { age: 6 });
      assertExits(html, { secondFactor });
      for (const gone of [REAUTH, ADD_PASSKEY, PASSWORD_FIELD, SENTENCE]) assert.ok(!html.includes(gone), `${gone} is not shown`);
    },
  );

  test('inside the window it says apps open once one is added, beside the forms that add it', async () => {
    const html = await open(bare, { age: 1 });
    for (const shown of [SENTENCE, ADD_PASSKEY, PASSWORD_FIELD]) assert.ok(html.includes(shown), `${shown} is shown`);
    for (const absent of [EXIT, REAUTH]) assert.ok(!html.includes(absent), `${absent} is not shown`);
  });

  test.each([
    ['a password', identity({ id: 'id-1' }), 200],
    ['a passkey', withPasskey(bare), 200],
    ['an identity that could not be read', bare, 500],
  ])('past the window, an account with %s is asked to confirm as before', async (_label, who, lookup) => {
    const html = await open(who, { age: 6, lookup });
    for (const shown of [REAUTH, ADD_PASSKEY, PASSWORD_FIELD]) assert.ok(html.includes(shown), `${shown} is shown`);
    for (const absent of [EXIT, SENTENCE]) assert.ok(!html.includes(absent), `${absent} is not shown`);
  });
});

test('the signed-out home page links a code by email to recovery', async () => {
  assert.match((await visit('home', '/')).html, /<a href="\/auth\/recovery"[^>]*>get a code by email<\/a>/);
});
