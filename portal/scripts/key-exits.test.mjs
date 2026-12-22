// Invariant: a signed-in account with neither a passkey nor a password is always shown a way to add one: the login page
// sends it to Settings, and once the settings window has passed both pages name the exits instead of an ask it cannot answer.
// Also: the settings page marks its flow, and marks a save only for Kratos's own saved message, which the script relies on.

import { describe, test, beforeAll, afterAll, afterEach, vi } from 'vitest';
import assert from 'node:assert/strict';
import { getViteConfig } from 'astro/config';
import { createServer } from 'vite';
import { devSettings } from '../src/lib/settings-fixtures.ts';
import { identity, session, whoamiIdentity, withLookupSecret, withPasskey, withTotp, withWebauthnKey } from '../src/lib/test-builders.ts';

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
  // The e2e apps, where grafana-admin maps to a role above the entry one.
  (await server.ssrLoadModule('/src/lib/manifests.ts')).setContentDir(new URL('../../e2e/content', import.meta.url).pathname);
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
/** A whole settings flow for an account with no passkey, from the dev fixture `state`. */
function settingsFlow(state) {
  const { flow } = devSettings(state);
  return { ...flow, id: 'f', ui: { ...flow.ui, action: '/x', nodes: flow.ui.nodes.filter((n) => n.attributes.name !== 'passkey_remove') } };
}

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** Render a page as `who` sees it; `who` null is signed out, `lookup` the status of the admin identity read, `whoami` of the session read. */
async function visit(page, path, { who = null, flow, age = 0, lookup = 200, aal = 'aal1', whoami = 200 } = {}) {
  vi.stubGlobal('fetch', async (req) => {
    const { pathname } = new URL(String(req?.url ?? req));
    if (pathname.startsWith('/admin/identities/')) return json(lookup, lookup === 200 ? who : { error: { code: lookup } });
    if (pathname === '/sessions/whoami') {
      if (whoami !== 200) return json(whoami, { error: { code: whoami } });
      return who ? json(200, session(aal, ['code_recovery'], { identity: whoamiIdentity(who), authenticated_at: new Date(Date.now() - age * 60_000) })) : json(401, { error: { code: 401 } });
    }
    return flow ? json(200, flow) : json(404, { error: { code: 404 } });
  });
  vi.spyOn(console, 'error').mockImplementation(() => {});
  const container = await AstroContainer.create();
  const res = await container.renderToResponse(pages[page], { request: new Request(`http://localhost${path}`, { headers: { cookie: 'ory_kratos_session=x; csrf_token_a=b' } }) });
  return { status: res.status, to: res.headers.get('location'), html: await res.text() };
}

const bare = identity({ id: 'id-1', password: false, displayName: 'Ada L' });
const bareAdmin = identity({ id: 'id-1', password: false, displayName: 'Ada L', metadataAdmin: { admin: true } });
const SECOND_STEP = '/self-service/login/browser?aal=aal2&#38;refresh=true&#38;return_to=%2Fauth%2Fsettings';
const EXIT = 'data-testid="key-exits"';

/** The exits block: from its test id to the element that follows it on both pages. */
function exitsOf(html) {
  assert.ok(html.includes(EXIT), 'the exits are shown');
  const at = html.indexOf(EXIT);
  return html.slice(at, html.indexOf('</section>', at));
}

const hrefs = (block) => [...block.matchAll(/href="([^"]*)"/g)].map((m) => m[1].replaceAll('&amp;', '&#38;'));

function assertExits(html, { secondFactor }) {
  const block = exitsOf(html);
  assert.match(block, /Sign out here, then get a new code by email\./);
  assert.match(block, /Ask a household admin for a setup link\. It works without signing out\./);
  assert.match(block, /<form method="POST"[^>]*action="\/auth\/logout"/);
  assert.match(block, /name="csrf_token" value="[^"]{20,}"/);
  assert.equal(block.includes('Use your authenticator app or security key'), secondFactor);
  assert.deepEqual(hrefs(block), secondFactor ? [SECOND_STEP] : []);
}

/** Emailed codes and setup links are refused for an admin, so neither is promised and signing out is not offered. */
function assertAdminExits(html, { secondFactor }) {
  const block = exitsOf(html);
  assert.match(block, /Ask another household admin to remove your admin access, then send you a setup link\. If there is no other admin, ask whoever runs the server\./);
  assert.doesNotMatch(block, /by email|sign out|<form|<button/i);
  assert.equal(block.includes('Use your authenticator app or security key'), secondFactor);
  assert.deepEqual(hrefs(block), secondFactor ? [SECOND_STEP] : []);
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

  test.each([
    ['no second factor', bare, assertExits, false],
    ['an authenticator app', withTotp(bare), assertExits, true],
    ['an admin with no second factor', bareAdmin, assertAdminExits, false],
    ['an admin with an authenticator app', withTotp(bareAdmin), assertAdminExits, true],
    ['an admin with a security key', withWebauthnKey(bareAdmin), assertAdminExits, true],
  ])(
    'a refresh with no method shows the exits: %s',
    async (_label, who, expectExits, secondFactor) => {
      const flow = loginFlow([], { refresh: true });
      flow.ui.messages = [CONFIRM];
      const { status, html } = await visit('login', '/auth/login?flow=f', { who, flow, age: 6 });
      assert.equal(status, 200);
      expectExits(html, { secondFactor });
      assert.match(html, /<h1[^>]*>Add a passkey or a password<\/h1>/);
      assert.ok(!html.includes(CONFIRM.text), 'no ask it cannot answer');
      assert.ok(!html.includes('Use the passkey on this device'));
    },
  );

  test.each([['a member', withTotp(bare)], ['an admin', bareAdmin]])(
    'a refresh with no method and an unreadable identity (%s) promises nothing an admin would be refused',
    async (_label, who) => {
      const block = exitsOf((await visit('login', '/auth/login?flow=f', { who, flow: loginFlow([], { refresh: true }), lookup: 500 })).html);
      assert.match(block, /we could not look it up to say how to add one\. Try again in a minute\./);
      assert.deepEqual(hrefs(block), ['/auth/settings']);
      assert.doesNotMatch(block, /by email|setup link|sign out|<form|<button/i);
    },
  );
});

describe('/auth/settings', () => {
  const open = (who, { state = 'fresh', ...opts } = {}) => visit('settings', '/auth/settings?flow=f', { who, flow: settingsFlow(state), ...opts }).then((r) => r.html);
  const SENTENCE = 'Your apps open once you add a passkey or a password.';
  const KEEPER_SENTENCE = 'Your apps open once you add a passkey or a password, and an authenticator app or a security key.';
  const REAUTH = 'data-testid="reauth-notice"';
  const ADD_PASSKEY = 'name="passkey_register_trigger"';
  const PASSWORD_FIELD = 'name="password"';
  const REFRESH = '/self-service/login/browser?refresh=true';

  /** Settings methods the page can post, and the controls it offers for each. */
  const methods = (html) => [...new Set([...html.matchAll(/<input type="hidden" name="method" value="([^"]*)"/g)].map((m) => m[1]))].sort();
  const controls = (html) => [...html.matchAll(/name="((?:passkey|webauthn|totp|lookup_secret|password)[a-z_]*)"/g)].map((m) => m[1]);
  const CHANGE = /Add a security key|Add another security key|Set up authenticator app|Replace app|Remove app|Get backup codes|Make new codes|Turn off backup codes|Confirm it&#39;s you|Confirm it's you/;

  test.each([
    ['no second factor', bare, 'fresh', assertExits, false],
    ['an authenticator app, a security key and backup codes', withWebauthnKey(withTotp(bare)), 'enrolled', assertExits, true],
    ['codes made but not confirmed', withTotp(bare), 'codes-new', assertExits, true],
    ['a second step just saved', withTotp(bare), 'success', assertExits, true],
    ['an admin with no second factor', bareAdmin, 'fresh', assertAdminExits, false],
    ['an admin with an authenticator app', withTotp(bareAdmin), 'enrolled-admin', assertAdminExits, true],
  ])(
    'past the window with no passkey or password, the exits show, no settings form is offered, and the profile is plain text: %s',
    async (_label, who, state, expectExits, secondFactor) => {
      const html = await open(who, { state, age: 6 });
      expectExits(html, { secondFactor });
      assert.deepEqual(methods(html), []);
      assert.ok(!html.includes('action="/x"'), 'no form posts to the settings flow');
      assert.deepEqual(controls(html), []);
      assert.doesNotMatch(html, CHANGE);
      assert.doesNotMatch(html, /name="traits\.|Save profile|Save email/);
      assert.ok(!html.replaceAll('&#38;', '&').replaceAll('&amp;', '&').includes(REFRESH), 'no link to a refresh that offers nothing');
      for (const gone of [REAUTH, SENTENCE, KEEPER_SENTENCE]) assert.ok(!html.includes(gone), `${gone} is not shown`);
      // The profile is still readable, and what does not go through a settings flow stays.
      for (const [label, text] of [['Display name', 'Ada L'], ['Username', 'ada.lovelace'], ['Email', 'ada.lovelace@othala.test'], ['Recovery email', 'None yet.']]) {
        assert.match(html, new RegExp(`<h3>${label}</h3>\\s*<p>${text}</p>`));
      }
      for (const kept of ['action="/auth/avatar"', 'form="signout-form"']) assert.ok(html.includes(kept), `${kept} is shown`);
    },
  );

  test('past the window what is set up is still listed', async () => {
    const who = withWebauthnKey(withTotp(bare));
    const enrolled = await open(who, { state: 'enrolled', age: 6 });
    assert.match(enrolled, /<h3>Authenticator app<\/h3>\s*<p>On\.<\/p>/);
    assert.match(enrolled, /<h3>Security keys<\/h3>\s*<p>Keyring key\.<\/p>/);
    const none = await open(bare, { age: 6 });
    assert.match(none, /<h3>Authenticator app<\/h3>\s*<p>Not set up\.<\/p>/);
    assert.match(none, /<h3>Security keys<\/h3>\s*<p>None\.<\/p>/);
  });

  test('inside the window it says apps open once one is added, beside the forms that add it', async () => {
    const html = await open(bare, { age: 1 });
    for (const shown of [SENTENCE, ADD_PASSKEY, PASSWORD_FIELD, 'type="email"']) assert.ok(html.includes(shown), `${shown} is shown`);
    assert.deepEqual(methods(html), ['lookup_secret', 'passkey', 'password', 'profile', 'totp', 'webauthn']);
    assert.match(html, CHANGE);
    for (const absent of [EXIT, REAUTH]) assert.ok(!html.includes(absent), `${absent} is not shown`);
  });

  const elevated = identity({ id: 'id-1', password: false, metadataAdmin: { groups: ['grafana-admin'] } });
  test.each([
    ['an admin', bareAdmin, true],
    ['an elevated role', elevated, true],
    ['an admin with an authenticator app', withTotp(bareAdmin), false],
    ['an elevated role with a security key', withWebauthnKey(elevated), false],
  ])('inside the window the sentence names the second factor too when it is missing: %s', async (_label, who, named) => {
    const html = await open(who, { age: 1 });
    assert.equal(html.includes(KEEPER_SENTENCE), named);
    assert.equal(html.includes(SENTENCE), !named);
  });

  test.each([
    ['a password', identity({ id: 'id-1' }), 200],
    ['a passkey', withPasskey(bare), 200],
    ['an identity that could not be read', bare, 500],
  ])('past the window, an account with %s is asked to confirm as before', async (_label, who, lookup) => {
    const html = await open(who, { age: 6, lookup });
    for (const shown of [REAUTH, ADD_PASSKEY, PASSWORD_FIELD]) assert.ok(html.includes(shown), `${shown} is shown`);
    assert.deepEqual(methods(html), ['lookup_secret', 'passkey', 'password', 'profile', 'totp', 'webauthn']);
    for (const absent of [EXIT, SENTENCE]) assert.ok(!html.includes(absent), `${absent} is not shown`);
  });
});

describe('/auth/settings asks for the second step itself, so the step comes back to settings', () => {
  const STEP = '/self-service/login/browser?aal=aal2&return_to=%2Fauth%2Fsettings';
  const START = '/self-service/settings/browser';
  const keyed = identity({ id: 'id-1' });
  // An app-supplied return is ignored: the target is always this page.
  const ways = ['/auth/settings', '/auth/settings?flow=gone', '/auth/settings?return_to=https://elsewhere.example'];

  test.each([
    ['an authenticator app, no passkey or password', withTotp(bare), STEP],
    ['a password and a security key', withWebauthnKey(keyed), STEP],
    ['a password and backup codes only', withLookupSecret(keyed), STEP],
    ['a password only', keyed, START],
    ['a passkey only', withPasskey(bare), START],
  ])('an aal1 session, account with %s', async (_label, who, to) => {
    for (const way of ways) assert.equal((await visit('settings', way, { who })).to, to, way);
  });

  test('an aal2 session is not asked again', async () => {
    for (const way of ways) assert.equal((await visit('settings', way, { who: withTotp(keyed), aal: 'aal2' })).to, START, way);
  });

  test('a signed-out visit signs in first and comes back', async () => {
    assert.equal((await visit('settings', '/auth/settings')).to, '/auth/login?return_to=%2Fauth%2Fsettings');
  });

  // Kratos would answer that login with "already signed in" and send it straight back here, over and over.
  test('an unreadable session goes to sign in without a return here', async () => {
    for (const way of ways) assert.equal((await visit('settings', way, { who: keyed, whoami: 503 })).to, '/auth/login', way);
  });

  test.each(['avatar', 'passkey-name'])('POST /auth/%s ends on the settings page, refused or signed out', async (name) => {
    const { POST } = await server.ssrLoadModule(`/src/pages/auth/${name}.ts`);
    for (const who of [withTotp(keyed), null]) {
      vi.stubGlobal('fetch', async () => (who ? json(200, session('aal1', ['password'], { identity: whoamiIdentity(who) })) : json(401, {})));
      const request = new Request(`http://localhost/auth/${name}?return_to=/x`, { method: 'POST', body: new URLSearchParams({ csrf_token: 'stale', return_to: '/x' }) });
      const res = await POST({ request, cookies: { set() {} }, redirect: (to, status) => new Response(null, { status, headers: { location: to } }) });
      assert.deepEqual([res.status, res.headers.get('location')], [303, '/auth/settings']);
    }
  });
});

describe('/auth/settings marks what scripts/settings-enhance.ts reads', () => {
  test('the flow starts with no return_to, so Kratos sends a completed save back to that flow', async () => {
    assert.equal((await visit('settings', '/auth/settings', { who: bare })).to, '/self-service/settings/browser');
    assert.equal((await visit('settings', '/auth/settings?flow=gone', { who: bare })).to, '/self-service/settings/browser');
  });

  test.each([['success', true, 'Saved.'], ['welcome', false, 'signed in with your setup code'], ['fresh', false, 'Account']])('%s: marked as saved is %s', async (state, saved, shown) => {
    const { html } = await visit('settings', '/auth/settings?flow=f', { who: bare, flow: settingsFlow(state) });
    assert.match(html, /<div class="settings" data-flow="f"/);
    assert.ok(html.includes(shown), `${shown} is shown`);
    assert.equal(html.includes('data-flow-success'), saved);
  });
});

test('the signed-out home page links a code by email to recovery', async () => {
  assert.match((await visit('home', '/')).html, /<a href="\/auth\/recovery"[^>]*>get a code by email<\/a>/);
});
