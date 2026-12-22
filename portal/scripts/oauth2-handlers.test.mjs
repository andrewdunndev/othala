// Invariant: login and consent admit only gated members; denials are opaque to clients and logged server-side.

import { test, describe, it, expect, vi } from 'vitest';
import assert from 'node:assert/strict';
import { handleLogin, promptIsNone, loginRememberFor, handleConsent, handleConsentPost, handleLogout, buildLoginReturnTo } from '../src/lib/oauth2-handlers.ts';
// The default slide would call Kratos; each test below that exercises it injects its own.
vi.mock('../src/lib/session-slide.ts', () => ({ slide: async (s) => ({ session: s, setCookie: [] }) }));
import { describeScopeList, SCOPE_DESCRIPTIONS } from '../src/lib/scope-descriptions.ts';
import { parseManifest } from '../src/lib/manifests.ts';
import { signToken, _resetForTests } from '../src/lib/csrf.ts';
import { deepMergeClaims } from '../src/lib/claims.ts';
import { publicUrl } from '../src/lib/config.ts';
import {
  identity, session, whoamiIdentity, withCredentials, avatarOf,
  oauth2LoginRequest, oauth2ConsentRequest, oauth2LogoutRequest,
} from '../src/lib/test-builders.ts';

if (!process.env.CSRF_SECRET) {
  process.env.CSRF_SECRET = 'test-secret-must-be-at-least-32-chars-long!!';
}

function activeMember(overrides = {}) {
  return {
    ...identity({ id: 'id-1', username: 'ada', email: 'a@othala.test', displayName: 'Ada', metadataAdmin: { groups: ['grafana-access'] } }),
    ...overrides,
  };
}

function stubOAuth2(over = {}) {
  const calls = { acceptLogin: 0, rejectLogin: 0, acceptConsent: 0, rejectConsent: 0, acceptLogout: 0 };
  const api = {
    getOAuth2LoginRequest: over.getOAuth2LoginRequest
      ?? (async () => oauth2LoginRequest({ skip: true, subject: 'id-1' })),
    getOAuth2ConsentRequest: over.getOAuth2ConsentRequest
      ?? (async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', requested_scope: ['email', 'profile'] })),
    getOAuth2LogoutRequest: over.getOAuth2LogoutRequest
      ?? (async () => oauth2LogoutRequest({ subject: 'id-1' })),
    acceptOAuth2LoginRequest: async (p) => { calls.acceptLogin++; calls.acceptLoginBody = p.acceptOAuth2LoginRequest; return { redirect_to: 'https://sso.othala.test/after-login' }; },
    rejectOAuth2LoginRequest: async (p) => { calls.rejectLogin++; calls.rejectLoginError = p.rejectOAuth2Request?.error; calls.rejectLoginReason = p.rejectOAuth2Request?.error_description; calls.rejectLoginStatus = p.rejectOAuth2Request?.status_code; return { redirect_to: 'https://sso.othala.test/login-rejected' }; },
    acceptOAuth2ConsentRequest: async (p) => { calls.acceptConsent++; calls.acceptConsentBody = p.acceptOAuth2ConsentRequest; return { redirect_to: 'https://sso.othala.test/after-consent' }; },
    rejectOAuth2ConsentRequest: async (p) => {
      calls.rejectConsent++;
      calls.rejectConsentError = p.rejectOAuth2Request?.error;
      calls.rejectConsentReason = p.rejectOAuth2Request?.error_description;
      calls.rejectConsentStatus = p.rejectOAuth2Request?.status_code;
      if (over.rejectConsentThrows) throw new Error('hydra down');
      return { redirect_to: 'https://sso.othala.test/consent-rejected' };
    },
    acceptOAuth2LogoutRequest: async () => { calls.acceptLogout++; return { redirect_to: 'https://sso.othala.test/after-logout' }; },
    revokeOAuth2LoginSessions: over.revokeOAuth2LoginSessions
      ?? (async (p) => { calls.revokeLoginSessions = (calls.revokeLoginSessions ?? []).concat([p]); }),
  };
  return { api, calls };
}

function defaultSession(overrides = {}) {
  return async () => session('aal1', ['password'], { identity: whoamiIdentity(activeMember()), ...overrides });
}

test('buildLoginReturnTo is a RELATIVE path (no scheme/host)', () => {
  const r = buildLoginReturnTo('lc');
  assert.equal(r, '/oauth2/login?login_challenge=lc');
  assert.ok(r.startsWith('/') && !r.includes('://'));
});

test('login accepts an active member (skip path)', async () => {
  const { api, calls } = stubOAuth2();
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession(),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
  assert.equal(calls.acceptLogin, 1);
  assert.equal(calls.rejectLogin, 0);
});

test('login REJECTS when missing the access group — opaque error_description, real reason logged', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/login-rejected');
    assert.equal(calls.acceptLogin, 0);
    assert.equal(calls.rejectLoginReason, 'access_denied', 'error_description must be opaque');
    assert.equal(calls.rejectLoginStatus, 403);
    const logged = warnArgs.find((a) => a[0].includes('oauth2/login'));
    assert.ok(logged, 'console.warn must be called for denied login');
    assert.match(logged[1].reason, /access group\(s\): grafana-access/, 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('login REJECTS when identity state is inactive — opaque error_description, real reason logged', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ state: 'inactive' }),
      getSession: defaultSession(),
    });
    assert.equal(res.status, 302);
    assert.equal(calls.rejectLoginReason, 'access_denied', 'error_description must be opaque');
    assert.equal(calls.rejectLoginStatus, 403);
    const logged = warnArgs.find((a) => a[0].includes('oauth2/login'));
    assert.ok(logged, 'console.warn must be called for denied login');
    assert.equal(logged[1].reason, 'identity not active', 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('login REJECTS when identity lookup fails (fail-closed) — opaque error_description', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => { throw new Error('kratos down'); },
      getSession: defaultSession(),
    });
    assert.equal(res.status, 302);
    assert.equal(calls.rejectLoginReason, 'access_denied', 'error_description must be opaque');
    assert.equal(calls.rejectLoginStatus, 403);
    const logged = warnArgs.find((a) => a[0].includes('oauth2/login'));
    assert.ok(logged, 'console.warn must be called for denied login');
    assert.equal(logged[1].reason, 'identity lookup failed', 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('login bounces to RELATIVE return_to when not authenticated (skip=false, no session)', async () => {
  const { api } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest(),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getSession: async () => null,
  });
  assert.equal(res.status, 302);
  const loc = res.headers.get('location');
  const u = new URL(loc, 'https://sso.othala.test');
  assert.equal(u.pathname, '/auth/login');
  assert.equal(u.searchParams.get('return_to'), '/oauth2/login?login_challenge=lc');
});

test('login 400 on missing challenge', async () => {
  const res = await handleLogin(new Request('https://x/oauth2/login'), {});
  assert.equal(res.status, 400);
});

const FRESH = async () => oauth2LoginRequest();

for (const [branch, getReq] of [['skip', undefined], ['fresh', FRESH]]) {
  test(`login (${branch}) steps an aal1 totp holder up to aal2 and never accepts`, async () => {
    const { api, calls } = stubOAuth2(getReq ? { getOAuth2LoginRequest: getReq } : {});
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.status, 302);
    const u = new URL(res.headers.get('location'), 'https://sso.othala.test');
    assert.equal(u.pathname, '/auth/login');
    assert.equal(u.searchParams.get('aal'), 'aal2');
    assert.equal(u.searchParams.get('return_to'), '/oauth2/login?login_challenge=lc');
    assert.equal(calls.acceptLogin, 0);
    assert.equal(calls.rejectLogin, 0);
  });

  test(`login (${branch}) steps an aal1 admin-marked identity up even without a second factor`, async () => {
    const { api, calls } = stubOAuth2(getReq ? { getOAuth2LoginRequest: getReq } : {});
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ metadata_admin: { groups: ['grafana-access'], admin: true } }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(new URL(res.headers.get('location'), 'https://x').searchParams.get('aal'), 'aal2');
    assert.equal(calls.acceptLogin, 0);
  });

  test(`login (${branch}) accepts an aal2 session with acr aal2`, async () => {
    const { api, calls } = stubOAuth2(getReq ? { getOAuth2LoginRequest: getReq } : {});
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials }),
      getSession: defaultSession({ authenticator_assurance_level: 'aal2' }),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
    assert.equal(calls.acceptLogin, 1);
    assert.equal(calls.acceptLoginBody.acr, 'aal2');
  });

  test(`login (${branch}) accepts a passkey-only aal1 session without step-up`, async () => {
    const { api, calls } = stubOAuth2(getReq ? { getOAuth2LoginRequest: getReq } : {});
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'passkey', 'lookup_secret').credentials }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
    assert.equal(calls.acceptLogin, 1);
    assert.equal(calls.acceptLoginBody.acr, 'aal1');
  });

  test(`login (${branch}) accepts a password member whose webauthn entry holds no keys`, async () => {
    const { api, calls } = stubOAuth2(getReq ? { getOAuth2LoginRequest: getReq } : {});
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({
        credentials: {
          password: { type: 'password', identifiers: ['a'], config: { hashed_password: '$argon2id$x' } },
          webauthn: { type: 'webauthn', identifiers: ['a'], config: {} },
        },
      }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
    assert.equal(calls.acceptLogin, 1);
    assert.equal(calls.acceptLoginBody.acr, 'aal1');
  });
}

const ago = (s) => new Date(Date.now() - s * 1000);

const FRESHNESS = [
  ['prompt=login with a 1h-old session', 'prompt=login', 3600, 'refresh'],
  ['prompt=login inside the 30s window', 'prompt=login', 5, 'accept'],
  ['prompt=consent login with a 1h-old session', 'prompt=consent+login', 3600, 'refresh'],
  ['prompt=login without authenticated_at', 'prompt=login', null, 'refresh'],
  ['prompt=login outranks a generous max_age', 'prompt=login&max_age=3600', 60, 'refresh'],
  ['max_age=60 with a 2h-old session', 'max_age=60', 7200, 'refresh'],
  ['max_age=3600 with a 10s-old session', 'max_age=3600', 10, 'accept'],
  ['max_age=5 with a 20s-old session (30s floor)', 'max_age=5', 20, 'accept'],
  ['a malformed max_age', 'max_age=1e2', 7200, 'accept'],
  ['a negative max_age', 'max_age=-1', 7200, 'accept'],
  ['no prompt or max_age', '', 7200, 'accept'],
  ['prompt=none with a stale max_age', 'prompt=none&max_age=60', 7200, 'login_required'],
];

for (const [branch, skip] of [['skip', { skip: true, subject: 'id-1' }], ['fresh', {}]]) {
  const asking = (query) => async () =>
    oauth2LoginRequest({ ...skip, request_url: `https://hydra.othala.test/oauth2/auth?client_id=grafana&${query}` });

  for (const [name, query, age, expected] of FRESHNESS) {
    test(`login (${branch}) ${name}: ${expected}`, async () => {
      const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: asking(query) });
      const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
        oauth2: api,
        getIdentity: async () => activeMember(),
        getSession: defaultSession({ authenticated_at: age === null ? undefined : ago(age) }),
        manifest: () => loadManifest('grafana'),
      });
      assert.equal(res.status, 302);
      const u = new URL(res.headers.get('location'), 'https://sso.othala.test');
      if (expected === 'accept') {
        assert.equal(u.href, 'https://sso.othala.test/after-login');
        assert.equal(calls.acceptLogin, 1);
        return;
      }
      assert.equal(calls.acceptLogin, 0);
      if (expected === 'refresh') {
        assert.equal(u.pathname, '/auth/login');
        assert.equal(u.searchParams.get('refresh'), 'true');
        assert.equal(u.searchParams.get('return_to'), '/oauth2/login?login_challenge=lc');
        assert.equal(calls.rejectLogin, 0);
      } else {
        assert.equal(u.href, 'https://sso.othala.test/login-rejected');
        assert.equal(calls.rejectLoginError, 'login_required');
        assert.equal(calls.rejectLoginStatus, 400);
      }
    });
  }

  test(`login (${branch}) rejects a denied member with a stale session instead of refreshing`, async () => {
    const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: asking('prompt=login') });
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }),
      getSession: defaultSession({ authenticated_at: ago(3600) }),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/login-rejected');
    assert.equal(calls.rejectLoginReason, 'access_denied');
    assert.equal(calls.rejectLoginStatus, 403);
  });

  test(`login (${branch}) refreshes a stale aal1 totp holder before any step-up`, async () => {
    const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: asking('prompt=login') });
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials }),
      getSession: defaultSession({ authenticated_at: ago(3600) }),
      manifest: () => loadManifest('grafana'),
    });
    const u = new URL(res.headers.get('location'), 'https://sso.othala.test');
    assert.equal(u.searchParams.get('refresh'), 'true');
    assert.equal(u.searchParams.get('aal'), null);
    assert.equal(calls.acceptLogin, 0);
  });
}

const IN_20_DAYS = () => new Date(Date.now() + 20 * 86_400_000);

test('login (fresh) remembers the login until the Kratos session expires, without renewing', async () => {
  const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: FRESH });
  await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession({ expires_at: IN_20_DAYS() }),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(calls.acceptLogin, 1);
  assert.equal(calls.acceptLoginBody.remember, true);
  assert.ok(Math.abs(calls.acceptLoginBody.remember_for - 20 * 86_400) <= 2, `remember_for ${calls.acceptLoginBody.remember_for}`);
  assert.equal(calls.acceptLoginBody.extend_session_lifespan, undefined);
});

test('login (skip) re-accepts with remember and renews the remembered login', async () => {
  const { api, calls } = stubOAuth2();
  await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession({ expires_at: IN_20_DAYS() }),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(calls.acceptLogin, 1);
  assert.equal(calls.acceptLoginBody.remember, true);
  assert.ok(Math.abs(calls.acceptLoginBody.remember_for - 20 * 86_400) <= 2, `remember_for ${calls.acceptLoginBody.remember_for}`);
  assert.equal(calls.acceptLoginBody.extend_session_lifespan, true);
});

test('loginRememberFor never outlives a session with no expires_at', () => {
  const s = session('aal1', ['password'], { expires_at: undefined });
  assert.equal(loginRememberFor(s), 1);
});

test('loginRememberFor rounds up and reads a string expires_at', () => {
  const now = Date.UTC(2026, 0, 1);
  assert.equal(loginRememberFor(session('aal1', ['password'], { expires_at: new Date(now + 1500) }), now), 2);
  assert.equal(loginRememberFor({ ...session(), expires_at: new Date(now + 3_600_000).toISOString() }, now), 3600);
});

test('loginRememberFor never returns less than one second', () => {
  const now = Date.UTC(2026, 0, 1);
  assert.equal(loginRememberFor(session('aal1', ['password'], { expires_at: new Date(now) }), now), 1);
  assert.equal(loginRememberFor(session('aal1', ['password'], { expires_at: new Date(now - 5000) }), now), 1);
});

test('consent accepts an active member and grants scope + injects id_token', async () => {
  const { api, calls } = stubOAuth2();
  const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession(),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-consent');
  assert.deepEqual(calls.acceptConsentBody.grant_scope, ['email', 'profile']);
  assert.equal(calls.acceptConsentBody.session.id_token.email, 'a@othala.test');
  assert.equal('groups' in calls.acceptConsentBody.session.id_token, false, 'groups absent when groups scope not requested');
});

test('consent with no requested_scope emits no scoped claims', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: undefined }),
  });
  await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession(),
    manifest: () => loadManifest('grafana'),
  });
  const idToken = calls.acceptConsentBody.session.id_token;
  for (const k of ['email', 'email_verified', 'name', 'preferred_username', 'picture', 'groups']) assert.equal(k in idToken, false, k);
});

test('consent REJECTS when missing the access group — opaque error_description, real reason logged', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(res.status, 302);
    assert.equal(calls.acceptConsent, 0);
    assert.equal(calls.rejectConsentReason, 'access_denied', 'error_description must be opaque');
    const logged = warnArgs.find((a) => a[0].includes('oauth2/consent'));
    assert.ok(logged, 'console.warn must be called for denied consent');
    assert.match(logged[1].reason, /access group\(s\): grafana-access/, 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('consent REJECTS when identity state is inactive — opaque error_description, real reason logged', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ state: 'inactive' }),
    });
    assert.equal(res.status, 302);
    assert.equal(calls.rejectConsentReason, 'access_denied', 'error_description must be opaque');
    const logged = warnArgs.find((a) => a[0].includes('oauth2/consent'));
    assert.ok(logged, 'console.warn must be called for denied consent');
    assert.equal(logged[1].reason, 'identity not active', 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('consent REJECTS when identity lookup fails (fail-closed) — opaque error_description', async () => {
  const { api, calls } = stubOAuth2();
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      getIdentity: async () => { throw new Error('kratos down'); },
    });
    assert.equal(res.status, 302);
    assert.equal(calls.rejectConsentReason, 'access_denied', 'error_description must be opaque');
    const logged = warnArgs.find((a) => a[0].includes('oauth2/consent'));
    assert.ok(logged, 'console.warn must be called for denied consent');
    assert.equal(logged[1].reason, 'identity lookup failed', 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('consent 400 on missing challenge', async () => {
  const res = await handleConsent(new Request('https://x/oauth2/consent'), {});
  assert.equal(res.status, 400);
});

test('logout accepts and redirects', async () => {
  const { api, calls } = stubOAuth2();
  const res = await handleLogout(new Request('https://x/oauth2/logout?logout_challenge=gc'), { oauth2: api, getSession: async () => null });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-logout');
  assert.equal(calls.acceptLogout, 1);
});

test('logout 400 on missing challenge', async () => {
  const res = await handleLogout(new Request('https://x/oauth2/logout'), {});
  assert.equal(res.status, 400);
});

test('T1: consent skip=true auto-accepts (REGRESSION GUARD)', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email', 'profile'] }),
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => activeMember(),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    },
  );
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-consent');
  assert.equal(calls.acceptConsent, 1, 'acceptConsent must be called once');
  assert.equal(calls.rejectConsent, 0, 'rejectConsent must NOT be called');
  assert.ok(
    !res.headers.get('location')?.includes('/auth/consent'),
    'skip=true must NOT bounce to the grant screen',
  );
  assert.deepEqual(
    calls.acceptConsentBody.grant_scope,
    ['email', 'profile'],
    'grant_scope must match requested_scope',
  );
  assert.equal(
    calls.acceptConsentBody.session.id_token.email,
    'a@othala.test',
    'id_token.email must be set on skip path',
  );
  assert.equal(calls.acceptConsentBody.remember, true, 'skip_consent client consent is remembered');
  assert.equal(calls.acceptConsentBody.remember_for, 86400);
});

test('skip=true consent for an identity that fails the gate is rejected, not accepted', async () => {
  for (const identity of [activeMember({ state: 'inactive' }), activeMember({ metadata_admin: { groups: [] } }), null]) {
    const { api, calls } = stubOAuth2({
      getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
    });
    await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(calls.acceptConsent, 0, 'gate must run on a remembered-consent skip');
    assert.equal(calls.rejectConsent, 1);
  }
});

test('T2: consent skip=false bounces to /auth/consent with challenge', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['openid', 'email'] }),
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => activeMember(),
      manifest: () => ({
        clientId: 'grafana',
        clientName: 'grafana',
        accessGroups: ['grafana-access'],
        skipConsent: false,
        skipAccessCheck: false,
        roles: [],
        groupRoleMap: {},
        emitGroupsClaim: null,
      }),
    },
  );
  assert.equal(res.status, 302);
  const loc = res.headers.get('location');
  assert.ok(loc?.startsWith('/auth/consent'), `location should start with /auth/consent, got: ${loc}`);
  assert.ok(loc?.includes('consent_challenge=cc'), `location should include consent_challenge, got: ${loc}`);
  assert.equal(calls.acceptConsent, 0, 'acceptConsent must NOT be called on skip=false');
});

test('T2b: consent skip=false but manifest skip_consent:true AUTO-ACCEPTS', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['openid', 'email'] }),
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => activeMember(),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    },
  );
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-consent');
  assert.equal(calls.acceptConsent, 1, 'manifest skip_consent:true must auto-accept');
  assert.equal(calls.rejectConsent, 0, 'must not reject');
  assert.ok(
    !res.headers.get('location')?.includes('/auth/consent'),
    'manifest skip_consent:true must NOT bounce to the grant screen',
  );
});

test('T3: POST Allow accepts without remembering consent, with claims', async () => {
  _resetForTests();
  const csrfToken = signToken('id-1', 'consent');
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email', 'profile'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: 'session=s1' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
    manifest: () => ({ ...loadManifest('grafana'), skipConsent: false }),
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-consent');
  assert.equal(calls.acceptConsent, 1, 'acceptConsent must be called once');
  assert.equal(calls.acceptConsentBody.remember, false, 'consent must not be remembered');
  assert.equal(calls.acceptConsentBody.remember_for, undefined);
  assert.deepEqual(calls.acceptConsentBody.grant_scope, ['email', 'profile'], 'grant_scope must match requested_scope');
  assert.equal(calls.acceptConsentBody.session.id_token.email, 'a@othala.test', 'id_token.email must be set');
});

test('T4: POST Deny rejects and redirects', async () => {
  _resetForTests();
  const csrfToken = signToken('id-1', 'consent');
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'deny', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: 'session=s1' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
    getIdentity: async () => activeMember(),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/consent-rejected');
  assert.equal(calls.rejectConsent, 1, 'rejectConsent must be called once');
  assert.equal(calls.acceptConsent, 0, 'acceptConsent must NOT be called on deny');
});

test('T5: POST Allow rejects with access_denied on session-subject mismatch', async () => {
  _resetForTests();
  const csrfToken = signToken('id-1', 'consent');
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'other-id', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: 'session=s1' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
  });
  assert.equal(res.status, 302);
  assert.equal(calls.rejectConsent, 1, 'rejectConsent must be called on subject mismatch');
  assert.equal(calls.acceptConsent, 0, 'acceptConsent must NOT be called on subject mismatch');
  assert.match(calls.rejectConsentReason, /mismatch/, 'rejection reason must mention mismatch');
});

const liveSession = async () => ({
  active: true,
  identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
});

function consentPost(action) {
  const body = new URLSearchParams({ consent_challenge: 'cc', action, csrf_token: signToken('id-1', 'consent') });
  return new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: 'session=s1' },
    body: body.toString(),
  });
}

const CONSENT_REJECTS = [
  ['GET gate deny', 502, (oauth2) => handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
    oauth2, getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }), manifest: () => loadManifest('grafana'),
  })],
  ['POST no session', 502, (oauth2) => handleConsentPost(consentPost('allow'), { oauth2, getSession: async () => null })],
  ['POST subject mismatch', 'screen', (oauth2) => handleConsentPost(consentPost('allow'), { oauth2, getSession: liveSession }), 'other-id'],
  ['POST deny', 'screen', (oauth2) => handleConsentPost(consentPost('deny'), {
    oauth2, getSession: liveSession, getIdentity: async () => activeMember(), manifest: () => loadManifest('grafana'),
  })],
  ['POST allow gate deny', 'screen', (oauth2) => handleConsentPost(consentPost('allow'), {
    oauth2, getSession: liveSession, getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }), manifest: () => loadManifest('grafana'),
  })],
];

for (const [name, onThrow, run, subject = 'id-1'] of CONSENT_REJECTS) {
  for (const throws of [false, true]) {
    test(`consent reject (${name}${throws ? ', Hydra reject fails' : ''}) sends access_denied 403 and never accepts`, async () => {
      _resetForTests();
      const { api, calls } = stubOAuth2({
        rejectConsentThrows: throws,
        getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject, client: { client_id: 'grafana' }, requested_scope: ['email'] }),
      });
      const origWarn = console.warn;
      console.warn = () => {};
      let res;
      try {
        res = await run(api);
      } finally {
        console.warn = origWarn;
      }
      assert.equal(calls.rejectConsent, 1);
      assert.equal(calls.rejectConsentError, 'access_denied');
      assert.equal(calls.rejectConsentStatus, 403);
      assert.equal(calls.acceptConsent, 0);
      if (!throws) {
        assert.equal(res.headers.get('location'), 'https://sso.othala.test/consent-rejected');
      } else if (onThrow === 502) {
        assert.equal(res.status, 502);
      } else {
        assert.equal(res.status, 302);
        assert.equal(res.headers.get('location'), '/auth/consent?consent_challenge=cc');
      }
    });
  }
}

test('T6: describeScopeList maps known scopes and falls back for unknown', () => {
  const result = describeScopeList(['openid', 'email', 'groups', 'profile', 'offline_access', 'unknown_scope']);

  assert.equal(result.length, 6, 'must return one entry per scope');

  assert.equal(result[0].scope, 'openid');
  assert.equal(result[0].description, SCOPE_DESCRIPTIONS['openid']);

  assert.equal(result[1].scope, 'email');
  assert.equal(result[1].description, SCOPE_DESCRIPTIONS['email']);

  assert.equal(result[2].scope, 'groups');
  assert.equal(result[2].description, SCOPE_DESCRIPTIONS['groups']);

  assert.equal(result[3].scope, 'profile');
  assert.equal(result[3].description, SCOPE_DESCRIPTIONS['profile'], 'profile must map to display name description');

  assert.equal(result[4].scope, 'offline_access');
  assert.equal(result[4].description, SCOPE_DESCRIPTIONS['offline_access'], 'offline_access must map to stay signed in description');

  assert.equal(result[5].scope, 'unknown_scope');
  assert.ok(result[5].description.includes('unknown_scope'), 'unknown scope must stay visible by name');
});

test('D1: POST Allow with missing csrf_token returns 400', async () => {
  const { api } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow' });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
  });
  assert.equal(res.status, 400, 'missing CSRF token must return 400');
});

test('D1: POST Allow with invalid csrf_token returns 400', async () => {
  const { api } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: 'bad.token.value.here' });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
  });
  assert.equal(res.status, 400, 'invalid CSRF token must return 400');
});

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const clientsDir = join(__dirname, '..', '..', 'e2e', 'content', 'apps');

function loadManifest(name) {
  const yaml = readFileSync(join(clientsDir, `${name}.yaml`), 'utf8');
  return parseManifest(yaml, `${name}.yaml`);
}

const grafanaManifest = loadManifest('grafana');
const audiobookshelfManifest = loadManifest('audiobookshelf');

test('A4a: audiobookshelf access-group holder gets user role, groups unioned', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'audiobookshelf' }, requested_scope: ['openid', 'email', 'groups'] }),
  });
  const identity = activeMember({
    metadata_admin: { groups: ['audiobookshelf-access', 'grafana-access'] },
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: (id) => id === 'audiobookshelf' ? audiobookshelfManifest : undefined,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
  const idToken = calls.acceptConsentBody.session.id_token;
  assert.ok(Array.isArray(idToken.groups), 'groups must be an array');
  assert.ok(idToken.groups.includes('audiobookshelf-access'), 'identity group audiobookshelf-access must be preserved');
  assert.ok(!idToken.groups.includes('grafana-access'), 'another app\'s group must not be sent');
  assert.ok(idToken.groups.includes('user'), 'role claim_emit group user must be present');
  assert.equal(idToken.email, 'a@othala.test', 'email must still be present');
});

test('A4b: grafana admin holds both groups, highest-ranked role (admin) wins, groups unioned', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['openid', 'email', 'groups'] }),
  });
  const identity = activeMember({
    metadata_admin: { groups: ['grafana-access', 'grafana-admin'] },
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: (id) => id === 'grafana' ? grafanaManifest : undefined,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
  const idToken = calls.acceptConsentBody.session.id_token;
  assert.deepEqual(idToken.grafana_role, ['GrafanaAdmin'], 'grafana_role claim must be injected');
  assert.ok(Array.isArray(idToken.groups), 'groups must be an array');
  assert.ok(idToken.groups.includes('admin'), 'admin role claim_emit group must be present');
  assert.ok(idToken.groups.includes('grafana-access'), 'identity group grafana-access must be preserved');
  assert.ok(idToken.groups.includes('grafana-admin'), 'identity group grafana-admin must be preserved');
  assert.equal(idToken.email, 'a@othala.test', 'email must still be present');
});

test('A4c: grafana override (roles.grafana=admin) beats group_role_map viewer', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['openid', 'email', 'groups'] }),
  });
  const identity = activeMember({
    metadata_admin: {
      groups: ['grafana-access'],
      roles: { grafana: 'admin' },
    },
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: (id) => id === 'grafana' ? grafanaManifest : undefined,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
  const idToken = calls.acceptConsentBody.session.id_token;
  assert.deepEqual(idToken.grafana_role, ['GrafanaAdmin'], 'override must beat group_role_map');
});

test('A4e: roleless manifest -> base claims only, groups emitted', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'unknown-client' }, requested_scope: ['email', 'profile'] }),
  });
  const identity = activeMember({
    metadata_admin: { groups: ['family', 'access-unknown-client'] },
  });
  const rolelessManifest = {
    clientId: 'unknown-client',
    clientName: 'unknown-client',
    accessGroups: ['access-unknown-client'],
    skipAccessCheck: false,
    roles: [],
    groupRoleMap: {},
    emitGroupsClaim: null,
  };
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: () => rolelessManifest,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
  const idToken = calls.acceptConsentBody.session.id_token;
  assert.equal(idToken.email, 'a@othala.test', 'email must be present');
  assert.equal('groups' in idToken, false, 'groups absent when groups scope not requested');
  assert.ok(!('grafana_role' in idToken), 'no role claims injected when manifest declares no roles');
  assert.ok(!('roles' in idToken), 'no roles claim injected when manifest declares no roles');
});

test('D3: grafana skip path injects grafana_role from manifest (regression guard)', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email', 'profile'] }),
  });
  const identity = activeMember({
    metadata_admin: { groups: ['grafana-access'] },
  });
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: (id) => id === 'grafana' ? grafanaManifest : undefined,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
  const idToken = calls.acceptConsentBody.session.id_token;
  assert.deepEqual(idToken.grafana_role, ['Viewer'], 'grafana_role must be injected for grafana viewer');
  assert.equal(calls.acceptConsentBody.remember, true);
  assert.deepEqual(calls.acceptConsentBody.grant_scope, ['email', 'profile'], 'grant_scope must match');
  assert.equal(idToken.email, 'a@othala.test', 'id_token.email must be set');
});

test('C: skip_access_check bypasses access-group check', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const identity = activeMember({ metadata_admin: { groups: [] } });
  const skipManifest = { ...grafanaManifest, skipAccessCheck: true };
  const res = await handleConsent(
    new Request('https://x/oauth2/consent?consent_challenge=cc'),
    {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession(),
      manifest: () => skipManifest,
    },
  );
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1, 'skip_access_check must allow even without access group');
  assert.equal(calls.rejectConsent, 0);
});

test('C: skip_access_check still enforces state===active', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const identity = activeMember({ state: 'inactive', metadata_admin: { groups: [] } });
  const skipManifest = { ...grafanaManifest, skipAccessCheck: true };
  const warnArgs = [];
  const origWarn = console.warn;
  console.warn = (...a) => warnArgs.push(a);
  try {
    const res = await handleConsent(
      new Request('https://x/oauth2/consent?consent_challenge=cc'),
      {
        oauth2: api,
        getIdentity: async () => identity,
        manifest: () => skipManifest,
      },
    );
    assert.equal(res.status, 302);
    assert.equal(calls.rejectConsent, 1, 'inactive identity must still be denied with skip_access_check');
    assert.equal(calls.acceptConsent, 0);
    assert.equal(calls.rejectConsentReason, 'access_denied', 'error_description must be opaque');
    const logged = warnArgs.find((a) => a[0].includes('oauth2/consent'));
    assert.ok(logged, 'console.warn must be called');
    assert.equal(logged[1].reason, 'identity not active', 'real reason must be in the server-side log');
  } finally {
    console.warn = origWarn;
  }
});

test('T7a: POST rejects when there is no active session (getSession returns null)', async () => {
  _resetForTests();
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: 'irrelevant' });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => null,   // no session at all
  });
  assert.equal(res.status, 302, 'should redirect (reject path)');
  assert.equal(calls.acceptConsent, 0, 'acceptConsent must NOT be called when session is absent');
  assert.equal(calls.rejectConsent, 1, 'rejectConsent must be called when session is absent');
  assert.match(calls.rejectConsentReason, /no active session/, 'rejection reason must mention no active session');
});

test('T7b: POST Allow re-gates and rejects an inactive identity', async () => {
  _resetForTests();
  const csrfToken = signToken('id-1', 'consent');
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: 'session=s1' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
    getIdentity: async () => activeMember({ state: 'inactive', metadata_admin: { groups: ['grafana-access'] } }),
    manifest: (id) => id === 'grafana' ? grafanaManifest : undefined,
  });
  assert.equal(res.status, 302, 'should redirect (reject path)');
  assert.equal(calls.acceptConsent, 0, 'acceptConsent must NOT be called for inactive identity on allow path');
  assert.equal(calls.rejectConsent, 1, 'rejectConsent must be called when re-gate fails for inactive identity');
  assert.equal(calls.rejectConsentReason, 'access_denied', 'error_description must be opaque on allow-path re-gate');
});

test('deepMergeClaims: recursive nested-object merge (array union, scalar src-wins, dst-only keys preserved)', () => {
  const dst = {
    resource_access: {
      myapp: { roles: ['user'] },
      otherapp: { roles: ['viewer'] },   // dst-only key — must survive
    },
    flat_key: 'base',
  };
  const src = {
    resource_access: {
      myapp: { roles: ['admin'] },       // array conflict: unioned, not source-wins
    },
    flat_key: 'override',               // scalar conflict: src wins
  };

  deepMergeClaims(dst, src);

  assert.deepEqual(
    dst.resource_access.myapp.roles,
    ['user', 'admin'],
    'array conflict inside nested object becomes union',
  );
  assert.deepEqual(
    dst.resource_access.otherapp.roles,
    ['viewer'],
    'dst-only nested key must be preserved after merge',
  );
  assert.equal(dst.flat_key, 'override', 'scalar conflict: src wins');
});

test('deepMergeClaims: missing key in dst is copied from src', () => {
  const dst = { a: 1 };
  const src = { b: { nested: true } };
  deepMergeClaims(dst, src);
  assert.deepEqual(dst.b, { nested: true }, 'missing key in dst must be copied from src');
  assert.equal(dst.a, 1, 'existing dst key must not be disturbed');
});

test('deepMergeClaims: null/undefined dst or src is a no-op', () => {
  deepMergeClaims(null, { a: 1 });
  deepMergeClaims({ a: 1 }, null);
  deepMergeClaims(undefined, { a: 1 });
});

test('FIX-A: login skip=true with NO live Kratos session redirects to login UI', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' } }),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getSession: async () => null,   // no live session
    getIdentity: async () => activeMember(),
  });
  assert.equal(res.status, 302, 'must redirect');
  assert.equal(calls.acceptLogin, 0, 'acceptLogin must NOT be called when no session');
  const loc = res.headers.get('location');
  const u = new URL(loc, 'https://sso.othala.test');
  assert.equal(u.pathname, '/auth/login', 'must redirect to login UI');
  assert.equal(u.searchParams.get('return_to'), '/oauth2/login?login_challenge=lc',
    'return_to must be the relative login challenge path');
});

const otherUserSession = async () => ({
  active: true,
  identity: { id: 'id-2', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
});
const mismatchLogin = (over = {}) => async () => oauth2LoginRequest({
  skip: true, subject: 'id-1', client: { client_id: 'grafana' },
  session_id: 'sid-1', request_url: 'https://hydra.othala.test/oauth2/auth?client_id=grafana', ...over,
});
const loginReq = () => new Request('https://x/oauth2/login?login_challenge=lc');

test('login skip=true with another user\'s live session revokes that login session by sid and re-enters the request', async () => {
  const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: mismatchLogin() });
  const res = await handleLogin(loginReq(), { oauth2: api, getSession: otherUserSession, getIdentity: async () => activeMember() });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://hydra.othala.test/oauth2/auth?client_id=grafana');
  assert.deepEqual(calls.revokeLoginSessions, [{ sid: 'sid-1' }], 'revoke by sid only, never subject-wide');
  assert.equal(calls.acceptLogin, 0, 'acceptLogin must NOT be called on subject mismatch');
});

test('login skip=true subject mismatch without a session_id is 502 and revokes nothing', async () => {
  const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: mismatchLogin({ session_id: undefined }) });
  const res = await handleLogin(loginReq(), { oauth2: api, getSession: otherUserSession, getIdentity: async () => activeMember() });
  assert.equal(res.status, 502);
  assert.equal(calls.revokeLoginSessions, undefined);
});

test('login skip=true subject mismatch is 502 when the sid revoke throws', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: mismatchLogin(),
    revokeOAuth2LoginSessions: async () => { throw new Error('hydra down'); },
  });
  const res = await handleLogin(loginReq(), { oauth2: api, getSession: otherUserSession, getIdentity: async () => activeMember() });
  assert.equal(res.status, 502);
  assert.equal(calls.acceptLogin, 0);
});

test('FIX-A: login skip=true with matching live active session accepts', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' } }),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
      authenticator_assurance_level: 'aal1',
    }),
    getIdentity: async () => activeMember(),
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(res.status, 302, 'must redirect');
  assert.equal(calls.acceptLogin, 1, 'acceptLogin must be called when session matches');
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
});

test('FIX-A: login skip=true with Kratos upstream error returns 502', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' } }),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getSession: async () => { throw new Error('kratos network error'); },
    getIdentity: async () => activeMember(),
  });
  assert.equal(res.status, 502, 'Kratos error on skip path must return 502');
  assert.equal(calls.acceptLogin, 0, 'acceptLogin must NOT be called on getSession error');
});

test('FIX-E: POST Allow with an action-less 4-part csrf_token returns 400', async () => {
  _resetForTests();
  const [ts, id, nonce, , sig] = signToken('id-1', 'consent').split('.');
  const csrfToken = [ts, id, nonce, sig].join('.');
  const { api } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
  });
  assert.equal(res.status, 400, '4-part token must be rejected');
});

test('FIX-E: POST Allow with wrong action-scoped csrf_token returns 400', async () => {
  _resetForTests();
  const csrfToken = signToken('id-1', 'deactivate');
  const { api } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: false, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }),
  });
  const body = new URLSearchParams({ consent_challenge: 'cc', action: 'allow', csrf_token: csrfToken });
  const req = new Request('https://x/oauth2/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const res = await handleConsentPost(req, {
    oauth2: api,
    getSession: async () => ({
      active: true,
      identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
    }),
  });
  assert.equal(res.status, 400, 'wrong-action token must be rejected');
});

test('FIX-F: logout subject mismatch (live session belongs to different user) redirects to home', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: 'id-1' }),
  });
  const res = await handleLogout(
    new Request('https://x/oauth2/logout?logout_challenge=gc', {
      headers: { cookie: 'session=s2' },
    }),
    {
      oauth2: api,
      getSession: async () => ({
        active: true,
        identity: { id: 'id-2', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
      }),
    },
  );
  assert.equal(res.status, 302, 'subject mismatch must redirect');
  assert.equal(calls.acceptLogout, 0, 'acceptLogout must NOT be called on subject mismatch');
  const loc = res.headers.get('location');
  assert.ok(loc?.endsWith('/'), 'must redirect to portal home');
});

test('FIX-F: logout with matching session subject accepts normally', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: 'id-1' }),
  });
  const res = await handleLogout(
    new Request('https://x/oauth2/logout?logout_challenge=gc', {
      headers: { cookie: 'session=s1' },
    }),
    {
      oauth2: api,
      getSession: async () => ({
        id: 's1',
        active: true,
        identity: { id: 'id-1', state: 'active', schema_id: 'family', schema_url: '', traits: {} },
      }),
      revokeSession: async () => {},
    },
  );
  assert.equal(res.status, 302, 'matching session must accept');
  assert.equal(calls.acceptLogout, 1, 'acceptLogout must be called when subjects match');
});

test('FIX-F: logout with no live session accepts normally (expected on post-Kratos-logout flow)', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: 'id-1' }),
  });
  const res = await handleLogout(
    new Request('https://x/oauth2/logout?logout_challenge=gc'),
    {
      oauth2: api,
      getSession: async () => null,   // no session — already logged out of Kratos
    },
  );
  assert.equal(res.status, 302, 'no-session logout must accept');
  assert.equal(calls.acceptLogout, 1, 'acceptLogout must be called when no session present');
});

function logoutRequest() {
  return new Request('https://x/oauth2/logout?logout_challenge=gc', { headers: { cookie: 'ory_kratos_session=s' } });
}

test('logout revokes the subject\'s Kratos session before accepting', async () => {
  const live = session();
  const order = [];
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: live.identity.id }),
  });
  const accept = api.acceptOAuth2LogoutRequest;
  api.acceptOAuth2LogoutRequest = async (p) => { order.push('accept'); return accept(p); };
  const revoked = [];
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async (id) => { order.push('revoke'); revoked.push(id); },
  });
  assert.deepEqual(revoked, [live.id], 'the live session is revoked by id');
  assert.deepEqual(order, ['revoke', 'accept'], 'revoke happens before accept');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-logout');
  assert.equal(calls.acceptLogout, 1);
});

test('logout does not accept when the session revoke fails', async () => {
  const live = session();
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: live.identity.id }),
  });
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async () => { throw new Error('kratos admin 500'); },
  });
  assert.equal(calls.acceptLogout, 0, 'acceptLogout must NOT be called when revoke fails');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), `${publicUrl}/auth/error?reason=auth-unreachable`);
});

test('logout does not accept when the live session carries no id', async () => {
  const live = session('aal1', ['password'], { id: undefined });
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: live.identity.id }),
  });
  let revokes = 0;
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async () => { revokes++; },
  });
  assert.equal(revokes, 0);
  assert.equal(calls.acceptLogout, 0);
  assert.match(res.headers.get('location') ?? '', /\/auth\/error\?reason=auth-unreachable$/);
});

test('logout subject mismatch neither revokes nor accepts', async () => {
  const live = session('aal1', ['password'], { identity: whoamiIdentity(identity({ id: 'id-2' })) });
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: 'id-1' }),
  });
  let revokes = 0;
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async () => { revokes++; },
  });
  assert.equal(revokes, 0, 'another user\'s session is never revoked');
  assert.equal(calls.acceptLogout, 0);
  assert.equal(res.status, 302);
  assert.ok(res.headers.get('location')?.endsWith('/'));
});

test('logout with no live session accepts without a revoke', async () => {
  const { api, calls } = stubOAuth2();
  let revokes = 0;
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => null,
    revokeSession: async () => { revokes++; },
  });
  assert.equal(revokes, 0);
  assert.equal(calls.acceptLogout, 1);
  assert.equal(res.status, 302);
});

test('logout with an empty subject revokes the live session, then accepts', async () => {
  const live = session();
  const order = [];
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: '' }),
  });
  const accept = api.acceptOAuth2LogoutRequest;
  api.acceptOAuth2LogoutRequest = async (p) => { order.push('accept'); return accept(p); };
  const revoked = [];
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async (id) => { order.push('revoke'); revoked.push(id); },
  });
  assert.deepEqual(revoked, [live.id]);
  assert.deepEqual(order, ['revoke', 'accept']);
  assert.equal(res.status, 302);
  assert.equal(calls.acceptLogout, 1);
});

test('logout with an empty subject and no session accepts without a revoke', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: '' }),
  });
  let revokes = 0;
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => null,
    revokeSession: async () => { revokes++; },
  });
  assert.equal(revokes, 0);
  assert.equal(calls.acceptLogout, 1);
  assert.equal(res.status, 302);
});

test('logout with an empty subject does not accept when the revoke fails', async () => {
  const live = session();
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: '' }),
  });
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async () => { throw new Error('kratos admin 500'); },
  });
  assert.equal(calls.acceptLogout, 0);
  assert.equal(res.headers.get('location'), `${publicUrl}/auth/error?reason=auth-unreachable`);
});

test('logout with rp_initiated:false bounces to the portal logout and neither revokes nor accepts', async () => {
  const live = session();
  const { api, calls } = stubOAuth2({
    getOAuth2LogoutRequest: async () => oauth2LogoutRequest({ subject: live.identity.id, rp_initiated: false }),
  });
  const revoked = [];
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => live,
    revokeSession: async (id) => { revoked.push(id); },
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), `${publicUrl}/auth/logout`);
  assert.deepEqual(revoked, []);
  assert.equal(calls.acceptLogout, 0);
});

test('logout redirects to auth-unreachable, accepting nothing, when the session lookup throws', async () => {
  const { api, calls } = stubOAuth2();
  const res = await handleLogout(logoutRequest(), {
    oauth2: api,
    getSession: async () => { throw new Error('kratos down'); },
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), `${publicUrl}/auth/error?reason=auth-unreachable`);
  assert.equal(calls.acceptLogout, 0);
});

// Device grant: Hydra ignores prompt and max_age on its verification URL and skip can arrive true, so the handlers hold
// every device login to a fresh aal2 sign-in and every device consent to a confirm screen, and send refusals to the
// portal's error page.
const DEVICE_URL = 'https://sso.othala.test/oauth2/device/verify?client_id=stepca';
const deviceMember = (...methods) => activeMember({
  metadata_admin: { groups: ['stepca-access'] },
  credentials: withCredentials(activeMember(), ...methods).credentials,
});

async function deviceLogin({ skip = false, aal = 'aal1', age = 0, methods = ['password', 'totp'], groups } = {}) {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({
      ...(skip ? { skip: true, subject: 'id-1' } : {}), client: { client_id: 'stepca' }, request_url: DEVICE_URL,
    }),
  });
  const identity = deviceMember(...methods);
  if (groups) identity.metadata_admin.groups = groups;
  const origWarn = console.warn;
  console.warn = () => {};
  try {
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => identity,
      getSession: defaultSession({ authenticator_assurance_level: aal, authenticated_at: ago(age) }),
      manifest: () => loadManifest('stepca'),
    });
    return { loc: new URL(res.headers.get('location'), 'https://sso.othala.test'), calls };
  } finally {
    console.warn = origWarn;
  }
}

for (const skip of [false, true]) {
  const branch = skip ? 'skip' : 'fresh';

  test(`device login (${branch}) refreshes a 31s-old aal2 session's second factor though the request names no prompt`, async () => {
    const { loc, calls } = await deviceLogin({ skip, aal: 'aal2', age: 31 });
    assert.equal(loc.pathname, '/auth/login');
    assert.equal(loc.searchParams.get('refresh'), 'true');
    assert.equal(loc.searchParams.get('aal'), 'aal2');
    assert.equal(calls.acceptLogin, 0);
  });

  test(`device login (${branch}) steps a fresh aal1 password+totp session up to aal2`, async () => {
    const { loc, calls } = await deviceLogin({ skip });
    assert.equal(loc.pathname, '/auth/login');
    assert.equal(loc.searchParams.get('aal'), 'aal2');
    assert.equal(calls.acceptLogin, 0);
  });

  test(`device login (${branch}) accepts a fresh aal2 session`, async () => {
    const { loc, calls } = await deviceLogin({ skip, aal: 'aal2' });
    assert.equal(loc.href, 'https://sso.othala.test/after-login');
    assert.equal(calls.acceptLoginBody.acr, 'aal2');
  });

  for (const methods of [['password'], ['passkey']]) {
    test(`device login (${branch}) refuses a ${methods[0]}-only identity on the portal error page`, async () => {
      const { loc, calls } = await deviceLogin({ skip, methods, age: 3600 });
      assert.equal(loc.href, `${publicUrl}/auth/error?reason=second-factor-required`);
      assert.equal(calls.rejectLogin, 1);
      assert.equal(calls.rejectLoginError, 'access_denied');
      assert.equal(calls.acceptLogin, 0);
    });
  }

  test(`device login (${branch}) sends a gate denial to the portal error page`, async () => {
    const { loc, calls } = await deviceLogin({ skip, aal: 'aal2', groups: [] });
    assert.equal(loc.href, `${publicUrl}/auth/error?reason=not-authorised`);
    assert.equal(calls.rejectLogin, 1);
  });
}

const deviceConsent = (cookie, skip = true) => {
  const stub = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({
      skip, subject: 'id-1', client: { client_id: 'stepca' }, request_url: DEVICE_URL, requested_scope: ['openid', 'email'],
    }),
  });
  const res = handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc', { headers: cookie ? { cookie } : {} }), {
    oauth2: stub.api,
    getIdentity: async () => deviceMember('password', 'totp'),
    manifest: () => loadManifest('stepca'),
  });
  return { res, calls: stub.calls };
};

test('device consent shows the confirm screen despite consent.skip and the manifest skip_consent', async () => {
  const { res, calls } = deviceConsent('othala_device_code=ABCDEFGH');
  assert.equal((await res).headers.get('location'), '/auth/consent?consent_challenge=cc');
  assert.equal(calls.acceptConsent, 0);
  assert.equal(calls.rejectConsent, 0);
});

test('device consent without the code cookie is refused on the portal error page', async () => {
  const { res, calls } = deviceConsent('');
  assert.equal((await res).headers.get('location'), `${publicUrl}/auth/error?reason=flow-expired`);
  assert.equal(calls.rejectConsent, 1);
  assert.equal(calls.acceptConsent, 0);
});

for (const [action, expected] of [['deny', `${publicUrl}/auth/error?reason=sign-in-cancelled`], ['allow', 'https://sso.othala.test/after-consent']]) {
  test(`device consent POST ${action} lands on ${expected}`, async () => {
    _resetForTests();
    const { api } = stubOAuth2({
      getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ subject: 'id-1', client: { client_id: 'stepca' }, request_url: DEVICE_URL }),
    });
    const res = await handleConsentPost(consentPost(action), {
      oauth2: api, getSession: liveSession, getIdentity: async () => deviceMember('password', 'totp'), manifest: () => loadManifest('stepca'),
    });
    assert.equal(res.headers.get('location'), expected);
    assert.match(res.headers.get('set-cookie') ?? '', /^othala_device_code=; .*Max-Age=0/);
  });
}

test('device consent POST allow is never remembered, though the manifest skips consent', async () => {
  _resetForTests();
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ subject: 'id-1', client: { client_id: 'stepca' }, request_url: DEVICE_URL }),
  });
  await handleConsentPost(consentPost('allow'), {
    oauth2: api, getSession: liveSession, getIdentity: async () => deviceMember('password', 'totp'),
    manifest: () => ({ ...loadManifest('stepca'), skipConsent: true }),
  });
  assert.equal(calls.acceptConsent, 1);
  assert.equal(calls.acceptConsentBody.remember, false);
  assert.equal(calls.acceptConsentBody.remember_for, undefined);
});

test('login and consent REJECT access_denied for a client_id with no served manifest, whatever the member holds', async () => {
  const quiet = console.warn;
  console.warn = () => {};
  try {
    const login = stubOAuth2();
    const lres = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: login.api,
      getIdentity: async () => activeMember(),
      getSession: defaultSession(),
      manifest: () => undefined,
    });
    assert.equal(lres.headers.get('location'), 'https://sso.othala.test/login-rejected');
    assert.equal(login.calls.acceptLogin, 0);
    assert.equal(login.calls.rejectLoginError, 'access_denied');
    assert.equal(login.calls.rejectLoginStatus, 403);

    const consent = stubOAuth2();
    const cres = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: consent.api,
      getIdentity: async () => activeMember(),
      manifest: () => undefined,
    });
    assert.equal(cres.headers.get('location'), 'https://sso.othala.test/consent-rejected');
    assert.equal(consent.calls.acceptConsent, 0);
    assert.equal(consent.calls.rejectConsentError, 'access_denied');
  } finally {
    console.warn = quiet;
  }
});

test('consent puts the picture URL in the id_token for a profile grant, and omits it without an avatar', async () => {
  const run = async (member) => {
    const { api, calls } = stubOAuth2();
    await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      getIdentity: async () => member,
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    return calls.acceptConsentBody.session.id_token;
  };
  const a = avatarOf('png');
  const withPic = await run(activeMember({ metadata_admin: { groups: ['grafana-access'], avatar: a } }));
  assert.equal(withPic.picture, `${publicUrl}/avatar/id-1/${a.sha256.slice(0, 16)}`);
  assert.equal('picture' in (await run(activeMember())), false);
});

const skipConsent = (over = {}) => ({
  getIdentity: async () => activeMember(),
  manifest: () => loadManifest('grafana'),
  ...over,
});
const skipChallenge = () =>
  stubOAuth2({ getOAuth2ConsentRequest: async () => oauth2ConsentRequest({ skip: true, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'] }) });

test('consent GET skip path accepts only for the browser whose session is the consent subject', async () => {
  const { api, calls } = skipChallenge();
  const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), { oauth2: api, ...skipConsent({ getSession: defaultSession() }) });
  assert.equal(res.status, 302);
  assert.equal(calls.acceptConsent, 1);
});

test('consent GET skip path refuses a session for a different identity, and no session at all', async () => {
  const other = async () => session('aal1', ['password'], { identity: whoamiIdentity(identity({ id: 'id-2', username: 'grace', email: 'g@othala.test' })) });
  for (const getSession of [other, async () => null, async () => session('aal1', ['password'], { active: false, identity: whoamiIdentity(activeMember()) })]) {
    const { api, calls } = skipChallenge();
    const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), { oauth2: api, ...skipConsent({ getSession }) });
    assert.equal(calls.acceptConsent, 0, 'a leaked challenge must not be accepted for the victim');
    assert.equal(calls.rejectConsent, 1);
    assert.notEqual(res.headers.get('location'), 'https://sso.othala.test/after-consent');
  }
});

test('consent GET skip path fails closed when the session lookup fails', async () => {
  const { api, calls } = skipChallenge();
  const warn = console.error;
  console.error = () => {};
  try {
    const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
      oauth2: api,
      ...skipConsent({ getSession: async () => { throw new Error('kratos down'); } }),
    });
    assert.equal(res.status, 502);
  } finally {
    console.error = warn;
  }
  assert.equal(calls.acceptConsent, 0);
});

describe('handleLogin when Hydra is unreachable', () => {
  it('answers 502 and logs the failing step and error', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const oauth2 = { getOAuth2LoginRequest: vi.fn().mockRejectedValue(new Error('boom')) };
    const res = await handleLogin(new Request('http://portal.test/oauth2/login?login_challenge=c1'), {
      oauth2,
    });
    expect(res.status).toBe(502);
    expect(await res.text()).toBe('upstream error');
    expect(spy).toHaveBeenCalledWith('[portal] upstream failure', {
      step: 'getOAuth2LoginRequest',
      error: 'Error: boom',
    });
    spy.mockRestore();
  });
});

// consent.skip_step_up: an opted-out client takes an aal1 session for an identity that would otherwise step up; a device
// grant keeps aal2 regardless.
const optedOut = (name) => ({ ...loadManifest(name), skipStepUp: true });

for (const skip of [false, true]) {
  const branch = skip ? 'skip' : 'fresh';
  test(`login (${branch}) accepts an aal1 session with a second factor for an opted-out client, acr aal1`, async () => {
    const { api, calls } = stubOAuth2(skip ? {} : { getOAuth2LoginRequest: async () => oauth2LoginRequest() });
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'passkey', 'totp').credentials }),
      getSession: async () => session('aal1', ['passkey'], { identity: whoamiIdentity(activeMember()) }),
      manifest: () => optedOut('grafana'),
    });
    assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
    assert.equal(calls.acceptLogin, 1);
    assert.equal(calls.acceptLoginBody.acr, 'aal1');
  });

  test(`login (${branch}) still steps the same session up for a client without the flag`, async () => {
    const { api, calls } = stubOAuth2(skip ? {} : { getOAuth2LoginRequest: async () => oauth2LoginRequest() });
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'passkey', 'totp').credentials }),
      getSession: defaultSession(),
      manifest: () => loadManifest('grafana'),
    });
    assert.equal(new URL(res.headers.get('location'), 'https://sso.othala.test').searchParams.get('aal'), 'aal2');
    assert.equal(calls.acceptLogin, 0);
  });
}

// A passkey alone satisfies an admin's step-up on any client; every other identity and method steps up as before.
for (const [what, identityOf, methods, accepted] of [
  ['an admin with TOTP, by passkey', () => activeMember({ metadata_admin: { groups: ['grafana-access'], admin: true }, credentials: withCredentials(activeMember(), 'passkey', 'totp').credentials }), ['passkey'], true],
  ['an admin with TOTP, by password', () => activeMember({ metadata_admin: { groups: ['grafana-access'], admin: true }, credentials: withCredentials(activeMember(), 'password', 'totp').credentials }), ['password'], false],
  ['an admin with TOTP, by webauthn', () => activeMember({ metadata_admin: { groups: ['grafana-access'], admin: true }, credentials: withCredentials(activeMember(), 'passkey', 'totp').credentials }), ['webauthn'], false],
  ['a non-admin with TOTP, by passkey', () => activeMember({ credentials: withCredentials(activeMember(), 'passkey', 'totp').credentials }), ['passkey'], false],
]) {
  test(`login on a client without the flag: ${what} ${accepted ? 'is accepted at aal1' : 'is stepped up'}`, async () => {
    const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: async () => oauth2LoginRequest() });
    const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => identityOf(),
      getSession: async () => session('aal1', methods, { identity: whoamiIdentity(activeMember()) }),
      manifest: () => loadManifest('grafana'),
    });
    if (accepted) {
      assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
      assert.equal(calls.acceptLogin, 1);
    } else {
      assert.equal(new URL(res.headers.get('location'), 'https://sso.othala.test').searchParams.get('aal'), 'aal2');
      assert.equal(calls.acceptLogin, 0);
    }
  });
}

test('login on an opted-out client bounces a password-only aal1 session to aal2', async () => {
  const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: async () => oauth2LoginRequest() });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials }),
    getSession: defaultSession(),
    manifest: () => optedOut('grafana'),
  });
  assert.equal(new URL(res.headers.get('location'), 'https://sso.othala.test').searchParams.get('aal'), 'aal2');
  assert.equal(calls.acceptLogin, 0);
});

test('device login on an opted-out client still bounces an aal1 session of a TOTP holder to aal2', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ client: { client_id: 'stepca' }, request_url: DEVICE_URL }),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => deviceMember('passkey', 'totp'),
    getSession: async () => session('aal1', ['passkey'], { identity: whoamiIdentity(activeMember()) }),
    manifest: () => optedOut('stepca'),
  });
  assert.equal(new URL(res.headers.get('location'), 'https://sso.othala.test').searchParams.get('aal'), 'aal2');
  assert.equal(calls.acceptLogin, 0);
});

test('device login on an opted-out client with no second factor is refused', async () => {
  const origWarn = console.warn;
  console.warn = () => {};
  try {
    const { api, calls } = stubOAuth2({
      getOAuth2LoginRequest: async () => oauth2LoginRequest({ client: { client_id: 'stepca' }, request_url: DEVICE_URL }),
    });
    await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
      oauth2: api,
      getIdentity: async () => deviceMember('passkey'),
      getSession: defaultSession(),
      manifest: () => optedOut('stepca'),
    });
    assert.equal(calls.acceptLogin, 0);
    assert.equal(calls.rejectLogin, 1);
  } finally {
    console.warn = origWarn;
  }
});

// Sliding sessions: an allowed login extends the Kratos session, then remember_for and the cookie follow the extension.
test('login remembers until the extended expiry and relays the reissued cookie (pins the slide call and the cookie relay)', async () => {
  const { api, calls } = stubOAuth2({ getOAuth2LoginRequest: FRESH });
  const extended = session('aal1', ['password'], { identity: whoamiIdentity(activeMember()), expires_at: new Date(Date.now() + 90 * 86_400_000) });
  const slideSession = vi.fn(async () => ({ session: extended, setCookie: ['ory_kratos_session=new; Max-Age=7776000'] }));
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc', { headers: { cookie: 'ory_kratos_session=old' } }), {
    oauth2: api,
    getIdentity: async () => activeMember(),
    getSession: defaultSession({ expires_at: IN_20_DAYS() }),
    slideSession,
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(slideSession.mock.calls[0][1], 'ory_kratos_session=old');
  assert.ok(Math.abs(calls.acceptLoginBody.remember_for - 90 * 86_400) <= 2, `remember_for ${calls.acceptLoginBody.remember_for}`);
  assert.deepEqual(res.headers.getSetCookie(), ['ory_kratos_session=new; Max-Age=7776000']);
});

test('a denied login and a step-up bounce never slide the session (pins the slide placement after the gate)', async () => {
  const slideSession = vi.fn(async (s) => ({ session: s, setCookie: [] }));
  const { api } = stubOAuth2({ getOAuth2LoginRequest: FRESH });
  await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember({ metadata_admin: { groups: [] } }),
    getSession: defaultSession(),
    slideSession,
    manifest: () => loadManifest('grafana'),
  });
  await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api,
    getIdentity: async () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials }),
    getSession: defaultSession(),
    slideSession,
    manifest: () => loadManifest('grafana'),
  });
  assert.equal(slideSession.mock.calls.length, 0);
});

// prompt=none: a silent check gets an OIDC error at its redirect_uri, never a sign-in or consent page.
const AUTHZ = 'https://sso.othala.test/oauth2/auth?client_id=grafana&response_type=code';
const NONE_URL = `${AUTHZ}&prompt=none`;
const aal2Member = () => activeMember({ credentials: withCredentials(activeMember(), 'password', 'totp').credentials });

async function silentLogin({ url, skip = true, getSession = defaultSession(), identity = aal2Member(), subject = 'id-1' }) {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ skip, subject, request_url: url, session_id: 'sid' }),
  });
  const slideSession = vi.fn(async (s) => ({ session: s }));
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api, getIdentity: async () => identity, getSession, slideSession, manifest: () => loadManifest('grafana'),
  });
  return { res, calls, slideSession };
}

const noUi = (res) => assert.ok(!(res.headers.get('location') ?? '').includes('/auth/login'), 'no sign-in UI redirect');

test('promptIsNone: none, absent, other prompts, malformed and device urls', () => {
  assert.equal(promptIsNone(NONE_URL), true);
  assert.equal(promptIsNone(AUTHZ), false);
  assert.equal(promptIsNone(`${AUTHZ}&prompt=login`), false);
  assert.equal(promptIsNone('not a url'), false);
  assert.equal(promptIsNone(`${DEVICE_URL}&prompt=none`), false);
  assert.equal(promptIsNone(undefined), false);
  assert.equal(promptIsNone(`${AUTHZ}&prompt=`), false);
  assert.equal(promptIsNone(`${AUTHZ}&prompt=nonexistent`), false);
});

test('prompt=none login: aal1 session that needs step-up is rejected login_required, no UI, no slide', async () => {
  const { res, calls, slideSession } = await silentLogin({ url: NONE_URL });
  noUi(res);
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/login-rejected');
  assert.equal(calls.rejectLoginError, 'login_required');
  assert.equal(calls.rejectLoginStatus, 400);
  assert.equal(calls.acceptLogin, 0);
  assert.equal(slideSession.mock.calls.length, 0);
});

test('login without prompt=none still bounces an aal1 session to aal2 (control)', async () => {
  const { res, calls } = await silentLogin({ url: AUTHZ });
  assert.equal(new URL(res.headers.get('location'), 'https://x').searchParams.get('aal'), 'aal2');
  assert.equal(calls.rejectLogin, 0);
});

test('prompt=none login: no Kratos session is rejected login_required, no UI', async () => {
  const { res, calls } = await silentLogin({ url: NONE_URL, getSession: async () => null });
  noUi(res);
  assert.equal(calls.rejectLoginError, 'login_required');
  assert.equal(calls.rejectLoginStatus, 400);
});

test('login without prompt=none and no Kratos session still bounces (control)', async () => {
  const { res, calls } = await silentLogin({ url: AUTHZ, getSession: async () => null });
  assert.equal(new URL(res.headers.get('location'), 'https://x').pathname, '/auth/login');
  assert.equal(calls.rejectLogin, 0);
});

// An account with neither a passkey nor a password goes to Settings, before any ask it cannot answer.
const keylessMember = (...methods) => withCredentials(
  identity({ id: 'id-1', password: false, metadataAdmin: { groups: ['grafana-access', 'stepca-access'] } }), ...methods,
);
const enrolLogin = async (opts) => {
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  try {
    const out = await silentLogin({ url: AUTHZ, identity: keylessMember(), ...opts });
    return { ...out, warned: warn.mock.calls };
  } finally {
    warn.mockRestore();
  }
};
const toSettings = ({ res, calls, slideSession }) => {
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/auth/settings');
  assert.equal(calls.acceptLogin, 0);
  assert.equal(calls.rejectLogin, 0);
  assert.equal(slideSession.mock.calls.length, 0);
};

for (const skip of [false, true]) {
  test(`login (${skip ? 'skip' : 'fresh'}) sends an account with no passkey or password to settings and logs why`, async () => {
    const out = await enrolLogin({ skip, subject: skip ? 'id-1' : '' });
    toSettings(out);
    assert.deepEqual(out.warned, [['[oauth2/login] sent to settings', { clientId: 'grafana', subject: 'id-1', reason: 'no passkey or password' }]]);
  });
}

test('login sends it there too when the credentials were not read, and with an authenticator app at aal1', async () => {
  toSettings(await enrolLogin({ identity: { ...activeMember(), credentials: undefined } }));
  toSettings(await enrolLogin({ identity: keylessMember('totp') }));
});

test('prompt=login with an old session goes to settings, not to a refresh it cannot answer', async () => {
  toSettings(await enrolLogin({ url: `${AUTHZ}&prompt=login`, getSession: defaultSession({ authenticated_at: ago(3600) }) }));
});

test('a device grant goes to settings, not to the second-factor error, with or without an authenticator app', async () => {
  toSettings(await enrolLogin({ url: DEVICE_URL }));
  toSettings(await enrolLogin({ url: DEVICE_URL, identity: keylessMember('totp'), getSession: defaultSession({ authenticated_at: ago(3600) }) }));
});

test('prompt=none answers an account with no passkey or password exactly as it answers no session', async () => {
  const answer = ({ res, calls }) => [res.status, [...res.headers], calls.rejectLogin, calls.rejectLoginError, calls.rejectLoginReason, calls.rejectLoginStatus];
  const keyless = await enrolLogin({ url: NONE_URL });
  assert.deepEqual(answer(keyless), answer(await silentLogin({ url: NONE_URL, getSession: async () => null })));
  assert.deepEqual(answer(keyless).slice(2), [1, 'login_required', 'login_required', 400]);
  assert.equal(keyless.calls.acceptLogin, 0);
});

test('an account with no passkey or password outside the access group is denied, not sent to settings', async () => {
  const { res, calls } = await enrolLogin({ identity: { ...keylessMember(), metadata_admin: { groups: [] } } });
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/login-rejected');
  assert.equal(calls.rejectLoginError, 'access_denied');
});

test('prompt=none login: aal2 session is accepted and slides (no regression)', async () => {
  const { res, calls, slideSession } = await silentLogin({
    url: NONE_URL, getSession: defaultSession({ authenticator_assurance_level: 'aal2' }),
  });
  assert.equal(res.headers.get('location'), 'https://sso.othala.test/after-login');
  assert.equal(calls.acceptLogin, 1);
  assert.equal(slideSession.mock.calls.length, 1);
});

test('prompt=none login: stale max_age is rejected login_required, no UI', async () => {
  const { res, calls } = await silentLogin({
    url: `${NONE_URL}&max_age=60`,
    getSession: defaultSession({ authenticator_assurance_level: 'aal2', authenticated_at: ago(3600).toISOString() }),
  });
  noUi(res);
  assert.equal(calls.rejectLoginError, 'login_required');
});

test('prompt=none login: access deny stays access_denied 403', async () => {
  const { res, calls } = await silentLogin({
    url: NONE_URL, identity: activeMember({ metadata_admin: { groups: [] } }),
  });
  noUi(res);
  assert.equal(calls.rejectLoginError, 'access_denied');
  assert.equal(calls.rejectLoginStatus, 403);
});

test('prompt=none login: Hydra subject differing from the live session re-evaluates through Hydra, no UI', async () => {
  const { res, calls } = await silentLogin({ url: NONE_URL, subject: 'someone-else' });
  noUi(res);
  assert.equal(res.headers.get('location'), NONE_URL);
  assert.equal(calls.revokeLoginSessions.length, 1);
  assert.equal(calls.rejectLogin, 0);
});

test('device login on aal1 still steps up when the request url carries prompt=none', async () => {
  const { api, calls } = stubOAuth2({
    getOAuth2LoginRequest: async () => oauth2LoginRequest({ skip: true, subject: 'id-1', request_url: `${DEVICE_URL}&prompt=none` }),
  });
  const res = await handleLogin(new Request('https://x/oauth2/login?login_challenge=lc'), {
    oauth2: api, getIdentity: async () => aal2Member(), getSession: defaultSession(), manifest: () => loadManifest('grafana'),
  });
  assert.equal(new URL(res.headers.get('location'), 'https://x').pathname, '/auth/login');
  assert.equal(calls.rejectLogin, 0);
});

const NON_SKIP = () => ({
  clientId: 'grafana', clientName: 'grafana', accessGroups: ['grafana-access'], skipConsent: false,
  skipAccessCheck: false, roles: [], groupRoleMap: {}, emitGroupsClaim: null,
});

async function silentConsent({ url, skip = true, getSession = defaultSession(), manifest = () => loadManifest('grafana') }) {
  const { api, calls } = stubOAuth2({
    getOAuth2ConsentRequest: async () => oauth2ConsentRequest({
      skip, subject: 'id-1', client: { client_id: 'grafana' }, requested_scope: ['email'], request_url: url,
    }),
  });
  const res = await handleConsent(new Request('https://x/oauth2/consent?consent_challenge=cc'), {
    oauth2: api, getIdentity: async () => activeMember(), getSession, manifest,
  });
  return { res, calls };
}

const noConsentUi = (res) => assert.ok(!(res.headers.get('location') ?? '').includes('/auth/consent'), 'no consent UI redirect');
const otherSubject = async () => session('aal1', ['password'], { identity: whoamiIdentity(activeMember({ id: 'id-2' })) });

test('prompt=none consent: a client that shows the grant screen gets consent_required, no UI', async () => {
  const { res, calls } = await silentConsent({ url: NONE_URL, skip: false, manifest: NON_SKIP });
  noConsentUi(res);
  assert.equal(calls.rejectConsentError, 'consent_required');
  assert.equal(calls.rejectConsentStatus, 400);
  assert.equal(calls.acceptConsent, 0);
});

test('consent without prompt=none still shows the grant screen (control)', async () => {
  const { res, calls } = await silentConsent({ url: AUTHZ, skip: false, manifest: NON_SKIP });
  assert.ok(res.headers.get('location')?.startsWith('/auth/consent'));
  assert.equal(calls.rejectConsent, 0);
});

test('prompt=none consent: skip with no Kratos session is login_required', async () => {
  const { res, calls } = await silentConsent({ url: NONE_URL, getSession: async () => null });
  noConsentUi(res);
  assert.equal(calls.rejectConsentError, 'login_required');
  assert.equal(calls.rejectConsentStatus, 400);
});

test('prompt=none consent: skip with a different session subject is login_required', async () => {
  const { calls } = await silentConsent({ url: NONE_URL, getSession: otherSubject });
  assert.equal(calls.rejectConsentError, 'login_required');
  assert.equal(calls.rejectConsentStatus, 400);
});

test('consent skip without prompt=none keeps access_denied 403 for no session and mismatch (control)', async () => {
  const none = await silentConsent({ url: AUTHZ, getSession: async () => null });
  assert.equal(none.calls.rejectConsentError, 'access_denied');
  assert.equal(none.calls.rejectConsentStatus, 403);
  const other = await silentConsent({ url: AUTHZ, getSession: otherSubject });
  assert.equal(other.calls.rejectConsentError, 'access_denied');
});

test('prompt=none consent: skip with a valid session accepts and remembers (regression)', async () => {
  const { calls } = await silentConsent({ url: NONE_URL });
  assert.equal(calls.acceptConsent, 1);
  assert.equal(calls.acceptConsentBody.remember_for, 86400);
  assert.equal(calls.rejectConsent, 0);
});

test('device consent with prompt=none in the url never reaches the silent path', async () => {
  const { calls } = await silentConsent({ url: `${DEVICE_URL}&prompt=none` });
  assert.equal(calls.rejectConsentError, 'access_denied');
  assert.equal(calls.rejectConsentReason, 'device code not entered in this browser');
});
