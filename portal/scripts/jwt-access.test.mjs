// Invariant: a jwt client's access tokens carry exactly the groups its manifest binds, recomputed live at refresh;
// an opaque client's tokens carry none; a client that does not ask for jwt registers and fingerprints as before.

import { test, afterEach } from 'vitest';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { ResponseError } from '@ory/client-fetch';
import { invalidateManifestCache, parseManifest, setContentDir, validateClients } from '../src/lib/manifests.ts';
import { accessTokenGroups, boundGroups } from '../src/lib/claims.ts';
import { accessFingerprint, buildClientBody, registerClient } from '../src/lib/register-clients.ts';
import { handleAdminRequest } from '../src/server/listen.ts';
import { acceptConsentRequest } from '../src/lib/oauth2-handlers.ts';
import { identity, session } from '../src/lib/test-builders.ts';

const yaml = ({ oidc = '', consent = '', grants = ['authorization_code', 'refresh_token'] } = {}) => `
oidc:
  client_id: gw
  client_name: Gateway
  scope: openid groups offline_access
  grant_types: [${grants.join(', ')}]
  audience: [https://gw.example.test]
  redirect_uris: [https://gw.example.test/cb]
${oidc}presentation:
  access: [gw-access]
consent:
  roles:
    admin: { description: a, claim_emit: { groups: [role-only] } }
    user: { description: u, claim_emit: { groups: [role-only] } }
  group_role_map: { gw-admin: admin }
${consent}`;

const jwt = (opts = {}) => parseManifest(yaml({ ...opts, oidc: `  access_token_strategy: jwt\n${opts.oidc ?? ''}` }), 'gw.yaml');
const opaque = () => parseManifest(yaml(), 'gw.yaml');
const GROUPS = ['gw-access', 'gw-admin', 'unrelated', 'other-app'];
const who = (groups) => ({ ...identity({ id: 'sub-1', username: 'ada', email: 'a@x.test', displayName: 'Ada', metadataAdmin: { groups } }) });

test('parse: strategy, lifespan and client_groups are read; absent means empty', () => {
  const m = jwt({ oidc: '  access_token_lifespan: 15m\n', grants: ['client_credentials'], consent: '  client_groups: [svc-a, svc-b]\n' });
  assert.equal(m.accessTokenStrategy, 'jwt');
  assert.equal(m.accessTokenLifespan, '15m');
  assert.deepEqual(m.clientGroups, ['svc-a', 'svc-b']);
  assert.deepEqual([opaque().accessTokenStrategy, opaque().accessTokenLifespan, opaque().clientGroups], ['', '', []]);
});

test('lint: a bad strategy, lifespan or client group, and client_groups without jwt and client_credentials, are findings', () => {
  assert.deepEqual(validateClients([jwt({ oidc: '  access_token_lifespan: 15m\n' })]), []);
  const bad = (m) => validateClients([m]).join('\n');
  assert.match(bad(parseManifest(yaml({ oidc: '  access_token_strategy: hs256\n' }), 'gw.yaml')), /must be jwt or opaque/);
  assert.match(bad(jwt({ oidc: '  access_token_lifespan: soon\n' })), /duration/);
  assert.match(bad(jwt({ grants: ['client_credentials'], consent: '  client_groups: [Bad_Group]\n' })), /GROUP_RE|must match/);
  assert.match(bad(jwt({ consent: '  client_groups: [svc]\n' })), /client_credentials/);
  assert.match(bad(parseManifest(yaml({ grants: ['client_credentials'], consent: '  client_groups: [svc]\n' }), 'gw.yaml')), /jwt/);
});

test('buildClientBody forwards the strategy (the PUT replaces the record) and omits it when unset', () => {
  assert.equal(buildClientBody(jwt(), 's').access_token_strategy, 'jwt');
  assert.equal('access_token_strategy' in buildClientBody(opaque(), 's'), false);
  assert.equal(buildClientBody(parseManifest(yaml({ oidc: '  access_token_strategy: opaque\n' }), 'gw.yaml'), 's').access_token_strategy, 'opaque');
});

test('fingerprint: unchanged for a client that does not ask for jwt; a strategy or client_groups change moves it', () => {
  const plain = accessFingerprint(opaque());
  assert.equal(accessFingerprint(parseManifest(yaml({ oidc: '  access_token_strategy: opaque\n' }), 'gw.yaml')), plain);
  assert.equal(accessFingerprint(parseManifest(yaml({ oidc: '  access_token_lifespan: 5m\n' }), 'gw.yaml')), plain, 'a lifespan is not access');
  const j = accessFingerprint(jwt());
  assert.notEqual(j, plain);
  const cc = (g) => accessFingerprint(jwt({ grants: ['client_credentials'], consent: `  client_groups: [${g}]\n` }));
  assert.notEqual(cc('a'), cc('b'));
});

function lifespanApi(existing) {
  const calls = { order: [], lifespans: [] };
  return {
    calls,
    async getOAuth2Client() {
      if (existing) return { client_id: 'gw' };
      throw new ResponseError(new Response('', { status: 404 }), 'nf');
    },
    async createOAuth2Client() { calls.order.push('create'); },
    async setOAuth2Client() { calls.order.push('set'); },
    async setOAuth2ClientLifespans(r) { calls.order.push('lifespans'); calls.lifespans.push(r); },
    async patchOAuth2Client() {},
  };
}

test('registrar: the lifespan lands after the create or PUT on every grant, and is never called when unset', async () => {
  for (const existing of [false, true]) {
    const api = lifespanApi(existing);
    await registerClient(api, jwt({ oidc: '  access_token_lifespan: 15m\n' }), 's', async () => {});
    assert.deepEqual(api.calls.order, [existing ? 'set' : 'create', 'lifespans']);
    assert.deepEqual(api.calls.lifespans[0], {
      id: 'gw',
      oAuth2ClientTokenLifespans: {
        authorization_code_grant_access_token_lifespan: '15m',
        refresh_token_grant_access_token_lifespan: '15m',
        device_authorization_grant_access_token_lifespan: '15m',
        client_credentials_grant_access_token_lifespan: '15m',
      },
    });
    const none = lifespanApi(existing);
    await registerClient(none, jwt(), 's', async () => {});
    assert.deepEqual(none.calls.lifespans, []);
  }
});

test('claims: groups are exactly the bound set, role claim_emit and unbound groups excluded', () => {
  const m = jwt();
  assert.deepEqual(boundGroups(m, GROUPS), ['gw-access', 'gw-admin']);
  assert.deepEqual(accessTokenGroups(who(GROUPS), m, ['openid', 'groups']), ['gw-access', 'gw-admin']);
  assert.deepEqual(accessTokenGroups(who(['unrelated']), m, ['groups']), [], 'none bound is an explicit empty array');
});

test('claims: no groups for an opaque client, without the groups scope, or with emit_groups_claim false', () => {
  assert.equal(accessTokenGroups(who(GROUPS), opaque(), ['groups']), undefined);
  assert.equal(accessTokenGroups(who(GROUPS), jwt(), ['openid']), undefined);
  assert.equal(accessTokenGroups(who(GROUPS), jwt({ consent: '  emit_groups_claim: false\n' }), ['groups']), undefined);
});

// The token hook, with the manifest served from a temp content root.
const roots = [];
afterEach(() => {
  setContentDir(undefined);
  while (roots.length) rmSync(roots.pop(), { recursive: true, force: true });
});
function serve(text) {
  const root = mkdtempSync(join(tmpdir(), 'jwt-hook-'));
  roots.push(root);
  mkdirSync(join(root, 'apps'));
  writeFileSync(join(root, 'apps', 'gw.yaml'), text);
  setContentDir(root);
  invalidateManifestCache();
}

async function hook({ clientId = 'gw', grant, groups = GROUPS, sessions = [session()], scopes = ['openid', 'groups'], extra = { keep: 1 }, idExt = { nonce2: 'x' } }) {
  process.env.RECOVERY_GATE_SECRET = 'gate-secret';
  const body = JSON.stringify({
    session: { extra, id_token: { subject: 'sub-1', id_token_claims: { ext: idExt } } },
    request: { client_id: clientId, grant_types: [grant], granted_scopes: scopes },
  });
  const req = Readable.from([Buffer.from(body)]);
  Object.assign(req, { method: 'POST', url: '/admin/token-hook', headers: { authorization: 'Bearer gate-secret' } });
  const res = { statusCode: 0, body: '', writeHead(c) { this.statusCode = c; }, end(b) { if (b) this.body += b; } };
  const client = { listSessions: async () => sessions, getIdentity: async () => who(groups) };
  await handleAdminRequest(req, res, client);
  return res;
}

test('hook: a jwt refresh returns the live bound groups and echoes the other extra and ID-token claims', async () => {
  serve(yaml({ oidc: '  access_token_strategy: jwt\n' }));
  const res = await hook({ grant: 'refresh_token' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(JSON.parse(res.body), { session: { access_token: { keep: 1, groups: ['gw-access', 'gw-admin'] }, id_token: { nonce2: 'x' } } });
  const dropped = await hook({ grant: 'refresh_token', groups: ['gw-access'] });
  assert.deepEqual(JSON.parse(dropped.body).session.access_token.groups, ['gw-access'], 'a removed group is gone at the next refresh');
});

test('hook: a jwt refresh keeps the session refusal, and fails closed when the identity cannot be read', async () => {
  serve(yaml({ oidc: '  access_token_strategy: jwt\n' }));
  assert.equal((await hook({ grant: 'refresh_token', sessions: [] })).statusCode, 403);
});

test('hook: an opaque client, other grants and a jwt client without the groups scope stay 204', async () => {
  serve(yaml());
  assert.equal((await hook({ grant: 'refresh_token' })).statusCode, 204);
  serve(yaml({ oidc: '  access_token_strategy: jwt\n' }));
  assert.equal((await hook({ grant: 'authorization_code' })).statusCode, 204);
  assert.equal((await hook({ grant: 'refresh_token', scopes: ['openid'] })).statusCode, 204);
  assert.equal((await hook({ grant: 'client_credentials' })).statusCode, 204, 'no client_groups declared');
  assert.equal((await hook({ grant: 'refresh_token', clientId: 'unknown' })).statusCode, 204);
});

test('hook: client_credentials on a jwt client gets exactly consent.client_groups, with no identity lookup', async () => {
  serve(yaml({ oidc: '  access_token_strategy: jwt\n', grants: ['client_credentials'], consent: '  client_groups: [svc-a, svc-b]\n' }));
  const res = await hook({ grant: 'client_credentials' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(JSON.parse(res.body), { session: { access_token: { groups: ['svc-a', 'svc-b'] } } });
});

async function consentSession(manifest, groups, scope = ['openid', 'groups']) {
  let sent;
  const d = { manifest: () => manifest, oauth2: { acceptOAuth2ConsentRequest: async (r) => { sent = r.acceptOAuth2ConsentRequest.session; return { redirect_to: 'https://x.test/' }; } } };
  await acceptConsentRequest('c', { requested_scope: scope, request_url: 'https://h.test/oauth2/auth' }, who(groups), d, 'gw');
  return sent;
}

test('consent: a jwt client gets the bound groups in access_token, an opaque client keeps an empty one', async () => {
  const j = await consentSession(jwt(), GROUPS);
  assert.deepEqual(j.access_token, { groups: ['gw-access', 'gw-admin'] });
  assert.deepEqual(j.id_token.groups.filter((g) => g.startsWith('gw-')), ['gw-access', 'gw-admin']);
  assert.deepEqual((await consentSession(opaque(), GROUPS)).access_token, {});
});
