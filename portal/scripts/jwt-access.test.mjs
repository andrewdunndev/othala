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
import { accessTokenGroups, accessTokenUsername, boundGroups } from '../src/lib/claims.ts';
import { accessFingerprint, buildClientBody } from '../src/lib/register-clients.ts';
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

const JWT = '  access_token_strategy: jwt\n  access_token_lifespan: 15m\n';
const jwt = (opts = {}) => parseManifest(yaml({ ...opts, oidc: `${JWT}${opts.oidc ?? ''}` }), 'gw.yaml');
const opaque = () => parseManifest(yaml(), 'gw.yaml');
const GROUPS = ['gw-access', 'gw-admin', 'unrelated', 'other-app'];
const who = (groups) => ({ ...identity({ id: 'sub-1', username: 'ada', email: 'a@x.test', displayName: 'Ada', metadataAdmin: { groups } }) });

test('parse: strategy, lifespan and client_groups are read; absent means empty', () => {
  const m = jwt({ grants: ['client_credentials'], consent: '  client_groups: [svc-a, svc-b]\n' });
  assert.equal(m.accessTokenStrategy, 'jwt');
  assert.equal(m.accessTokenLifespan, '15m');
  assert.deepEqual(m.clientGroups, ['svc-a', 'svc-b']);
  assert.deepEqual([opaque().accessTokenStrategy, opaque().accessTokenLifespan, opaque().clientGroups], ['', '', []]);
});

test('lint: a bad strategy, lifespan or client group, and client_groups without jwt and client_credentials, are findings', () => {
  assert.deepEqual(validateClients([jwt()]), []);
  const bad = (m) => validateClients([m]).join('\n');
  assert.match(bad(parseManifest(yaml({ oidc: '  access_token_strategy: hs256\n' }), 'gw.yaml')), /must be jwt or opaque/);
  assert.match(bad(parseManifest(yaml({ oidc: '  access_token_lifespan: soon\n' }), 'gw.yaml')), /duration/);
  assert.match(bad(jwt({ grants: ['client_credentials'], consent: '  client_groups: [Bad_Group]\n' })), /GROUP_RE|must match/);
  assert.match(bad(jwt({ consent: '  client_groups: [svc]\n' })), /client_credentials/);
  assert.match(bad(parseManifest(yaml({ grants: ['client_credentials'], consent: '  client_groups: [svc]\n' }), 'gw.yaml')), /jwt/);
});

test('lint: a jwt client needs a lifespan and the groups scope, a zero lifespan and a non-list client_groups are rejected', () => {
  const bad = (text) => validateClients([parseManifest(text, 'gw.yaml')]).join('\n');
  assert.match(bad(yaml({ oidc: '  access_token_strategy: jwt\n' })), /needs oidc.access_token_lifespan/);
  assert.match(bad(yaml({ oidc: JWT }).replace('openid groups offline_access', 'openid offline_access')), /groups in oidc.scope/);
  assert.match(bad(yaml({ oidc: '  access_token_lifespan: 0s\n' })), /duration/);
  assert.match(bad(yaml({ oidc: JWT, consent: '  client_groups: svc\n' })), /must be a list/);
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

test('buildClientBody puts the lifespan on every grant the client uses, and omits it when unset (the PUT then clears it)', () => {
  const body = buildClientBody(jwt(), 's');
  for (const k of ['authorization_code', 'refresh_token', 'device_authorization', 'client_credentials']) {
    assert.equal(body[`${k}_grant_access_token_lifespan`], '15m', k);
  }
  const none = buildClientBody(opaque(), 's');
  assert.deepEqual(Object.keys(none).filter((k) => k.endsWith('_lifespan')), []);
});

test('fingerprint: golden digest of an opaque manifest, so the shape cannot drift and revoke every grant', () => {
  assert.equal(accessFingerprint(opaque()), '0fa68b985b0deb37e42382fb3b786551e568fa807496d2602a497f67fcbcf736');
});

test('claims: groups are exactly the bound set, role claim_emit and unbound groups excluded', () => {
  const m = jwt();
  assert.deepEqual(boundGroups(who(GROUPS), m), ['gw-access', 'gw-admin']);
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

async function hook({ clientId = 'gw', grant, groups = GROUPS, sessions = [session()], scopes = ['openid', 'groups'], extra = { keep: 1 }, idExt = { nonce2: 'x' }, identityResult }) {
  process.env.RECOVERY_GATE_SECRET = 'gate-secret';
  const body = JSON.stringify({
    session: { extra, id_token: { subject: 'sub-1', id_token_claims: { ext: idExt } } },
    request: { client_id: clientId, grant_types: [grant], granted_scopes: scopes },
  });
  const req = Readable.from([Buffer.from(body)]);
  Object.assign(req, { method: 'POST', url: '/admin/token-hook', headers: { authorization: 'Bearer gate-secret' } });
  const res = { statusCode: 0, body: '', writeHead(c) { this.statusCode = c; }, end(b) { if (b) this.body += b; } };
  const thrower = (v) => async () => { if (v instanceof Error) throw v; return v; };
  const client = { listSessions: thrower(sessions), getIdentityWithoutCredentials: thrower(identityResult ?? who(groups)) };
  await handleAdminRequest(req, res, client);
  return res;
}

test('hook: a jwt refresh returns the live bound groups and echoes the other extra and ID-token claims', async () => {
  serve(yaml({ oidc: JWT }));
  const res = await hook({ grant: 'refresh_token' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(JSON.parse(res.body), { session: { access_token: { keep: 1, groups: ['gw-access', 'gw-admin'] }, id_token: { nonce2: 'x' } } });
  const dropped = await hook({ grant: 'refresh_token', groups: ['gw-access'] });
  assert.deepEqual(JSON.parse(dropped.body).session.access_token.groups, ['gw-access'], 'a removed group is gone at the next refresh');
});

test('hook: a jwt refresh keeps the session refusal, and fails closed when the identity cannot be read', async () => {
  serve(yaml({ oidc: JWT }));
  assert.equal((await hook({ grant: 'refresh_token', sessions: [] })).statusCode, 403);
  assert.equal((await hook({ grant: 'refresh_token', sessions: new Error('kratos down') })).statusCode, 403);
  assert.equal((await hook({ grant: 'refresh_token', identityResult: new Error('kratos down') })).statusCode, 403);
});

test('hook: a refresh for a client with no served manifest is refused when its session already carries groups', async () => {
  serve(yaml());
  assert.equal((await hook({ grant: 'refresh_token', clientId: 'unknown', extra: { groups: ['gw-access'] } })).statusCode, 403);
  assert.equal((await hook({ grant: 'refresh_token', clientId: 'unknown', extra: {} })).statusCode, 204);
});

test('hook: an opaque client, other grants and a jwt client without the groups scope stay 204', async () => {
  serve(yaml());
  assert.equal((await hook({ grant: 'refresh_token' })).statusCode, 204);
  serve(yaml({ oidc: JWT }));
  assert.equal((await hook({ grant: 'authorization_code' })).statusCode, 204);
  assert.equal((await hook({ grant: 'refresh_token', scopes: ['openid'] })).statusCode, 204);
  assert.equal((await hook({ grant: 'client_credentials' })).statusCode, 204, 'no client_groups declared');
});

test('hook: client_credentials on a jwt client gets exactly consent.client_groups, with no identity lookup', async () => {
  serve(yaml({ oidc: JWT, grants: ['client_credentials'], consent: '  client_groups: [svc-a, svc-b]\n' }));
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

test('claims: preferred_username is the ID token value, only for a jwt client with the profile scope', () => {
  assert.equal(accessTokenUsername(who(GROUPS), jwt(), ['openid', 'profile']), 'ada');
  assert.equal(accessTokenUsername(who(GROUPS), jwt(), ['openid', 'groups']), undefined, 'no profile scope');
  assert.equal(accessTokenUsername(who(GROUPS), opaque(), ['profile']), undefined);
  assert.equal(accessTokenUsername(null, jwt(), ['profile']), undefined, 'no identity: absent, never empty');
});

test('consent: a jwt client with profile gets preferred_username beside groups; without profile it is absent', async () => {
  const j = await consentSession(jwt(), GROUPS, ['openid', 'groups', 'profile']);
  assert.deepEqual(j.access_token, { groups: ['gw-access', 'gw-admin'], preferred_username: 'ada' });
  assert.equal(j.id_token.preferred_username, 'ada');
  assert.deepEqual((await consentSession(jwt(), GROUPS)).access_token, { groups: ['gw-access', 'gw-admin'] });
  assert.deepEqual((await consentSession(opaque(), GROUPS, ['profile'])).access_token, {});
});

test('hook: a jwt refresh recomputes preferred_username from the live identity, so a rename shows at the next refresh', async () => {
  serve(yaml({ oidc: JWT }));
  const scopes = ['openid', 'groups', 'profile'];
  const res = await hook({ grant: 'refresh_token', scopes, extra: { keep: 1, preferred_username: 'old.name' } });
  assert.deepEqual(JSON.parse(res.body).session.access_token, { keep: 1, groups: ['gw-access', 'gw-admin'], preferred_username: 'ada' });
  const renamed = identity({ id: 'sub-1', username: 'ada.renamed', email: 'a@x.test', displayName: 'Ada', metadataAdmin: { groups: GROUPS } });
  const again = await hook({ grant: 'refresh_token', scopes, identityResult: renamed });
  assert.equal(JSON.parse(again.body).session.access_token.preferred_username, 'ada.renamed');
  const noProfile = await hook({ grant: 'refresh_token', extra: { preferred_username: 'old.name' } });
  assert.equal('preferred_username' in JSON.parse(noProfile.body).session.access_token, false, 'a stale name is dropped when not recomputed');
  const bare = await hook({ grant: 'refresh_token', scopes: ['openid'], extra: { keep: 1, preferred_username: 'old.name' } });
  assert.equal(bare.statusCode, 200, 'nothing recomputed but a carried name: answer 200 so Hydra drops it');
  assert.deepEqual(JSON.parse(bare.body).session.access_token, { keep: 1 });
});

test('hook: client_credentials carries no preferred_username, and a refresh with no served manifest is refused on a carried username', async () => {
  serve(yaml({ oidc: JWT, grants: ['client_credentials'], consent: '  client_groups: [svc-a]\n' }));
  const res = await hook({ grant: 'client_credentials', scopes: ['groups', 'profile'] });
  assert.equal('preferred_username' in JSON.parse(res.body).session.access_token, false);
  serve(yaml());
  assert.equal((await hook({ grant: 'refresh_token', clientId: 'unknown', extra: { preferred_username: 'ada' } })).statusCode, 403);
});
