// ZZE — a jwt client's access token is a signed JWT whose groups claim is exactly the groups its manifest binds, recomputed
// at every refresh; an opaque client's token stays opaque. Hydra nests custom access-token claims under `ext`.

import { decodeJwt } from 'jose';
import { test, expect, KRATOS_ADMIN_URL } from '../fixtures';
import { createIdentityWithPassword, TEST_PASSWORD } from '../actions/identity';
import { adminApi } from '../actions/kratos-admin';
import { loginViaJsonApi } from '../actions/login';
import { authorizeOffline, GRAFANA_APP, tokenGrant, type GrantApp } from '../actions/grants';

const GATEWAY_APP: GrantApp = { clientId: 'gateway', redirectUri: 'https://gateway.othala.test/oauth/callback', secretEnv: 'GATEWAY_CLIENT_SECRET' };

async function grant(browser: import('@playwright/test').Browser, baseURL: string, hydraPublicURL: string, email: string, app: GrantApp) {
  const ctx = await browser.newContext();
  try {
    await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL);
    const code = await authorizeOffline(ctx, baseURL, app);
    const resp = await tokenGrant(ctx, hydraPublicURL, { grant_type: 'authorization_code', code, redirect_uri: app.redirectUri }, app);
    expect(resp.ok(), `code exchange: ${resp.status()}`).toBe(true);
    return (await resp.json()) as { access_token: string; refresh_token: string };
  } finally {
    await ctx.close();
  }
}

async function refresh(browser: import('@playwright/test').Browser, hydraPublicURL: string, refreshToken: string, app: GrantApp) {
  const ctx = await browser.newContext();
  try {
    const resp = await tokenGrant(ctx, hydraPublicURL, { grant_type: 'refresh_token', refresh_token: refreshToken }, app);
    expect(resp.ok(), `refresh: ${resp.status()}`).toBe(true);
    return (await resp.json()) as { access_token: string; refresh_token: string };
  } finally {
    await ctx.close();
  }
}

const groupsOf = (jwt: string): unknown => (decodeJwt(jwt).ext as { groups?: unknown } | undefined)?.groups;

test('ZZE — a jwt client carries exactly its bound groups, an opaque client stays opaque, a removed group drops at refresh', async ({ browser, baseURL, hydraPublicURL }) => {
  const username = `zze.member.${Date.now()}`;
  const member = await createIdentityWithPassword({
    email: `${username}@othala.test`,
    username,
    displayName: 'ZZE Member',
    // Two groups gateway binds, one group only grafana binds, and the identity-only everyone.
    groups: ['everyone', 'gateway-access', 'gateway-extra', 'grafana-access'],
    kratosAdminURL: KRATOS_ADMIN_URL,
  });

  const issued = await grant(browser, baseURL!, hydraPublicURL, member.email, GATEWAY_APP);
  expect(issued.access_token.split('.'), 'ZZE1: a jwt client gets a three-part JWT').toHaveLength(3);
  expect(groupsOf(issued.access_token), 'ZZE1: exactly the bound groups').toEqual(['gateway-access', 'gateway-extra']);
  const claims = decodeJwt(issued.access_token);
  expect((claims.exp as number) - (claims.iat as number), 'ZZE1: access_token_lifespan 15m reaches Hydra').toBeGreaterThanOrEqual(899);
  expect((claims.exp as number) - (claims.iat as number), 'ZZE1: and not the 1h default').toBeLessThanOrEqual(901);

  const opaque = await grant(browser, baseURL!, hydraPublicURL, member.email, GRAFANA_APP);
  expect(opaque.access_token.split('.'), 'ZZE2: a client that does not ask for jwt keeps an opaque token').toHaveLength(2);
  expect(opaque.access_token.startsWith('ory_at_'), 'ZZE2: opaque Hydra token').toBe(true);

  const patched = await adminApi(KRATOS_ADMIN_URL, 'PATCH', `identities/${member.id}`, [
    { op: 'replace', path: '/metadata_admin/groups', value: ['everyone', 'gateway-access', 'grafana-access'] },
  ]);
  expect(patched.ok, `ZZE3: group removal: ${patched.status}`).toBe(true);
  const rotated = await refresh(browser, hydraPublicURL, issued.refresh_token, GATEWAY_APP);
  expect(groupsOf(rotated.access_token), 'ZZE3: the removed group is gone after refresh').toEqual(['gateway-access']);
});

test('ZZE4 — a jwt client_credentials client carries exactly consent.client_groups', async ({ browser, hydraPublicURL }) => {
  const svc: GrantApp = { clientId: 'gatewaysvc', redirectUri: 'https://gateway.othala.test/', secretEnv: 'GATEWAYSVC_CLIENT_SECRET' };
  const ctx = await browser.newContext();
  try {
    const resp = await tokenGrant(ctx, hydraPublicURL, { grant_type: 'client_credentials', scope: 'groups' }, svc);
    expect(resp.ok(), `client_credentials: ${resp.status()}`).toBe(true);
    const token = ((await resp.json()) as { access_token: string }).access_token;
    expect(token.split('.'), 'ZZE4: a three-part JWT').toHaveLength(3);
    expect(groupsOf(token), 'ZZE4: exactly the manifest client_groups').toEqual(['gateway-service']);
  } finally {
    await ctx.close();
  }
});
