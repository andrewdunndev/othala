// V — second-factor step-up at app sign-in and forward-auth.

import { test, expect, enrollTotpSecret, GRAFANA_REDIRECT_URI } from '../fixtures';
import type { BrowserContext } from 'playwright-core';
import { createIdentityWithPassword, TEST_PASSWORD } from '../actions/identity';
import { loginViaJsonApi, totpStepUp } from '../actions/login';
import { getSession } from '../actions/session';

async function walkAuthorize(ctx: BrowserContext, baseURL: string): Promise<URL> {
  let url =
    `${baseURL}/oauth2/auth?client_id=grafana&response_type=code` +
    `&scope=${encodeURIComponent('openid email')}` +
    `&redirect_uri=${encodeURIComponent(GRAFANA_REDIRECT_URI)}` +
    `&state=v-app-stepup-state&nonce=v-app-stepup-nonce`;
  for (let hop = 0; hop < 10; hop++) {
    const resp = await ctx.request.get(url, { maxRedirects: 0 });
    const loc = resp.headers()['location'];
    if (!loc) throw new Error(`authorize stalled at ${url}: ${resp.status()}`);
    const parsed = new URL(loc, baseURL);
    if (loc.startsWith('https://grafana.othala.test') || parsed.pathname === '/auth/login') return parsed;
    url = parsed.toString();
  }
  throw new Error('authorize did not terminate in 10 hops');
}

const forwardAuth = (ctx: BrowserContext, baseURL: string) =>
  ctx.request.get(`${baseURL}/api/forward-auth?group=grafana-access`, { maxRedirects: 0 });

async function seedWithTotp(
  browser: import('playwright-core').Browser,
  kratosAdminURL: string,
  baseURL: string,
  slug: string,
  isAdmin: boolean,
): Promise<{ email: string; secret: string }> {
  const username = `${slug}.${Date.now()}`;
  const email = `${username}@othala.test`;
  await createIdentityWithPassword({
    email, username, displayName: `V ${slug}`, groups: ['grafana-access'], isAdmin, kratosAdminURL,
  });
  const ctx = await browser.newContext();
  try {
    await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL);
    return { email, secret: await enrollTotpSecret(ctx, baseURL) };
  } finally {
    await ctx.close();
  }
}

test('V2 — a TOTP member signed in by password steps up before app sign-in and forward-auth', async ({ browser, baseURL, kratosAdminURL, ctx }) => {
  const { email, secret } = await seedWithTotp(browser, kratosAdminURL, baseURL, 'v2.member', false);
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL);
  const session = await getSession(ctx, baseURL);
  expect(session?.authenticator_assurance_level, 'V2: password login yields aal1').toBe('aal1');

  const stepped = await walkAuthorize(ctx, baseURL);
  expect(stepped.pathname, `V2: must land on the login page, got ${stepped}`).toBe('/auth/login');
  expect(stepped.searchParams.get('aal')).toBe('aal2');
  expect((await forwardAuth(ctx, baseURL)).status(), 'V2: aal1 forward-auth').toBe(401);

  const plain = await ctx.request.get(`${baseURL}/auth/login?return_to=${encodeURIComponent(`${baseURL}/`)}`, { maxRedirects: 0 });
  const promoted = new URL(plain.headers()['location'] ?? '', baseURL);
  expect(promoted.pathname, `V2: login page redirect, got ${promoted}`).toBe('/self-service/login/browser');
  expect(promoted.searchParams.get('aal'), 'V2: aal1 session without aal param is promoted').toBe('aal2');
  expect(promoted.searchParams.get('return_to')).toBe(`${baseURL}/`);

  await totpStepUp(ctx, baseURL, secret);
  expect((await getSession(ctx, baseURL))?.authenticator_assurance_level).toBe('aal2');

  const done = await walkAuthorize(ctx, baseURL);
  expect(done.origin, `V2: aal2 must reach the callback, got ${done}`).toBe('https://grafana.othala.test');
  expect(done.searchParams.get('code')).toBeTruthy();
  expect((await forwardAuth(ctx, baseURL)).status(), 'V2: aal2 forward-auth').toBe(200);
});

test('V3 — a non-admin holding an elevated app role steps up before app sign-in and forward-auth', async ({ ctx, baseURL, kratosAdminURL }) => {
  const username = `v3.elevated.${Date.now()}`;
  const email = `${username}@othala.test`;
  await createIdentityWithPassword({
    email, username, displayName: 'V v3.elevated', groups: ['grafana-access', 'grafana-admin'], kratosAdminURL,
  });
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL);
  expect((await getSession(ctx, baseURL))?.authenticator_assurance_level, 'V3: password login yields aal1').toBe('aal1');

  const stepped = await walkAuthorize(ctx, baseURL);
  expect(stepped.pathname, `V3: must land on the login page, got ${stepped}`).toBe('/auth/login');
  expect(stepped.searchParams.get('aal')).toBe('aal2');
  expect((await forwardAuth(ctx, baseURL)).status(), 'V3: aal1 forward-auth').toBe(401);
});
