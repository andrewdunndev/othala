// VB — a passkey sign-in alone satisfies the step-up (gate.ts satisfiesAdminStepUp), an admin with TOTP included, so no app
// asks; a password sign-in of the same admin is still asked for TOTP once, at the dag; a member with no second factor is
// never asked; the "lost your second step" contact link stays reachable.

import type { BrowserContext, Page } from '@playwright/test';
import { test, expect, enrollTotpSecret, computeTotp, GRAFANA_CLIENT_ID, GRAFANA_REDIRECT_URI } from '../fixtures';
import { createIdentityWithPassword, TEST_PASSWORD } from '../actions/identity';
import { loginViaJsonApi } from '../actions/login';
import { registerPasskey, passkeySignIn } from '../actions/passkey';
import { getSession } from '../actions/session';
import { walk } from '../actions/oidc';

const APP_ORIGIN = 'https://grafana.othala.test';

const hasWindowFn = (n: string) => typeof (window as unknown as Record<string, unknown>)[n] === 'function';

function authorizeUrl(baseURL: string): string {
  return (
    `${baseURL}/oauth2/auth?client_id=${GRAFANA_CLIENT_ID}&response_type=code` +
    `&scope=${encodeURIComponent('openid email groups')}` +
    `&redirect_uri=${encodeURIComponent(GRAFANA_REDIRECT_URI)}` +
    `&state=vb-state&nonce=vb-nonce`
  );
}

const isAsk = (url: string) => /aal=aal2|\/auth\/login/.test(url);

/** Requests that ask for a login flow or a second factor, recorded while the callback runs. */
function recordAsks(page: Page): string[] {
  const asks: string[] = [];
  page.on('request', (r) => {
    if (isAsk(r.url())) asks.push(r.url());
  });
  return asks;
}

/** Signs in to the app by hand-walked redirects (the app host does not resolve in the browser); returns the hops. */
async function signInToApp(ctx: BrowserContext, baseURL: string, who: string): Promise<URL[]> {
  const chain = await walk(ctx, baseURL, authorizeUrl(baseURL), (loc) => loc.origin === APP_ORIGIN);
  const end = chain.at(-1);
  expect(end?.origin, `${who}: the app sign-in reaches the callback, hops ${chain.join(' > ')}`).toBe(APP_ORIGIN);
  expect(end?.searchParams.get('code'), `${who}: the app receives a code`).toBeTruthy();
  expect(chain.map(String).filter(isAsk), `${who}: the app sign-in never asks`).toEqual([]);
  return chain;
}

async function seed(slug: string, kratosAdminURL: string, isAdmin: boolean): Promise<{ email: string }> {
  const username = `${slug}.${Date.now()}`;
  const email = `${username}@othala.test`;
  await createIdentityWithPassword({ email, username, displayName: `VB ${slug}`, groups: ['grafana-access'], isAdmin, kratosAdminURL });
  return { email };
}

test('VB1 — an admin with a passkey and TOTP signs in by passkey with no second step; a password sign-in is still asked', async ({
  baseURL,
  kratosAdminURL,
  page,
  virtualAuthenticator,
}) => {
  test.setTimeout(90_000);
  expect(virtualAuthenticator.authenticatorId, 'VB1: virtual authenticator is attached').toBeTruthy();
  const ctx = page.context();
  const { email } = await seed('vb1.admin', kratosAdminURL, true);
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL!);
  await registerPasskey(page, baseURL!);
  const secret = await enrollTotpSecret(ctx, baseURL!);
  await ctx.clearCookies();

  // Passkey: lands with no TOTP form, aal1, and neither the app sign-in nor forward-auth asks.
  const asks = recordAsks(page);
  await passkeySignIn(page, `${baseURL}/auth/login`);
  await page.waitForURL((u) => u.pathname === '/', { timeout: 15_000 });
  await expect(page.locator('#totp-code'), 'VB1: the passkey sign-in asks for no second step').toHaveCount(0);
  expect(asks.filter((u) => u.includes('aal=aal2')), 'VB1: no second-step request').toEqual([]);
  expect((await getSession(ctx, baseURL!))?.authenticator_assurance_level, 'VB1: the passkey session is aal1').toBe('aal1');
  await signInToApp(ctx, baseURL!, 'VB1');
  const fa = await ctx.request.get(`${baseURL}/api/forward-auth?group=grafana-access`, { maxRedirects: 0 });
  expect(fa.status(), 'VB1: forward-auth admits the passkey session with no TOTP').toBe(200);

  // Password: the same admin is still asked for TOTP and answers it once, then no app asks.
  await ctx.clearCookies();
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL!);
  const hops = await walk(ctx, baseURL!, authorizeUrl(baseURL!), (loc) => isAsk(loc.toString()));
  expect(hops.at(-1)?.searchParams.get('aal'), `VB1: the password session steps up, hops ${hops.join(' > ')}`).toBe('aal2');
  await page.goto(hops.at(-1)!.href, { waitUntil: 'networkidle' });
  const code = page.locator('#totp-code');
  await expect(code, 'VB1: the password sign-in asks for the second step').toBeVisible({ timeout: 15_000 });
  await code.fill(await computeTotp(secret));
  await page.locator('form:has(#totp-code) button[type="submit"]').click();
  await page.waitForLoadState('networkidle');
  expect((await getSession(ctx, baseURL!))?.authenticator_assurance_level, 'VB1: aal2 after the step').toBe('aal2');
  await signInToApp(ctx, baseURL!, 'VB1');
});

test('VB2 — a passkey-only member is never asked for a second step', async ({ baseURL, kratosAdminURL, page, virtualAuthenticator }) => {
  test.setTimeout(90_000);
  expect(virtualAuthenticator.authenticatorId, 'VB2: virtual authenticator is attached').toBeTruthy();
  const ctx = page.context();
  const { email } = await seed('vb2.member', kratosAdminURL, false);
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL!);
  await registerPasskey(page, baseURL!);
  await ctx.clearCookies();

  const asks = recordAsks(page);
  await passkeySignIn(page, `${baseURL}/auth/login`);
  await page.waitForURL((u) => u.pathname === '/', { timeout: 15_000 });
  await expect(page.locator('.tile[data-slug="grafana"]'), 'VB2: the dashboard shows the Grafana tile').toBeVisible();
  expect(asks.filter((u) => u.includes('aal=aal2')), 'VB2: no second-step request').toEqual([]);
  expect((await getSession(ctx, baseURL!))?.authenticator_assurance_level, 'VB2: aal1').toBe('aal1');

  await signInToApp(ctx, baseURL!, 'VB2');
});

test('VB3 — a TOTP holder at aal1 reaches the contact form through ?ask=', async ({ baseURL, kratosAdminURL, page }) => {
  const ctx = page.context();
  const { email } = await seed('vb3.member', kratosAdminURL, false);
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL!);
  await enrollTotpSecret(ctx, baseURL!);
  // Enrolling lifts the session to aal2; a first-factor sign-in afterwards is the aal1 session of a TOTP holder.
  await ctx.clearCookies();
  await loginViaJsonApi(ctx, { identifier: email, password: TEST_PASSWORD }, baseURL!);
  expect((await getSession(ctx, baseURL!))?.authenticator_assurance_level, 'VB3: aal1 for a TOTP holder').toBe('aal1');

  const res = await page.goto(`${baseURL}/?ask=problem#get-in-touch`, { waitUntil: 'networkidle' });
  expect(res?.status(), 'VB3: the landing renders').toBe(200);
  await expect(page, 'VB3: no step-up redirect').toHaveURL(`${baseURL}/?ask=problem#get-in-touch`);
  await expect(page.locator('#request-form'), 'VB3: the contact form is present').toBeAttached();
});
