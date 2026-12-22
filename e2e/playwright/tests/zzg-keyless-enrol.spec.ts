// ZZG — an account with neither a passkey nor a password signs in by a code, reaches no app until it adds one, and
// always has a way to add it, also once the settings window has passed.

import type { BrowserContext, Page } from '@playwright/test';
// @ts-expect-error pg ships no types, and one UPDATE needs none
import pg from 'pg';
import { test, expect, adminAal2Context, computeTotp, enrollTotpSecret, GRAFANA_CLIENT_ID, GRAFANA_REDIRECT_URI } from '../fixtures';
import { createIdentityCodeOnly, createIdentityWithPassword, readIdentity, TEST_PASSWORD } from '../actions/identity';
import { adminApi } from '../actions/kratos-admin';
import { loginViaJsonApi } from '../actions/login';
import { forRecipient, waitForMessage } from '../actions/mail';
import { requireEnv, walk } from '../actions/oidc';
import { addPlatformAuthenticator, registerPasskey } from '../actions/passkey';
import { getSession } from '../actions/session';

const PROXYWATCH = 'https://proxywatch.othala.test/';
const APP_ORIGIN = 'https://grafana.othala.test';
const SENTENCE = 'Your apps open once you add a passkey or a password.';
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
const GROUPS = ['everyone', 'grafana-access', 'proxywatch-access'];

const authorizeUrl = (baseURL: string) =>
  `${baseURL}/oauth2/auth?${new URLSearchParams({
    client_id: GRAFANA_CLIENT_ID, response_type: 'code', scope: 'openid email groups',
    redirect_uri: GRAFANA_REDIRECT_URI, state: 'zzg-keyless-state', nonce: 'zzg-keyless-nonce',
  }).toString()}`;

const person = (label: string) => {
  const name = `${label}.${Date.now()}`;
  return { email: `${name}@othala.test`, username: name, displayName: `${label} Person`, groups: GROUPS };
};

const readMail = new Set<string>();

/** Redeem the code on the page's recovery flow; the person lands signed in on settings. */
async function redeem(page: Page, code: string): Promise<void> {
  await page.locator('input[name="code"]').fill(code);
  await page.locator('form:has(input[name="code"]) button[name="method"]').click();
  await page.waitForURL(/\/auth\/(settings|login)\?flow=/, { timeout: 15_000 });
  await page.waitForLoadState('networkidle');
}

/** Ask for a code by email on the open recovery page and redeem it. */
async function recoverHere(page: Page, email: string): Promise<void> {
  const since = Date.now();
  await page.locator('input[name="email"]').fill(email);
  await page.getByRole('button', { name: 'Get a code by email' }).click();
  await page.locator('input[name="code"]').waitFor();
  const mine = forRecipient(email, since);
  const mail = await waitForMessage((m) => mine(m) && !readMail.has(m.id));
  readMail.add(mail.id);
  await redeem(page, mail.code);
}

async function recover(page: Page, baseURL: string, email: string): Promise<void> {
  await page.goto(`${baseURL}/auth/recovery`, { waitUntil: 'networkidle' });
  await recoverHere(page, email);
}

/** Put this one session past the privileged window, as five minutes would. */
async function lapse(ctx: BrowserContext, baseURL: string): Promise<void> {
  const db = new pg.Client({ host: 'postgres', user: 'kratos', database: 'kratos', password: requireEnv('KRATOS_PG_PASS') });
  await db.connect();
  try {
    const { rowCount } = await db.query("UPDATE sessions SET authenticated_at = authenticated_at - interval '6 minutes' WHERE id = $1", [(await getSession(ctx, baseURL))!.id]);
    expect(rowCount, 'the one session is moved past the window').toBe(1);
  } finally {
    await db.end();
  }
}

async function addPassword(page: Page, baseURL: string): Promise<void> {
  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await page.locator('input[name="password"]').fill('zzg-fresh-pass-2026');
  await page.getByRole('button', { name: 'Save new password' }).click();
  // The form stays open until the account has a password; the save lands on a fresh settings flow that has it closed.
  await expect(page.locator('input[name="password"]'), 'the password is saved').toBeHidden({ timeout: 15_000 });
  await page.waitForLoadState('networkidle');
}

async function expectAppOpens(page: Page, baseURL: string): Promise<void> {
  const last = (await walk(page.context(), baseURL, authorizeUrl(baseURL), (l) => l.origin === APP_ORIGIN || l.pathname === '/auth/settings')).at(-1)!;
  expect(last.origin, `the OIDC app opens (ended at ${last.pathname})`).toBe(APP_ORIGIN);
  expect(last.searchParams.get('code'), 'with a code').toBeTruthy();
}

/** The exits are up and no settings form is offered. */
async function expectOnlyWhatWorks(page: Page): Promise<void> {
  await expect(page.getByTestId('key-exits')).toBeVisible();
  await expect(page.getByTestId('reauth-notice')).toHaveCount(0);
  await expect(page.locator('[name="method"], form[action*="/self-service/settings"]'), 'no settings method is offered').toHaveCount(0);
  await expect(page.locator('[name^="passkey_"], [name^="webauthn_"], [name^="totp_"], [name^="lookup_secret_"], [name^="traits."], [name="password"]')).toHaveCount(0);
  await expect(page.getByText(/Set up authenticator app|Add (a|another) security key|Get backup codes|Make new codes|Save profile|Save email|Confirm it's you/)).toHaveCount(0);
  await expect(page.locator('a[href*="/self-service/login/browser?refresh=true"]'), 'no link to a refresh that offers nothing').toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Profile' }), 'the profile stays readable').toBeVisible();
}

/** Post a display-name change, all else as stored, to a settings flow of the page's session. */
async function saveName(page: Page, baseURL: string, traits: Record<string, string>, displayName: string): Promise<{ status: number; id?: string }> {
  const headers = { Accept: 'application/json' };
  const { ui } = await (await page.context().request.get(`${baseURL}/self-service/settings/browser`, { headers })).json();
  const csrf = ui.nodes.find((n: { attributes: { name?: string } }) => n.attributes.name === 'csrf_token').attributes.value;
  const resp = await page.context().request.post(ui.action, { headers, data: { csrf_token: csrf, method: 'profile', traits: { ...traits, displayName } } });
  return { status: resp.status(), id: (await resp.json()).error?.id };
}

async function expectAppRefused(page: Page, baseURL: string): Promise<void> {
  // Walked first: if the app opens instead, this says so, where a browser would only fail to resolve the app's name.
  const last = (await walk(page.context(), baseURL, authorizeUrl(baseURL), (l) => l.origin === APP_ORIGIN || l.pathname === '/auth/settings')).at(-1)!;
  expect(`${last.origin}${last.pathname}`, 'the app sends the person to settings').toBe(`${baseURL}/auth/settings`);
  await page.goto(authorizeUrl(baseURL), { waitUntil: 'networkidle' });
  await expect(page, 'the app sends the person to settings').toHaveURL(/\/auth\/settings\?flow=/);
  await expect(page.getByText(SENTENCE)).toBeVisible();
}

test('ZZG1 — a code signs the person in, the app is refused until a password is added, then it opens', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg1'), kratosAdminURL });
  await recover(page, baseURL, who.email);
  await expectAppRefused(page, baseURL);
  await addPassword(page, baseURL);
  await expect(page.getByText(SENTENCE), 'the reminder is gone').toHaveCount(0);
  await expectAppOpens(page, baseURL);
});

test('ZZG2 — the same with a passkey', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg2'), kratosAdminURL });
  await addPlatformAuthenticator(page.context(), page);
  await recover(page, baseURL, who.email);
  await expectAppRefused(page, baseURL);
  await registerPasskey(page, baseURL);
  await expectAppOpens(page, baseURL);
});

test('ZZG3 — past the window settings and the refresh flow show the exits, and signing out for a new code ends in an open app', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg3'), kratosAdminURL });
  await recover(page, baseURL, who.email);
  const { traits } = await readIdentity(kratosAdminURL, who.id);
  expect((await saveName(page, baseURL, traits, 'Inside Window')).status, 'inside the window a name saves').toBe(200);
  await lapse(page.context(), baseURL);
  // Why Account offers no profile form here. If Kratos ever accepts this, the form can come back.
  expect(await saveName(page, baseURL, traits, 'Past Window'), 'past it Kratos refuses even a name').toEqual({ status: 403, id: 'session_refresh_required' });
  expect((await readIdentity(kratosAdminURL, who.id)).traits).toEqual({ ...traits, displayName: 'Inside Window' });

  const exits = page.getByTestId('key-exits');
  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expectOnlyWhatWorks(page);

  await page.goto(`${baseURL}/self-service/login/browser?refresh=true&return_to=${encodeURIComponent(`${baseURL}/auth/settings`)}`, { waitUntil: 'networkidle' });
  await expect(page).toHaveURL(/\/auth\/login\?flow=/);
  await expect(exits).toBeVisible();
  await expect(exits.getByRole('link'), 'no second step to offer').toHaveCount(0);
  await expect(exits.getByText('Ask a household admin for a setup link.')).toBeVisible();

  await exits.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(`${baseURL}/`);
  expect(await getSession(page.context(), baseURL), 'the exit signs out').toBeNull();
  await page.getByRole('link', { name: 'get a code by email' }).click();
  await page.waitForURL(/\/auth\/recovery\?flow=/);
  await recoverHere(page, who.email);
  await addPassword(page, baseURL);
  await expectAppOpens(page, baseURL);
});

test('ZZG3b — past the window the picture, the email verification and sign out everywhere still work', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg3b'), kratosAdminURL });
  // A setup code, unlike an emailed one, leaves the email unverified, so its button is there to press.
  const issued = await adminApi(kratosAdminURL, 'POST', 'recovery/code', { identity_id: who.id, expires_in: '1h' });
  const { recovery_link: link, recovery_code: code } = (await issued.json()) as { recovery_link: string; recovery_code: string };
  await page.goto(link, { waitUntil: 'networkidle' });
  await redeem(page, code);
  await lapse(page.context(), baseURL);
  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expectOnlyWhatWorks(page);

  await page.locator('input[name="avatar"]').setInputFiles({ name: 'p.png', mimeType: 'image/png', buffer: PNG });
  await page.getByRole('button', { name: 'Use this picture' }).click();
  await page.getByRole('button', { name: 'Save picture' }).click();
  await expect.poll(async () => Boolean((await readIdentity(kratosAdminURL, who.id)).metadata_admin.avatar), { message: 'the picture is stored' }).toBe(true);
  await page.waitForLoadState('networkidle');
  await expectOnlyWhatWorks(page);

  const since = Date.now();
  await page.getByRole('link', { name: 'Send verification code' }).click();
  await page.waitForURL(/\/auth\/verification\?/);
  await page.locator('input[name="email"]').fill(who.email);
  await page.getByRole('button', { name: 'Get a code by email' }).click();
  const mail = await waitForMessage(forRecipient(who.email, since));
  await page.locator('input[name="code"]').fill(mail.code);
  await page.getByRole('button', { name: 'Verify email' }).click();
  await expect.poll(async () => (await readIdentity(kratosAdminURL, who.id)).verifiable_addresses[0].verified, { message: 'the email is verified' }).toBe(true);

  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expectOnlyWhatWorks(page);
  await page.locator('[data-disclose="signout-all"]').first().click();
  await page.locator('button[form="signout-form"]').click();
  await page.waitForURL(/\/auth\/login/);
  expect(await getSession(page.context(), baseURL), 'every session is ended').toBeNull();
});

test('ZZG4 — past the window an authenticator app is an exit too: its code renews the window', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg4'), kratosAdminURL });
  await recover(page, baseURL, who.email);
  const secret = await enrollTotpSecret(page.context(), baseURL);
  await lapse(page.context(), baseURL);

  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expectOnlyWhatWorks(page);
  await page.getByTestId('key-exits').getByRole('link', { name: 'Use your authenticator app or security key' }).click();
  await page.locator('input[name="totp_code"]').fill(await computeTotp(secret));
  await page.getByRole('button', { name: 'Verify code' }).click();
  await expect(page).toHaveURL(/\/auth\/settings\?flow=/);
  await expect(page.getByTestId('key-exits')).toHaveCount(0);
  await addPassword(page, baseURL);
  await expectAppOpens(page, baseURL);
});

test('ZZG4b — a new code signs in an account with an authenticator app; the app it asks for leads to the code step, then to settings, and opens once a password is added', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg4b'), kratosAdminURL });
  await recover(page, baseURL, who.email);
  const secret = await enrollTotpSecret(page.context(), baseURL);
  await page.context().clearCookies();
  await recover(page, baseURL, who.email);

  await page.goto(authorizeUrl(baseURL), { waitUntil: 'networkidle' });
  await page.locator('input[name="totp_code"]').fill(await computeTotp(secret));
  await page.getByRole('button', { name: 'Verify code' }).click();
  await expect(page).toHaveURL(/\/auth\/settings\?flow=/);
  await expect(page.getByText(SENTENCE)).toBeVisible();
  await addPassword(page, baseURL);
  await expectAppOpens(page, baseURL);
});

test('ZZG5 — a setup link from the admin page works while still signed in past the window, and a credential then saves', async ({ browser, page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg5'), kratosAdminURL });
  await recover(page, baseURL, who.email);
  await lapse(page.context(), baseURL);
  const before = await getSession(page.context(), baseURL);

  const admin = await createIdentityWithPassword({ ...person('zzg5.admin'), isAdmin: true, kratosAdminURL });
  const adminCtx = await adminAal2Context({ browser, email: admin.email, password: TEST_PASSWORD, baseURL });
  let link = '';
  let code = '';
  try {
    const adminPage = await adminCtx.newPage();
    await adminPage.goto(`${baseURL}/admin/users/${who.id}`, { waitUntil: 'networkidle' });
    await adminPage.getByRole('button', { name: 'Get setup link' }).click();
    link = await adminPage.locator('#recoveryUrl').inputValue();
    code = await adminPage.locator('#recoveryCode').inputValue();
  } finally {
    await adminCtx.close();
  }
  await page.goto(link, { waitUntil: 'networkidle' });
  await redeem(page, code);
  expect((await getSession(page.context(), baseURL))!.id, 'the code starts a new session').not.toBe(before!.id);
  await addPassword(page, baseURL);
  await expectAppOpens(page, baseURL);
});

test('ZZG6 — forward-auth: a plain 401, a bounded walk to settings, and the app once a password is added', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityCodeOnly({ ...person('zzg6'), kratosAdminURL });
  await recover(page, baseURL, who.email);

  const direct = await page.context().request.get(`${baseURL}/api/forward-auth?group=proxywatch-access`, { maxRedirects: 0 });
  expect([direct.status(), await direct.text()]).toEqual([401, 'unauthenticated']);

  const hops = await walk(page.context(), baseURL, PROXYWATCH, (l) => l.pathname === '/auth/settings' && l.searchParams.has('flow'));
  expect(hops.map((h) => h.pathname)).toEqual(['/auth/login', '/auth/settings', '/self-service/settings/browser', '/auth/settings']);
  await page.goto(PROXYWATCH, { waitUntil: 'networkidle' });
  await expect(page).toHaveURL(/\/auth\/settings\?flow=/);
  await expect(page.getByText(SENTENCE)).toBeVisible();

  await addPassword(page, baseURL);
  await page.goto(PROXYWATCH);
  await expect(page.getByText(`proxywatch-stub id=${who.id}`)).toBeVisible();
});

test('ZZG7 — an account with a password sees no change, inside the window or past it', async ({ page, baseURL, kratosAdminURL }) => {
  const who = await createIdentityWithPassword({ ...person('zzg7'), kratosAdminURL });
  await loginViaJsonApi(page.context(), { identifier: who.email, password: TEST_PASSWORD }, baseURL);
  await expectAppOpens(page, baseURL);
  await page.goto(PROXYWATCH);
  await expect(page.getByText(`proxywatch-stub id=${who.id}`)).toBeVisible();
  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expect(page.getByText(SENTENCE)).toHaveCount(0);

  await lapse(page.context(), baseURL);
  await expectAppOpens(page, baseURL);
  await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
  await expect(page.getByTestId('reauth-notice')).toBeVisible();
  await expect(page.getByTestId('key-exits')).toHaveCount(0);
  await page.goto(`${baseURL}/self-service/login/browser?refresh=true`, { waitUntil: 'networkidle' });
  await expect(page.locator('input[name="password"]')).toHaveCount(1);
});
