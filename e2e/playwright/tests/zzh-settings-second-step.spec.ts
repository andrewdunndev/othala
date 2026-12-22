// ZZH — Kratos opens settings only at aal2 for an account with an authenticator app. Every way in asks for the code once
// and ends on settings, and a save there still says what it saved.

import type { Page } from '@playwright/test';
import { test, expect, computeTotp, enrollTotpSecret } from '../fixtures';
import { createIdentityWithPassword, TEST_PASSWORD } from '../actions/identity';
import { loginViaJsonApi } from '../actions/login';

/** Post a form from a page of the portal's origin, as a settings tab left open does. */
const post = (action: string) => (page: Page, baseURL: string) =>
  page.goto(`${baseURL}/robots.txt`).then(() => page.evaluate((to) => {
    const form = document.body.appendChild(document.createElement('form'));
    Object.assign(form, { method: 'POST', action: to });
    form.submit();
  }, action));

const WAYS: Array<[string, (page: Page, baseURL: string) => Promise<unknown>]> = [
  ['a bookmark', (page, baseURL) => page.goto(`${baseURL}/auth/settings`)],
  ['a bookmark of an old flow', (page, baseURL) => page.goto(`${baseURL}/auth/settings?flow=00000000-0000-4000-8000-000000000000`)],
  ['a picture change', post('/auth/avatar')],
  ['a passkey rename', post('/auth/passkey-name')],
];

for (const [n, [way, enter]] of WAYS.entries()) {
  test(`ZZH${n + 1} — ${way} at aal1 asks for the code, ends on settings, and a save there is confirmed`, async ({ page, baseURL, kratosAdminURL }) => {
    const name = `zzh${n + 1}.${Date.now()}`;
    const who = await createIdentityWithPassword({ email: `${name}@othala.test`, username: name, displayName: 'ZZH Person', groups: [], kratosAdminURL });
    const signIn = () => loginViaJsonApi(page.context(), { identifier: who.email, password: TEST_PASSWORD }, baseURL!);
    await signIn();
    const secret = await enrollTotpSecret(page.context(), baseURL!);
    await page.context().clearCookies();
    await signIn();

    await enter(page, baseURL!);
    await page.locator('input[name="totp_code"]').fill(await computeTotp(secret));
    await page.getByRole('button', { name: 'Verify code' }).click();
    await expect(page, 'the code leads to settings').toHaveURL(/\/auth\/settings\?flow=/);

    await page.locator('#profile input[name="traits.displayName"]').fill('ZZH Renamed');
    await page.getByRole('button', { name: 'Save profile' }).click();
    await expect(page.locator('#profile [data-flash]'), 'the save is confirmed').toHaveText('Profile saved.');
    await expect(page.locator('#profile input[name="traits.displayName"]')).toHaveValue('ZZH Renamed');
  });
}
