// ZZF — a member with no elevated role and no authenticator app adds a hardware security key from settings.

import { test, expect } from '../fixtures';
import { createIdentityWithPassword, TEST_PASSWORD } from '../actions/identity';
import { loginViaJsonApi } from '../actions/login';

test.describe('ZZF — member adds a security key', () => {
  test('ZZF1 — a USB key without resident storage is added through the Security keys card', async ({ ctx, baseURL, kratosAdminURL }) => {
    const suffix = `${Date.now()}`;
    const seeded = await createIdentityWithPassword({
      email: `seckey.${suffix}@othala.test`,
      username: `seckey.${suffix}`,
      displayName: 'Security Key Member',
      groups: [],
      kratosAdminURL,
    });
    await loginViaJsonApi(ctx, { identifier: seeded.email, password: TEST_PASSWORD }, baseURL);
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable', { enableUI: false });
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: false, hasUserVerification: false },
    });
    await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });
    await expect(page.getByText('Have a YubiKey or another hardware key? Add it under Security keys below.'), 'the passkey card points hardware keys to Security keys').toBeVisible();

    await page.locator('.lbl-setup', { hasText: /Add (a|another) security key/ }).click();
    await page.locator('input[name="webauthn_register_displayname"]').fill('ZZF key');
    await page.waitForFunction(() => typeof (window as unknown as Record<string, unknown>).oryWebAuthnRegistration === 'function');
    await page.locator('button[name="webauthn_register_trigger"]').first().click();

    await expect(page.locator('[data-credential="webauthn"]'), 'the security key is listed').toHaveCount(1, { timeout: 15_000 });
  });

  test('ZZF2 — a ceremony the browser refuses says so on the Security keys card', async ({ ctx, baseURL, kratosAdminURL }) => {
    const suffix = `${Date.now()}`;
    const seeded = await createIdentityWithPassword({
      email: `seckeyfail.${suffix}@othala.test`,
      username: `seckeyfail.${suffix}`,
      displayName: 'Security Key Failure Member',
      groups: [],
      kratosAdminURL,
    });
    await loginViaJsonApi(ctx, { identifier: seeded.email, password: TEST_PASSWORD }, baseURL);
    const page = await ctx.newPage();
    // Ory's webauthn.js alerts on a failed ceremony; an open dialog would hang the test.
    page.on('dialog', (d) => { void d.dismiss(); });
    // The browser refuses the ceremony; a virtual key cannot decline, and with no key create() waits instead of rejecting.
    await page.addInitScript(() => {
      navigator.credentials.create = () => Promise.reject(new DOMException('refused', 'NotAllowedError'));
    });
    await page.goto(`${baseURL}/auth/settings`, { waitUntil: 'networkidle' });

    await page.locator('.lbl-setup', { hasText: /Add (a|another) security key/ }).click();
    await page.locator('input[name="webauthn_register_displayname"]').fill('ZZF2 key');
    await page.waitForFunction(() => typeof (window as unknown as Record<string, unknown>).oryWebAuthnRegistration === 'function');
    const trigger = page.locator('button[name="webauthn_register_trigger"]').first();
    await trigger.click();

    const flash = page.locator('[data-card]').filter({ has: trigger }).locator('[data-flash]');
    await expect(flash.locator('.notice-danger'), 'the failure is said on the card that asked').toContainText('Nothing was added');
    await expect(page.locator('[data-credential="webauthn"]'), 'no key was added').toHaveCount(0);
    await page.reload({ waitUntil: 'networkidle' });
    await expect(page.locator('.notice-success'), 'a reload claims nothing was added').toHaveCount(0);
  });
});
