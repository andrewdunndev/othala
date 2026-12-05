// ZZF — a member mints a per-app API key, sees it once, and a resource server reads its hash from GET /api-keys
// on the public origin, through Caddy, with the app's own client secret. The key follows its owner's groups, survives an admin save of the person page, and ends at revoke.

import { createHash } from 'node:crypto';
import { test, expect, adminAal2Context, KRATOS_ADMIN_URL } from '../fixtures';
import { createIdentityWithPassword, readIdentity, TEST_PASSWORD } from '../actions/identity';
import { adminApi } from '../actions/kratos-admin';
import { adminPoster } from '../actions/admin-post';
import { loginViaJsonApi } from '../actions/login';
import { requireEnv } from '../actions/oidc';

const publicUrl = () => requireEnv('BASE');
const basic = (secret: string) => `Basic ${Buffer.from(`keysvc:${secret}`).toString('base64')}`;
const readKeys = (secret: string = requireEnv('KEYSVC_CLIENT_SECRET')) => fetch(`${publicUrl()}/api-keys`, { headers: { Authorization: basic(secret) } });
type Row = { hash: string; owner: string; groups: string[] };
const rowsFor = async (owner: string) => ((await (await readKeys()).json()) as Row[]).filter((r) => r.owner === owner);

test('ZZF — create, shown once, listed with the owner groups, kept by an admin save, gone with the group, gone at revoke', async ({ browser, baseURL }) => {
  const suffix = `zzf.${Date.now()}`;
  const seed = (who: string, groups: string[], isAdmin = false) =>
    createIdentityWithPassword({ email: `${who}.${suffix}@othala.test`, username: `${who}.${suffix}`, displayName: `ZZF ${who}`, groups, isAdmin, kratosAdminURL: KRATOS_ADMIN_URL });
  const admin = await seed('admin', [], true);
  const member = await seed('member', ['everyone', 'keys-access']);
  const outsider = await seed('outsider', ['everyone']);

  const memberCtx = await browser.newContext();
  const adminCtx = await adminAal2Context({ browser, email: admin.email, password: TEST_PASSWORD, baseURL: baseURL! });
  try {
    await loginViaJsonApi(memberCtx, { identifier: member.email, password: TEST_PASSWORD }, baseURL!);
    const page = await memberCtx.newPage();
    const keysUrl = `${baseURL}/account/keys/keysvc`;
    await page.goto(keysUrl, { waitUntil: 'networkidle' });

    // 1. Create: the key is in the 200 response, once, with no redirect or cookie carrying it.
    await page.getByLabel('Name').fill('ZZF laptop');
    const [created] = await Promise.all([
      page.waitForResponse((r) => r.url().startsWith(keysUrl) && r.request().method() === 'POST'),
      page.getByRole('button', { name: 'Create key' }).click(),
    ]);
    expect(created.status(), 'ZZF1: the create answers with the page, not a redirect').toBe(200);
    const key = (await page.locator('#new-key').innerText()).trim();
    expect(key, 'ZZF1: oth_ and 43 base64url characters').toMatch(/^oth_[A-Za-z0-9_-]{43}$/);
    const headers = await created.allHeaders();
    expect(headers['cache-control'], 'ZZF1: never cached').toContain('no-store');
    expect(JSON.stringify(headers), 'ZZF1: no header carries the key').not.toContain('oth_');
    await page.reload({ waitUntil: 'networkidle' });
    await expect(page.locator('#new-key'), 'ZZF1: a reload does not show it again').toHaveCount(0);
    await expect(page.getByText('ZZF laptop')).toBeVisible();

    // 2. The gateway read: Basic with the app's secret returns the hash, owner and bound groups, nothing else.
    const hash = `sha256:${createHash('sha256').update(key).digest('hex')}`;
    const ok = await readKeys();
    expect(ok.status, 'ZZF2: read').toBe(200);
    expect(ok.headers.get('cache-control'), 'ZZF2: no-store').toBe('no-store');
    expect(ok.headers.get('set-cookie'), 'ZZF2: no cookie').toBeNull();
    const rows = ((await ok.json()) as Row[]).filter((r) => r.owner === member.id);
    expect(rows, 'ZZF2: the key is listed with its owner bound groups only').toEqual([{ hash, owner: member.id, groups: ['keys-access'] }]);
    expect((await readKeys('not-the-secret')).status, 'ZZF2: a wrong secret is a 401').toBe(401);
    const post = await fetch(`${publicUrl()}/api-keys`, { method: 'POST', headers: { Authorization: basic(requireEnv('KEYSVC_CLIENT_SECRET')) } });
    expect(post.status, 'ZZF2: a non-GET is a 405').toBe(405);

    // 3. A cross-origin form POST is refused before any write.
    const evil = await memberCtx.request.post(keysUrl, { form: { action: 'key-create', name: 'evil', csrf_token: 'x' }, headers: { Origin: 'https://evil.test' } });
    expect(evil.status(), 'ZZF3: cross-origin POST refused').toBe(403);

    // 4. An admin save of the person page keeps the key.
    const postAdmin = adminPoster(adminCtx, await adminCtx.newPage(), baseURL!, 'ZZF4');
    await postAdmin(member.id, member.id, 'save-access', { 'level:keysvc': 'member' });
    const stored = (await readIdentity(KRATOS_ADMIN_URL, member.id)).metadata_admin?.api_keys ?? {};
    expect(Object.keys(stored), 'ZZF4: the admin save kept the key').toEqual([hash.slice('sha256:'.length)]);
    expect(await rowsFor(member.id), 'ZZF4: and the gateway still lists it').toHaveLength(1);

    // 5. Removing the group ends the key at the next read; restoring it brings it back.
    const patchGroups = (groups: string[]) => adminApi(KRATOS_ADMIN_URL, 'PATCH', `identities/${member.id}`, [{ op: 'replace', path: '/metadata_admin/groups', value: groups }]);
    expect((await patchGroups(['everyone'])).ok).toBe(true);
    expect(await rowsFor(member.id), 'ZZF5: no bound group, no key').toEqual([]);
    expect((await patchGroups(['everyone', 'keys-access'])).ok).toBe(true);
    expect(await rowsFor(member.id), 'ZZF5: the group is back, so is the key').toHaveLength(1);

    // 6. Revoke removes it from the list and the gateway.
    await page.goto(keysUrl, { waitUntil: 'networkidle' });
    await Promise.all([
      page.waitForResponse((r) => r.url().startsWith(keysUrl) && r.request().method() === 'POST'),
      page.getByRole('button', { name: 'Revoke' }).click(),
    ]);
    await expect(page.getByText('ZZF laptop')).toHaveCount(0);
    expect(await rowsFor(member.id), 'ZZF6: revoked').toEqual([]);

    // 7. The page's own gate: an app without api_keys is not-found; a person outside the group is refused and nothing is written.
    const redirectOf = async (ctx: typeof memberCtx, method: 'get' | 'post', url: string) => {
      const r = await ctx.request[method](url, { maxRedirects: 0, ...(method === 'post' ? { form: { action: 'key-create', name: 'nope', csrf_token: 'x' } } : {}) });
      return `${r.status()} ${r.headers()['location'] ?? ''}`;
    };
    expect(await redirectOf(memberCtx, 'get', `${baseURL}/account/keys/no-such-app`), 'ZZF7: not-found').toMatch(/^30\d .*reason=not-found/);
    const outsiderCtx = await browser.newContext();
    try {
      await loginViaJsonApi(outsiderCtx, { identifier: outsider.email, password: TEST_PASSWORD }, baseURL!);
      expect(await redirectOf(outsiderCtx, 'get', keysUrl), 'ZZF7: GET by a non-member').toMatch(/^30\d .*reason=not-authorised/);
      expect(await redirectOf(outsiderCtx, 'post', keysUrl), 'ZZF7: POST by a non-member').toMatch(/^30\d .*reason=not-authorised/);
      expect((await readIdentity(KRATOS_ADMIN_URL, outsider.id)).metadata_admin?.api_keys ?? {}, 'ZZF7: nothing written').toEqual({});
    } finally {
      await outsiderCtx.close();
    }
  } finally {
    await adminCtx.close();
    await memberCtx.close();
  }
});
