// Invariant: create writes before it returns a key and stores only its hash; revoke removes only the caller's own key for this app and confirms it by re-reading.

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { createApiKey, revokeApiKey, handleKeyForm, keyCreateReauth, keyPageRedirect, type ApiKeyClient } from './api-key-actions';
import { _resetForTests, signToken } from './csrf';
import { decideAccess } from './gate';
import { hashApiKey, MAX_API_KEYS } from './api-keys';
import { identity, withTotp } from './test-builders';
import type { ClientManifest } from './manifests';

const entry = (client_id = 'keysvc') => ({ client_id, name: 'laptop', created_at: '2026-12-01T10:00:00.000Z' });

/** An in-memory identity whose api_keys the patch really changes. */
function fake(initial: Record<string, ReturnType<typeof entry>> = {}, opts: { stickyRevoke?: number; lostCreates?: number } = {}) {
  const store = { ...initial };
  let stuck = opts.stickyRevoke ?? 0;
  let lost = opts.lostCreates ?? 0;
  const client: ApiKeyClient & { patchApiKey: ReturnType<typeof vi.fn> } = {
    getIdentityWithoutCredentials: async () => identity({ metadataAdmin: { api_keys: { ...store } } as never }),
    patchApiKey: vi.fn(async (_id: string, hash: string, e: ReturnType<typeof entry> | null) => {
      if (e) {
        if (lost > 0) lost--;
        else store[hash] = e;
      }
      else if (stuck > 0) stuck--;
      else delete store[hash];
    }),
  };
  return { client, store };
}

describe('createApiKey', () => {
  it('stores the hash, never the key, and returns the key', async () => {
    const { client, store } = fake();
    const made = await createApiKey(client, 'u1', 'keysvc', '  My   laptop ');
    expect(made).toHaveProperty('key');
    const key = (made as { key: string }).key;
    expect(Object.keys(store)).toEqual([hashApiKey(key)]);
    expect(JSON.stringify(store)).not.toContain(key);
    expect(store[hashApiKey(key)]).toMatchObject({ client_id: 'keysvc', name: 'My laptop' });
  });

  it('refuses a bad name and the eleventh key without writing', async () => {
    const { client } = fake();
    expect(await createApiKey(client, 'u1', 'keysvc', '')).toEqual({ error: 'name' });
    expect(await createApiKey(client, 'u1', 'keysvc', 'x'.repeat(41))).toEqual({ error: 'name' });
    const full = fake(Object.fromEntries(Array.from({ length: MAX_API_KEYS }, (_, i) => [String(i).padStart(64, '0'), entry('other')])));
    const fullHere = fake(Object.fromEntries(Array.from({ length: MAX_API_KEYS }, (_, i) => [String(i).padStart(64, '0'), entry()])));
    expect(await createApiKey(fullHere.client, 'u1', 'keysvc', 'one more')).toEqual({ error: 'limit' });
    expect(fullHere.client.patchApiKey).not.toHaveBeenCalled();
    expect(client.patchApiKey).not.toHaveBeenCalled();
  });

  it('counts only this app\'s keys: another app\'s keys never block a create', async () => {
    const full = fake(Object.fromEntries(Array.from({ length: MAX_API_KEYS }, (_, i) => [String(i).padStart(64, '0'), entry('other')])));
    expect(await createApiKey(full.client, 'u1', 'keysvc', 'one more')).toHaveProperty('key');
  });

  it('a write that resolves but keeps nothing is retried once, and shows no key if it is lost again', async () => {
    const once = fake({}, { lostCreates: 1 });
    expect(await createApiKey(once.client, 'u1', 'keysvc', 'laptop')).toHaveProperty('key');
    expect(once.client.patchApiKey).toHaveBeenCalledTimes(2);
    const twice = fake({}, { lostCreates: 2 });
    expect(await createApiKey(twice.client, 'u1', 'keysvc', 'laptop')).toEqual({ error: 'busy' });
    expect(Object.keys(twice.store)).toEqual([]);
  });

  it('returns no key when the write fails', async () => {
    const { client } = fake();
    client.patchApiKey.mockRejectedValueOnce(new Error('kratos down'));
    await expect(createApiKey(client, 'u1', 'keysvc', 'laptop')).rejects.toThrow('kratos down');
  });
});

describe('revokeApiKey', () => {
  const H = 'a'.repeat(64);

  it('removes the key', async () => {
    const { client, store } = fake({ [H]: entry() });
    expect(await revokeApiKey(client, 'u1', 'keysvc', H)).toEqual({ ok: true });
    expect(store).toEqual({});
  });

  it('will not touch a key of another app, an absent one, or a non-string', async () => {
    const { client, store } = fake({ [H]: entry('other') });
    expect(await revokeApiKey(client, 'u1', 'keysvc', H)).toEqual({ error: 'unknown' });
    expect(await revokeApiKey(client, 'u1', 'keysvc', 'b'.repeat(64))).toEqual({ error: 'unknown' });
    expect(await revokeApiKey(client, 'u1', 'keysvc', ['x'])).toEqual({ error: 'unknown' });
    expect(client.patchApiKey).not.toHaveBeenCalled();
    expect(Object.keys(store)).toEqual([H]);
  });

  it('retries once when the entry is still there, then reports busy', async () => {
    const once = fake({ [H]: entry() }, { stickyRevoke: 1 });
    expect(await revokeApiKey(once.client, 'u1', 'keysvc', H)).toEqual({ ok: true });
    expect(once.client.patchApiKey).toHaveBeenCalledTimes(2);
    const twice = fake({ [H]: entry() }, { stickyRevoke: 2 });
    expect(await revokeApiKey(twice.client, 'u1', 'keysvc', H)).toEqual({ error: 'busy' });
    expect(twice.client.patchApiKey).toHaveBeenCalledTimes(2);
  });
});

describe('handleKeyForm', () => {
  const H = 'a'.repeat(64);
  beforeEach(() => {
    _resetForTests();
    process.env['CSRF_SECRET'] = 'a-test-secret-that-is-at-least-32-chars!!';
  });
  const form = (fields: Record<string, string>) => new URLSearchParams(fields) as unknown as FormData;

  it('creates with a fresh token and shows the key once', async () => {
    const { client, store } = fake();
    const out = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: signToken('u1', 'key-create'), name: 'laptop' }));
    expect(out.shownKey).toMatch(/^oth_/);
    expect(out.refresh).toBe(true);
    expect(Object.keys(store)).toHaveLength(1);
  });

  it('a replayed token, a wrong verb and an unknown verb write nothing and show no key', async () => {
    const { client } = fake();
    const token = signToken('u1', 'key-create');
    await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: token, name: 'one' }));
    client.patchApiKey.mockClear();
    const replay = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: token, name: 'two' }));
    const wrongVerb = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-revoke', csrf_token: signToken('u1', 'key-create'), hash: H }));
    const unknown = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'delete-all', csrf_token: signToken('u1', 'key-create') }));
    for (const out of [replay, wrongVerb, unknown]) expect(out).toMatchObject({ shownKey: null, refresh: false, notice: { tone: 'danger' } });
    expect(client.patchApiKey).not.toHaveBeenCalled();
  });

  it('refuses to revoke another app\'s key through the form', async () => {
    const { client, store } = fake({ [H]: entry('other') });
    const out = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-revoke', csrf_token: signToken('u1', 'key-revoke'), hash: H }));
    expect(out.notice).toMatchObject({ tone: 'danger', text: 'That key was not found.' });
    expect(store[H]).toBeDefined();
  });

  it('a failed write renders no key and no refresh', async () => {
    const { client } = fake();
    client.patchApiKey.mockRejectedValueOnce(new Error('kratos down'));
    const out = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: signToken('u1', 'key-create'), name: 'laptop' }));
    expect(out).toMatchObject({ shownKey: null, refresh: false, notice: { tone: 'danger' } });
  });

  it('a write that did not stick renders no key', async () => {
    const { client } = fake({}, { lostCreates: 2 });
    const out = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: signToken('u1', 'key-create'), name: 'laptop' }));
    expect(out).toMatchObject({ shownKey: null, refresh: false, notice: { tone: 'danger' } });
  });

  it('names the per-app cap', async () => {
    const { client } = fake(Object.fromEntries(Array.from({ length: MAX_API_KEYS }, (_, i) => [String(i).padStart(64, '0'), entry()])));
    const out = await handleKeyForm(client, 'u1', 'keysvc', form({ action: 'key-create', csrf_token: signToken('u1', 'key-create'), name: 'x' }));
    expect(out.notice?.text).toContain(`${MAX_API_KEYS} keys for this app`);
  });
});

describe('the page gate', () => {
  const app = { clientId: 'keysvc', accessGroups: [], groupRoleMap: {}, roles: [], skipAccessCheck: true } as unknown as ClientManifest;
  const aal1 = { authenticator_assurance_level: 'aal1' as const, authentication_methods: [{ method: 'password' as const }] };

  it('a second-factor holder at aal1 steps up only when the identity carries its credentials', () => {
    const held = withTotp(identity());
    expect(decideAccess(held, { app }, aal1)).toEqual({ stepUp: true });
    expect(decideAccess(identity(), { app }, aal1)).toEqual({ allow: true });
  });

  it('the page reads the identity for decideAccess with credentials (getIdentity), not without', () => {
    const page = readFileSync(new URL('../pages/account/keys/[app].astro', import.meta.url), 'utf8');
    expect(page).toMatch(/identity = await getIdentity\(identityId\)/);
    expect(page.indexOf('await getIdentity(identityId)')).toBeLessThan(page.indexOf('keyPageRedirect('));
  });
});

describe('the page gate, end to end', () => {
  const app = (over: object = {}) => ({ clientId: 'keysvc', apiKeys: true, accessGroups: ['keys-access'], groupRoleMap: {}, roles: [], skipAccessCheck: false, ...over }) as unknown as ClientManifest;
  const session = (over: object = {}) =>
    ({ active: true, authenticator_assurance_level: 'aal1', authentication_methods: [{ method: 'password' }], authenticated_at: new Date().toISOString(), ...over }) as never;
  const member = (groups: string[]) => identity({ metadataAdmin: { groups } as never });

  it('an app without api_keys, or no app at all, is not-found', () => {
    expect(keyPageRedirect(app({ apiKeys: false }), member(['keys-access']), session(), '/account/keys/keysvc')).toBe('/auth/error?reason=not-found');
    expect(keyPageRedirect(undefined, member(['keys-access']), session(), '/x')).toBe('/auth/error?reason=not-found');
  });

  it('a person outside the app group is sent to not-authorised', () => {
    expect(keyPageRedirect(app(), member(['everyone']), session(), '/account/keys/keysvc')).toBe('/auth/error?reason=not-authorised');
  });

  it('a second-factor holder at aal1 is sent to aal2 and back', () => {
    const held = withTotp(member(['keys-access']));
    expect(keyPageRedirect(app(), held, session(), '/account/keys/keysvc')).toMatch(/aal=aal2.*return_to=/);
  });

  it('a member in the group is served', () => {
    expect(keyPageRedirect(app(), member(['keys-access']), session(), '/account/keys/keysvc')).toBeNull();
  });

  it('a create needs a fresh sign-in; a revoke and a fresh create do not', () => {
    const stale = session({ authenticated_at: new Date(Date.now() - 48 * 3600e3).toISOString() });
    const form = (action: string) => new URLSearchParams({ action }) as unknown as FormData;
    expect(keyCreateReauth(form('key-create'), stale, '/p')).toMatch(/refresh=true/);
    expect(keyCreateReauth(form('key-create'), stale, '/p')).not.toMatch(/aal=/);
    // An aal2 session is timed from its second factor, so only an aal2 refresh turns it fresh.
    const staleAal2 = session({ authenticator_assurance_level: 'aal2', authentication_methods: [{ method: 'totp', aal: 'aal2', completed_at: new Date(Date.now() - 48 * 3600e3).toISOString() }] });
    expect(keyCreateReauth(form('key-create'), staleAal2, '/p')).toMatch(/aal=aal2/);
    expect(keyCreateReauth(form('key-revoke'), stale, '/p')).toBeNull();
    expect(keyCreateReauth(form('key-create'), session(), '/p')).toBeNull();
  });
});
