// Invariant: create writes before it returns a key and stores only its hash; revoke removes only the caller's own key for this app and confirms it by re-reading.

import { describe, it, expect, vi } from 'vitest';
import { createApiKey, revokeApiKey, type ApiKeyClient } from './api-key-actions';
import { hashApiKey, MAX_API_KEYS } from './api-keys';
import { identity } from './test-builders';

const entry = (client_id = 'keysvc') => ({ client_id, name: 'laptop', created_at: '2026-12-01T10:00:00.000Z' });

/** An in-memory identity whose api_keys the patch really changes. */
function fake(initial: Record<string, ReturnType<typeof entry>> = {}, opts: { stickyRevoke?: number } = {}) {
  const store = { ...initial };
  let stuck = opts.stickyRevoke ?? 0;
  const client: ApiKeyClient & { patchApiKey: ReturnType<typeof vi.fn> } = {
    getIdentityWithoutCredentials: async () => identity({ metadataAdmin: { api_keys: { ...store } } as never }),
    patchApiKey: vi.fn(async (_id: string, hash: string, e: ReturnType<typeof entry> | null) => {
      if (e) store[hash] = e;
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
    expect(await createApiKey(full.client, 'u1', 'keysvc', 'one more')).toEqual({ error: 'limit' });
    expect(client.patchApiKey).not.toHaveBeenCalled();
    expect(full.client.patchApiKey).not.toHaveBeenCalled();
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
