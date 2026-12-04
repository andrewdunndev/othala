// Invariant: the admin edit form's save is a JSON Patch over traits, groups and roles, so it can never write api_keys:
// not to restore a key a member just revoked, nor to drop one they were just shown.

import { describe, it, expect, vi, beforeEach } from 'vitest';

const { getIdentity, patchIdentity, updateIdentity } = vi.hoisted(() => ({
  getIdentity: vi.fn(),
  patchIdentity: vi.fn(async () => ({})),
  updateIdentity: vi.fn(),
}));
vi.mock('@ory/client-fetch', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@ory/client-fetch')>();
  class IdentityApi {
    getIdentity = getIdentity;
    patchIdentity = patchIdentity;
    updateIdentity = updateIdentity;
  }
  return { ...actual, IdentityApi };
});

import { updateIdentity as save } from './admin-api';

const H = 'a'.repeat(64);
const keys = { [H]: { client_id: 'keysvc', name: 'laptop', created_at: '2026-12-01T10:00:00.000Z' } };
const traits = { username: 'sam', email: 'sam@othala.test' };
type Call = [{ jsonPatch: { op: string; path: string }[] }];

beforeEach(() => {
  getIdentity.mockReset();
  patchIdentity.mockClear();
  updateIdentity.mockClear();
});

describe('updateIdentity and api_keys', () => {
  it('never writes the whole record and never touches api_keys, whatever is stored', async () => {
    getIdentity.mockResolvedValue({ schema_id: 'family', state: 'active', metadata_admin: { groups: ['old'], api_keys: keys, admin: true } });
    await save('i', { traits, metadataAdmin: { groups: ['new'] } });
    expect(updateIdentity).not.toHaveBeenCalled();
    const ops = (patchIdentity.mock.calls[0] as unknown as Call)[0].jsonPatch;
    expect(ops.map((o) => o.path)).toEqual(['/traits', '/metadata_admin/groups']);
  });

  it('a key minted after the form was read is not in the patch, so it survives the save', async () => {
    getIdentity.mockResolvedValue({ schema_id: 'family', state: 'active', metadata_admin: { groups: ['g'] } });
    await save('i', { traits, metadataAdmin: { groups: ['g'] } });
    const ops = (patchIdentity.mock.calls[0] as unknown as Call)[0].jsonPatch;
    expect(JSON.stringify(ops)).not.toContain('api_keys');
  });
});

describe('patchApiKey over a stored api_keys that is not a map', () => {
  it('replaces it with a map holding the key, instead of patching into a string', async () => {
    getIdentity.mockResolvedValue({ metadata_admin: { groups: ['g'], api_keys: 'junk' } });
    const { patchApiKey } = await import('./admin-api');
    await patchApiKey('i', H, keys[H]);
    const ops = (patchIdentity.mock.calls[0] as unknown as Call)[0].jsonPatch;
    expect(ops).toEqual([{ op: 'add', path: '/metadata_admin/api_keys', value: { [H]: keys[H] } }]);
  });
});
