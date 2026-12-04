// Invariant: the admin edit form's whole-record save carries a person's api_keys over from the identity it reads, so a save never deletes a key.

import { describe, it, expect, vi, beforeEach } from 'vitest';

const { getIdentity, updateIdentity } = vi.hoisted(() => ({ getIdentity: vi.fn(), updateIdentity: vi.fn(async () => ({})) }));
vi.mock('@ory/client-fetch', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@ory/client-fetch')>();
  class IdentityApi {
    getIdentity = getIdentity;
    updateIdentity = updateIdentity;
  }
  return { ...actual, IdentityApi };
});

import { updateIdentity as save } from './admin-api';

const H = 'a'.repeat(64);
const keys = { [H]: { client_id: 'keysvc', name: 'laptop', created_at: '2026-12-01T10:00:00.000Z' } };
const traits = { username: 'sam', email: 'sam@othala.test' };

beforeEach(() => {
  getIdentity.mockReset();
  updateIdentity.mockClear();
});

describe('updateIdentity', () => {
  it('keeps api_keys, and the groups the form edits replace the stored ones', async () => {
    getIdentity.mockResolvedValue({ schema_id: 'family', state: 'active', metadata_admin: { groups: ['old'], api_keys: keys, admin: true } });
    await save('i', { traits, metadataAdmin: { groups: ['new'] } });
    const body = (updateIdentity.mock.calls[0] as unknown as [{ updateIdentityBody: { metadata_admin: Record<string, unknown> } }])[0].updateIdentityBody;
    expect(body.metadata_admin).toMatchObject({ groups: ['new'], api_keys: keys, admin: true });
  });

  it('writes no api_keys for a person with none, and drops a malformed entry rather than refusing the save', async () => {
    getIdentity.mockResolvedValue({ schema_id: 'family', state: 'active', metadata_admin: { groups: ['g'], api_keys: { bad: { client_id: 1 } } } });
    await save('i', { traits, metadataAdmin: { groups: ['g'] } });
    const body = (updateIdentity.mock.calls[0] as unknown as [{ updateIdentityBody: { metadata_admin: Record<string, unknown> } }])[0].updateIdentityBody;
    expect(body.metadata_admin).not.toHaveProperty('api_keys');
  });
});
