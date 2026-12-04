// The two writes behind /account/keys/<app>: create and revoke one key. The caller has already gated the person on the
// app and verified the CSRF token; the identity id is the session's own. No locking: each write is one targeted patch.

import type { Identity } from './types';
import type { ApiKeyEntry } from './api-keys';
import { MAX_API_KEYS, hashApiKey, newApiKey, readApiKeys } from './api-keys';
import { cleanPasskeyName, PASSKEY_NAME_MAX } from './passkey-names';

export interface ApiKeyClient {
  getIdentityWithoutCredentials(id: string): Promise<Identity>;
  patchApiKey(id: string, hash: string, entry: ApiKeyEntry | null): Promise<void>;
}

export type CreateResult = { key: string } | { error: 'name' | 'limit' };
export type RevokeResult = { ok: true } | { error: 'unknown' | 'busy' };

export const API_KEY_NAME_HINT = `A short name, up to ${PASSKEY_NAME_MAX} characters.`;

/** Writes first, then returns the key: nothing is shown for a write that failed (the error propagates). */
export async function createApiKey(client: ApiKeyClient, identityId: string, clientId: string, rawName: unknown): Promise<CreateResult> {
  const name = cleanPasskeyName(rawName);
  if (name === null) return { error: 'name' };
  const held = await client.getIdentityWithoutCredentials(identityId);
  if (Object.keys(readApiKeys(held.metadata_admin)).length >= MAX_API_KEYS) return { error: 'limit' };
  const key = newApiKey();
  await client.patchApiKey(identityId, hashApiKey(key), { client_id: clientId, name, created_at: new Date().toISOString() });
  return { key };
}

/** Removes one of this identity's keys for this app, then re-reads: a write that raced and lost is retried once. */
export async function revokeApiKey(client: ApiKeyClient, identityId: string, clientId: string, hash: unknown): Promise<RevokeResult> {
  if (typeof hash !== 'string') return { error: 'unknown' };
  const entry = async () => readApiKeys((await client.getIdentityWithoutCredentials(identityId)).metadata_admin)[hash];
  if ((await entry())?.client_id !== clientId) return { error: 'unknown' };
  for (let attempt = 0; attempt < 2; attempt++) {
    await client.patchApiKey(identityId, hash, null);
    if ((await entry()) === undefined) return { ok: true };
  }
  return { error: 'busy' };
}
