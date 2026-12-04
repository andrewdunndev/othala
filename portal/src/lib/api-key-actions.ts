// The two writes behind /account/keys/<app>: create and revoke one key. The caller has already gated the person on the
// app and verified the CSRF token; the identity id is the session's own. No locking: each write is one targeted patch.

import type { Identity } from './types';
import type { ApiKeyEntry } from './api-keys';
import { MAX_API_KEYS, hashApiKey, keysForClient, newApiKey, readApiKeys } from './api-keys';
import { csrfRefusal } from './csrf';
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
  if (keysForClient(held.metadata_admin, clientId).length >= MAX_API_KEYS) return { error: 'limit' };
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

export interface KeyFormOutcome {
  notice: { tone: 'danger' | 'success'; text: string } | null;
  /** Set only by a create whose write succeeded; shown once. */
  shownKey: string | null;
  /** True when the key list should be re-read for display. */
  refresh: boolean;
}

/** The POST of /account/keys/<app>: verb, single-use CSRF token, then create or revoke. A failed write never carries a key. */
export async function handleKeyForm(client: ApiKeyClient, identityId: string, clientId: string, fd: FormData): Promise<KeyFormOutcome> {
  const action = String(fd.get('action') ?? '');
  const verb = action === 'key-create' || action === 'key-revoke' ? action : '';
  if (verb === '' || csrfRefusal(String(fd.get('csrf_token') ?? ''), identityId, verb) !== null) {
    return { notice: { tone: 'danger', text: 'That form expired. Nothing was changed; try again.' }, shownKey: null, refresh: false };
  }
  try {
    if (verb === 'key-create') {
      const made = await createApiKey(client, identityId, clientId, fd.get('name'));
      if ('key' in made) return { notice: null, shownKey: made.key, refresh: true };
      return { notice: { tone: 'danger', text: made.error === 'limit' ? `You can hold ${MAX_API_KEYS} keys for this app. Revoke one first.` : API_KEY_NAME_HINT }, shownKey: null, refresh: false };
    }
    const gone = await revokeApiKey(client, identityId, clientId, fd.get('hash'));
    if ('ok' in gone) return { notice: { tone: 'success', text: 'Key revoked.' }, shownKey: null, refresh: true };
    return { notice: { tone: 'danger', text: gone.error === 'busy' ? 'The key could not be revoked. Try again.' : 'That key was not found.' }, shownKey: null, refresh: false };
  } catch (err) {
    console.error('[othala/api-keys] write failed:', (err as Error)?.message ?? err);
    return { notice: { tone: 'danger', text: 'This is not responding right now. Nothing was changed; try again in a minute.' }, shownKey: null, refresh: false };
  }
}
