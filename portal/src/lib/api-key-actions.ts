// The two writes behind /account/keys/<app>: create and revoke one key. The caller has already gated the person on the
// app and verified the CSRF token; the identity id is the session's own. No locking: each write is one targeted patch.

import type { Identity } from './types';
import type { ApiKeyEntry } from './api-keys';
import { MAX_API_KEYS, hashApiKey, keysForClient, newApiKey, readApiKeys } from './api-keys';
import { csrfRefusal } from './csrf';
import { decideAccess } from './gate';
import { browserFlows } from './kratos';
import { isSessionFresh } from './admin';
import { ADMIN_FRESHNESS_HOURS } from './constants';
import type { ClientManifest } from './manifests';
import type { Session } from './types';
import { cleanPasskeyName, PASSKEY_NAME_MAX } from './passkey-names';

export interface ApiKeyClient {
  getIdentityWithoutCredentials(id: string): Promise<Identity>;
  patchApiKey(id: string, hash: string, entry: ApiKeyEntry | null): Promise<void>;
}

export type CreateResult = { key: string } | { error: 'name' | 'limit' | 'busy' };
export type RevokeResult = { ok: true } | { error: 'unknown' | 'busy' };

export const API_KEY_NAME_HINT = `A short name, up to ${PASSKEY_NAME_MAX} characters.`;

/** Writes, re-reads to confirm the key is stored, retries once, and only then returns the key: a write that was lost to a race shows nothing. */
export async function createApiKey(client: ApiKeyClient, identityId: string, clientId: string, rawName: unknown): Promise<CreateResult> {
  const name = cleanPasskeyName(rawName);
  if (name === null) return { error: 'name' };
  const held = await client.getIdentityWithoutCredentials(identityId);
  if (keysForClient(held.metadata_admin, clientId).length >= MAX_API_KEYS) return { error: 'limit' };
  const key = newApiKey();
  const hash = hashApiKey(key);
  for (let attempt = 0; attempt < 2; attempt++) {
    await client.patchApiKey(identityId, hash, { client_id: clientId, name, created_at: new Date().toISOString() });
    const stored = readApiKeys((await client.getIdentityWithoutCredentials(identityId)).metadata_admin)[hash];
    if (stored?.client_id === clientId) return { key };
  }
  return { error: 'busy' };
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
      return { notice: { tone: 'danger', text: made.error === 'limit' ? `You can hold ${MAX_API_KEYS} keys for this app. Revoke one first.` : made.error === 'busy' ? 'The key could not be saved. Nothing was created; try again.' : API_KEY_NAME_HINT }, shownKey: null, refresh: false };
    }
    const gone = await revokeApiKey(client, identityId, clientId, fd.get('hash'));
    if ('ok' in gone) return { notice: { tone: 'success', text: 'Key revoked.' }, shownKey: null, refresh: true };
    return { notice: { tone: 'danger', text: gone.error === 'busy' ? 'The key could not be revoked. Try again.' : 'That key was not found.' }, shownKey: null, refresh: false };
  } catch (err) {
    console.error('[othala/api-keys] write failed:', (err as Error)?.message ?? err);
    return { notice: { tone: 'danger', text: 'This is not responding right now. Nothing was changed; try again in a minute.' }, shownKey: null, refresh: false };
  }
}

/** Where the page sends a request instead of serving it, or null to serve. Not-found for an app without api_keys, then the entry gate. */
export function keyPageRedirect(manifest: ClientManifest | undefined, identity: Identity, session: Session, returnTo: string): string | null {
  if (!manifest?.apiKeys) return '/auth/error?reason=not-found';
  const access = decideAccess(identity, { app: manifest }, session);
  if ('deny' in access) return '/auth/error?reason=not-authorised';
  if ('stepUp' in access) return browserFlows.login({ aal: 'aal2', returnTo });
  return null;
}

/** Minting a bearer that outlives the session needs a recent sign-in; revoking does not. Returns the re-authentication redirect, or null. */
export function keyCreateReauth(fd: FormData, session: Session, returnTo: string): string | null {
  if (fd.get('action') !== 'key-create' || isSessionFresh(session, ADMIN_FRESHNESS_HOURS)) return null;
  // An aal2 session is timed from its newest second-factor step, so the refresh must ask for aal2 or it never turns fresh.
  const aal = session.authenticator_assurance_level === 'aal2' ? ('aal2' as const) : undefined;
  return browserFlows.login({ ...(aal ? { aal } : {}), refresh: true, returnTo });
}
