// Per-app API keys. A member of an app's access groups mints a static bearer for a manifest with `consent.api_keys`;
// only the sha256 of the key is stored, in metadata_admin.api_keys. A resource server reads the hashes with their owner's
// bound groups from GET /admin/api-keys (server/listen.ts) and authorises a presented key by hashing it. The key never
// reaches Kratos, a log, a cookie or a redirect; the page shows it once, in the response to the create.

import { createHash, randomBytes } from 'node:crypto';
import { CLIENT_ID_RE, type ClientManifest } from './manifests';
import { cleanPasskeyName } from './passkey-names';

export interface ApiKeyEntry {
  client_id: string;
  name: string;
  created_at: string;
}

export const API_KEY_PREFIX = 'oth_';
export const API_KEY_HASH_RE = /^[0-9a-f]{64}$/;
/** Keys per identity per app, enforced at create. */
export const MAX_API_KEYS = 10;

/** A new key: the prefix and 32 random bytes, base64url. */
export function newApiKey(): string {
  return API_KEY_PREFIX + randomBytes(32).toString('base64url');
}

/** The sha256 hex over the whole key, prefix included. */
export function hashApiKey(key: string): string {
  return createHash('sha256').update(key).digest('hex');
}

const isoTime = (v: unknown): v is string => typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v) && !Number.isNaN(Date.parse(v));

/** Shown for a stored key whose name fails today's rules. */
export const UNNAMED_KEY = 'unnamed key';

/**
 * One stored entry as it should be, or null. The name is re-cleaned so a stored one is never trusted to be plain text.
 * A write must pass a clean name; a read passes `lenient` so a key whose name fails a later, stricter rule stays valid
 * under a fallback name, because a display label must never decide whether a credential works.
 */
export function cleanApiKeyEntry(hash: string, raw: unknown, lenient = false): ApiKeyEntry | null {
  if (!API_KEY_HASH_RE.test(hash) || !raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const { client_id, name, created_at } = raw as Record<string, unknown>;
  const clean = cleanPasskeyName(name) ?? (lenient ? UNNAMED_KEY : null);
  if (typeof client_id !== 'string' || !CLIENT_ID_RE.test(client_id) || clean === null || !isoTime(created_at)) return null;
  return { client_id, name: clean, created_at };
}

/** The stored keys, tolerant of a missing or malformed value; a malformed entry is dropped, a badly named one is kept. */
export function readApiKeys(meta: unknown): Record<string, ApiKeyEntry> {
  const raw = (meta as { api_keys?: unknown } | null | undefined)?.api_keys;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out: Record<string, ApiKeyEntry> = {};
  for (const [hash, entry] of Object.entries(raw as Record<string, unknown>)) {
    const clean = cleanApiKeyEntry(hash, entry, true);
    if (clean) out[hash] = clean;
  }
  return out;
}

/** The keys one app owns on an identity, newest first. */
export function keysForClient(meta: unknown, clientId: string): Array<[string, ApiKeyEntry]> {
  return Object.entries(readApiKeys(meta))
    .filter(([, e]) => e.client_id === clientId)
    .sort(([, a], [, b]) => b.created_at.localeCompare(a.created_at));
}

/**
 * The key page of the app a tile (a manifest file stem) fronts, or undefined when its manifest does not set `api_keys`.
 * Whether the viewer may open it is the page's own gate; callers offer the link only to a person who can see the tile.
 */
export function apiKeysPath(slug: string, manifests: ReadonlyArray<Pick<ClientManifest, 'apiKeys' | 'presentationOnly' | 'sourcePath' | 'clientId'>>): string | undefined {
  const m = manifests.find((x) => x.apiKeys && !x.presentationOnly && x.sourcePath.replace(/\.ya?ml$/, '') === slug);
  return m ? `/account/keys/${encodeURIComponent(m.clientId)}` : undefined;
}
