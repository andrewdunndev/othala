// The read side of API keys: what GET /admin/api-keys returns to a resource server, and the Basic auth that guards it.

import { createHash, timingSafeEqual } from 'node:crypto';
import type { Identity } from './types';
import type { ClientManifest } from './manifests';
import { GROUP_RE } from './access-groups';
import { enforceAccessGate } from './gate';
import { boundGroups } from './claims';
import { keysForClient } from './api-keys';

const WIRE_HASH_RE = /^sha256:[0-9a-f]{64}$/;

export interface GatewayRow {
  hash: string;
  owner: string;
  groups: string[];
}

/**
 * What the resource server reads: for each key of this app, its hash, its owner and the groups the manifest binds that the
 * owner holds. An owner the access gate refuses, or with no bound group, contributes nothing (never `groups: []`), so
 * removing a person's group or deactivating them ends their keys at the next read. Nothing else leaves: not the name.
 * A hash held by two identities is dropped from both. `onBad` is told the id of an identity that could not be read.
 */
export function gatewayRows(identities: Identity[], manifest: ClientManifest, onBad: (id: unknown, err: unknown) => void = () => {}): GatewayRow[] {
  const rows: GatewayRow[] = [];
  for (const identity of identities) {
    try {
      const keys = keysForClient(identity.metadata_admin, manifest.clientId);
      if (keys.length === 0 || typeof identity.id !== 'string' || identity.id === '') continue;
      if (!enforceAccessGate(identity, manifest).allowed) continue;
      const groups = boundGroups(identity, manifest).filter((g) => GROUP_RE.test(g));
      if (groups.length === 0) continue;
      for (const [hash] of keys) {
        const wire = `sha256:${hash}`;
        if (WIRE_HASH_RE.test(wire)) rows.push({ hash: wire, owner: identity.id, groups });
      }
    } catch (err) {
      onBad(identity?.id, err);
    }
  }
  // One hash under two owners cannot be attributed, so it is served for neither: fail closed, and say so.
  const owners = new Map<string, Set<string>>();
  for (const r of rows) owners.set(r.hash, (owners.get(r.hash) ?? new Set()).add(r.owner));
  const shared = new Set([...owners].filter(([, o]) => o.size > 1).map(([h]) => h));
  for (const h of shared) onBad([...owners.get(h)!].join(','), new Error(`api key hash ${h} held by more than one identity; dropped from all`));
  return rows.filter((r) => !shared.has(r.hash)).sort((a, b) => (a.owner === b.owner ? (a.hash < b.hash ? -1 : 1) : a.owner < b.owner ? -1 : 1));
}

/** The HTTP Basic credentials of an Authorization header, or null. */
export function parseBasic(header: unknown): { user: string; pass: string } | null {
  if (typeof header !== 'string') return null;
  const m = /^Basic\s+([A-Za-z0-9+/=_-]+)$/i.exec(header.trim());
  if (!m) return null;
  const decoded = Buffer.from(m[1], 'base64').toString('utf8');
  const at = decoded.indexOf(':');
  return at < 0 ? null : { user: decoded.slice(0, at), pass: decoded.slice(at + 1) };
}

/** Constant time over the digests, so neither the length nor a prefix of the secret is observable. An empty expected secret never matches. */
export function secretMatches(presented: string, expected: string | undefined): boolean {
  const a = createHash('sha256').update(presented).digest();
  const b = createHash('sha256').update(expected ?? '').digest();
  return timingSafeEqual(a, b) && !!expected;
}
