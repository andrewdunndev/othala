// Invariant: the gateway read lists a key only while its owner is active, passes the app's gate and holds a bound group, and carries nothing but hash, owner and groups.

import { describe, it, expect } from 'vitest';
import { gatewayRows, parseBasic, secretMatches } from './api-key-gateway';
import { hashApiKey } from './api-keys';
import { identity } from './test-builders';
import type { ClientManifest } from './manifests';

const app = { clientId: 'keysvc', accessGroups: ['keys-access', 'keys-extra'], groupRoleMap: {}, roles: [], skipAccessCheck: false } as unknown as ClientManifest;
const H = hashApiKey('oth_pinned');
const H2 = hashApiKey('oth_other');
const H3 = hashApiKey('oth_third');
const keys = (...hashes: string[]) => Object.fromEntries(hashes.map((h) => [h, { client_id: 'keysvc', name: 'laptop', created_at: '2026-12-01T10:00:00.000Z' }]));
const owner = (id: string, groups: string[], over: object = {}) =>
  identity({ id, metadataAdmin: { groups, api_keys: keys(H) } as never, ...over });

describe('gatewayRows', () => {
  it('pins the sha256 vector and lists the owner with only the bound groups', () => {
    expect(H).toBe('7ef787e2639b4bfe4275dbd18284dd0fd5cdd36a6419e2aa2037902a38c8898c');
    const rows = gatewayRows([owner('u1', ['everyone', 'keys-access', 'keys-extra'])], app);
    expect(rows).toEqual([{ hash: `sha256:${H}`, owner: 'u1', groups: ['keys-access', 'keys-extra'] }]);
  });

  it('never emits a name, and a hostile one changes nothing', () => {
    const evil = identity({ id: 'u1', metadataAdmin: { groups: ['keys-access'], api_keys: { [H]: { client_id: 'keysvc', name: '</script>"evil', created_at: '2026-12-01T10:00:00Z' } } } as never });
    const out = JSON.stringify(gatewayRows([evil], app));
    expect(out).not.toContain('evil');
    expect(Object.keys(JSON.parse(out)[0]).sort()).toEqual(['groups', 'hash', 'owner']);
  });

  it('drops the key when the owner loses the group, is inactive, or holds only unbound groups', () => {
    expect(gatewayRows([owner('u1', ['everyone'])], app)).toEqual([]);
    expect(gatewayRows([owner('u1', [])], app)).toEqual([]);
    expect(gatewayRows([owner('u1', ['keys-access'], { state: 'inactive' })], app)).toEqual([]);
  });

  it('lists only this app\'s keys, sorted by owner then hash', () => {
    const other = identity({ id: 'u0', metadataAdmin: { groups: ['keys-access'], api_keys: { [H]: { client_id: 'elsewhere', name: 'x', created_at: '2026-12-01T10:00:00Z' } } } as never });
    const a = identity({ id: 'u2', metadataAdmin: { groups: ['keys-access'], api_keys: keys(H, H2) } as never });
    const rows = gatewayRows([a, identity({ id: 'u1', metadataAdmin: { groups: ['keys-access'], api_keys: keys(H3) } as never }), other], app);
    expect(rows.map((r) => [r.owner, r.hash])).toEqual([['u1', `sha256:${H3}`], ...[H, H2].sort().map((h) => ['u2', `sha256:${h}`])]);
  });

  it('omits an owner whose only matching group is not canonical, and one holding a malformed group beside a good one', () => {
    expect(gatewayRows([owner('u1', ['Keys-Access'])], app)).toEqual([]);
    expect(gatewayRows([owner('u1', ['keys-access', 'Keys Extra'])], app)).toEqual([]);
  });

  it('omits an owner of an app with no access groups (skip_access_check): no bound group, no key', () => {
    const open = { ...app, accessGroups: [], skipAccessCheck: true } as unknown as ClientManifest;
    expect(gatewayRows([owner('u1', ['everyone', 'keys-access'])], open)).toEqual([]);
  });

  it('serves a hash held by two owners for neither, and logs it, while another key stays', () => {
    const a = identity({ id: 'u1', metadataAdmin: { groups: ['keys-access'], api_keys: keys(H, H2) } as never });
    const b = identity({ id: 'u2', metadataAdmin: { groups: ['keys-access'], api_keys: keys(H) } as never });
    const bad: unknown[] = [];
    const rows = gatewayRows([a, b], app, (id) => bad.push(id));
    expect(rows).toEqual([{ hash: `sha256:${H2}`, owner: 'u1', groups: ['keys-access'] }]);
    expect(bad).toEqual(['u1,u2']);
  });

  it('skips a malformed identity, naming its id, and keeps the rest', () => {
    const bad: string[] = [];
    const broken = { id: 'u9', get metadata_admin(): never { throw new Error('boom'); } } as never;
    const rows = gatewayRows([broken, owner('u1', ['keys-access'])], app, (id) => bad.push(String(id)));
    expect(bad).toEqual(['u9']);
    expect(rows).toHaveLength(1);
  });
});

describe('Basic auth helpers', () => {
  it('parses user and password, keeping colons in the password', () => {
    const h = `Basic ${Buffer.from('keysvc:pa:ss').toString('base64')}`;
    expect(parseBasic(h)).toEqual({ user: 'keysvc', pass: 'pa:ss' });
    expect(parseBasic('Bearer x')).toBeNull();
    expect(parseBasic(`basic ${Buffer.from('keysvc:x').toString('base64')}`)).toEqual({ user: 'keysvc', pass: 'x' });
    expect(parseBasic(`BASIC ${Buffer.from('keysvc:x').toString('base64')}`)).toEqual({ user: 'keysvc', pass: 'x' });
    expect(parseBasic(undefined)).toBeNull();
    expect(parseBasic(`Basic ${Buffer.from('nocolon').toString('base64')}`)).toBeNull();
  });

  it('matches only an equal, non-empty secret', () => {
    expect(secretMatches('s3cret', 's3cret')).toBe(true);
    expect(secretMatches('s3cret', 's3cre')).toBe(false);
    expect(secretMatches('', '')).toBe(false);
    expect(secretMatches('x', undefined)).toBe(false);
  });
});
