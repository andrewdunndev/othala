// Invariant: a key is oth_ plus 32 random bytes, stored only as the sha256 of the whole string; storage is read tolerantly and written strictly.

import { describe, it, expect } from 'vitest';
import { API_KEY_PREFIX, UNNAMED_KEY, hashApiKey, keysForClient, newApiKey, readApiKeys, apiKeysPath } from './api-keys';
import { MetadataAdminError, validateMetadataAdmin } from './metadata-admin';

const H1 = 'a'.repeat(64);
const H2 = 'b'.repeat(64);
const entry = (over: object = {}) => ({ client_id: 'keysvc', name: 'laptop', created_at: '2026-12-01T10:00:00.000Z', ...over });

describe('key and hash', () => {
  it('is the prefix and 43 base64url characters, never repeating', () => {
    const k = newApiKey();
    expect(k).toMatch(new RegExp(`^${API_KEY_PREFIX}[A-Za-z0-9_-]{43}$`));
    expect(newApiKey()).not.toBe(k);
  });

  it('hashes the whole string, prefix included (pinned vector)', () => {
    expect(hashApiKey('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(hashApiKey('oth_abc')).not.toBe(hashApiKey('abc'));
  });
});

describe('readApiKeys', () => {
  it('drops malformed entries and keeps good ones', () => {
    const read = readApiKeys({
      api_keys: {
        [H1]: entry(),
        short: entry(),
        [H2]: entry({ client_id: 'Bad Id' }),
        ['d'.repeat(64)]: entry({ created_at: 'yesterday' }),
        ['e'.repeat(64)]: 'nope',
      },
    });
    expect(Object.keys(read)).toEqual([H1]);
  });

  it('keeps a key whose name fails today\'s rules under a fallback name, so a label never decides validity', () => {
    const C = 'c'.repeat(64);
    const read = readApiKeys({ api_keys: { [C]: entry({ name: '' }), [H1]: entry({ name: 42 }) } });
    expect(Object.keys(read).sort()).toEqual([C, H1].sort());
    expect(read[C].name).toBe(UNNAMED_KEY);
    expect(keysForClient({ api_keys: { [C]: entry({ name: ' ' }) } }, 'keysvc').map(([h]) => h)).toEqual([C]);
  });

  it('is empty for absent or wrongly shaped values', () => {
    for (const meta of [null, undefined, {}, { api_keys: null }, { api_keys: [] }, { api_keys: 'x' }]) expect(readApiKeys(meta)).toEqual({});
  });

  it('lists one app newest first', () => {
    const meta = { api_keys: { [H1]: entry({ created_at: '2026-01-01T00:00:00Z' }), [H2]: entry({ created_at: '2026-06-01T00:00:00Z' }), ['c'.repeat(64)]: entry({ client_id: 'other' }) } };
    expect(keysForClient(meta, 'keysvc').map(([h]) => h)).toEqual([H2, H1]);
  });
});

describe('validateMetadataAdmin api_keys', () => {
  it('accepts a well-formed map', () => {
    expect(validateMetadataAdmin({ api_keys: { [H1]: entry() } }).api_keys).toEqual({ [H1]: entry() });
  });

  it.each([
    ['a non-hex key', { nothex: entry() }],
    ['a bad client_id', { [H1]: entry({ client_id: 'a-b' }) }],
    ['an empty name', { [H1]: entry({ name: ' ' }) }],
    ['a non-ISO time', { [H1]: entry({ created_at: 'x' }) }],
    ['an array', [entry()]],
  ])('rejects %s', (_label, api_keys) => {
    expect(() => validateMetadataAdmin({ api_keys })).toThrow(MetadataAdminError);
  });
});

describe('apiKeysPath', () => {
  const m = (over: object) => ({ apiKeys: true, presentationOnly: false, sourcePath: 'keysvc.yaml', clientId: 'keysvc', ...over });
  it('links the app a tile fronts when its manifest sets api_keys, and nothing else', () => {
    expect(apiKeysPath('keysvc', [m({})])).toBe('/account/keys/keysvc');
    expect(apiKeysPath('keysvc', [m({ sourcePath: 'keysvc.yml' })])).toBe('/account/keys/keysvc');
    expect(apiKeysPath('keysvc', [m({ apiKeys: false })])).toBeUndefined();
    expect(apiKeysPath('keysvc', [m({ presentationOnly: true })])).toBeUndefined();
    expect(apiKeysPath('other', [m({})])).toBeUndefined();
  });
});
