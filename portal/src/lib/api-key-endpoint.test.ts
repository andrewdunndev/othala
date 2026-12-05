// Invariant: GET /api-keys (public listener) answers 401 alike for an unknown client and a wrong secret; an api_keys-off client with the right secret gets `200 []`;
// 503 for any listing failure, on any Kratos page; and a 200 holds every key that could be read, past one Kratos page, with no-store and no cookie.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { Readable } from 'node:stream';

const { listIdentitiesRaw } = vi.hoisted(() => ({ listIdentitiesRaw: vi.fn() }));
vi.mock('@ory/client-fetch', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@ory/client-fetch')>();
  class IdentityApi {
    listIdentitiesRaw = listIdentitiesRaw;
  }
  return { ...actual, IdentityApi };
});
vi.mock('./manifest-store', () => ({
  servingManifest: (id: string) => MANIFESTS[id],
  servingManifests: () => Object.values(MANIFESTS),
}));

vi.mock('./manifests', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./manifests')>()),
  droppedManifests: () => [{ file: 'lint.yml', reason: 'bad', clientId: 'lintdrop' }, { file: 'unparsed.yml', reason: 'bad' }],
}));

import { handleApiKeys } from '../server/listen';
import { listIdentities } from './admin-api';
import { hashApiKey } from './api-keys';
import { identity } from './test-builders';

const base = { presentationOnly: false, tokenEndpointAuthMethod: 'client_secret_basic', roles: [], groupRoleMap: {}, skipAccessCheck: false };
const MANIFESTS: Record<string, unknown> = {
  keysvc: { ...base, clientId: 'keysvc', accessGroups: ['keys-access'], apiKeys: true },
  plain: { ...base, clientId: 'plain', accessGroups: ['keys-access'], apiKeys: false },
};
const owned = (n: number) =>
  identity({ id: `owner-${String(n).padStart(4, '0')}`, metadataAdmin: { groups: ['keys-access'], api_keys: { [hashApiKey(`oth_${n}`)]: { client_id: 'keysvc', name: 'k', created_at: '2026-12-01T10:00:00Z' } } } as never });

function call(auth: string | undefined, client: { listIdentities: () => Promise<unknown[]> }, method = 'GET') {
  const req = Object.assign(Readable.from([]), { method, url: '/api-keys', headers: auth === undefined ? {} : { authorization: auth } });
  const out = { code: 0, headers: {} as Record<string, string>, body: '' };
  const res = {
    writeHead(code: number, headers: Record<string, string>) { out.code = code; out.headers = headers; return this; },
    end(chunk?: string) { out.body += chunk ?? ''; },
  };
  return handleApiKeys(req as never, res as never, client as never).then(() => out);
}
const basic = (user: string, pass: string) => `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;

beforeEach(() => {
  process.env.KEYSVC_CLIENT_SECRET = 's3cret-value';
  process.env.PLAIN_CLIENT_SECRET = 's3cret-value';
  listIdentitiesRaw.mockReset();
});
afterEach(() => {
  delete process.env.KEYSVC_CLIENT_SECRET;
  delete process.env.PLAIN_CLIENT_SECRET;
});

describe('GET /api-keys', () => {
  const one = { listIdentities: async () => [owned(1)] };

  it('answers 401 identically for no auth, an unknown client, a wrong secret and an empty one', async () => {
    const answers = await Promise.all([
      call(undefined, one),
      call(basic('nosuch', 's3cret-value'), one),
      call(basic('keysvc', 'wrong'), one),
      call(basic('keysvc', ''), one),
    ]);
    for (const a of answers) expect(a).toEqual(answers[0]);
    expect(answers[0].code).toBe(401);
    expect(answers[0].body).not.toContain('keysvc');
  });

  it('an api_keys-off client with the right secret gets an empty list, so a puller clears its keys; a wrong secret still gets 401', async () => {
    const off = await call(basic('plain', 's3cret-value'), one);
    expect(off.code).toBe(200);
    expect(off.body).toBe('[]');
    expect(off.headers['Cache-Control']).toBe('no-store');
    expect((await call(basic('plain', 'wrong'), one)).code).toBe(401);
  });

  it('a client whose manifest was dropped by lint gets an empty list for its secret, so a puller drops its keys; a wrong secret still gets 401', async () => {
    process.env.LINTDROP_CLIENT_SECRET = 's3cret-value';
    try {
      const dropped = await call(basic('lintdrop', 's3cret-value'), one);
      expect(dropped.code).toBe(200);
      expect(dropped.body).toBe('[]');
      expect((await call(basic('lintdrop', 'wrong'), one)).code).toBe(401);
      expect((await call(basic('unparsed', 's3cret-value'), one)).code).toBe(401);
    } finally {
      delete process.env.LINTDROP_CLIENT_SECRET;
    }
  });

  it('answers 405 to any method but GET, before reading credentials', async () => {
    for (const m of ['POST', 'PUT', 'DELETE', 'HEAD']) {
      const r = await call(basic('keysvc', 's3cret-value'), one, m);
      expect(r.code).toBe(405);
      expect(r.headers.Allow).toBe('GET');
    }
  });

  it('refuses a client whose secret is not set', async () => {
    delete process.env.KEYSVC_CLIENT_SECRET;
    expect((await call(basic('keysvc', ''), one)).code).toBe(401);
  });

  it('lists hashes with owner and groups, no-store, no cookie', async () => {
    const r = await call(basic('keysvc', 's3cret-value'), one);
    expect(r.code).toBe(200);
    expect(r.headers['Cache-Control']).toBe('no-store');
    expect(Object.keys(r.headers).map((h) => h.toLowerCase())).not.toContain('set-cookie');
    expect(JSON.parse(r.body)).toEqual([{ hash: `sha256:${hashApiKey('oth_1')}`, owner: 'owner-0001', groups: ['keys-access'] }]);
  });

  it('answers 503, never a short 200, when the listing fails', async () => {
    const r = await call(basic('keysvc', 's3cret-value'), { listIdentities: async () => { throw new Error('kratos down'); } });
    expect(r.code).toBe(503);
    expect(r.headers['Cache-Control']).toBe('no-store');
    expect(r.body).not.toContain('owner-');
  });

  it('answers 503, never a short 200, when a later Kratos page fails', async () => {
    const link = new Headers({ link: '<http://kratos/admin/identities?page_token=t2>; rel="next"' });
    listIdentitiesRaw
      .mockResolvedValueOnce({ value: async () => [owned(1)], raw: { headers: link } })
      .mockRejectedValueOnce(new Error('page 2 failed'));
    const r = await call(basic('keysvc', 's3cret-value'), { listIdentities });
    expect(r.code).toBe(503);
    expect(r.body).not.toContain('owner-');
  });

  it('holds every key past the first Kratos page', async () => {
    const page = (from: number, n: number) => Array.from({ length: n }, (_, i) => owned(from + i));
    const link = (token: string) => new Headers({ link: `<http://kratos/admin/identities?page_token=${token}>; rel="next"` });
    listIdentitiesRaw
      .mockResolvedValueOnce({ value: async () => page(0, 250), raw: { headers: link('t2') } })
      .mockResolvedValueOnce({ value: async () => page(250, 5), raw: { headers: new Headers() } });
    const r = await call(basic('keysvc', 's3cret-value'), { listIdentities });
    expect(r.code).toBe(200);
    expect(JSON.parse(r.body)).toHaveLength(255);
  });
});
