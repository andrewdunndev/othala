// Invariant: the public listener hands exactly `/api-keys` (query ignored) to the key-list handler and everything else, a
// trailing slash included, to the SSR handler; a droppedManifests() that throws is a 503, never a 200 or a hang.

import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';

const { dropped } = vi.hoisted(() => ({ dropped: vi.fn(() => [] as unknown[]) }));
vi.mock('/src/server/entry.mjs', () => ({
  handler: (_req: unknown, res: { writeHead: (c: number) => void; end: (b: string) => void }) => { res.writeHead(200); res.end('ssr'); },
}));
vi.mock('../lib/manifest-store', () => ({ servingManifest: () => undefined, servingManifests: () => [] }));
vi.mock('../lib/manifests', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/manifests')>()),
  droppedManifests: dropped,
}));

import { createPublicServer } from './listen';

let server: Server;
let base: string;
beforeAll(async () => {
  server = await createPublicServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise((r) => server.close(r)));

const auth = { Authorization: `Basic ${Buffer.from('nosuch:x').toString('base64')}` };

describe('public listener routing of /api-keys', () => {
  it('routes the exact path, with or without a query, to the handler', async () => {
    for (const path of ['/api-keys', '/api-keys?x=1']) {
      const r = await fetch(base + path, { headers: auth });
      expect(r.status, path).toBe(401);
      expect(r.headers.get('cache-control')).toBe('no-store');
    }
    expect((await fetch(base + '/api-keys', { method: 'POST', headers: auth })).status).toBe(405);
  });

  it('sends a trailing slash and any other path to SSR', async () => {
    for (const path of ['/api-keys/', '/api-keys/x', '/other']) {
      const r = await fetch(base + path, { headers: auth });
      expect(await r.text(), path).toBe('ssr');
    }
  });

  it('answers 503 when droppedManifests throws', async () => {
    dropped.mockImplementationOnce(() => { throw new Error('boom'); });
    const r = await fetch(base + '/api-keys', { headers: auth });
    expect(r.status).toBe(503);
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
});
