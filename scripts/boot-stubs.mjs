// Preload for `just boot`: stands in for Kratos, Hydra and the mounted content, so signed-in pages render without a stack.
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';

// the content root is fixed in production (portal/src/lib/constants.ts), so reads of it go to the e2e fixtures
const content = process.env.BOOT_CONTENT_DIR;
const moved = (p) => (typeof p === 'string' && /^\/etc\/othala(\/|$)/.test(p) ? content + p.slice('/etc/othala'.length) : p);
for (const name of ['existsSync', 'lstatSync', 'readdirSync', 'readFileSync', 'realpathSync', 'statSync']) {
  const real = fs[name];
  fs[name] = Object.assign((p, ...rest) => real(moved(p), ...rest), real);
}
syncBuiltinESMExports();

const identity = {
  id: '00000000-0000-4000-8000-000000000001',
  schema_id: 'default',
  schema_url: '',
  traits: { email: 'boot@othala.test' },
  metadata_admin: { admin: true, groups: ['grafana-access'] },
};

const answer = (req) => {
  const { host, pathname } = new URL(req.url);
  if (host === 'kratos:4433' && pathname === '/sessions/whoami') {
    return req.headers.get('cookie') ? Response.json({ id: identity.id, active: true, identity }) : Response.json({}, { status: 401 });
  }
  // a flow fetch without the anti-CSRF cookie is Kratos's documented security_csrf_violation 403
  if (host === 'kratos:4433' && /^\/self-service\/(login|recovery|verification)\/flows$/.test(pathname)) {
    return Response.json({ error: { id: 'security_csrf_violation', code: 403 } }, { status: 403 });
  }
  if (pathname === `/admin/identities/${identity.id}`) return Response.json(identity);
  if (pathname === '/admin/identities' || (req.method === 'GET' && pathname === '/admin/clients')) return Response.json([]);
  if (pathname === '/admin/clients') return req.text().then((body) => new Response(body, { status: 201, headers: { 'content-type': 'application/json' } }));
  return Response.json({}, { status: 404 });
};

const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const req = new Request(input, init);
  return /^(kratos|hydra):/.test(new URL(req.url).host) ? answer(req) : realFetch(req);
};
