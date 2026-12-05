// Dual listener. PUBLIC (8080 on 0.0.0.0): the lazily imported Astro SSR handler (OAuth2 providers, /auth/*, /admin/*).
// ADMIN (4431 on PORTAL_ADMIN_BIND_HOST, default 127.0.0.1 outside production): its own mux for /healthz, /readyz, the seven Kratos webhooks
// (recovery-gate, login-code-gate, profile-gate, second-factor-gate, profile-sessions, passkey-prune, revoke-grants), and Hydra's token-hook; never delegates to Astro. Also runs the grant sweep timer.
// RECOVERY_GATE_SECRET guards the webhooks: constant-time compare, fail-closed when unset.
// Bundled by build:listener from boot.ts; run with `node ./dist/server/listen.mjs` after `npm run build`.
// boot.ts checks the env before importing this module, which loads lib/config.ts and throws on the first missing var.

import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { getIdentity, getIdentityWithoutCredentials, listIdentities, listSessions, revokeSession, prunePasskeyNames, listIdentitiesWithCredentials, patchGrantsRevoked } from '../lib/admin-api';
import { revokeThenStamp, startGrantSweep, SWEEP_INTERVAL_MS } from '../lib/grant-reconcile';
import { revokeHydraSessions } from '../lib/revoke';
import { decideAccess } from '../lib/gate';
import { secondFactorChangeVerdict, SECOND_FACTOR_UNAVAILABLE } from '../lib/second-factor-gate';
import { emailChangeVerdict, usernameChangeVerdict, PROFILE_UPDATE_UNAVAILABLE } from '../lib/profile-gate';
import { HYDRA_ADMIN_URL, KRATOS_ADMIN_URL } from '../lib/constants';
import type { Identity } from '../lib/types';
import { upstream } from '../lib/oauth2-handlers';
import { accessTokenGroups } from '../lib/claims';
import { CLIENT_ID_RE, clientSecretFrom, droppedManifests, isJwtClient, secretEnvVar } from '../lib/manifests';
import { clientSecretEnv } from '../lib/config';
import { gatewayRows, parseBasic, secretMatches } from '../lib/api-key-gateway';
import { servingManifest } from '../lib/manifest-store';
import { adminBindHost } from './startup-env';

const PORT = 8080;
const HOST = '0.0.0.0';
const ADMIN_PORT = 4431; // Kratos webhooks in kratos.yml target this port

/** The Kratos admin client the hooks call; a parameter so tests can stand in a stub. */
const ADMIN_CLIENT = { listIdentities, getIdentity, getIdentityWithoutCredentials, listSessions, revokeSession, prunePasskeyNames, revokeGrants: revokeHydraSessions, stampMarker: patchGrantsRevoked };
type AdminClient = typeof ADMIN_CLIENT;
type Handler = (req: IncomingMessage, res: ServerResponse, client?: AdminClient) => unknown;
type Verdict = { refuse: boolean; admin?: boolean; reason: string };

function pathOf(url: string | undefined): string {
  return (url ?? '/').split('?')[0];
}

/** Constant-time bearer compare; an unset or empty secret rejects everything, even an empty token. */
export function bearerMatches(presented: unknown, expected: string): boolean {
  if (!expected) return false; // fail-closed: no secret configured
  if (typeof presented !== 'string' || presented.length === 0) return false;
  const a = Buffer.from(presented);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Extract a Bearer token from an Authorization header value. */
export function parseBearer(authHeader: unknown): string {
  if (typeof authHeader !== 'string') return '';
  const m = /^Bearer\s+(.+)$/.exec(authHeader.trim());
  return m ? m[1] : '';
}

/** Read a request body to a string (bounded). */
function readBody(req: IncomingMessage, limitBytes = 1_000_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > limitBytes) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res: ServerResponse, code: number, obj: unknown): void {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

/** Every webhook's auth: answer 403 and return true unless the request carries the RECOVERY_GATE_SECRET bearer. */
function refuseUnlessHookBearer(req: IncomingMessage, res: ServerResponse): boolean {
  if (bearerMatches(parseBearer(req.headers?.authorization), process.env.RECOVERY_GATE_SECRET ?? '')) return false;
  // 403, not 401: with can_interrupt a non-403 may be treated as a non-interrupting error (fail-open).
  sendJson(res, 403, { error: 'forbidden' });
  return true;
}

/**
 * Apply decideAccess's emailed-code rule to the identity read from the Kratos admin API (the payload carries only the id).
 * Fail-closed: any error returns `{ refuse: true, reason }`.
 */
export async function fetchAdminMarker(identityId: string, client: AdminClient = ADMIN_CLIENT): Promise<Verdict> {
  const fetched = await fetchStoredIdentity(client, identityId, 'recovery-gate');
  if (fetched.refuse) return fetched;
  if ('deny' in decideAccess(fetched.identity, 'emailed-code', null)) {
    return { refuse: true, admin: true, reason: 'admin recovery is console-only' };
  }
  return { refuse: false, reason: '' };
}

/** Fetch the stored identity via the Kratos admin client; fail-closed with `{ refuse: true, reason }` on a client error. */
async function fetchStoredIdentity(
  client: AdminClient,
  identityId: string,
  tag: string,
): Promise<{ refuse: false; identity: Identity } | { refuse: true; reason: string }> {
  try {
    return { refuse: false, identity: await client.getIdentity(identityId) };
  } catch (err) {
    console.error(`[portal/${tag}] admin API read failed for ${identityId}:`, (err as Error)?.message ?? err);
    return { refuse: true, reason: 'admin-api-unreachable (fail-closed)' };
  }
}

/** Login-by-code gate text: the first line for an admin marker, the second for any fail-closed path. */
export const LOGIN_CODE_ADMIN_REFUSAL = 'Admin accounts sign in with a passkey or password.';
export const LOGIN_CODE_UNAVAILABLE = 'Sign-in by code is unavailable right now. Use a passkey or password.';

export function loginCodeRefusalText(verdict: Partial<Verdict>): string {
  return verdict?.admin === true ? LOGIN_CODE_ADMIN_REFUSAL : LOGIN_CODE_UNAVAILABLE;
}

/**
 * POST /admin/recovery-gate. Bearer RECOVERY_GATE_SECRET; refuses recovery for admin identities, fail-closed on a
 * malformed payload or admin API error. Refusal is the Kratos-webhook error shape (403 + messages), allow is 200.
 */
export function handleRecoveryGate(req: IncomingMessage, res: ServerResponse, client?: AdminClient) {
  return handleAdminMarkerGate(req, res, client, (verdict) => `recovery refused: ${verdict.reason}`);
}

/** POST /admin/login-code-gate: recovery-gate's bearer, payload and lookup, wired to login.after.code; an admin-marked identity gets no session from an emailed code. */
export function handleLoginCodeGate(req: IncomingMessage, res: ServerResponse, client?: AdminClient) {
  return handleAdminMarkerGate(req, res, client, loginCodeRefusalText);
}

async function handleAdminMarkerGate(
  req: IncomingMessage,
  res: ServerResponse,
  client: AdminClient | undefined,
  refusalText: (verdict: Partial<Verdict>) => string,
): Promise<void> {
  if (refuseUnlessHookBearer(req, res)) return;
  let body;
  try {
    body = JSON.parse((await readBody(req)) || '{}');
  } catch {
    sendJson(res, 403, {
      messages: [{ messages: [{ type: 'error', text: refusalText({ reason: 'malformed payload' }) }] }],
    });
    return;
  }

  const id = body?.identity_id ?? body?.identity?.id;
  if (typeof id !== 'string' || id.trim().length === 0) {
    sendJson(res, 403, {
      messages: [{ messages: [{ type: 'error', text: refusalText({ reason: 'unidentifiable subject (fail-closed)' }) }] }],
    });
    return;
  }

  const adminVerdict = await fetchAdminMarker(id, client);
  if (adminVerdict.refuse) {
    sendJson(res, 403, {
      messages: [{ messages: [{ type: 'error', text: refusalText(adminVerdict) }] }],
    });
    return;
  }

  sendJson(res, 200, { ok: true });
}

function refuseProfile(res: ServerResponse, text: string, pointers = ['#/traits/username']): void {
  sendJson(res, 403, {
    messages: pointers.map((instance_ptr) => ({ instance_ptr, messages: [{ id: 4000001, type: 'error', text }] })),
  });
}

type HookBody = { identity_id?: unknown; traits?: Record<string, unknown> | null; authentication_methods?: unknown } | null;

/** A settings webhook's bearer, payload and stored-identity read; calls refuse() and returns null on any failure. */
async function hookIdentity(
  req: IncomingMessage,
  res: ServerResponse,
  client: AdminClient,
  tag: string,
  refuse: () => void,
): Promise<{ body: HookBody; identity: Identity } | null> {
  if (refuseUnlessHookBearer(req, res)) return null;
  let body: HookBody;
  try {
    body = JSON.parse((await readBody(req)) || '{}');
  } catch {
    refuse();
    return null;
  }
  const id = body?.identity_id;
  if (typeof id !== 'string' || id.trim().length === 0) {
    refuse();
    return null;
  }
  const fetched = await fetchStoredIdentity(client, id, tag);
  if (fetched.refuse) {
    refuse();
    return null;
  }
  return { body, identity: fetched.identity };
}

/** POST /admin/profile-gate, wired to settings.after.profile with can_interrupt; a failed identity read refuses the update. Username stays fixed; an email change needs a first-factor sign-in when the account has a key. */
export async function handleProfileGate(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  const hook = await hookIdentity(req, res, client, 'profile-gate', () => refuseProfile(res, PROFILE_UPDATE_UNAVAILABLE));
  if (!hook) return;
  const { body, identity } = hook;
  const verdict = usernameChangeVerdict(identity, body?.traits?.username);
  if (verdict.refuse) {
    refuseProfile(res, verdict.text);
    return;
  }
  const emailVerdict = emailChangeVerdict(identity, body?.traits, body?.authentication_methods);
  if (emailVerdict.refuse) {
    refuseProfile(res, emailVerdict.text, emailVerdict.pointers);
    return;
  }
  sendJson(res, 200, { ok: true });
}

/** POST /admin/second-factor-gate?method=totp|webauthn, wired to settings.after.{totp,webauthn} with can_interrupt; a failed read or missing id refuses the change. */
export async function handleSecondFactorGate(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  const hook = await hookIdentity(req, res, client, 'second-factor-gate', () => refuseProfile(res, SECOND_FACTOR_UNAVAILABLE, ['#/']));
  if (!hook) return;
  const method = new URLSearchParams((req.url ?? '').split('?')[1] ?? '').get('method') ?? '';
  const verdict = secondFactorChangeVerdict(hook.identity, method);
  if (verdict.refuse) {
    refuseProfile(res, verdict.text, ['#/']);
    return;
  }
  sendJson(res, 200, { ok: true });
}

/**
 * POST /admin/profile-sessions, wired to settings.after.profile without can_interrupt: ends every other session of
 * the identity. Failures are logged and still answered 200 (the change already saved); without `session_id`
 * nothing is ended.
 */
export async function handleProfileSessions(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  if (refuseUnlessHookBearer(req, res)) return;
  const tag = '[portal/profile-sessions]';
  let body;
  try {
    body = JSON.parse((await readBody(req)) || '{}');
  } catch {
    body = {};
  }
  const id = body?.identity_id;
  const keep = body?.session_id;
  if (typeof id !== 'string' || !id.trim() || typeof keep !== 'string' || !keep.trim()) {
    console.error(`${tag} identity_id or session_id missing; other sessions left active`);
    sendJson(res, 200, { ended: 0 });
    return;
  }
  let ended = 0;
  try {
    for (const s of await client.listSessions(id)) {
      if (typeof s?.id !== 'string' || s.id === keep) continue;
      try {
        await client.revokeSession(s.id);
        ended += 1;
      } catch (err) {
        console.error(`${tag} ending session for identity_id=${JSON.stringify(id)} failed:`, (err as Error)?.message ?? err);
      }
    }
  } catch (err) {
    console.error(`${tag} could not end other sessions for identity_id=${JSON.stringify(id)}:`, (err as Error)?.message ?? err);
  }
  sendJson(res, 200, { ended });
}

/**
 * POST /admin/passkey-prune, wired to settings.after.passkey (post-persist, not interrupting): drops passkey names whose
 * credential is gone. Bad auth is 403; every other failure is logged and still answered 200, the change already saved.
 */
export async function handlePasskeyPrune(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  if (refuseUnlessHookBearer(req, res)) return;
  const tag = '[portal/passkey-prune]';
  let id;
  try {
    id = JSON.parse((await readBody(req)) || '{}')?.identity_id;
  } catch {
    id = undefined;
  }
  if (typeof id !== 'string' || !id.trim()) {
    console.error(`${tag} identity_id missing; nothing pruned`);
    sendJson(res, 200, { pruned: 0 });
    return;
  }
  let pruned = 0;
  try {
    pruned = await client.prunePasskeyNames(id);
  } catch (err) {
    console.error(`${tag} could not prune names for identity_id=${JSON.stringify(id)}:`, (err as Error)?.message ?? err);
  }
  sendJson(res, 200, { pruned });
}

/**
 * POST /admin/revoke-grants, wired to settings.after.{password,passkey,webauthn,totp,lookup_secret} without can_interrupt: ends the identity's app
 * grants, which Kratos session revocation never reaches, then records the credential fingerprint the revoke covered. A post-persist hook cannot tell a removed credential from an added one, so both end grants. Failures are logged and still answered 200 (the change already saved); the sweep re-covers a failed revoke.
 */
export async function handleRevokeGrants(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  if (refuseUnlessHookBearer(req, res)) return;
  const tag = '[portal/revoke-grants]';
  let id;
  try {
    id = JSON.parse((await readBody(req)) || '{}')?.identity_id;
  } catch {
    id = undefined;
  }
  if (typeof id !== 'string' || !id.trim()) {
    console.error(`${tag} identity_id missing; app grants left active`);
    sendJson(res, 200, { revoked: false });
    return;
  }
  try {
    await revokeThenStamp(id, { getIdentity: client.getIdentity, revokeGrants: client.revokeGrants, stampMarker: client.stampMarker });
  } catch (err) {
    console.error(`${tag} could not end app grants for identity_id=${JSON.stringify(id)}:`, (err as Error)?.message ?? err);
    sendJson(res, 200, { revoked: false });
    return;
  }
  sendJson(res, 200, { revoked: true });
}

/**
 * POST /admin/token-hook, Hydra's oauth2.token_hook: 403 a refresh_token grant whose subject has no active session; a jwt
 * client's refresh and client_credentials tokens get a 200 carrying a groups claim; every other grant passes (204).
 * Shape: TokenHookRequest and TokenHookResponse in hydra oauth2/token_hook.go (v26.2.0). A 200 replaces the access-token
 * and ID-token extra claim sets whole, and a jwt access token carries them under `ext` unless Hydra's
 * oauth2.allowed_top_level_claims lists them.
 */
export async function handleTokenHook(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT) {
  if (refuseUnlessHookBearer(req, res)) return;
  const allow = () => {
    res.writeHead(204);
    res.end();
  };
  const deny = (why: string) => {
    console.warn(`[portal/token-hook] refresh refused: ${why}`);
    sendJson(res, 403, { error: 'forbidden' });
  };
  let body;
  try {
    body = JSON.parse((await readBody(req)) || '{}');
  } catch {
    return deny('malformed body');
  }
  const grants = body?.request?.grant_types;
  if (!Array.isArray(grants)) return deny('grant_types missing');
  const manifest = typeof body?.request?.client_id === 'string' ? servingManifest(body.request.client_id) : undefined;
  const jwt = isJwtClient(manifest);
  if (grants.includes('client_credentials')) {
    // No user here: a jwt service client's groups are the manifest's, never a lookup.
    if (!jwt || !manifest || manifest.clientGroups.length === 0) return allow();
    return sendJson(res, 200, { session: { access_token: { groups: manifest.clientGroups } } });
  }
  if (!grants.includes('refresh_token')) return allow();
  const sub = body?.session?.id_token?.subject;
  if (typeof sub !== 'string' || !sub) return deny('subject missing');
  let live;
  try {
    const now = Date.now();
    // Fail closed if Kratos's own active filter ever loosens.
    live = (await client.listSessions(sub)).some((s) => s.active && s.expires_at && new Date(s.expires_at).getTime() > now);
  } catch (err) {
    return deny(`session lookup failed: ${(err as Error)?.message ?? err}`);
  }
  if (!live) return deny('no active session');
  // No manifest but a groups claim already on the session: the app is gone or quarantined, and its token must not be re-minted.
  if (!manifest && body?.session?.extra && 'groups' in body.session.extra) return deny('groups claim on a client with no served manifest');
  if (!jwt) return allow();
  // A jwt client's groups are recomputed from the live identity, so a removed group is gone at the next refresh.
  let groups;
  try {
    groups = accessTokenGroups(await client.getIdentityWithoutCredentials(sub), manifest, body.request.granted_scopes ?? []);
  } catch (err) {
    return deny(`identity lookup failed: ${(err as Error)?.message ?? err}`);
  }
  if (!groups) return allow();
  // Hydra replaces the whole access-token and ID-token extra sets with a 200, so both are echoed back with only groups changed.
  return sendJson(res, 200, {
    session: {
      access_token: { ...(body.session.extra ?? {}), groups },
      id_token: body.session.id_token?.id_token_claims?.ext ?? {},
    },
  });
}

/** The sweep period: a constant, overridable by OTHALA_REVOKE_SWEEP_SECONDS for the e2e suite only. Read here, not in config.ts. */
export function sweepIntervalMs(env: NodeJS.ProcessEnv = process.env): number {
  const seconds = Number(env.OTHALA_REVOKE_SWEEP_SECONDS);
  return Number.isFinite(seconds) && seconds >= 1 ? Math.round(seconds * 1000) : SWEEP_INTERVAL_MS;
}

const READY_TIMEOUT_MS = 2000;

let registrarOk = (): boolean => true;
/** Wires the registrar's last-pass result into /readyz (the registrar is a separate bundle). */
export function setRegistrarProbe(probe: () => boolean): void {
  registrarOk = probe;
}

/** Readiness: Kratos and Hydra both answer ready within the timeout and the registrar's last pass succeeded; 503 names what is not. */
async function handleReadyz(res: ServerResponse): Promise<void> {
  const probes = {
    kratos: `${KRATOS_ADMIN_URL}/admin/health/ready`,
    hydra: `${HYDRA_ADMIN_URL}/health/ready`,
  };
  const failed: string[] = [];
  await Promise.all(
    Object.entries(probes).map(async ([name, url]) => {
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(READY_TIMEOUT_MS) });
        if (!r.ok) failed.push(name);
        await r.body?.cancel();
      } catch {
        failed.push(name);
      }
    }),
  );
  if (!registrarOk()) failed.push('registrar');
  if (failed.length) sendJson(res, 503, { status: 'unavailable', failed: failed.sort() });
  else sendJson(res, 200, { status: 'ok' });
}

/**
 * GET /api-keys, on the public listener: a resource server's read of one app's key hashes. HTTP Basic, the client_id and its client secret;
 * an unknown client and a wrong secret answer the same 401. A client with api_keys off that presents the right secret
 * gets `200 []`, so a puller that keeps its last config on anything but a 200 still drops the keys when the flag is turned
 * off; so does the secret holder of a manifest dropped by lint. Any failure to list is a 503, never a short list. A 200 is every key of every identity that could be read: an
 * identity that cannot be read is skipped and logged, and its keys stop working until it can.
 */
export async function handleApiKeys(req: IncomingMessage, res: ServerResponse, client: AdminClient = ADMIN_CLIENT): Promise<void> {
  const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
  if (req.method !== 'GET') {
    res.writeHead(405, { ...headers, Allow: 'GET' });
    res.end(JSON.stringify({ error: 'method not allowed' }));
    return;
  }
  const basic = parseBasic(req.headers?.authorization);
  const manifest = basic && CLIENT_ID_RE.test(basic.user) ? servingManifest(basic.user) : undefined;
  let expected = manifest ? clientSecretFrom(clientSecretEnv(), manifest) : undefined;
  // A manifest dropped by lint serves nothing, so its secret holder gets `200 []` and a puller drops its keys: a
  // revocation must not wait on the manifest being fixed. Without a parsed client_id there is nobody to answer.
  let droppedId: string | undefined;
  try {
    droppedId = !manifest && basic && CLIENT_ID_RE.test(basic.user)
      ? droppedManifests().find((d) => d.clientId === basic.user)?.clientId
      : undefined;
  } catch (err) {
    console.error('[portal/api-keys] manifest listing failed:', (err as Error)?.message ?? err);
    res.writeHead(503, headers);
    res.end(JSON.stringify({ error: 'unavailable' }));
    return;
  }
  if (droppedId) expected = clientSecretEnv()[secretEnvVar(droppedId)] || undefined;
  // An unknown client is compared against a throwaway secret, so its answer costs what a wrong secret's does.
  const matched = secretMatches(basic?.pass ?? '', expected ?? randomBytes(16).toString('hex')) && expected !== undefined;
  if (matched && droppedId) {
    res.writeHead(200, headers);
    res.end('[]');
    return;
  }
  if (!basic || !manifest || !matched) {
    res.writeHead(401, { ...headers, 'WWW-Authenticate': 'Basic realm="othala"' });
    res.end(JSON.stringify({ error: 'unauthorized' }));
    return;
  }
  if (!manifest.apiKeys) {
    res.writeHead(200, headers);
    res.end('[]');
    return;
  }
  try {
    const rows = gatewayRows(await client.listIdentities(), manifest, (id, err) =>
      console.error(`[portal/api-keys] skipped identity ${String(id)}:`, (err as Error)?.message ?? err));
    res.writeHead(200, headers);
    res.end(JSON.stringify(rows));
  } catch (err) {
    console.error('[portal/api-keys] identity listing failed:', (err as Error)?.message ?? err);
    res.writeHead(503, headers);
    res.end(JSON.stringify({ error: 'unavailable' }));
  }
}

/** The admin mux, by method then path. Disjoint from the public routes. */
export const ADMIN_GET: ReadonlyMap<string, Handler> = new Map<string, Handler>([
  ['/healthz', (_req, res) => sendJson(res, 200, { status: 'ok' })],
  ['/readyz', (_req, res) => handleReadyz(res)],
]);
export const ADMIN_POST: ReadonlyMap<string, Handler> = new Map<string, Handler>([
  ['/admin/recovery-gate', handleRecoveryGate],
  ['/admin/login-code-gate', handleLoginCodeGate],
  ['/admin/profile-gate', handleProfileGate],
  ['/admin/second-factor-gate', handleSecondFactorGate],
  ['/admin/profile-sessions', handleProfileSessions],
  ['/admin/passkey-prune', handlePasskeyPrune],
  ['/admin/revoke-grants', handleRevokeGrants],
  ['/admin/token-hook', handleTokenHook],
]);

function adminHandler(method: string | undefined, url: string | undefined): Handler | undefined {
  if (method === 'GET') return ADMIN_GET.get(pathOf(url));
  if (method === 'POST') return ADMIN_POST.get(pathOf(url));
  return undefined;
}

/** Handle one admin-port request. Writes to res; never touches the SSR handler. */
export async function handleAdminRequest(req: IncomingMessage, res: ServerResponse, client?: AdminClient): Promise<void> {
  const handler = adminHandler(req.method, req.url);
  if (handler) {
    await handler(req, res, client);
    return;
  }
  // Everything else, including public paths and a served path on the wrong method, is 404 here.
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('not found');
}

/** Build the admin server (no socket bound until .listen). */
export function createAdminServer() {
  return http.createServer((req, res) => {
    handleAdminRequest(req, res).catch((err: unknown) => {
      upstream('admin-request', err);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('internal server error');
      }
    });
  });
}

/** Build the public server, lazily importing the built Astro SSR handler. */
export async function createPublicServer() {
  // Stop entry.mjs auto-binding its own server (ASTRO_NODE_AUTOSTART=disabled); this module drives `handler` itself.
  process.env.ASTRO_NODE_AUTOSTART = 'disabled';
  const { handler: ssrHandler } = await import('./entry.mjs');
  return http.createServer((req, res) => {
    if (pathOf(req.url) === '/api-keys') {
      handleApiKeys(req, res).catch((err: unknown) => {
        upstream('api-keys', err);
        if (!res.headersSent) {
          res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
          res.end('internal server error');
        }
      });
      return;
    }
    ssrHandler(req, res, (err: unknown) => {
      // Unmatched route or error: emit a plain 404/500 rather than hang.
      if (err) {
        upstream('public-request', err);
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('internal server error');
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
    });
  });
}

/** Binds both listeners; boot.ts calls it (tests import the pure mux). */
export async function serve(): Promise<void> {
  const publicServer = await createPublicServer();
  publicServer.listen(PORT, HOST, () => {
    console.log(`[portal] public listener on http://${HOST}:${PORT}`);
  });

  const adminServer = createAdminServer();
  adminServer.listen(ADMIN_PORT, adminBindHost(), () => {
    console.log(`[portal] admin listener on http://${adminBindHost()}:${ADMIN_PORT}`);
  });

  // Durable grant revoke: every identity is checked against its recorded credential fingerprint now and on a timer.
  startGrantSweep(
    { listIdentities: listIdentitiesWithCredentials, revokeGrants: revokeHydraSessions, stampMarker: patchGrantsRevoked },
    sweepIntervalMs(),
  );

  // In-process OIDC client reconciler, started after both listeners are bound so a slow Hydra never delays boot.
  // Boot retries with capped backoff until Hydra answers while the portal serves; SIGHUP drops the manifest cache and
  // reconciles again. It stays its own bundle (build:registrar) because it loads config.ts.
  const registrar = await import('./registrar.mjs');
  setRegistrarProbe(registrar.lastReconcileOk);
  registrar.reconcileOnBoot().catch((e: unknown) => console.error('[portal] boot reconcile error', e));
  process.on('SIGHUP', () => {
    registrar.reloadOnSighup().catch((e: unknown) => console.error('[portal] SIGHUP reload error', e));
  });
}
