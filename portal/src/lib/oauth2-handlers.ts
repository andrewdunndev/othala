import type {
  OAuth2Api,
  OAuth2ConsentRequest,
  OAuth2LoginRequest,
  OAuth2LogoutRequest,
} from '@ory/client-fetch';
import type { Identity, Session } from './types';
import { getIdentity as defaultGetIdentity, revokeSession as defaultRevokeSession } from './admin-api';
import { getSession as defaultGetSession } from './kratos';
import { slide as defaultSlide, type Slid } from './session-slide';
import { decideAccess, enforceAccessGate } from './gate';
import { accessTokenGroups, accessTokenUsername, composeIDTokenClaims } from './claims';
import type { ClientManifest } from './manifests';
import { servingManifest } from './manifest-store';
import { verifyToken, CSRFError } from './csrf';
import { publicUrl } from './config';
import { hydraAdmin } from './ory-fetch';
import { parseIdentity } from './identity-facts';
import { isDeviceRequest, readDeviceCode, clearDeviceCode } from './device';

// Hydra remembers a sign-in exactly as long as the Kratos session lives, so a later app sign-out still reaches
// handleLogout. The session's own expires_at is the only source; without one, remember for the 1s minimum (0 would mean forever).
export function loginRememberFor(session: Session, now: number = Date.now()): number {
  const expires = session.expires_at ? new Date(session.expires_at).getTime() : NaN;
  if (!Number.isFinite(expires)) return 1;
  return Math.max(1, Math.ceil((expires - now) / 1000));
}

const LOGIN_UI_BASE = '/auth/login';
const CONSENT_UI_BASE = '/auth/consent';
const SETTINGS_UI = '/auth/settings';

export interface Deps {
  oauth2?: Pick<
    OAuth2Api,
    | 'getOAuth2LoginRequest'
    | 'acceptOAuth2LoginRequest'
    | 'rejectOAuth2LoginRequest'
    | 'getOAuth2ConsentRequest'
    | 'acceptOAuth2ConsentRequest'
    | 'rejectOAuth2ConsentRequest'
    | 'getOAuth2LogoutRequest'
    | 'acceptOAuth2LogoutRequest'
    | 'revokeOAuth2LoginSessions'
  >;
  getIdentity?: (id: string) => Promise<Identity>;
  getSession?: (cookie?: string) => Promise<Session | null>;
  slideSession?: (session: Session, cookie?: string) => Promise<Slid>;
  revokeSession?: (sessionId: string) => Promise<void>;
  /** The serving default never throws, so an invalid manifest set denies entry instead of failing every challenge. */
  manifest?: (clientId: string) => ClientManifest | undefined;
}

function resolve(deps: Deps): Required<Deps> {
  return {
    oauth2: deps.oauth2 ?? hydraAdmin(),
    getIdentity: deps.getIdentity ?? defaultGetIdentity,
    getSession: deps.getSession ?? defaultGetSession,
    slideSession: deps.slideSession ?? defaultSlide,
    revokeSession: deps.revokeSession ?? defaultRevokeSession,
    manifest: deps.manifest ?? ((clientId) => servingManifest(clientId)),
  };
}

/** Logs the error text only, never cookies, challenges or tokens. */
export function upstream(step: string, err: unknown): void {
  console.error('[portal] upstream failure', { step, error: String(err) });
}

function redirect(location: string, setCookie: string[] = []): Response {
  const headers = new Headers({ Location: location });
  for (const c of setCookie) headers.append('Set-Cookie', c);
  return new Response(null, { status: 302, headers });
}

const upstreamError = (): Response => new Response('upstream error', { status: 502 });

/** Relative path only, so the login bounce cannot redirect cross-origin. */
export function buildLoginReturnTo(challenge: string): string {
  const qs = new URLSearchParams({ login_challenge: challenge });
  return `/oauth2/login?${qs.toString()}`;
}

async function safeGetIdentity(
  d: Required<Deps>,
  subject: string,
): Promise<Identity | null> {
  try {
    return await d.getIdentity(subject);
  } catch (err) {
    upstream('getIdentity', err);
    return null;
  }
}

// Hydra exposes no requested_at, so a sign-in this recent satisfies prompt=login and stops the refresh looping back.
const FRESH_LOGIN_WINDOW_S = 30;

export function freshnessVerdict(
  requestUrl: string,
  session: Pick<Session, 'authenticated_at'>,
  now: number = Date.now(),
): 'ok' | 'refresh' | 'login_required' {
  let params: URLSearchParams;
  try {
    params = new URL(requestUrl).searchParams;
  } catch {
    return 'ok';
  }
  // Hydra drops prompt from the device verification URL, so a device login always asks for a fresh sign-in.
  const prompt = isDeviceRequest(requestUrl) ? ['login'] : (params.get('prompt') ?? '').split(' ');
  const rawMaxAge = params.get('max_age') ?? '';
  const maxAge = /^\d+$/.test(rawMaxAge) ? Number(rawMaxAge) : undefined;
  if (!prompt.includes('login') && maxAge === undefined) return 'ok';
  const limit = prompt.includes('login') ? FRESH_LOGIN_WINDOW_S : Math.max(maxAge ?? 0, FRESH_LOGIN_WINDOW_S);
  const age = (now - new Date(session.authenticated_at ?? NaN).getTime()) / 1000;
  if (age <= limit) return 'ok';
  return prompt.includes('none') ? 'login_required' : 'refresh';
}

/** OIDC prompt=none forbids any UI: the browser must get an error at the redirect_uri. Device grants never carry it. */
export function promptIsNone(requestUrl: string | undefined): boolean {
  if (!requestUrl || isDeviceRequest(requestUrl)) return false;
  try {
    return (new URL(requestUrl).searchParams.get('prompt') ?? '').split(' ').includes('none');
  } catch {
    return false;
  }
}

function loginBounce(challenge: string, query = ''): Response {
  return redirect(`${LOGIN_UI_BASE}?${query}return_to=${encodeURIComponent(buildLoginReturnTo(challenge))}`);
}

/** A refused device grant lands on the portal's error page: Hydra's own redirect ends on a raw JSON error. */
const landing = (redirect_to: string, deviceReason?: string) =>
  redirect(deviceReason ? `${publicUrl}/auth/error?reason=${deviceReason}` : redirect_to);

async function rejectLogin(
  d: Required<Deps>,
  challenge: string,
  error: string,
  status_code: number,
  deviceReason?: string,
): Promise<Response> {
  try {
    const { redirect_to } = await d.oauth2.rejectOAuth2LoginRequest({
      loginChallenge: challenge,
      rejectOAuth2Request: { error, error_description: error, status_code },
    });
    return landing(redirect_to, deviceReason);
  } catch (err) {
    upstream('rejectOAuth2LoginRequest', err);
    return upstreamError();
  }
}

function consentScreen(challenge: string): Response {
  return redirect(`${CONSENT_UI_BASE}?${new URLSearchParams({ consent_challenge: challenge }).toString()}`);
}

async function rejectConsent(
  d: Required<Deps>,
  challenge: string,
  description: string,
  onFail: () => Response,
  deviceReason?: string,
  error = 'access_denied',
  status_code = 403,
): Promise<Response> {
  try {
    const { redirect_to } = await d.oauth2.rejectOAuth2ConsentRequest({
      consentChallenge: challenge,
      rejectOAuth2Request: { error, error_description: description, status_code },
    });
    return landing(redirect_to, deviceReason);
  } catch (err) {
    upstream('rejectOAuth2ConsentRequest', err);
    return onFail();
  }
}

export async function handleLogin(req: Request, deps: Deps = {}): Promise<Response> {
  const d = resolve(deps);
  const challenge = new URL(req.url).searchParams.get('login_challenge');
  if (!challenge) {
    return new Response('missing login_challenge', { status: 400 });
  }

  let login: OAuth2LoginRequest;
  try {
    login = await d.oauth2.getOAuth2LoginRequest({ loginChallenge: challenge });
  } catch (err) {
    upstream('getOAuth2LoginRequest', err);
    return upstreamError();
  }

  const clientId = login.client?.client_id ?? '';
  const silent = promptIsNone(login.request_url);

  let session: Session | null;
  try {
    session = await d.getSession(req.headers.get('cookie') ?? undefined);
  } catch (err) {
    upstream('getSession', err);
    return upstreamError();
  }
  // Hydra remembers this subject but Kratos is the authority: a skip needs a live Kratos session for the same subject.
  if (login.skip && session?.active && session.identity && session.identity.id !== login.subject) {
    // A different user's live session: end that one Hydra login session so Hydra re-issues without skip; never a subject-wide revoke.
    if (!login.session_id) return upstreamError();
    try {
      await d.oauth2.revokeOAuth2LoginSessions({ sid: login.session_id });
    } catch (err) {
      upstream('revokeOAuth2LoginSessions', err);
      return upstreamError();
    }
    return redirect(login.request_url);
  }
  if (!session?.active || !session.identity) {
    return silent ? rejectLogin(d, challenge, 'login_required', 400) : loginBounce(challenge);
  }
  const subject = session.identity.id;
  const acr = session.authenticator_assurance_level ?? undefined;

  const device = isDeviceRequest(login.request_url);
  const identity = await safeGetIdentity(d, subject);
  const access = decideAccess(identity, { app: d.manifest(clientId) }, session);
  if ('deny' in access) {
    // Log the real reason server-side; send Hydra an opaque error_description so RPs learn no group names or identity state.
    console.warn('[oauth2/login] access denied', { clientId, subject, reason: access.deny });
    return rejectLogin(d, challenge, 'access_denied', 403, device ? 'not-authorised' : undefined);
  }

  // Before the device and freshness checks: neither ask can be answered by an account with no passkey or password.
  if ('enrol' in access) {
    console.warn('[oauth2/login] sent to settings', { clientId, subject, reason: 'no passkey or password' });
    return silent ? rejectLogin(d, challenge, 'login_required', 400) : redirect(SETTINGS_UI);
  }

  // A device grant hands a token to a machine the browser cannot see, so it takes aal2: the refresh and step-up below
  // ask for the second factor, and an identity without one is refused.
  if (device && acr !== 'aal2' && !parseIdentity(identity).hasSecondFactor) {
    console.warn('[oauth2/login] access denied', { clientId, subject, reason: 'device grant without a second factor' });
    return rejectLogin(d, challenge, 'access_denied', 403, 'second-factor-required');
  }

  const freshness = freshnessVerdict(login.request_url, session);
  if (freshness === 'login_required') return rejectLogin(d, challenge, freshness, 400);
  if (freshness === 'refresh') return loginBounce(challenge, device ? 'refresh=true&aal=aal2&' : 'refresh=true&');

  // The opt-out skips the step-up verdict, never the device grant's aal2.
  if ('stepUp' in access && silent) return rejectLogin(d, challenge, 'login_required', 400);
  if ('stepUp' in access || (device && acr !== 'aal2')) return loginBounce(challenge, 'aal=aal2&');

  // A sign-in to an app counts as use, and remember_for follows the extended expiry.
  const slid = await d.slideSession(session, req.headers.get('cookie') ?? undefined);
  try {
    const { redirect_to } = await d.oauth2.acceptOAuth2LoginRequest({
      loginChallenge: challenge,
      acceptOAuth2LoginRequest: {
        subject,
        remember: true,
        remember_for: loginRememberFor(slid.session ?? session),
        // Hydra keeps its cookie on a remembered login unless asked to renew it.
        ...(login.skip ? { extend_session_lifespan: true } : {}),
        ...(acr ? { acr } : {}),
      },
    });
    return redirect(redirect_to, slid.setCookie);
  } catch (err) {
    upstream('acceptOAuth2LoginRequest', err);
    return upstreamError();
  }
}

const CONSENT_REMEMBER_SECONDS = 86400;

export async function acceptConsentRequest(
  challenge: string,
  consent: OAuth2ConsentRequest,
  identity: Identity,
  d: Required<Deps>,
  clientId: string,
): Promise<Response> {
  const manifest = d.manifest(clientId);
  const idTokenClaims = composeIDTokenClaims(identity, manifest, consent.requested_scope ?? []);
  const groups = accessTokenGroups(identity, manifest, consent.requested_scope ?? []);
  const username = accessTokenUsername(identity, manifest, consent.requested_scope ?? []);
  const remembered = !!manifest?.skipConsent && !isDeviceRequest(consent.request_url);
  try {
    const { redirect_to } = await d.oauth2.acceptOAuth2ConsentRequest({
      consentChallenge: challenge,
      acceptOAuth2ConsentRequest: {
        grant_scope: consent.requested_scope,
        grant_access_token_audience: consent.requested_access_token_audience,
        // Remembered only so prompt=none can skip the grant screen; the login and consent gates still run on every authorize.
        remember: remembered,
        remember_for: remembered ? CONSENT_REMEMBER_SECONDS : undefined,
        session: {
          id_token: idTokenClaims,
          access_token: { ...(groups && { groups }), ...(username && { preferred_username: username }) },
        },
      },
    });
    return redirect(redirect_to);
  } catch (err) {
    upstream('acceptOAuth2ConsentRequest', err);
    return upstreamError();
  }
}

export async function handleConsent(req: Request, deps: Deps = {}): Promise<Response> {
  const d = resolve(deps);
  const challenge = new URL(req.url).searchParams.get('consent_challenge');
  if (!challenge) {
    return new Response('missing consent_challenge', { status: 400 });
  }

  let consent: OAuth2ConsentRequest;
  try {
    consent = await d.oauth2.getOAuth2ConsentRequest({ consentChallenge: challenge });
  } catch (err) {
    upstream('getOAuth2ConsentRequest', err);
    return upstreamError();
  }

  const subject = consent.subject ?? '';
  const clientId = consent.client?.client_id ?? '';
  const device = isDeviceRequest(consent.request_url);

  // Re-gate at consent time (state + group), fail-closed; it must gate even when login was remembered.
  const identity = await safeGetIdentity(d, subject);
  const consentManifest = d.manifest(clientId);
  const result = enforceAccessGate(identity, consentManifest);
  if (!result.allowed) {
    console.warn('[oauth2/consent] access denied', { clientId, subject, reason: result.reason });
    return rejectConsent(d, challenge, 'access_denied', upstreamError, device ? 'not-authorised' : undefined);
  }

  // A device grant is always confirmed against the code this browser entered, whatever skip_consent says.
  if (device) {
    if (readDeviceCode(req.headers.get('cookie'))) return consentScreen(challenge);
    return rejectConsent(d, challenge, 'device code not entered in this browser', upstreamError, 'flow-expired');
  }

  // The manifest's skip_consent survives client re-registration; the gate above denied a null identity.
  if (consent.skip || consentManifest?.skipConsent) {
    // A challenge id is not a credential: only the browser holding the subject's session may complete it, as in the POST.
    let session: Session | null;
    try {
      session = await d.getSession(req.headers.get('cookie') ?? undefined);
    } catch (err) {
      upstream('getSession', err);
      return upstreamError();
    }
    const silent = promptIsNone(consent.request_url);
    const err = silent ? 'login_required' : 'access_denied';
    const status = silent ? 400 : 403;
    if (!session?.active || !session.identity) {
      return rejectConsent(d, challenge, 'no active session', upstreamError, undefined, err, status);
    }
    if (session.identity.id !== consent.subject) {
      return rejectConsent(d, challenge, 'session subject mismatch', upstreamError, undefined, err, status);
    }
    return acceptConsentRequest(challenge, consent, identity!, d, clientId);
  }

  if (promptIsNone(consent.request_url)) {
    return rejectConsent(d, challenge, 'consent_required', upstreamError, undefined, 'consent_required', 400);
  }
  return consentScreen(challenge);
}

export async function handleConsentPost(req: Request, deps: Deps = {}): Promise<Response> {
  const d = resolve(deps);

  let body: URLSearchParams;
  try {
    const text = await req.text();
    body = new URLSearchParams(text);
  } catch {
    return new Response('bad request body', { status: 400 });
  }

  const challenge = body.get('consent_challenge');
  if (!challenge) {
    return new Response('missing consent_challenge', { status: 400 });
  }

  const action = body.get('action');
  if (action !== 'allow' && action !== 'deny') {
    return new Response('invalid action', { status: 400 });
  }

  // Re-fetch: the challenge is single-use, so a stale post is inert.
  let consent: OAuth2ConsentRequest;
  try {
    consent = await d.oauth2.getOAuth2ConsentRequest({ consentChallenge: challenge });
  } catch (err) {
    upstream('getOAuth2ConsentRequest', err);
    return upstreamError();
  }

  const device = isDeviceRequest(consent.request_url);
  const refused = (reason: string) => (device ? reason : undefined);

  let session: Session | null;
  try {
    session = await d.getSession(req.headers.get('cookie') ?? undefined);
  } catch (err) {
    upstream('getSession', err);
    return upstreamError();
  }

  if (!session?.active || !session.identity) {
    return rejectConsent(d, challenge, 'no active session', upstreamError, refused('session-expired'));
  }

  // The CSRF token is scoped to 'consent', so one minted for another action cannot be replayed here.
  const csrfToken = body.get('csrf_token');
  try {
    verifyToken(csrfToken, session.identity.id, 'consent');
  } catch (err) {
    if (err instanceof CSRFError) {
      return new Response('CSRF token invalid', { status: 400 });
    }
    return new Response('server error', { status: 500 });
  }

  // From here the nonce is consumed, so a failed reject goes back to the grant screen for a fresh token.
  const toScreen = () => consentScreen(challenge);
  // A decided device consent drops the entered code, so a later flow in this browser never shows a leftover one.
  const decided = (res: Response): Response => {
    if (!device || res.headers.get('location') === toScreen().headers.get('location')) return res;
    const headers = new Headers(res.headers);
    headers.append('Set-Cookie', clearDeviceCode());
    return new Response(res.body, { status: res.status, headers });
  };

  if (session.identity.id !== consent.subject) {
    return rejectConsent(d, challenge, 'session subject mismatch', toScreen, refused('flow-expired'));
  }

  if (action === 'deny') {
    return decided(await rejectConsent(d, challenge, 'user denied access', toScreen, refused('sign-in-cancelled')));
  }

  const clientId = consent.client?.client_id ?? '';
  const identity = await safeGetIdentity(d, consent.subject ?? '');
  const allowManifest = d.manifest(clientId);
  const result = enforceAccessGate(identity, allowManifest);
  if (!result.allowed) {
    console.warn('[oauth2/consent/post] access denied', { clientId, subject: consent.subject, reason: result.reason });
    return rejectConsent(d, challenge, 'access_denied', toScreen, refused('not-authorised'));
  }

  const allowResponse = await acceptConsentRequest(challenge, consent, identity!, d, clientId);
  return allowResponse.status === 502 ? toScreen() : decided(allowResponse);
}

export async function handleLogout(req: Request, deps: Deps = {}): Promise<Response> {
  const d = resolve(deps);
  const challenge = new URL(req.url).searchParams.get('logout_challenge');
  if (!challenge) {
    return new Response('missing logout_challenge', { status: 400 });
  }

  let _logout: OAuth2LogoutRequest;
  try {
    _logout = await d.oauth2.getOAuth2LogoutRequest({ logoutChallenge: challenge });
  } catch (err) {
    upstream('getOAuth2LogoutRequest', err);
    return upstreamError();
  }

  // A logout that Hydra did not initiate for the RP is the portal's own.
  if (_logout.rp_initiated === false) {
    return redirect(`${publicUrl}/auth/logout`);
  }

  // Subject binding (logout-CSRF hardening): a live session for a different identity is refused; no live session proceeds.
  const logoutSubject = _logout.subject;
  {
    let session: Session | null;
    try {
      session = await d.getSession(req.headers.get('cookie') ?? undefined);
    } catch (err) {
      upstream('getSession', err);
      return redirect(`${publicUrl}/auth/error?reason=auth-unreachable`);
    }
    if (logoutSubject && session?.active && session.identity && session.identity.id !== logoutSubject) {
      return redirect(`${publicUrl}/`);
    }
    // Revoke before Hydra forgets the login: accepting after a failed revoke lets the next authorize sign straight back in.
    if (session?.active && session.identity) {
      try {
        if (!session.id) throw new Error('session without id');
        await d.revokeSession(session.id);
      } catch (e) {
        console.warn('[oauth2/logout] session revoke failed', { subject: logoutSubject, error: String(e) });
        return redirect(`${publicUrl}/auth/error?reason=auth-unreachable`);
      }
    }
  }

  try {
    const { redirect_to } = await d.oauth2.acceptOAuth2LogoutRequest({
      logoutChallenge: challenge,
    });
    return redirect(redirect_to);
  } catch (err) {
    upstream('acceptOAuth2LogoutRequest', err);
    return upstreamError();
  }
}
