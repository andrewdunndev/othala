# Security

Othala issues the tokens and gates the access that everything downstream trusts.

## Reporting a vulnerability

Do not open a public issue or merge request. Open a **confidential issue** at
<https://gitlab.com/dunn.dev/othala/-/issues>, ticking "This issue is
confidential" before you submit; those are visible only to project members.
Include the affected component and commit or tag, what an attacker gains,
reproduction steps, and relevant deployment specifics. A flaw in Ory Kratos or Hydra itself
goes to Ory (<https://www.ory.sh/docs/ecosystem/security>); a note here is still welcome.

One maintainer reads reports on a best-effort basis: no timetable, no on-call and no bounty. The
intent is a coordinated disclosure: the fix lands privately, ships in a release, then is published,
with credit unless you decline it.

## Supported versions

| Version | Security fixes |
|---|---|
| The newest tag | yes |
| Every older tag | no, and nothing is backported |

A fix in the image's runtime base ships the same way, as a new patch release ([`CI.md`](CI.md)).

**Planned, not in force:** once the [standalone release contract](DEPLOY.md#planned-the-standalone-release-contract)
starts, this table lists each supported `vX.Y` line with the date its support ends, and each image's SBOM and build
provenance can be verified as cosign attestations. Today a release is signed, and its SBOM is a release asset that carries
no attestation.

## The trust boundary

**Trusted:** the host, the pod network, Postgres, the operator's shell, and
anything that can reach the Kratos or Hydra admin APIs. Lose one of those and
everything is lost; no control here is written to survive it.

**Untrusted:** every HTTP request, inbound header, cookie, manifest field, and
value a downstream app hands back.

- **The Ory admin APIs authenticate nobody.** They are protected by bind address
  (`KRATOS_ADMIN_BIND_HOST` in `kratos/kratos.yml`, `HYDRA_ADMIN_BIND_HOST` in
  `hydra/hydra.yml`) and network reachability, and nothing else. Exposing
  either port is total compromise.
- **`metadata_admin` is writable only through the Kratos admin API.** Every
  authority decision reads from it, which is why it is always fetched fresh from
  the admin API and never taken from a session payload (`/sessions/whoami` omits
  it).
  Kratos validates the identity schema against `traits` only, so the portal's
  validator is the sole enforcement of `metadata_admin`.

## Controls

Each names its enforcer and the test that fails if it stops working.

- **Entry gate, fail-closed.** `enforceAccessGate` / `enforceGroupGate`,
  `portal/src/lib/gate.ts`: state exactly `active`, plus membership in at least
  one group the app's own manifest binds (OR-semantics). No manifest, an empty
  binding, or a failed lookup denies; a group's name, a role mapping and the
  admin marker admit nobody. Tests: `portal/scripts/gate-property.test.mjs`,
  `e2e/playwright/tests/t-access-model.spec.ts`.
- **Read-boundary refusal.** `refuseNonCanonical`, `portal/src/lib/gate.ts`:
  denies every app when a stored group name could not have been written
  by any path this codebase owns (`GROUP_RE`, `portal/src/lib/access-groups.ts`).
  Test: `portal/scripts/noncanonical-repair.test.mjs`.
- **Portal admin authority.** `requireAdminSession`, `portal/src/lib/admin.ts`:
  active session, assurance level exactly `aal2`, and the `metadata_admin.admin`
  marker read fresh from the admin API (`parseIdentity`,
  `portal/src/lib/identity-facts.ts`). No group grants it. Tests:
  `portal/src/lib/identity-facts.test.ts`, `e2e/playwright/tests/f-aal2-bypass.spec.ts`.
- **Internal-network admin listener.** `portal/src/server/listen.ts`: privileged routes
  on a separate internal-network listener whose mux is disjoint from the public one,
  guarded by one bearer secret compared with `bearerMatches`
  (constant-time, fail-closed on an unset secret). Test:
  `portal/scripts/public-mux-disjoint.test.mjs`.
- **Recovery is not a path to admin.** The recovery `after` hook in
  `kratos/kratos.yml` posts `kratos/hooks/recovery-gate.jsonnet` to that internal
  gate before the privileged settings session issues; `shouldRefuseRecovery`
  (`portal/src/lib/access.ts`) refuses an admin-marked target, so a compromised
  mailbox does not become admin authority. Tests:
  `portal/scripts/admin-port.test.mjs`, `e2e/playwright/tests/j-recovery-flow.spec.ts`.
- **Claims decide role, never entry.** `composeIDTokenClaims` / `lookupRole`,
  `portal/src/lib/claims.ts`: a per-app role, every claim gated on the granted
  scope, and `deepMergeClaims` skipping `__proto__`, `constructor`, `prototype`.
  Tests: `portal/scripts/claims-inject.fuzz.test.mjs`, `e2e/playwright/tests/t-access-model.spec.ts`.
- **Manifest validation, fail-closed.** `validateClients` and
  `audienceMatchesRedirect`, `portal/src/lib/manifests.ts`, reject a duplicate
  `client_id`, an empty audience, an audience with no exact-origin redirect
  match, an undeclared role in `group_role_map`, an empty access binding;
  `loadClientManifests` then drops each such file, so its app is an unknown client
  and is refused at login and consent, while the rest keep serving (its Hydra client keeps
  its last registered config, so its refresh tokens and client_credentials grant keep working until the manifest is fixed or the client is deleted from Hydra).
  Tests:
  `portal/scripts/manifests-loader.test.mjs`, `portal/scripts/manifest-validate.fuzz.test.mjs`, `portal/src/lib/manifest-store.test.ts`.
- **A device grant needs a fresh second factor and a shown code.** A
  verification link can carry someone else's code, so `handleLogin` and
  `handleConsent` (`portal/src/lib/oauth2-handlers.ts`) hold any request whose
  `request_url` is Hydra's device verification path (`isDeviceRequest`,
  `portal/src/lib/device.ts`) to a sign-in inside the fresh window at `aal2`,
  refuse an identity with no second factor, and always confirm against the code
  this browser entered, whatever `skip_consent` says. The portal enforces this
  because Hydra ignores `prompt` and `max_age` there. Tests:
  `portal/scripts/oauth2-handlers.test.mjs`, `e2e/playwright/tests/zo-device-phishing.spec.ts`,
  `e2e/playwright/tests/zp-device-aal1-refused.spec.ts`.
- **forward_auth never trusts a header.** `portal/src/pages/api/forward-auth.ts`
  takes the required group from an operator-set query parameter and the user's
  groups from the admin API; no inbound identity header is read, and `HEAD`
  reuses the `GET` decision verbatim. The status contract (200/401/403/503) is in
  [`ARCHITECTURE.md`](ARCHITECTURE.md) § The status contract. `othala.caddy` also
  strips every `*_*` request header, so WSGI and CGI upstreams cannot fold
  `X_Remote_User` into `X-Remote-User`. Tests: `portal/scripts/forward-auth.test.mjs`,
  `portal/scripts/othala-caddy.test.mjs`.
- **Browser hardening.** `applySecurityHeaders`, `portal/src/middleware.ts`:
  frame-ancestors and `X-Frame-Options`, `nosniff`, `Referrer-Policy`,
  `Cross-Origin-Opener-Policy`, HSTS, and a `form-action` bounded to the
  configured apex. CSRF on state-changing POSTs is Astro's `security.checkOrigin`
  (`portal/astro.config.mjs`) plus `portal/src/lib/csrf.ts`. Tests:
  `e2e/playwright/tests/m-security-headers.spec.ts`, `e2e/playwright/tests/r-admin-post-origin.spec.ts`,
  `portal/scripts/oauth2-handlers.test.mjs`.
- **Edge rate limits and hash bounds.** `othala-routes` in `caddy/othala.caddy` rate-limits the
  Kratos self-service paths keyed on `{client_ip}` and overwrites
  `X-Forwarded-For` at every `reverse_proxy`, so a client cannot mint a fresh
  bucket per request; `kratos/kratos.yml` bounds password-hash work
  (`hashers.argon2`) and code guessing (`max_submissions`, `lifespan`). Test:
  `e2e/playwright/tests/zq-edge-rate-limit.spec.ts`.
- **Credential and session hygiene.** Self-registration is disabled in
  `kratos/kratos.yml`, so enrolment is admin-initiated; breach checking and a
  minimum length gate passwords; a password change fires
  `revoke_active_sessions`, and any password or credential change ends the member's app grants
  (`portal/scripts/kratos-hooks.test.mjs`). The hook is detached from the request, and a portal
  timer re-checks every identity against the credential fingerprint recorded after its last revoke, so an
  interrupted save or an admin-API change is still covered within the sweep period
  (`portal/scripts/grant-reconcile.test.mjs`, `e2e/playwright/tests/zza-grant-sweep.spec.ts`); force-logout is `revokeSubject`
  (`portal/src/lib/revoke.ts`). Full eviction (audit, delete credential, then
  revoke) is in `docs/runbooks/lost-device.md`, pinned by
  `e2e/playwright/tests/p-eviction.spec.ts`.
- **Telemetry carries no secrets.** `portal/src/server/otel.mjs` scrubs session
  cookies, CSRF tokens, bearer headers, challenge ids and one-time codes out of
  spans before they are queued for export; `RULES` there is the whole contract. Tests:
  `portal/scripts/otel-redaction.test.mjs` proves each rule is needed,
  `portal/scripts/otel-mtls.test.mjs` reads what reaches a collector. Kratos and Hydra do not
  trace: their spans carry SQL text and admin routes, and Ory has no hook to redact them
  (`portal/scripts/ory-config.test.mjs`).

## Accepted risks

- **Plaintext inside the trusted host.** Both Postgres DSNs set
  `sslmode=disable` (`kratos/kratos.yml`, `hydra/hydra.yml`), and the portal exports
  redacted spans over plaintext HTTP when `OTHALA_OTLP_ENDPOINT` is set without the
  `OTHALA_OTLP_TLS_*` paths. Each assumes the hop stays inside one
  pod on one host; on a segmented network, fix the DSNs before deploying and set the TLS paths.
- **The CSP carries no `script-src`** (`portal/src/middleware.ts`), so an XSS in the
  portal is not contained by CSP. Why: `site/src/content/docs/guides/hardening.md`.
- **Rate limiting depends on a third-party Caddy module.** A binary built without
  it refuses to load `caddy/othala.caddy` at start, so the edge is never silently
  unlimited. Confirm it is compiled in.
- **`{client_ip}` is only as good as `trusted_proxies`.** Behind a trusted load
  balancer without `trusted_proxies_strict`, Caddy takes the leftmost
  `X-Forwarded-For` entry, which the client chose. A proxy missing from
  `trusted_proxies` puts every client in one bucket, so one flood throttles sign-in
  for everyone until it passes; existing sessions and forward-auth are unaffected.
  See `DEPLOY.md`.
- **Any host under the apex can set the session cookie.** The cookie is scoped to
  `OTHALA_APEX` so forward-auth apps share it, which means a compromised host
  there can overwrite it with its own valid session. Serve only apps you run
  under the apex.
- **RP-initiated logout ends the portal session.** An app holding a valid
  `id_token_hint` can sign a person out of the portal in that browser; only that browser's session ends. The alternative, a sign-out that leaves single sign-on alive, is worse.
- **A picture is public to anyone holding its URL.** `/avatar/<id>/<hash>` is served
  without a session because apps fetch it themselves; the URL needs the identity id
  and a prefix of the content hash; a new picture is a new URL and the old one stops serving.
- **A passkey alone satisfies an admin's step-up at app sign-in and forward-auth.** Only an admin-marked identity whose session's aal1 methods are all `passkey` qualifies (`satisfiesAdminStepUp`); password, emailed-code and `webauthn` sessions and every non-admin reason still step up. This departs from Kratos, which rates a passkey aal1. A stolen passkey-signed admin session reaches every app and forward-auth group for the session lifespan; portal admin, settings and device grants still require aal2. Kratos 26.2 fixes passkey user verification at `preferred` with no config key and does not record it in the session, so a passkey used without user verification still qualifies (operator 12-14: accepted risk, revisit when Kratos exposes it).
- **A client with `skip_step_up` accepts a passkey alone, admins included.** Only a session whose aal1 sign-in methods are all `passkey` qualifies; password and emailed-code sessions step up. A stolen passkey-signed aal1 session reaches those apps, and any in-app admin role they map, for the session lifespan; portal admin, settings, device grants, forward-auth and other clients still require aal2, except an admin's current passkey session (operator 12-14).
- **Sessions slide while used, and `whoami` answers at the first assurance level**
  (`kratos/kratos.yml`, `session`). Each landing visit or app sign-in pushes expiry to 90 days, up to 365 days
  after the last real sign-in, so a stolen cookie lives as long as anyone uses it and, with `skip_step_up`,
  reaches in-app admin. Refresh chains obey the same cap: a Hydra token hook refuses a refresh once the subject has no
  active Kratos session, and fails closed, so no token exchange succeeds while the portal is down. A refusal revokes nothing: it suspends
  the chain until the subject signs in again. A single-session revoke suspends it only when it was the subject's last session; a suspected theft takes the subject-wide revoke.
- **A JWT access token cannot be revoked.** It lives its `access_token_lifespan`, and every client's JWT shares one signing
  key, so a resource server that accepts them must pin `client_id` as well as the signature.
- **Role rank is a convention no code enforces.** `lookupRole`
  (`portal/src/lib/claims.ts`) reads declaration order in `consent.roles` as
  descending privilege, so a manifest listing roles ascending silently downgrades
  its users. The mistake only ever downgrades, and nothing reports it.
- **A member with no second factor: the mailbox holder keeps the account.** An emailed code proves the mailbox, not the person. A passkey or TOTP the mailbox holder adds is accepted, and the email-change gate only guards members who already hold a passkey or password.
- **There is no sign-in by emailed code.** Kratos answers an unknown address
  differently on that path, so it tells a visitor whether an address has an
  account (#30). `code.passwordless_enabled` stays false until the replacement
  stack; `just check` fails if it is turned on. Recovery by code answers a known
  and an unknown address the same and stays. Tracked upstream in
  [ory/kratos#4521](https://github.com/ory/kratos/issues/4521).
- **Password sign-in timing still shows whether an address has a password (upstream, not fixed).**
  Kratos v26.2.0 answers an address with no password credential (an unknown
  address, or a known account without a password) after
  `RandomDelay(expected_duration, expected_deviation)`: a normal sample around
  0 with the argon2 defaults of 500ms and 500ms (set nowhere here), clipped to
  [0, 1s] (`x/time.go`, `selfservice/strategy/password/login.go`). About half
  of those answers therefore come back with no delay, which a real argon2
  compare for an address with a password never does, so a few probes tell
  them apart.
  Turning off login by code (#30) closes the content leak only. The timing gap
  is closed only by the replacement stack; the per-IP limit on `/self-service/*`
  bounds probing.
- **A refused device keeps polling.** Hydra has no device-grant reject, so a
  denied or refused code answers `authorization_pending` until it expires.
- **Consent skip trusts the session.** A client with `skip_consent` mints tokens
  silently for whoever holds a stolen session cookie, which is why a stolen
  cookie is treated as a perimeter loss.
- **An app keyed on the forwarded username follows the name, not `sub`.** An
  ExtAuth-style app that keys its accounts on the username reads
  `X-Kratos-Authenticated-Username`. Members cannot rename themselves (profile
  gate), but an admin rename, or deleting a user and re-creating the same
  username, hands that app account to whoever holds the name.

## Out of scope

- Anything that first requires a compromised host, the operator's shell, or
  reachability to the Ory admin APIs. Break-glass recovery is console-only.
- Dependency CVEs with no exploit path through this code. Report those upstream.
- The `e2e/` harness: RFC 6761 reserved domain `othala.test`, throwaway secrets.
- Volumetric network-layer flooding, which needs upstream capacity to absorb;
  application-layer abuse is in scope and listed under Controls.
