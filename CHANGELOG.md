# Changelog

All notable changes to Othala are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The git tag is the authoritative version; `portal/package.json` mirrors it.

## [Unreleased]

## [0.26.2] - 2026-12-24

### Changed

- The pipeline catalog moves from 6.1.0 to 6.3.0, and with it the portal image's runtime base (`ci-runtime-node`) and the check jobs' image (`ci-node`), still on Node 26.
- From this release on, a merge to main that changes only what the image depends on, with no major version among it, is tagged as the next patch release once main's pipeline is green. Features, fixes and major versions still wait for a release by hand.

## [0.26.1] - 2026-12-23

### Upgrade notes

- **Check `OTHALA_CONTACT_RECIPIENT` if its value has quotes or extra text.** The contact form's mail library no longer repairs a malformed address: `"admin@example.org"` with the quotes in the value, or `admin@example.org Home`, was delivered before and now fails, and the form reports an error. `admin@example.org`, `Home <admin@example.org>` and a comma-separated list work as before. SMTP settings need no change, and mail that Kratos sends is not affected.

### Changed

- The portal sends contact mail with nodemailer 11.1.0 (was 10.6.10) and renders guides with marked 18.4.4 (was 18.4.2).
- portal and site resolve `css-select` to `^7.0.0` through an npm override, which moves `domutils` from 3.2.2 to 4.1.2, past six advisories (GHSA-42h4-gpjh-8xhf, GHSA-67qx-9g9r-35qr, GHSA-5pwf-qwq7-cwxj, GHSA-f3vc-4w2g-4762, GHSA-pvqx-4ghw-x6gp, GHSA-qx47-vpjg-465w). Only the build tooling uses it (astro, through svgo); the image never held its code, only its name in the package list. Drop the override with the `css-what` one, once svgo declares `css-select` `^7`.
- The pipeline catalog moves from 5.1.1 to 6.1.0, and with it the portal image's runtime base (`ci-runtime-node`) and the check jobs' image (`ci-node`), still on Node 26.15.1. The base no longer ships npm, npx, microdnf or rpm, so the image shrinks from 352 MB (v0.26.0) to 263 MB. `just image-floor` caps it at 290 MB, and `just pipeline-node` no longer asks the catalog's `ci` image, which has no Node since 5.5.0.
- A release's version tag appears in the registry only after e2e, the upgrade test and the vulnerability scan have passed on that image and it is signed. A failed release used to leave its version tag on an unsigned image.

## [0.26.0] - 2026-12-22

### Upgrade notes

- **An account with neither a passkey nor a password no longer reaches any app.** It signs in by an emailed code or a setup link, and its next app sign-in lands on Account until the person adds a passkey or a password; either will do. An app that is already open stays open until it next asks for sign-in. An app behind `othala-forward-auth` asks on every request, so it closes at once. To find these accounts before you upgrade, do not go by the Password line on a person's admin page: v0.25.0 and earlier say "Set" for exactly these accounts, so treat everyone with Passkeys "None" as possibly affected, or run `docker compose exec -T othala node -e 'fetch("http://kratos:4434/admin/identities?page_size=500&include_credential=password&include_credential=passkey&include_credential=webauthn").then(r=>r.json()).then(a=>a.forEach(({traits,credentials:c})=>{const keys=t=>c[t]?.config?.credentials??[];if(!c.password?.config?.hashed_password&&!keys("passkey").length&&!keys("webauthn").some(k=>k.is_passwordless))console.log(traits.username)}))'`, which prints the username of each affected account (it reads the first 500 accounts, the most Kratos returns at once). After the upgrade both lines are right: Passkeys "None" and Password "Not set". To help one, send a setup link, which also works while they are signed in. A household admin cannot be sent one: remove their admin access first, then send it, or follow Step D of `docs/runbooks/admin-recovery.md` if there is no other admin. Accounts with a passkey or a password see no change.
- **A `kratos.yml` of your own may now send people away from Account after a save.** That happens if it sets `default_browser_return_url` under `selfservice.flows.settings.after`, or under a method there: the portal no longer starts settings with a `return_to`, which overrode that key. Remove the key to stay on Account. The shipped `kratos.yml` does not set it.

### Added

- A release image with a critical vulnerability that has a fix is not signed and does not become `:latest`: `just image-scan` checks its Fedora packages, node and npm packages first, and fails too when it cannot see them or its database does not cover the image's Fedora release ([`CI.md`](CI.md)).

### Changed

- OIDC sign-in, device grants included, sends such an account to `/auth/settings`; `prompt=none` gets `login_required`. `/api/forward-auth` answers it 401. A missing group is still refused first, and the ask comes before step-up.
- Making someone a household admin also needs a passkey or a password on their account, beside the authenticator app or security key. The refusal names what is missing.
- The sign-in page offers "Get a code by email" outside the closed password section, and the signed-out home page links it.
- Dependencies: nothing the image ships changes. The e2e suite adds `pg` 8.23.1, for tests only.

### Fixed

- An account with neither a passkey nor a password was stuck five minutes after signing in: every save in Account led to an empty sign-in page, and recovery sent it home. Account and that page now name the ways on: the authenticator app or security key if there is one, signing out for a new code by email, or a setup link from an admin. A household admin, who can use neither code nor link, is told to ask another admin to remove their admin access first, or whoever runs the server. Until the person signs in again, Account shows what is set up but offers no change Kratos would refuse; the picture and signing out everywhere still work.
- The admin page of a person with no password said Password "Set".
- Account no longer says "Passkey added." after a refused save, or after a closed browser prompt, whether the person then reloads or moves through the browser history. A confirmation there now needs the result of its own attempt: the settings flow the change was sent to reports the save, new backup codes are on the page, or the new passkey name is in the list. It does show after a real save: most saves used to land on a fresh page that said nothing.
- A picture change or passkey rename sent after the session ended leads back to Account once the person signs in, not to the home page.

## [0.25.0] - 2026-12-21

### Upgrade notes

- **Kratos and Hydra traces stop.** `OTHALA_OTLP_ENDPOINT` now turns on portal tracing only. If you vendor `kratos.yml` or `hydra.yml`, delete the `tracing` block from your copy before you point the endpoint at a TLS collector: that block sends plaintext.
- **Old signature checks fail.** This release is signed with the dunn.dev estate key, not keyless, so a `cosign verify` with `--certificate-identity*` rejects it. Switch to the command in [`DEPLOY.md`](DEPLOY.md#images) before you move the pin; v0.24.0 and earlier still need the old one.
- **`OTEL_EXPORTER_OTLP_*` no longer reaches the exporter.** Headers, compression, timeout and TLS files set that way are ignored. For TLS, set the three `OTHALA_OTLP_TLS_*` paths; the other settings have no replacement.
- **Before a rollback to v0.24.0, unset the new names.** v0.24.0 refuses `OTHALA_OTLP_TLS_CA`, `OTHALA_OTLP_TLS_CERT`, `OTHALA_OTLP_TLS_KEY` and `OTHALA_OTLP_HOST_NAME` as unknown settings and does not start.

### Added

- The portal exports traces over mutual TLS: set `OTHALA_OTLP_TLS_CA`, `OTHALA_OTLP_TLS_CERT` and `OTHALA_OTLP_TLS_KEY` to file paths and it connects to `https://<OTHALA_OTLP_ENDPOINT>/v1/traces`, trusting that CA only, whatever `NODE_TLS_REJECT_UNAUTHORIZED` says. With one or two of them set, tracing is off and one stderr line names what is missing. A renewed certificate is picked up within about a minute, without a restart. `OTHALA_OTLP_HOST_NAME` sets the resource `host.name`.
- A failed trace export writes a stderr line with the number of dropped spans, at most one a minute.
- `just image-floor`, a heavy local check (podman build, not in `just preflight` or the MR pipeline) on the portal image: the app layers add no npm, npx, corepack or package manager beyond what the `ci-runtime-node` base ships, node is at `mise.toml`'s major and at least the build stage's version, and the image is within a size cap (390 MB; 352 MB measured). Salvaged from !607.

### Changed

- The release image is signed with the dunn.dev estate key instead of keyless (pipeline catalog 4.23.0 to 5.1.1). Verify with `cosign verify --key estate.pub --insecure-ignore-tlog=true`; [`DEPLOY.md`](DEPLOY.md#images) says where `estate.pub` is. A check by `--certificate-identity*` fails on releases from this one on; v0.24.0 and earlier stay keyless-signed. The release image is still signed only on a protected tag, after e2e, before `:latest` moves.
- The portal image's runtime base and the check jobs' image move to the catalog's 5.1.1 (`ci-runtime-node`, `ci-node`), still on Node 26.15.1.
- Dependencies: astro 7.5.3, `@astrojs/node` 11.2.2, nodemailer 10.6.10.
- Portal trace exports are gzipped, in plaintext mode too, and up to 4096 spans (was 2048) wait while an export is in flight. `OTEL_EXPORTER_OTLP_*` variables no longer reach the exporter: before, headers, compression, timeout and TLS files set there took effect.
- Trace redaction is one rule table (`RULES` in `portal/src/server/otel.mjs`). It now also scrubs the `device_challenge` and `user_code` query values, reads `url.path` and `http.route`, and deletes `db.statement` and `db.query.text`.

### Removed

- **Kratos and Hydra no longer send traces.** The `tracing` blocks are gone from `kratos/kratos.yml` and `hydra/hydra.yml`, and `OTHALA_OTLP_ENDPOINT` now turns on portal tracing only: expect the `kratos` and `hydra` services to disappear from your trace backend. Their spans carried SQL text and admin routes that Ory cannot redact. The portal's calls to them have no span either: it uses `fetch`, which the HTTP instrumentation does not cover. Their JSON logs are unchanged. If you vendor the Ory configs, delete the block from your copy: `git diff v0.24.0..<tag> -- kratos hydra`.

## [0.24.0] - 2026-12-20

### Security

- The release SBOM and image scans list the packages the build inlines again. Bundling (`noExternal`) left the pruned `node_modules` holding only isomorphic-dompurify's tree, so `othala-container.sbom.json` omitted Astro, `@astrojs/node`, `@ory/client-fetch`, nodemailer and the rest. The image now carries `othala-bundled.cdx.json` (a CycloneDX SBOM from `package-lock.json` of the production and inlined packages, `portal/scripts/bundled-sbom.mjs`) and the lockfile, and the SBOM job has syft read the embedded SBOM. A default syft or grype scan of the image does not read it: use the release SBOM, or select `sbom-cataloger`.
- Sign-in by emailed code is off (`code.passwordless_enabled: false`): Kratos answered an unknown address with message 4000035 and the sign-in form and a known one with `sent_email`, message 1010014 and the code fields, so a visitor could tell whether an address has an account (#30). Recovery and verification by code stay and answer both alike. `just check` fails if the setting is turned on, and the e2e spec ZS-login compares a known and an unknown address on the login flow. Known and accepted: password sign-in timing still shows whether an address has a password (Kratos v26.2.0, recorded in SECURITY.md).
- Admin step-up by passkey (admin only): a passkey sign-in alone now satisfies an admin's step-up, an admin with TOTP included, at OIDC login (every client) and at forward-auth, so an admin gets no TOTP after a passkey. Only an admin-marked identity whose current session's aal1 methods are all `passkey` qualifies (`satisfiesAdminStepUp` in `portal/src/lib/gate.ts`); password, emailed code and a `webauthn` security key still step up, as does every non-admin reason (TOTP holder, elevated in-app role), and the admin pages, settings and device grants still need aal2. This deliberately departs from Kratos, which rates a passkey aal1 (ory/kratos PR 3853): the operator ruled a passkey is enough for an admin. Kratos 26.2 hardcodes passkey user verification to `preferred` with no config key and a session does not record it, so a passkey used without user verification (UV) still qualifies. This UV gap is accepted (operator ruling 2026-12-14) and stays open until Kratos exposes UV; an admin whose passkey authenticator skips UV (no PIN or biometric) signs in on possession of the device alone. `consent.skip_step_up` is unchanged.
- The portal serves `/robots.txt` with `User-agent: *` and `Disallow: /`; it answered 404, so crawlers indexed the sign-in and recovery pages. `just boot` requests it.
- `/_image` answers 404 for every request. No page uses `astro:assets`, and the stock endpoint loaded sharp for any unauthenticated request (500 here) and served SVG as `text/html` or `text/javascript` for `f=html` and `f=js`. The server bundle no longer contains sharp (`just boot` asserts both).

### Added

- CI boots the server with production dependencies only, as the image ships it, and requests routes that load its runtime packages (`check-boot`, `just boot`).

### Changed

- The portal builds and runs on Node 26: `mise.toml`, the build image (see below) and `ci-runtime-node` 4.23.0 runtime, `engines`, and `@types/node` 26 in the portal, e2e and site. The pipeline catalog moves from 4.18.1 to 4.23.0; the check jobs run on its `ci-node` image (Node 26.15.1); `portal/scripts/ci-image-node.json` records each catalog tag's Node major and `ci-pins.test.mjs` fails when a pinned image's major differs from `mise.toml`.
- The portal image's runtime is on `ci-runtime-node` 4.23.0 (Node 26.15.1, fixes CVE-2026-143945; 4.21.0 shipped Node 26.13.1), and its build stage is off UBI, on the official Debian-based `node:26.15.1` image (`mirror.gcr.io/library/node`, pinned by version and digest). That is a stated exception to the Fedora base: the operator accepted it for a build-only stage, which ships nothing to the runtime but built artifacts, and the runtime image stays on Fedora (`ci-runtime-node` is fedora-minimal:45). The runtime base is fedora-minimal with no `EXPOSE`, so the Containerfile declares 8080 itself; uid 1001 is the user `app`.
- Portal tracing no longer uses `@opentelemetry/sdk-node`: `otel.mjs` wires the `sdk-trace` TracerProvider, `registerInstrumentations`, an AsyncLocalStorage context manager and the W3C trace-context and baggage propagator directly, with the same HTTP instrumentation, sampler and OTLP exporter. `@opentelemetry/context-async-hooks`, `core` and `instrumentation` become direct dependencies; production installs 45 fewer packages. Exported spans now carry only `service.name` and `deployment.environment` as resource attributes (they carried 17, adding host, process and OS attributes). The startup log line says HTTP/JSON, which is what the exporter sends, not HTTP/protobuf.
- The portal server is bundled: `vite.ssr.noExternal` and esbuild without `--packages=external` put every library in `dist/` (with a `createRequire` banner for CommonJS dependencies), so the image's production `node_modules` holds only `isomorphic-dompurify` and its jsdom tree, which cannot be bundled (jsdom reads `xhr-sync-worker.js` from disk). Every other dependency moved to `devDependencies`; `dist/server` grows from 1.3 MB to 7.5 MB and the image's `node_modules` shrinks from 272 packages to 32. `otel.mjs` is bundled into `dist/otel.mjs` the same way. `just boot` now also requests `/apps/statuspage`, which loads jsdom.
- The server entries (`listen`, `registrar`, `config`, `manifest-lint` and `otel`) build in one esbuild call with code splitting (`portal/scripts/build-server.mjs`, `npm run build:server`), so code they share is emitted once as a chunk in `dist/server/` instead of into each bundle: the five outputs total 2.7 MB, down from 5.2 MB. The entry paths and the image are unchanged.
- portal and site resolve `css-what` to `^8.1.0` through an npm override (dependency hygiene). Drop the override once svgo declares `css-what` `^8` and `css-select` `^7` (svgo upstream issue 2349).
- The site no longer depends on `typescript`: `just check` type-checks it with the portal's `tsc`, so the site install drops one package (about 24 MB) and the site build is unchanged (dependency hygiene).

### Removed

- Sign-in by emailed code: the login page no longer offers "Email me a sign-in code" and the K1, V1 and Y4 e2e cases that exercised it are gone. An account with no passkey signs in with its password and recovers with a code. An account created from an enrollment link that never added a password or a passkey has no way to sign in but recovery by code, and must use it each time until it adds one (nothing in Kratos can require the credential before the enrollment ends); the operator must check production for such accounts. Password sign-in timing still shows whether an address has a password (Kratos v26.2.0, recorded in SECURITY.md). Re-enable `code.passwordless_enabled` only with the replacement stack; the `login.after.code` gate and the `login_code` mail templates stay for that day.
- The portal no longer depends on `tailwindcss`, `@tailwindcss/vite` or the darwin-only `@rollup/rollup-darwin-arm64`: nothing used them, the built CSS is byte-identical, and the production install drops 21 packages. `@dunn.dev/reference` is a devDependency, since only the build reads it. `just purity` fails if Tailwind returns to `portal/`.

### Fixed

- `/auth/login` no longer redirects a client without Kratos's CSRF cookie back into the login flow when the flow fetch fails. Kratos refuses that fetch (403, `security_csrf_violation`), so a client that keeps no cookies (a link-preview bot or crawler) was bounced between `/auth/login` and `/self-service/login/browser` without end, one Kratos error per hop. It now lands on the expired-flow page, whose Start again link is a human's click; a client holding the cookie is still sent for a fresh flow. `scripts/login-loop.test.mjs` and `just boot` follow a cookieless client and count the redirects into the flow.
- `/auth/recovery` and `/auth/verification` no longer redirect a client without Kratos's CSRF cookie back into their flow when the flow fetch fails, the same loop `/auth/login` had: they land on the expired-flow page instead, and a client holding the cookie is still sent for a fresh flow. The rule lives in one helper, `flowRetry` in `lib/kratos.ts`, used by all three pages. `scripts/login-loop.test.mjs` covers each page and `just boot` also walks a cookieless `/auth/recovery`.
- The portal exits on SIGTERM and SIGINT (status 128 plus the signal) after flushing its last spans, waiting at most 3 seconds when the collector is dead or stalled. It used to swallow the signal and keep running until the container runtime killed it.
- Unit tests kept beside pages are no longer built as routes: their names now start with `_`, which Astro leaves out of routing, so the server build no longer carries them or vitest.

## [0.23.1] - 2026-12-10

The first published release carrying 0.23.0's changes: the 0.23.0 tag pipeline failed on a test before publishing a release.

### Fixed

- e2e ZZF2 refuses the security-key ceremony in the page, instead of waiting on an absent virtual key.

## [0.23.0] - 2026-12-10

### Changed

- All mail (Kratos courier and portal) is sent from `othala@<OTHALA_APEX>` instead of `noreply@<OTHALA_APEX>`. Permit that address on your SMTP relay (on Fastmail, a sending identity) or the courier abandons mail with a 551.

### Fixed

- Settings: a failed passkey or security-key ceremony (cancelled, no suitable authenticator, already registered) now says so on the card, and the Passkeys card points hardware-key users (YubiKey and similar) to Security keys, since browsers offer only the device's built-in passkey store there.

## [0.22.0] - 2026-12-06

### Added

- JWT access tokens carry `ext.preferred_username` (the ID token's username) when the `profile` scope is granted, recomputed at every refresh and absent from `client_credentials` tokens (`accessTokenUsername` in `portal/src/lib/claims.ts`, the token hook in `portal/src/server/listen.ts`). A jwt client that wants it adds `profile` to `oidc.scope`.

## [0.21.0] - 2026-12-05

### Upgrade notes

Operator actions, in order. Back up first (`just backup <dir>`, step 3 of DEPLOY.md, Upgrading): Ory migrations are forward-only.

- Postgres 18 to 19. The example image moves to `postgres:19-alpine`, and a new major refuses the old data directory. Pin it in your `compose.yml` and run `just pg-major-upgrade <dir>` into an empty `<dir>` instead of the plain recreate; do not `up` anything between changing the pin and running it. `just pg-counts` prints every table's row count, to compare by hand before and after.
- Recreate the example network. It gains `ip_range: 10.200.11.128/25` (see Fixed). Add `ip_range` to your network's `ipam` config, then `docker compose down` (volumes kept) and `up -d`.
- Caddy. The example edge image moves from `cairn/caddy` v2.11.4-3 to v2.11.9-3; take the new pin from the example.
- `<VAR>_FILE` is opt-in; nothing changes for a deployment that sets plain variables. If you use it, mount the file in every container that receives `secrets.env`, postgres included for `KRATOS_PG_PASS` and `HYDRA_PG_PASS`.
- JWT access tokens are opt-in per manifest. A manifest that opts a client into them is linted harder (see Added); a manifest the lint drops serves nothing until fixed.

### Security

- A resource server that accepts JWT access tokens must pin the token's `client_id` as well as the signature: every client's JWT shares one issuer key, and `consent.client_groups` may name groups other apps bind (see the per-app OIDC guide).
- The admin edit form saves traits, groups and roles as one JSON Patch and leaves every other `metadata_admin` mark as stored, so a concurrent write to one of them (a grant revoke, a picture, a passkey name) is no longer undone by a save.

### Added

- Per-client JWT access tokens with a groups claim. `oidc.access_token_strategy: jwt` makes a client's access tokens signed JWTs carrying `groups` (the bound groups its ID token gets, under `ext`), recomputed at refresh by the token hook; `oidc.access_token_lifespan` sets the client's access-token lifespan through Hydra's per-client lifespans API; `consent.client_groups` gives a `client_credentials` client its groups. Opaque remains the default and a client that does not opt in is unaffected. Lint: a jwt client sets `oidc.access_token_lifespan` (a JWT cannot be revoked) and lists `groups` in `oidc.scope`; `oidc.access_token_strategy` is `jwt` or `opaque`; the lifespan is a non-zero duration; `consent.client_groups` needs jwt and the `client_credentials` grant. Switching a client to or from jwt, or changing its `client_groups`, ends that client's existing sign-ins and refresh tokens at the next reconcile. A lint failure drops the manifest until it is fixed.
- Any secret variable (a name ending `_SECRET`, `_PASS`, `_PASSWORD` or `_URI`, optionally followed by `_CURRENT` or `_PREVIOUS`, including `<SLUG>_CLIENT_SECRET`) can be given as `<VAR>_FILE`, the path of a mounted file. Setting both fails at startup, as does an empty path or an unreadable or empty file; one trailing newline is stripped.

### Changed

- `just backup <dir> [compose]` takes an optional `COMPOSE_FILE`-style colon-separated list of compose files and is now implemented by `deploy/example/pg-major-upgrade.sh`, which also validates the dumps it writes and fails when `pg_dump` fails (the dump runs under `pipefail` inside the container, so an unreachable database leaves no empty dump and no zero exit); `just restore <dir>` is new and restores both dumps into the running Postgres. The script works under podman-compose and docker compose.
- The example deployment's database image moves from Postgres 18 to 19. A new Postgres major refuses to start on the old one's data directory, so an existing deployment upgrades with `just pg-major-upgrade <dir>` after pinning the new image (see DEPLOY.md, Upgrading): it dumps both databases, sets the old data directory aside as `docker.pre-upgrade` (kept for rollback), restores into the new major and checks every table's row count. The script is `deploy/example/pg-major-upgrade.sh`, usable without `just`; it ends with a plain `up -d` retried once, because podman restarts a one-shot dependency (a migrate job) while compose starts it and one start fails with "internal libpod error", and when the old Postgres is not running it says so and how to recover. The upgrade job in CI proves this path whenever the previous release is on an older Postgres major.

### Fixed

- The example network gives dynamic addresses only from `ip_range: 10.200.11.128/25`, so a container without a pinned address (a migrate job) can no longer take the address pinned for Kratos, Hydra or the portal, which made a fresh `up` fail with "address already allocated". An existing deployment adds `ip_range` to its network's `ipam` config and recreates the network (`docker compose down`, volumes kept, then `up -d`).

### Removed

- The Rust workspace (`rust/`, `primitives/`) and its CI moved out of this repository; nothing in the shipped image used it.

## [0.20.2] - 2026-11-27

### Fixed

- A `skip_consent` client's consent is remembered in Hydra for 86400 seconds, so a `prompt=none` authorize after an interactive sign-in (an app's silent onboarding check) is answered instead of failing with `consent_required`. The login and consent gates (access group, state, aal2, claims) still run on every authorize, and revoking a subject's sessions drops the remembered consent; clients that show the grant screen and device grants stay unremembered.

- An OIDC `prompt=none` authorize no longer lands on a sign-in or consent page: when the portal would otherwise bounce the browser to the login UI (no live Kratos session, or a session that needs aal2 step-up) it rejects the Hydra login request with `login_required`, and a consent that would show the grant screen is rejected with `consent_required`, so an app's silent check gets an error at its `redirect_uri` instead of hanging on a page. A `skip_consent` consent with no live session or a different subject answers `login_required` rather than `access_denied` under `prompt=none`. Access denials, device grants and every request without `prompt=none` behave as before.

## [0.20.1] - 2026-11-24

### Fixed

- A native app whose `redirect_uri` uses its own scheme (`app.example:///callback`) receives its sign-in again: the portal's CSP `form-action` covers a form's whole redirect chain and allowed only https origins, so when a sign-in POST's chain ended on the app's scheme (a `skip_step_up` client signed in by passkey alone) the browser blocked the last hop and the page stayed put. `form-action` now also lists each non-http(s) `redirect_uri` scheme in the loaded client manifests; script- and document-bearing schemes (`javascript:`, `data:`, `blob:`, `filesystem:` and the like) are never added.
- A login flow the session has already completed is no longer offered: the login page continues to the flow's return (an app's `/oauth2/login`, where its step-up rules decide) instead of rendering forms whose submission Kratos answers with a bare redirect to the site root. The login page URL carries an app sign-in's return, so a reload after the sign-in completed (when Kratos refuses the old flow) still continues to the app, and a sign-in page restored from the back/forward cache reloads. Second-factor forms render only on a flow that requests aal2.

## [0.20.0] - 2026-11-23

### Added

- `presentation.launch_url` sets where an app tile's Open link goes; it must be https on the host of `presentation.url`, and the manifest lint blocks anything else.
- `consent.skip_step_up: true` lets an OIDC client accept an aal1 session signed in by a passkey alone in place of step-up, admins included (a password or emailed-code sign-in still steps up); the admin pages, settings, device grants, forward-auth and every other client still require aal2, and the manifest lint blocks the flag on a presentation-only manifest or a `device_code` client.
- Sessions slide while used: a landing visit or an app sign-in extends the session to 90 days (`session.lifespan` and `ttl.refresh_token` are 2160h) and reissues the cookie, up to 365 days after the last real sign-in; forward-auth use does not extend. The cap covers app refresh chains: Hydra's `oauth2.token_hook` calls the new portal `/admin/token-hook` (hook bearer), which refuses a `refresh_token` grant when the subject has no active Kratos session, failing closed; every token exchange now depends on the portal being up (Hydra calls the hook for all grants). Deployers who vendor `hydra.yml` add the hook, and the Hydra service needs `othala` to resolve (`extra_hosts` in the example compose). A suspected theft still takes the subject-wide revoke, which ends grants at once.

## [0.19.2] - 2026-11-22

### Fixed

- A code form (authenticator, email, recovery or verification code) submits once per page load, so iOS code AutoFill followed by a tap no longer sends a second request that sends the sign-in to the portal instead of back to the app.
- The sign-in code forms (authenticator, backup code, emailed code) carry their method in a hidden field, so a code submitted without pressing the button, as iOS AutoFill can, still signs in.

## [0.19.1] - 2026-11-19

### Added

- The portal serves the Othala mark as a favicon (`/favicon.svg`, `/favicon.ico`, `/apple-touch-icon.png`) and lists 192 and 512 px icons in the web manifest. `just icons` regenerates the rasters from the SVG.
- forward-auth sets `X-Kratos-Authenticated-Username` (the username trait) beside the identity id for ExtAuth apps; the edge strips an inbound copy.

## [0.19.0] - 2026-11-13

### Added

- The second step is asked at the dag sign-in, not at the first app.
- `mise.toml` and a `justfile` (`setup`, `test`, `check`, `build`, `dev`, `purity`, `e2e`, `backup`). `just e2e` builds both images from the working tree before it runs the harness; `just backup <dir>` writes custom-format dumps of the kratos and hydra databases.
- App access granted before a credential change is withdrawn even if the save is interrupted, and after a change made through the Kratos admin API: the portal records a credential fingerprint per identity and a timer sweep (every 5 minutes) ends the grants of any identity whose credentials differ from it. An identity without a record is recorded, not signed out, so an upgrade keeps existing app access. `OTHALA_REVOKE_SWEEP_SECONDS` sets the period for the e2e suite only.
- e2e walks for the admin recovery refresh with the new passkey, eviction of an admin target, and refresh-token revocation after each credential change.

### Changed

- The settings revoke hooks (`revoke-grants` after a password, passkey, security key, authenticator or backup-code change, `profile-sessions` after a profile change) answer `response.ignore: true`, so Kratos runs them detached from the request.
- CI runs `just check` and `just purity`. The release image-tag check runs wherever `check-portal` does (every MR, tags and web/api runs), `e2e-upgrade` runs on tags and on MRs touching `deploy/`, `kratos/`, `hydra/` or `DEPLOY.md`, the heavy jobs run on every MR, `reference-check` blocks, and Playwright fails a flaky test in CI.
- `portal/.npmrc` sets `engine-strict`, and `@types/node` is on the 24 line. The `purity` npm script is gone; use `just purity`.
- `rateLimit` sweeps idle keys at most once a second; the cap is checked on every call.
- `render` also refuses a Kratos or Hydra cookie secret or the Hydra system secret under 16 characters, and a `KRATOS_COOKIE_SECRET_PREVIOUS` equal to its `_CURRENT`, since Kratos and Hydra refuse to start on either.
- `DEPLOY.md` says how the first admin is made, names the `postgres-data` volume and `secrets.env` as what to back up, and links the backup, admin-recovery and lost-device runbooks.
- The cookie-rotation and secrets-rotation runbooks are merged into `docs/runbooks/secrets-rotation.md`; the comments in `kratos.yml`, `hydra.yml` and `.env.example` that pointed at the old name now point at it.
- The admin-recovery, lost-device and postgres-backup runbooks give working sequences: the key-first authenticator swap, the console credential deletes for an admin with no second factor left, eviction of a member or admin who holds an elevated role, and a client re-registration step after a restore.
- A signed-in member sees the sign-in-is-starting-up page, not the signed-out home, when Kratos answers but cannot read its database.
- The portal keeps retrying its Hydra client registration with a capped backoff (up to 60 s) until it succeeds, instead of giving up after about 20 s and waiting for a SIGHUP. It serves throughout, and `/readyz` reports 503 until the registration lands.
- A refused render keeps the last good output instead of emptying it, so a restart after a bad edit still boots the earlier config. `check` now runs the render in memory and reports every refusal `render` would make.
- Copy across the portal says what a person experiences, and the second sign-in step has one name throughout. The admin picture hint speaks about the person, not the field.
- The 404 and 500 pages come from one source.
- The footer repo and design links show to admins only.
- `SECURITY.md` lists three more accepted risks, widens the proxy one, and no longer promises a response timetable. The error-handling guide is off the public site.
- Settings drops an unused logout fetch.
- Routine dependency bumps (astro, jose, marked, OpenTelemetry, Playwright and its e2e image, the postgres 18 image digest, the pipeline components and the `ci-runtime-node` image, lock file maintenance).
- The release image is signed and tagged `latest` only after the end-to-end tests pass.

### Fixed

- Passing tests no longer print their stderr, and the avatar upload tests wait for their request body to finish, so a CI run no longer ends with an unhandled-rejection error.
- A manifest gate flag (`skip_access_check`, `skip_consent`, `backchannel_logout_session_required`, `emit_groups_claim`) must be `true` or `false`; any other value, such as the string `no`, quarantines the file (a blank value reads as unset) and `manifest-lint` reports it. Before, a non-empty string opened the app to every member.
- An admin save ends the member's app sign-ins whenever their role overrides change in any way (added, changed or removed) or a group is removed; before, a newly added override, such as a demotion kept alongside a shared group, left their old tokens valid. A group addition ends nothing.
- An admin save no longer drops a stored role override for an app with no served manifest (a retired app, a manifest with a mistake, or an unreadable apps directory); the person page lists them under "Overrides for apps not shown" and removes one only on an explicit click.
- An admin save carries `admin`, the picture and passkey names from the identity as it stands when the write happens, so a save racing a revoke-admin no longer restores the marker.
- A stored role override naming a role the app's manifest no longer declares now resolves to the app's lowest declared role instead of falling back to the group-mapped role, and the person page flags it. Rename a role and anyone held back by an override stays held back.
- A password change now also ends the member's app sign-ins and refresh tokens: `kratos/kratos.yml` gains a non-interrupting `settings.after.password` web hook to `/admin/revoke-grants`, authenticated like the other hooks. Deployers who vendor `kratos.yml` and `contract/kratos.schema.json` take both.
- Editing a manifest's access-relevant fields (access groups, `group_role_map`, roles and their `claim_emit`, `emit_groups_claim`, scopes, `skip_access_check`) ends that app's existing sign-ins and refresh tokens for everyone on the next reconcile; before, they kept their old claims for up to 30 days. The fingerprint lives in the Hydra client's metadata. A client without one is baselined, not revoked.
- A Hydra client othala registered whose manifest file is gone has its grants ended once and is marked retired in its metadata. This is skipped while any manifest is quarantined, when none is served, or when the apps directory is unreadable. No client is ever deleted.
- Revoking an admin, turning off sign-in and deleting a person now run one at a time, and the last-admin count is taken inside that queue, so two admins acting on each other at the same moment can no longer leave none.
- A consent challenge that skips the grant screen is accepted only for the browser whose session belongs to the challenge's subject, the same binding the grant screen's submit already had.
- The identity list the admin pages, the last-admin count and the registrar use now follows Kratos pagination to the end; before, it stopped at the first 250.
- Deleting a person re-reads their admin marker inside the same queue and refuses when it is set, so a grant that landed after the page loaded cannot be deleted through.
- Adding or removing a passkey, security key, authenticator app or set of backup codes now also signs the member out of their apps: the same `revoke-grants` web hook is wired to those settings changes in `kratos/kratos.yml`, and `contract/kratos.schema.json` requires it. Kratos cannot tell an addition from a removal at that point, so both end app grants.

## [0.18.0] - 2026-11-11

### Added

- A member picture, set from the settings page or by a household admin on the user page, emitted as the OIDC `picture` claim (ID token and userinfo) under the `profile` scope. It is stored in `metadata_admin.avatar` (PNG, JPEG or WebP, up to 64 KiB) and served without a session at `/avatar/<identity>/<hash>`, so relying parties can fetch it server-side. No schema or Ory config change.
- Before saving, the browser lets the member position and zoom the picture (drag, slider, pinch or keyboard) and crops it to 256x256; without scripts it is a plain upload, checked by the server.
- The picture, or the member's initial, shows on the home greeting, the admin people list and the admin user page.

## [0.17.0] - 2026-11-07

### Added

- Optional `KRATOS_COOKIE_SECRET_PREVIOUS`, `KRATOS_CIPHER_SECRET_PREVIOUS`, `HYDRA_SYSTEM_SECRET_PREVIOUS` and `HYDRA_COOKIE_SECRET_PREVIOUS` render as the second entry of each Ory secret list, so a rotation keeps members signed in and Hydra's database intact. `gen-secrets` mints Kratos cookie secrets at 32 characters.

### Fixed

- DEPLOY no longer asks for `isolate=true` under rootless podman: `internal: true` alone keeps the edge off the admin bind addresses (measured on podman 5.8 and 6, rootful and rootless), and podman 5.8 or later is required.
- Cookie rotation and upgrade steps recreate render, kratos, hydra, othala and caddy (`restart` and plain `up -d` left old config running), and the `docker run` mounts carry `:ro,z` for SELinux hosts.
- Runbooks and config comments match Ory v26.2.0: cookie, cipher and Hydra system secrets accept `[new, old]` lists, the cipher secret is 32 characters, and the admin-marker, readiness, registrar and consent-reset steps use commands that work in the compose deployment.
- `/readyz` also fails while the registrar's last reconcile failed, and a SIGHUP during a reconcile queues one rerun instead of being dropped.
- A remembered login lasts as long as the Kratos session's own expiry; the hardcoded 720h fallback is gone.
- The identity schema no longer carries a `metadata_admin` block; Kratos validates `traits` only and the portal enforces the marker.
- Documentation cut to what a stranger or operator needs: DECISIONS is a ruling list, the Golden path guide and `hydra/README.md` are folded into DEPLOY, DECISIONS and the per-app guide, the recovery-session statements are corrected, and the hardening guide no longer says nothing evaluates the SBOM (CI runs an OSV verdict over it).

### Changed

- Portal tracing moves to OpenTelemetry JS 3 (`@opentelemetry/sdk-trace` replaces the deprecated `sdk-trace-base`); `OTHALA_OTLP_ENDPOINT` and the exported spans are unchanged.
- The GitHub release job runs in its own `github-release` environment, and `check-portal` installs dependencies without lifecycle scripts.

### Removed

- The root and portal Makefiles, and the prose-budget and check-count gates in `scripts/check-purity.sh`.

## [0.16.1] - 2026-10-18

### Fixed

- deploy/example runs the release image. The 0.16.0 tag was never published because its pipeline stopped on this pin.

## [0.16.0] - 2026-10-18

### Config changes

Contract:

- `contract/` pins what the portal depends on in an Ory config. `node dist/server/config.mjs check-ory` validates a deployment's own finished files against it. A deployment that renders its configs needs no change.

Reference:

- The OTLP endpoint is quoted in the `tracing` blocks of `kratos.yml` and `hydra.yml`. Optional: `git diff v0.15.0..<tag> -- kratos hydra`.

### Fixed

- Identity headers with underscores in their names are dropped at the edge.
- The device verify rate limit also matches a trailing path.
- Render refuses more line-break characters in values and quotes the OTLP endpoint.
- A failed render clears the earlier output.

## [0.15.0] - 2026-10-12

The image carries the Ory and edge policy and renders it from the deployment's env and content tree at `/etc/othala`; one command replaces the shell renderer.

### Added

- `node dist/server/config.mjs render` renders `kratos.yml`, `hydra.yml` and the courier templates from env, and copies the identity schema and recovery-gate hook beside them. It refuses an unset or blank secret, any `${` left in the output and malformed YAML, and writes owner-only files.
- `check` validates the non-secret values offline; `gen-secrets` prints fresh values for every secret except the SMTP URI.
- `check` also validates the content tree offline: env names, the layout, manifests, sidecars, `groups.yaml` and courier override names. Every failure names the file or variable and the fix.
- A deployment overrides a courier template with `courier/<name>.gotmpl` under the content root; the render merges it over the shipped default of the same name. An override may name only `${OTHALA_APEX}`, `${OTHALA_INSTANCE_NAME}` and `${OTHALA_PUBLIC_URL}`.
- `gen-secrets --content <dir>` also mints a `<CLIENT_ID>_CLIENT_SECRET` for each confidential OIDC manifest.
- `render` also writes `/run/othala/caddy/othala.caddy` with the public URL written in. It holds three snippets, each one `route` block: `othala-routes` (every route on the public host, with the `othala_device` and `othala_selfservice` rate-limit zones), `othala-forward-auth <host> <port> <group>` and `othala-oidc-app <host> <port>`.
- `deploy/example/`: a compose deployment (the render one-shot, both migrate jobs, Kratos, Hydra, the portal, Caddy and Postgres, with the admin listeners on an internal network), `othala.env.example`, a site Caddyfile and sample content. e2e runs it, with a test-only overlay outside the contract.
- `othala-forward-auth` answers a 403 or 503 in place with a short HTML page; only a 401 redirects to login, with the requested path and query escaped into `return_to`. Every snippet strips client-supplied identity headers first, by family (`Remote-*`, `X-Remote-*`, `X-Auth-Request-*` and others), and `othala-routes` hands every upstream `{client_ip}` as `X-Forwarded-For`.

### Changed

- `check` and `render` refuse an `OTHALA_PUBLIC_URL` that is not a lowercase origin (`scheme://host[:port]`, with no path or trailing slash).
- Content moves to `/etc/othala`: manifests and their `.md` and `.svg` sidecars, `requirements/` and `NOTICE` in `apps/`, and `groups.yaml` at the root. `/etc/portal/manifests` is no longer read.
- A retired env name, or an `OTHALA_*` name othala does not read, stops the portal at boot and fails `check` and `render`, naming the fix. The table is `RETIRED_NAMES` in `portal/src/lib/env-names.ts`.
- `npm run lint:manifests` and `manifest-lint.mjs` take the content root and fail on a BLOCK finding.
- The render empties each output directory in place, also when it refuses, and the image carries `/run/othala/{kratos,hydra,caddy}` owned by uid 10000, so each can be a fresh named volume.
- The `:latest` image tag and its signature move only on a release tag, no longer on every push to main.

### Removed

- `scripts/render-config.sh`. The TS render produces the same bytes for the same inputs.
- `caddy/Caddyfile` and `caddy/snippets/`, replaced by `caddy/othala.caddy`. The snippets no longer carry `tls { dns cloudflare }`.
- `e2e/gen-secrets.sh`: use `gen-secrets`.

### Fixed

- Opening Admin from a session that needed a second factor asked for it, then landed on a not-found page. It now returns to the admin page.

### Deployment changes

In this order, for an existing deployment; [`deploy/example/`](deploy/example/) is the end state.

1. Move your manifests into `apps/` under a content root (`git mv <manifests>/* <content>/apps/`), with `groups.yaml` at the root. Keep a reworded mail there as `courier/<name>.gotmpl`, named after the shipped template it replaces (e.g. `courier/login_code.subject.gotmpl`).
2. Run `node dist/server/config.mjs check --content <dir>` with the non-secret env. Delete every name it reports as retired (`MANIFEST_DIR` is one: under `astro dev` use `CONTENT_DIR`), and write `OTHALA_PUBLIC_URL` as a bare lowercase origin. Keep this check in CI after every edit to `apps/`: the render checks only env names and `courier/`, so a bad app sidelines that app and never stops sign-in.
3. Add the render one-shot: `node dist/server/config.mjs render` from the othala image at the portal's digest, as uid 10000 (the Kratos image's uid; its files are 0600), and run Hydra and its migration as uid 10000 too (its image defaults to nonroot), with the portal's env, every secret and the content root. It now also requires `POSTGRES_PASSWORD` and `CSRF_SECRET` and refuses a blank secret; `gen-secrets` mints each `<CLIENT_ID>_CLIENT_SECRET`.
4. Mount its `/run/othala/kratos`, `/run/othala/hydra` and `/run/othala/caddy` read-only at `/etc/config/kratos`, `/etc/config/hydra` and `/etc/caddy/othala`, and order Kratos, Hydra, both migrate units and Caddy after it. Mount the content root read-only at `/etc/othala` on the portal and the render, in place of `/etc/portal/manifests`.
5. Cut your Caddyfile to the imports and what is yours, as in `deploy/example/Caddyfile`: site addresses, TLS and the DNS provider in the site blocks; `trusted_proxies`, `proxy_protocol` and listeners in the global options. Delete your copied routes, snippets and their `tls`, and your global `order rate_limit` unless your own blocks use `rate_limit` outside a `route`. Your Caddy build needs `caddy-ratelimit` and a DNS module.
6. Behind a load balancer, keep `trusted_proxies_strict` (or a `client_ip_headers` header the balancer overwrites): both rate-limit zones, `othala_device` and `othala_selfservice`, key on `{client_ip}`. Zones you named differently start from zero, which is harmless.
7. Delete your vendored Ory files, courier templates, renderer and Caddy snippets, any drift check over them, and every env var on Kratos and Hydra.

## [0.14.0] - 2026-10-11

The home page lists every app with its full description, in calm sections.

### Changed

- App tiles are rows with the logo, the name and the full description, with no truncation. They sit in two columns on wider screens and one on phones.
- Sections have real headings, and each tile has a labelled Guide button.
- Apps without a logo show initials on a monogram plate. Single-colour logos invert in dark mode.
- The guide dialog shows the app's address, which the tile no longer carries.
- Astro 7.3.6 refuses cross-site form posts from the `Sec-Fetch-Site` header first, and the CSRF tests now send real cross-site headers. Playwright moves to 1.64 and OpenTelemetry to 0.223.

### Deployment changes

- None: image bump only.

## [0.13.3] - 2026-10-10

App logos now live beside each manifest, and passkeys carry a clearer name.

### Added

- App logos are served from `<stem>.svg` files beside each `<stem>.yaml` manifest. The image ships no app logos.

### Changed

- Passkey and security-key names read "<instance name> Single Sign-On". The relying-party id is unchanged, so existing passkeys keep working; saved items keep their old label until renamed.
- The web app manifest's name follows `OTHALA_INSTANCE_NAME`.
- The consent screen shows the monogram only.
- Documentation is shorter across the README, architecture, decisions, security and guides.

### Removed

- The `icon_slug` and `icon_fallback` manifest fields are retired: ignored at serve time and rejected by manifest-lint. The bundled icon set is removed.

### Security
- A logo is served only to a signed-in member who can see that tile, sandboxed (`Content-Security-Policy: sandbox`, `nosniff`, private cache). Every other request gets the same 404.

- The cookie-rotation runbook now states the shipped single-slot behavior: rotation signs every member out. The secret-rotation and backup runbooks now say `secrets.system` encrypts Hydra's signing keys and session data, while client secrets are hashed.

### Deployment changes

- Put `<stem>.svg` beside each `<stem>.yaml` in the manifest directory (stem = the manifest filename, the same key as `<stem>.md`). At most 32 KiB, with an `<svg>` root.
- Remove `icon_slug` and `icon_fallback` from your manifests.
- Copy `*.svg` alongside `*.yaml` and `*.md` into the mounted manifest directory, and do not prune them.
- Re-vendor `kratos/kratos.yml`.
- No environment changes.

## [0.13.2] - 2026-10-09

Two more app tiles get their real logos.

### Changed

- Two more app tiles show the projects' real logos, and two unused icons are removed.

## [0.13.1] - 2026-10-09

Enrollment is easier to follow, and app tiles show the real software logos.

### Changed

- TOTP enrollment shows the setup key as text beside the QR code, with no click to reveal.
- The setup-link result leads with **Copy message** (link and code together). **Copy link** and **Copy code** sit beside it and copy only what they say.
- When an identity has no password yet, the settings password panel is open on load, so a password manager finds the field without a click.
- App tiles use the projects' real logos instead of hand-drawn plates, and unused icons are removed. A tile whose icon slug no longer resolves shows its monogram. `portal/public/icons/NOTICE` credits each source and license.

## [0.13.0] - 2026-10-08

Apps without a secret can sign in, one bad app file no longer takes the rest down, and devices without a browser can sign in with a code.

### Added

- Public clients: an app manifest can register a client without a secret.
- Device authorization grant (RFC 8628) for devices without a browser. The person enters the code on the portal, signs in, and confirms a screen that shows the same code, so a link carrying someone else's code is caught.
- Device logins need a second factor. A passkey-only identity is refused, because Kratos counts a passkey as aal1.

### Changed

- An invalid app manifest is quarantined: it is dropped with a logged reason and its app is refused at login and consent, while the other apps keep serving. Before, one bad file failed the whole set. A quarantined app's Hydra client keeps its refresh tokens and its client_credentials grant working until the manifest is fixed or the client is deleted from Hydra.
- Consumers re-vendor `hydra/hydra.yml`, which now enables the device grant and pins the user-code lifetime.
- Consumers add the device routes to their Caddyfile and the `othala_device` rate-limit zone for `/oauth2/device/auth` and `/device/verify`; see `caddy/Caddyfile`.

### Security

- Accepted risk: a denied or refused device code answers `authorization_pending` to the device's poll until the code expires.

## [0.12.0] - 2026-10-03

Emails name the household, the portal runs on Node 24, Kratos and Hydra updates arrive the day they ship, and code that served old shapes is gone.

### Added

- Recovery, sign-in code and email-verification emails name the household, say where to enter the code and how long it lasts, and end with a warning not to share it.

### Changed

- The portal builds and runs on Node 24 LTS.
- Admins invite a person with the setup link only.
- ID-token claims are always limited to the scopes the app was granted.
- `oidc.client_id` must match `^[a-z][a-z0-9]*$`.
- Kratos and Hydra updates are proposed the day they are released, as one reviewed change.
- Deployers render and mount the email templates in `kratos/courier/` with `scripts/render-config.sh`, next to `kratos.yml`. Kratos reads a template once, so a re-render needs a Kratos restart.

### Removed

- The "Email a code instead" invite. Its code could not be redeemed, because Kratos binds a recovery code to the flow that sent it.
- `presentation.access_group`. Use `presentation.access`, a list. A manifest without it gets no access. A manifest without an `oidc:` block is rejected as invalid.
- The `admin` identity group. Household admin is the admin marker only.

## [0.11.0] - 2026-10-03

Signing out and removing access now also ends app sign-ins, apps that ask for a fresh sign-in get one, and people with elevated app roles keep a second factor.

### Changed

- Signing out of the portal also ends your app sign-ins and app access on every device. Apps with a back-channel logout address are told at once; other apps keep their own session until it expires.
- Removing someone's groups, roles or admin marker now also ends their app sign-ins on every device, not only their app access. They stay signed in to the portal.
- People who hold a role above an app's entry level keep at least one authenticator app or security key through their settings page, as admins do.
- Settings tells an admin with one security key and no authenticator app how to add a second key.
- Expired-page and code messages say how long codes last and cover replaced pages.
- A skip-to-content link, and 44px header links.

### Fixed

- Apps that ask for a fresh sign-in (`prompt=login`) or a maximum sign-in age (`max_age`) get one: an older portal session goes through a fresh sign-in first. A `max_age` under 30 seconds is treated as 30 seconds.
- Kratos and Hydra calls from the portal, and outgoing mail, time out instead of hanging a request.

## [0.10.3] - 2026-10-02

Second-factor and sign-out rules for elevated app roles, a group-aware forward-auth snippet, and clearer errors and logs.

### Changed

- Giving someone an app role above the app's entry level now requires them to have an authenticator app or security key first, as making them an admin already does. This holds when adding a person and when editing one. People who already hold such a role can still be edited or lowered.
- An admin cannot remove the last authenticator app or security key of someone who holds such a role.
- Removing another person's authenticator app, security key or backup codes also signs them out everywhere. The lost-device runbook no longer has a separate sign-out step.
- The admin audit log records person creation (`create-user`). A write that landed but whose follow-up step failed is recorded as `partial` instead of `refused` or `ok`, and an admin who gives up their own access is told if their app grants could not be revoked.
- The reference `forward-auth` snippet calls the portal's `/api/forward-auth` and takes a third argument, the required group. A signed-in member outside the group gets 403. Copies of the snippet need the new argument.
- Upstream failures (Kratos, Hydra) in sign-in, consent and forward-auth are logged to stderr with the failing step. Responses are unchanged.
- Code-entry screens remind people to check spam or junk. An admin's page points to the admin-recovery runbook.
- The copy button in app guides is a full-size tap target.
- `SECURITY.md` lists the accepted risk for members with no second factor.

### Fixed

- A Kratos outage shows "Back in a moment" instead of asking people to sign in again.
- `@opentelemetry/sdk-trace-base` is declared as a direct dependency. It was already installed.

### Removed

- The `/admin/activity` redirect stub. It now returns 404.

## [0.10.2] - 2026-10-01

Internal simplification. No behavior change.

### Changed

- The server entry is TypeScript, bundled like the other server entries. `dist/server/listen.mjs` and `npm start` are unchanged.
- Every Kratos hook checks its bearer through one helper.
- CI type-checks every TypeScript file: portal, e2e and site.

## [0.10.1] - 2026-10-01

A readiness check that reads its dependencies, an audit line per admin action, and one access decision.

### Changed

- `/readyz` on the admin listener checks Kratos and Hydra readiness. It answers 503 and names the dependency that is not ready. `/healthz` stays liveness only.
- App sign-in, forward-auth, admin pages and emailed-code sessions are decided by one function over one parsed identity. The access rules are unchanged.
- `DEPLOY.md`: verify the image signature with cosign before pinning, and pin by tag and digest. Take a `pg_dump` before any deploy that changes an Ory pin; rolling back across that change means restoring it.

### Added

- Each admin action writes one JSON line to stdout: `event`, `action`, `actor`, `target` and `result`, with identity ids only.
- CI fails on a detected secret or an untrackable image pin, and runs the manifest lint.

## [0.10.0] - 2026-10-01

An apps-first home with setup guides, and fewer env vars.

### Added

- The signed-in home is an apps-first tile grid with a top bar for account actions.
- Apps can carry a setup guide and `presentation.requires` prerequisites defined under `requirements/`; a tile shows readiness.
- `manifest-lint` warns on an undefined `presentation.requires` name.
- Account settings groups sign-in, two-step, recovery and profile into cards, with named passkeys and in-place enrollment.

### Removed

Delete each from the deploy environment.

- `OTHALA_DEFAULT_SCHEMA_ID`: Kratos defaults.
- `OTHALA_WEBAUTHN_RP_ID`, `OTHALA_WEBAUTHN_RP_ORIGINS`: `kratos.yml` uses `OTHALA_APEX` and `OTHALA_PUBLIC_URL`.
- `OTHALA_SMTP_FROM_ADDRESS`: mail comes from `noreply@<OTHALA_APEX>`.
- `OTHALA_SITE_NAME`: `OTHALA_INSTANCE_NAME` is the brand name, now required.
- `OTHALA_ADMIN_CONTACT`: the dashboard says "your administrator".
- `OTHALA_DEFAULT_GROUP`, `OTHALA_IDENTITY_GROUPS`: fixed at `admin` and `everyone`.
- `OTHALA_ADMIN_FRESHNESS_HOURS`: step-up is 1h.
- `OTHALA_HIBP_ENABLED`, `OTHALA_PASSWORD_MIN_LENGTH`: breach check on, minimum 12.
- `OTHALA_CORS_ALLOWED_ORIGINS`: Hydra allows `OTHALA_PUBLIC_URL`.
- `OTHALA_PUBLIC_HOST`: the Caddyfile uses `OTHALA_PUBLIC_URL`.
- `OTHALA_OTLP_PROVIDER`, `OTHALA_OTLP_ENVIRONMENT`, `OTEL_*`, `OTLP_INGEST_TOKEN`: use `OTHALA_OTLP_ENDPOINT`.
- `KRATOS_PUBLIC_URL`, `HYDRA_PUBLIC_URL`, `KRATOS_ADMIN_URL`, `HYDRA_ADMIN_URL`, `KRATOS_ADMIN_TOKEN` and `HYDRA_ADMIN_TOKEN`: fixed at `kratos:4433`, `kratos:4434`, `hydra:4445`, no bearer.
- `ADMIN_HOST`: renamed `PORTAL_ADMIN_BIND_HOST`, required in production.
- `KRATOS_PG_HOST`, `HYDRA_PG_HOST`, `KRATOS_ADMIN_HOST` and `CONSENT_HOST`: hosts are `postgres`, `kratos`, `othala`.
- `MANIFEST_DIR` (production reads `/etc/portal/manifests`), `PORT`, `HOST`, `ADMIN_PORT`, `PORTAL_LOGIN_URL` and `PORTAL_CONSENT_URL`: fixed.
- `SMTP_USER`, `SMTP_PASS`, `ACME_EMAIL`, Kratos and Hydra `DSN`: credentials ride in `OTHALA_SMTP_CONNECTION_URI` and `dsn`.

### Changed

- Production needs `OTHALA_INSTANCE_NAME`, `OTHALA_CONTACT_RECIPIENT` and `OTHALA_SMTP_CONNECTION_URI`.
- Only a password change signs out other sessions; passkey, key, app and backup-code changes keep them.
- Kratos and Hydra trace with `OTHALA_OTLP_ENDPOINT`.
- Kratos login flow lifespan is 1h, up from 10m.
- Kratos public CORS is off.
- Caddy `othala_selfservice` limit is 30/min, up from 10.
- `kratos.yml` and `hydra.yml` drop keys restating upstream defaults.
- The e2e suite creates an identity through the admin form and always runs the Caddy edge.

### Fixed

- `/admin/users/new` creates the identity email-verified (`email_verified: true` in the id_token).

## [0.8.0] - 2026-09-30

Apps receive only the groups they bind, privileged roles sign in at aal2, and revoking a person reaches apps by back-channel logout.

### Changed

- An app's `groups` claim carries only the groups its manifest binds (`presentation.access` and `group_role_map` keys) plus its role's `claim_emit`; identity groups and other apps' groups are no longer sent.
- An identity that resolves to a role above an app's entry role signs in to apps and forward-auth edges at aal2, as admin-marked identities already do.
- While no manifest set has loaded, forward-auth answers 503 to an aal1 session.
- The step-up notice for an account without a second factor points to Settings to enrol one.
- Force re-login, delete and sign out everywhere revoke each Hydra login session by id, so apps with a `backchannel_logout_uri` receive a logout token.
- Consent is no longer remembered in Hydra; the manifest's `skip_consent` decides whether the grant screen is shown.
- Refresh tokens issued before 0.8.0 keep their claims until their consent sessions are revoked; revoke consent for every subject once after deploying.

## [0.7.1] - 2026-09-30

Release hardening: rate limits key on the real client, and release jobs wait for e2e.

### Changed

- Self-service rate limits key on the client address, trusting `X-Forwarded-For` only from private-range proxies.
- The SBOM and release jobs run only after e2e passes.
- Pipeline components pin to 4.8.0, the reference docs to `v0.6.0`, and the portal runtime image to a digest.
- Leftover source-comment headers are trimmed, and the unused `axe-core` e2e dependency is removed.
- Renovate: lock file maintenance, and the `ubi10/nodejs-22` 10.2 image digest.

## [0.7.0] - 2026-09-30

Fewer moving parts: one registration lane, one Kratos client, one logout path.

### Changed

- Profile changes need a sign-in from the last 5 minutes (was 15).
- An account with a passkey or password changes its email or recovery email only from a session whose newest sign-in used a passkey or password; the profile hook is now `/admin/profile-gate`.
- Signing in to an app after another account signed out of the shared browser starts a fresh app sign-in; a sign-out an app did not start goes through the portal's own sign-out.
- Every state-changing portal form carries a token bound to its action; the portal refuses to start without a `CSRF_SECRET` of at least 32 bytes.
- Client registration runs only in the portal, on boot; the one-shot registration command, its compose service and its docs are gone.
- The portal image builds on `ci-runtime-node` 4.8.0.
- Source comments and docs are trimmed, and the tracked-prose ceiling drops to 153,000 bytes.

### Removed

- `POST /admin/revoke-user` and `OTHALA_ADMIN_ENDPOINT_BEARER`; the admin console covers the same ground.
- `HYDRA_PAIRWISE_SALT` and the Hydra pairwise block.
- LDAP remnants: the `ldap-app` snippet, the lab `glauth.cfg` and `filedrop` fixture, the LDAP bridge settings, and the `ldap` and `oidc+ldap` tile kinds.
- The `admin-session` snippet, `scripts/pre-tag-check.sh`, the two CI jobs that compared mirrored copies, and the `is_admin` and `groups` fields of the gate webhook body; the gates read the admin API.

## [0.6.4] - 2026-09-29

Session and profile lifecycle: access ends where it should, identity fields apps key on are admin-controlled, and admin accounts cannot lock themselves out.

### Changed

- Password policy rejects any known-breached password and no longer accepts a password when the check cannot be completed.
- Trace spans no longer carry the return_to value.
- Deleting an identity deactivates it and revokes its sessions and app grants first; a failed delete reports the inactive identity.
- Removing a group or changing a role revokes the member's app grants.
- Signing out of an app also ends the portal session.
- An app sign-in is remembered for as long as the portal session lasts.
- The reference edge snippets pass the verified identity id to the upstream and remove the Kratos session cookie from app-bound requests; `.env.example` documents the admin bind hosts.
- Only an administrator can change a username; profile settings show it read-only.
- Saving profile settings ends the account's other sessions.
- `email_verified` reflects only the account's own email address.
- The request form requires a signed-in account; the mail names the account, and the rate limit is per account.
- The error page shows only reasons it recognises.
- Admin accounts keep at least one authenticator app or security key through settings.
- The admin console refuses to deactivate your own identity or the last active admin, and to remove your own last authenticator app or security key.
- Signing out takes a form post with a token bound to the signed-in identity; opening `/auth/logout` shows a confirm button.
- Saving an identity in the admin console keeps stored groups that have no checkbox (role-mapped or not configured); removing one is an explicit tick.
- The reference forward-auth snippet runs its header strip, session check and proxy in a `route` block, so the verified identity id reaches the upstream.
- The portal's `form-action` policy admits the Kratos origin, so signing out works when Kratos is on another host.

## [0.6.3] - 2026-09-29

### Changed

- Signing in to connected apps now completes second-factor verification for
  accounts with one enrolled, and for admin accounts. Admin accounts sign
  in with a passkey or password rather than an emailed code. Granting admin
  requires an enrolled second factor.

## [0.6.2] - 2026-09-26

Quieter health-probe logs, a markdown-sanitizer gap closed, and three
routine dependency majors.

### Changed

- `kratos.yml`/`hydra.yml` set `request_log.disable_for_health: true` on both
  listeners, so health probes stop logging. Hydra's admin listener logs them
  anyway: probe Hydra's public `/health/ready`, as e2e does (smoke A0).
- Base image UBI 9 -> UBI 10; isomorphic-dompurify v4 (jsdom 30); nodemailer
  v10.

### Security

- Education markdown drops `<style>` and form controls.

## [0.6.1] - 2026-09-04

Evidence release: the login-tier logic that 0.5.0's outage slipped past is now
proven against the captured production flow on every push, passkey eviction is
corrected to the model Kratos actually allows, and e2e keeps its evidence.

### Changed

- **Passkey eviction is self-service, never an admin action.** Kratos refuses
  an admin DELETE of a passkey credential (400, upstream default), so the admin
  UI no longer offers it. The documented path is contain, recover, self-remove,
  delete-identity; the e2e P-block proves the real eviction (the victim removes
  the lost passkey in settings, the other session survives).
- Login tier derivation extracted into `deriveLoginTiers`, unit-tested against
  the real captured production flow and mutation-proven red on the 0.5.0 logic.
- Auth pages share one panel style; both admin user forms share one script
  component; `isSessionFresh` drops a guard that never changed the outcome.

### Fixed

- e2e renders the login journey in a real browser and hard-asserts all three
  tiers; passkey login is no longer fixme'd; CDP ceremonies wait
  deterministically; the N2 scrape retries then fails instead of skipping.
- e2e runs on MR, main and tag pipelines; verify and lint ride api pipelines so
  a lever run can never read greener than the push; flaky-then-green runs keep
  their first-attempt artifacts.
- The DOS-2 flood test carries a 60s budget: 8-9s on a SaaS small runner,
  27s under contention, which reddened a green merge.

## [0.6.0] - 2026-08-22

The outage-ending release: 0.5.0's broken login page fixed, e2e gated into
every pipeline (not just tags) so the gap that let it ship stays closed, and
an admin-hardening batch (session freshness, delete-lockout, secret-strength).

### Fixed

- **Login page rendered an empty step-up card for every anonymous login.**
  The webauthn glue `<script>` node Kratos emits on every flow was miscounted
  as a second-factor node, so an ordinary AAL1 login looked like an AAL2
  step-up with nothing in it — nobody could sign in. Shipped broken in
  0.5.0; this release ends the outage.
- CI: e2e and both image builds now run in **every** pipeline, not just
  tag-gated ones — the gap that let the login bug above ship green.
- Admin session freshness now enforced (`OTHALA_ADMIN_FRESHNESS_HOURS`,
  default 1h, fail-closed): a stale admin session steps up again instead of
  being trusted indefinitely.
- Identity delete refuses admin-marked targets (revoke first, which enforces
  last-admin) — closes a delete-the-last-admin lockout path.
- 32-byte minimum enforced on admin-port bearer secrets at boot.

### Changed

- Admin action handlers extracted to a dispatch table (behavior-preserving).
- Group classification single-sourced onto the group registry; `/admin/groups`
  identity groups are now env-seeded only.
- e2e: rate-limit zones N1/N2 and multi-context eviction P1 now proven live;
  the production Caddy image joined the test substrate; failure artifacts
  upload; Chromium runs its real channel (was silently the headless-shell).
- Routine dependency bumps (vitest, the pipeline component, mailpit and
  nodejs base-image digests).

### Known limitation

- Passkey click-to-session completion is still unproven end to end (I1/P2/P3
  fixme'd) — the first live passkey login discriminates whether the
  authenticator survives the click. #8 open.

## [0.5.0] - 2026-08-18

Docs convergence (corpus cut two-thirds, 16 ADRs folded into one DECISIONS.md, gated by a prose-budget ceiling and a whole-index purity scan), a truth pass, admin-triggered invite email (D1), a purity-gate rewrite, CI/test consolidation onto vitest, and six at-a-glance diagrams now live on othala.dunn.dev.

## [0.4.0] - 2026-08-13

Admin-POST and AAL2 step-up fixes, extensible Hydra CORS for browser-SPA clients, the othala.dunn.dev docs site, and a decisions/docs rewrite that stands the project alone from the operator's private deployment.

## [0.3.0] - 2026-07-01

Security hardening pass (CVP), access-model refactor, PII-safe OpenTelemetry tracing, and a portal UX/pristine pass.

## [0.2.0] - 2026-06-04

The convergence release: a breaking move from a build-time app catalog to a runtime manifest model, plus the rename to **Othala** ("Ory for your home").

[0.7.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.7.0
[0.6.4]: https://gitlab.com/dunn.dev/othala/-/releases/v0.6.4
[0.6.3]: https://gitlab.com/dunn.dev/othala/-/releases/v0.6.3
[0.6.2]: https://gitlab.com/dunn.dev/othala/-/releases/v0.6.2
[0.6.1]: https://gitlab.com/dunn.dev/othala/-/releases/v0.6.1
[0.6.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.6.0
[0.5.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.5.0
[0.4.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.4.0
[0.3.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.3.0
[0.2.0]: https://gitlab.com/dunn.dev/othala/-/releases/v0.2.0
