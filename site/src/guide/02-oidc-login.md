---
title: How a login becomes a token
num: 2
fig: 02-oidc-login
caption: One code exchange, four parties, one live Kratos session underneath it
---

## Authorize

A relying party, here Grafana, redirects the browser to Hydra's authorize endpoint.

## Challenge

Hydra ships no login UI of its own, so it opens a login challenge on the portal. With no session yet, the portal sends the browser to sign in, and the browser runs the passkey ceremony with Kratos. The passkey is the primary credential.

## Session

Kratos sets the session cookie and the browser resumes the same challenge. The portal gates the identity, then accepts the login at Hydra.

A remembered subject skips the passkey but never the gate: Hydra's memory of a past login is never trusted without a live Kratos session behind it ([chapter 4](#ch-04)). A denial reaches the relying party as an opaque `access_denied`.

## Consent

The gate runs again at consent, then groups map to the claims the token carries. Consent is never remembered, so every authorize passes the gate.

> The accept step composes the id_token claims in `claims.ts`. Pinned by `e2e/playwright/tests/t-access-model.spec.ts` and `i-passkey-register-login.spec.ts`.

> The [Per-app OIDC](/guides/per-app-oidc/) guide walks one relying party through it; `ARCHITECTURE.md` § The OIDC path has the sequencing.

## Code

Hydra hands Grafana a code to exchange server-side: signed in.
