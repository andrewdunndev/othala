---
title: The apps that speak no OIDC
num: 3
fig: 03-forward-auth
caption: One sub-request decides the request, before the app ever sees it
---

## Request

Not every app in the house can run an OAuth2 redirect, so the edge asks a question instead. The browser's request carries the apex-scoped session cookie, and `forward_auth` runs before any `reverse_proxy`.

## Sub-request

Before any proxying, the edge sends a sub-request to `/api/forward-auth`. It carries the cookie and a group name from the edge's own config as a query parameter, never an inbound header.

## Checks

The portal verifies the session with Kratos, then re-resolves the identity through the Kratos admin API, because state and group metadata are not in whoami.

`enforceGroupGate` fails closed at every step: an inactive identity, a non-canonical stored group or a missing group each refuse.

## Answer

The answer is a status, and each status means one thing.

200 sets the `X-Kratos-Authenticated-Identity-Id` and `-Username` headers from the server-verified identity, and the app sees those headers: the edge strips its cookies. 401 is no usable session, a second-factor step-up due, or an account with no passkey or password yet, and is the only denial an edge may turn into a login redirect. 403 is a refusal on the merits or a bad group parameter. 503 means Kratos never answered; folded into 403 it would turn an outage into an endless bounce.

> `ARCHITECTURE.md` § The forward-auth request path has the contract.
