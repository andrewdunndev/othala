---
title: One trust domain
num: 1
fig: 01-trust-boundary
caption: The network sees only the edge, and the edge has no route to the admin APIs
---

## Three ports

Everything downstream of a login trusts whatever token or session Othala hands it, so the first question is what can reach the two Ory admin APIs at all. The network sees only the edge.

Kratos public serves self-service and sessions. Hydra public serves authorize, token and discovery. The portal serves everything else. No app in front is given an admin credential.

## Two listeners

One process, two listeners. The portal runs a public listener the edge reaches and a second, admin listener that no edge route reaches. The admin listener binds `PORTAL_ADMIN_BIND_HOST` on the internal network, with its own mux for health and the Kratos webhooks.

Every admin-API caller stays in one trust domain, so there is no service-to-service authorization problem.

> Enforced by the Ory config render, which fails when the admin bind-address token is unset, and by `requireAdminSession` (`portal/src/lib/admin.ts`). Pinned by `d-admin-aal2-stepup.spec.ts` and `f-aal2-bypass.spec.ts`.

> `ARCHITECTURE.md` § Trust boundary has the enforcement; the [Hardening](/guides/hardening/) guide's Admin-API isolation section walks the control end to end.

## Two databases

Kratos and Hydra each keep a separate Postgres database.
