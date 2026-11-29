---
title: One group gets you in; the other decides what you can do
num: 6
fig: 06-group-binding
caption: The identity holds · the manifest binds · the code decides
---

## Holds

Groups live in admin-API-only metadata and are not in the public whoami.

## Binds

Every manifest binds a group twice, on purpose. `presentation.access` is entry: hold it and the gate admits you. `consent.group_role_map` is role: it elevates someone already admitted and grants nothing on its own.

## Decides

The gate admits on any bound access group. `lookupRole` keeps the highest-ranked match in any stored order. Holding only the admin group admits nobody, and a group no manifest binds grants nothing; that is what makes an admin group safe to have.

> Groups are read by `parseAccessGroups`; `gate.ts` `enforceAccessGate` admits on the entry binding, `claims.ts` `lookupRole` resolves the role, and `group-registry.ts` types a group from its bindings, so a group with none is inert however it is spelled. Pinned by `e2e/playwright/tests/t-access-model.spec.ts`.

> The [Per-app OIDC](/guides/per-app-oidc/) guide has the manifest shape; `ARCHITECTURE.md` § The access model has the resolution order.

That is the shape of it end to end. `ARCHITECTURE.md` has the rest of the reasoning, `DECISIONS.md` has the rulings no change may reverse, and the [repository](https://gitlab.com/dunn.dev/othala) has the code and the tests these figures are drawn from.
