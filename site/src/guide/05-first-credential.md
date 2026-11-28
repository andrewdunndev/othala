---
title: How the first credential gets in the door
num: 5
fig: 05-first-credential
caption: 'Not "no password exists": no password ever transits a channel'
---

## Create

There is no self-service registration. An admin creates each identity through the admin API with no credentials block at all.

## Mint

A recovery link and a one-time code are minted together and handed over on a conversation that already exists with that person.

## Refuse

When the target carries the admin marker, recovery is refused before Kratos is asked, so an admin's own recovery stays at the console.

> The admin side is `createIdentity` (`admin-api.ts`), `getRecoveryLink` and `shouldRefuseRecovery`. Pinned by `portal/scripts/admin-recovery-gate.test.mjs` and `e2e/playwright/tests/zh-admin-create-identity.spec.ts`.

## Redeem

The person redeems the code in their own browser, where a password and a passkey are first set. Neither ever leaves it.
