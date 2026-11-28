---
title: What actually happens on sign-out
num: 4
fig: 04-revocation
caption: Hydra remembers; Kratos authenticates, and revoking cuts both
---

## Skip

Hydra and Kratos each remember something about a session. When Hydra says it remembers a subject, the login handler still asks Kratos for a live session. A skip is honoured only when that session's identity id equals the remembered subject. With no session the person signs in; with someone else's, Hydra forgets.

> Pinned by the FIX-A cases in `portal/scripts/oauth2-handlers.test.mjs`.

## Triggers

Revoking a subject is one in-process fan-out, whatever the trigger: admin force-logout, sign out everywhere or deactivate.

## Order

The fan-out cuts the Kratos sessions first, then Hydra's login sessions, then its consent sessions. Both of Hydra's remembered sessions are cut because a remembered login would otherwise still mint tokens.

> `revokeSubject(subject)` is the fan-out; the full eviction is specified by `e2e/playwright/tests/p-eviction.spec.ts`, not yet live (every case there is fixme).

## Credentials

Revoking stops sessions, not credentials, so a lost-device eviction audits and deletes the credential first. The [Hardening](/guides/hardening/) guide has that procedure.
