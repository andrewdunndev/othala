# Per-app OIDC

How an application gets connected over OIDC. Applications without OIDC use a reverse-proxy `forward_auth`
call into the portal's session gate, or a service-local password for native clients.

## The shape

One issuer, fixed once any relying party is wired (`DEPLOY.md` § Before the first enrolment), and authorization code for
every interactive application. One manifest
per application, read at runtime. A manifest carries up to three
namespaces: `presentation:` (tile metadata and the access binding), `oidc:`
(forwarded to Hydra), and `consent:` (role and claim shape, read by the portal
and never sent to Hydra). That shape produces one login, shown end to end:

The [login path, drawn step by step](/architecture/#ch-02).

## Entry and role are different bindings

Two bindings with different jobs. The group the manifest's `presentation.access` lists is **entry**: hold it and you
get in, and that is true of everyone, admins included. A group that `group_role_map` maps to a role is **role only**: it
elevates someone already admitted and admits nobody on its own. So "can this person get in?" is answered by looking at
exactly one binding.

```yaml
presentation:
  access:
    - audiobookshelf-access       # ENTRY. Only the access group, ever.

consent:
  group_role_map:
    audiobookshelf-admin: admin   # ROLE. Both groups appear here.
    audiobookshelf-access: user
```

Group names are convention; `ARCHITECTURE.md` § The access model is the rule.

The [entry and role bindings, drawn step by step](/architecture/#ch-06).

## Adding an app

Drop `<stem>.yaml`, and optionally `<stem>.md` (guide) and `<stem>.svg` (logo, at most 32 KiB, shown only to
people who can see the tile), into `apps/` under `/etc/othala` and SIGHUP the portal.

`presentation.launch_url` (optional) is where the tile's Open link goes, for an app whose entry point is not its `url` (a path or fragment such as `#/sso?identifier=dag`). It must be https on exactly the host of `url`; the manifest lint blocks anything else, and the tile falls back to `url`.

`consent.skip_step_up: true` (optional, default false) lets that OIDC client accept an aal1 session whose only sign-in was a passkey where it would otherwise ask for a second step, for any identity and any in-app admin role it maps. A password or emailed-code sign-in still steps up. The portal admin pages, settings, device grants, forward-auth and every unflagged client still require aal2, and the id_token `acr` is `aal1`. The lint blocks the flag on a presentation-only manifest or a `device_code` client.

`oidc.access_token_strategy: jwt` (optional, default `opaque`) gives that client signed JWT access tokens with a `groups` claim: the same groups its ID token gets (its `presentation.access` and `consent.group_role_map` keys the person holds), always an array, when the `groups` scope is granted and `emit_groups_claim` is not false. Hydra nests custom access-token claims under `ext`, so a resource server reads `ext.groups`. Hydra signs every client's JWT with the same issuer key, so a resource server must check the signature and also pin the token's `client_id` to its own: a token minted for another app's client carries valid groups, and `client_groups` may name groups other apps bind. The claim is recomputed from the live identity at every refresh, so a removed group is gone at the next one; an access token already issued keeps its groups until it expires, so pair it with `oidc.access_token_lifespan` (a duration such as `15m`, set on every grant; dropping the key returns the client to Hydra's default). A jwt client must set `access_token_lifespan` (the gateway cannot revoke a JWT) and list `groups` in `oidc.scope`. `oidc.access_token_lifespan` is a duration such as `15m` applied to every grant the client uses. `consent.client_groups` is the list of group names a `client_credentials` jwt client's tokens carry (there is no person), each a valid group name and the only opt-in. Changing the strategy or `client_groups` ends the client's grants. The ID token's groups keep their consent-time value across refreshes. Only a group removal through the Kratos admin API reaches the refresh hook: removal in the portal admin revokes the person's grants.

`consent.api_keys: true` (optional, default false) lets anyone who may enter the app mint static API keys for it at `/account/keys/<client_id>`. It needs a dedicated confidential client: an `oidc:` block with a client secret, no `redirect_uris`, and `grant_types` either unset or exactly `[client_credentials]`. Fixture: `e2e/content/apps/keysvc.yaml`.

### Reading the keys

Only the sha256 of a key is stored. The app's resource server reads the hashes from the admin listener, `GET /admin/api-keys`, with HTTP Basic: the client_id as the username and the client secret as the password. It answers 401 for an unknown client or a wrong secret, `200 []` for the secret holder of a client whose `api_keys` is off or whose manifest the lint dropped, 503 when Kratos cannot be read (never a partial list), and otherwise a JSON array sorted by owner then hash:

```json
[{ "hash": "sha256:<64 hex>", "owner": "<identity id>", "groups": ["<bound group>"] }]
```

To authorise a request, hash the presented key (sha256 over the whole string, `oth_` prefix included), look it up, and take `groups` as the caller's groups. `groups` holds only the groups this app binds that the owner still holds; a key whose owner is deactivated, refused by the app's gate or left with no bound group is not listed, so removing a person from the group ends their keys at the next read. Poll the list; the portal does not push. Replace the list you hold only on a 200. On a 401 or a 503 keep the last list, but only for a bounded time you choose (a few poll periods): a revoked key, a deactivated member or a group removal reaches you only through a 200, so a puller that keeps a stale list indefinitely keeps those keys alive through a portal or Kratos outage. Pinned by `portal/src/lib/api-key-endpoint.test.ts` and `e2e/playwright/tests/zzf-api-keys.spec.ts`.

## Wiring a new relying party

Generate a client secret, store it, and write the manifest with
`presentation.access` naming only the access group and `consent.group_role_map`
naming both. The app's boot reconcile (and SIGHUP) registers the client through
the Hydra admin port. It creates and updates but never deletes: retiring a
service ends its tokens on the next reconcile, and removing the Hydra client
through the admin API is still yours to do. Editing who may enter or what the
roles emit ends that app's existing sign-ins the same way. Drop `offline_access`
from the scopes where the app needs no refresh tokens.

The secret must be the same plaintext on both sides; nothing links them, and a
mismatch surfaces as `invalid_client` at the token exchange. Last, grant the
access group, which is admin-API-only with no self-service path. An admin who
will also administer the application gets the role group in addition, never instead.

## Two worked examples

Both live in `e2e/content/apps/`, exercised by CI, so neither can drift silently.

**`audiobookshelf.yaml`, the minimal relying party.** A `groups`
claim and a two-entry `group_role_map`; no JMESPath, no nested claim shapes.
Every field carries its constraint and enforcer as a comment. Start here.

**`grafana.yaml`, role mapping under an application-specific claim contract.**
A JMESPath role attribute and three declared roles, one reachable only by
per-client override. Grafana also shows a common quirk: its role expression is
evaluated application-side, and a separate flag must be enabled or the
server-admin role silently resolves to org-admin only.

## When it is not OIDC

**Forward-auth.** Applications with no usable OIDC client sit behind a reverse proxy calling
`portal/src/pages/api/forward-auth.ts` with a required group as a query parameter. Only `401` redirects to
login; `ARCHITECTURE.md` § The status contract has the rest.

The [request path, drawn step by step](/architecture/#ch-03).

**Service-local passwords.** Some native clients cannot run the OAuth browser
redirect, so they use a credential in the application's own user database,
set by an admin there and never shared with the Kratos password. This is the
supported pattern for those clients.

## Troubleshooting

Hydra's log explains generic OAuth failures. Two are specific to this model:

- **Denied when they should be admitted**: check the group `presentation.access`
  binds, not the role group.
- **The role is wrong but login works**: that is `group_role_map` and claim
  shape, not the gate. Check what the application reads, and how often.

Browser clients on another origin are unsupported: Hydra's CORS allowlist is `OTHALA_PUBLIC_URL` only.
The upgrade steps are in `DEPLOY.md`.
