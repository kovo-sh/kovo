# An app that signs its users in with Auth0 (Kovo install guide reference)

Read this before you write the lab file when the app signs people in with Auth0 (`@auth0/nextjs-auth0`, `express-openid-connect`,
another library of Auth0's, or `AUTH0_`-like variables). It belongs to step 4 of `kovo guide`; the lab file rules are in
`kovo guide lab-file`.

Kovo's own sign-in provider plays the app's Auth0 tenant in the lab. The app stays as it is: it goes on calling its tenant's host, and
the lab leads that host to Kovo. You only turn it on. Never write a service for it in the lab file, never list the tenant under
`externalServices`, and never use the user's real tenant, client secret or accounts.

**An app with `@auth0/auth0-react` or `@auth0/auth0-spa-js` needs `secureAddress`**, because it signs in from the browser alone. Set it in
`.kovo/lab.json` (`kovo guide lab-file`, "When the app needs a secure address"), and go on as for any other app: Kovo's own browser signs
the accounts in. Tell the user that a person who opens such a lab in their own browser cannot sign in there yet. The lab's tenant keeps
no session, so a page that is loaded anew may ask for the sign-in again.

## Turn it on in `.kovo/lab.json`

```json
{
  "signIn": {
    "auth0": {
      "domain": "app-a.eu.auth0.com",
      "clients": [{ "name": "web", "redirectUris": ["/auth/callback"], "logoutUris": ["/"] }],
      "apis": [
        { "audience": "https://api.app-a.test", "permissions": ["read:reports"], "rbac": true }
      ]
    },
    "claimNames": { "roles": "https://app-a.test/roles" },
    "accounts": [
      {
        "email": "ada@app-a.test",
        "password": "lab-ada",
        "roles": ["admin"],
        "permissions": ["read:reports"],
        "persona": { "tenant": "org-a", "privilege": "admin" }
      },
      { "email": "bob@app-b.test", "password": "lab-bob", "persona": { "tenant": "org-b" } }
    ]
  }
}
```

- `domain` is the bare host the app calls, without `https://`: the tenant's (`....auth0.com`), or the user's own if the app uses a
  custom domain. It is no secret. The lab file gives the app the same one.
- `clients` has one entry per app of the tenant. `name` is yours, in lower case. `redirectUris` are the app's callback paths or full
  URLs: the library sends one of them, and it has to be the same to the letter. An app without a server of its own is
  `"public": true` and has no secret. `clientId` is only for an app that has its client id in its code: copy it from there.
  `logoutUris` are the paths or full URLs the app sends a browser to after signing out ("Signing out" below). `webOrigins` stands
  for Auth0's "Allowed Origins (CORS)" and "Allowed Web Origins": whose pages may read the tenant's answers. **The address of a callback
  counts by itself, as at Auth0, and needs no line.** Leave `webOrigins` out when only the app's own pages and those at a callback's
  address read. Else list every other address with scheme, host and port, and `/` for the app's own: `["/", "http://localhost:5173"]`.
  An address of another service of the lab has the variable of that service for its host, as in
  `http://${KOVO_HOST_ADMIN}:4000` for service `admin`: that fits every folder, and a boot refuses any other variable there.
  `management` is for a client whose server calls the Management API ("Users and roles through the Management API" below), and
  `loginUri` for one that people are invited to ("Organizations and invitations through the Management API").
- `apis` are the APIs that check the token, by the `audience` they expect. `permissions` are the rights such an API knows.
  `"rbac": true` stands for "Enable RBAC" together with "Add Permissions in the Access Token" in Auth0's settings: then a token holds
  only the rights of its account. Without it, **every account gets every right of that API it asks for**, as at Auth0. The code does not
  say which one production has: ask the user.
- `defaultAudience` only when the tenant has one ("Default Audience" in its settings). It is one of the `apis`.
- `claimNames` only when an Action of the tenant puts roles or groups in a claim: the name the app reads them from. Kovo puts the claim
  in the ID token, in the access token for an API and in `/userinfo`. Auth0 itself sends no roles, so without a name the app sees none,
  and the boot warns (`auth0_sends_no_roles`). **Do not invent a name** the app does not read. `roles`, `groups`, `permissions` and
  other names that Auth0 keeps to itself are refused, because such a claim never arrives in production either.
- `accounts`, with made-up passwords. `permissions` are the account's rights at the `apis`. `id` is its whole user id (`auth0|ada`):
  give one when the app's seed has rows that belong to it; without it Kovo makes one from the address, the same at every boot.
  `"emailVerified": false` makes an account whose address is not confirmed.

After a change boot the lab again: `kovo lab boot --json`.

## Organizations

Only when the app uses Auth0's organizations: it sends `organization` with the sign-in, or splits its data by `org_id`. Then add to
`signIn.auth0`:

```json
{
  "signIn": {
    "auth0": {
      "domain": "app-a.eu.auth0.com",
      "clients": [
        { "name": "web", "redirectUris": ["/auth/callback"], "organizationUsage": "require" }
      ],
      "organizations": [{ "tenant": "org-a", "id": "org_9ybsU1dN2dKfDkBi", "name": "acme" }]
    }
  }
}
```

- `"organizations": true` makes one organization for each `persona.tenant` of the accounts, named like the tenant, and each account is a
  member of its own. Kovo makes the id (`org_...`) from the name, so it stays the same, also after `kovo lab down`. The Auth0 line in
  `data.vendors` of the boot says which organization has which id.
- **When the app's seed has ids already, give the list** with the `tenant`, `id` and `name` of each. An account whose tenant is not in
  the list is a member of none. A name has lower-case letters, digits, `-` and `_`.
- `organizationUsage` of a client says what happens to a sign-in that names none: `"allow"`, the default here, signs in without an
  organization; `"require"` takes the account's first one. `"deny"` refuses the parameter. Auth0's own default is `"deny"`, and with
  `"require"` it may refuse or ask instead: ask the user what production has.
- `"organizationNames": true` puts `org_name` beside `org_id`, for a tenant with "Allow Organization Names in Authentication API".

`org_id` is in the ID token and in the access token. Whoever signs in to an organization without being a member comes back to the app with
`access_denied`, after the sign-in page. A renewal keeps the organization, and is refused when the account is no member any more.

An app that takes the organization from the address of its sign-in needs it in each account's own `--login-url`
(`<data.origin>/auth/login?organization=org_...`), so add those accounts one by one (`kovo guide test-accounts`).

## Users and roles through the Management API

Only when the app's own server calls Auth0 for itself: `ManagementClient` of the library `auth0`, `/api/v2/`, or
`grant_type=client_credentials`. Then give that client the rights it has in production, from the app's documents or its set-up script
(the scopes of the client's grant for the "Auth0 Management API"); **ask the user when neither says, and do not add rights to make a
call work**:

```json
{
  "signIn": {
    "auth0": {
      "domain": "app-a.eu.auth0.com",
      "clients": [
        { "name": "web", "redirectUris": ["/auth/callback"] },
        { "name": "server", "management": ["read:users", "update:users"] }
      ]
    }
  }
}
```

- An app often has a client of its own for this, which signs nobody in: it needs no `redirectUris`. When one client does both, put
  `management` there. Hand its id and secret over as in "What the app keeps". A `public` client gets no such token.
- Without `management` a client gets no token for the Management API. For an API in `apis` every client with a secret gets one, with
  **all** rights of that API: the lab file does not say which ones it has in production.
- The calls: list users (`page`, `per_page`, `include_totals`, `q` only as `email:"..."`, and `search_engine` only as `v3`), get, create,
  change and delete one, `users-by-email`, a user's roles (list, add, take away), all roles, one role, a user's permissions (list), the
  questions answered with "none" ("What the lab does not have"), and those of organizations (next section). Another call answers 404,
  and another filter or field 400: Kovo ignores none, because the app would see too many users.
- What the app changes counts at once: a new name or role is in the next token, and a blocked or deleted user neither signs in nor renews.
  It stays over a restart.
- **With `management`, `accounts` are made at the lab's first start only.** After a change to them run `kovo lab down --json` (it deletes
  the lab's data) and boot again.
- The roles are those the accounts have in the lab file; with `organizations` see the next section too. Kovo makes each id (`rol_...`)
  from the name, so it stays the same; the Auth0 line in `data.vendors` lists them. If the app has a role's id in a variable, set it to
  that one. A role brings no permissions here.
- Users live in one connection, `Username-Password-Authentication`. The lab sends no mail to confirm an address (`verify_email` has to
  be false), does not check how strong a password is, and keeps no `last_login` or `logins_count`.
- 403 `insufficient_scope` names the right that is missing. 401 means that the token is not for `https://<domain>/api/v2/`, or is
  a user's own.

## Organizations and invitations through the Management API

Only when the app's own server reads or changes organizations: a page for the members, for the settings of a company, or for inviting
somebody. Give the client the rights it has in production, as above, and a `loginUri` when the app invites people:

```json
{
  "signIn": {
    "auth0": {
      "domain": "app-a.eu.auth0.com",
      "clients": [
        { "name": "web", "redirectUris": ["/auth/callback"], "loginUri": "/auth/login" },
        {
          "name": "server",
          "management": [
            "read:organizations",
            "read:organization_members",
            "create:organization_invitations"
          ]
        }
      ],
      "organizations": true
    }
  }
}
```

- The calls: list organizations, get one by id or name, create and change one; a user's organizations; the members (list, add, take away)
  and a member's roles (list, add, take away); and invitations (create, list, take back).
- What the app changes counts at once. Whoever is taken out of an organization neither signs in to it nor renews there.
- **The `roles` of an account that is in an organization are its roles there, as a member**, once a client has `management`. The role claim
  has them only after a sign-in to that organization, as at Auth0. An account in no organization has them as its own, everywhere. If the
  app reads roles without organizations, tell the user that the lab differs, or leave `organizations` out.
- **With `management`, `organizations` are made at the lab's first start only**, like `accounts`: after a change run
  `kovo lab down --json` (it deletes the lab's data) and boot again.
- `loginUri` is Auth0's "Application Login URI", the app's address that starts a sign-in: a path of the app or a full URL. The link of an
  invitation leads there, with `invitation`, `organization` and `organization_name`. The app has to send the first two on to
  `/authorize`; `@auth0/nextjs-auth0` does. Without `loginUri` the invitation answers 400, as at Auth0.
- The mail lands in the lab's catcher: `kovo lab mail` shows it with its link (`send_invitation_email: false` sends none).
- **The lab has no sign-up, so the invited address needs an account in `accounts`** (or one the app made). To try an invitation, list one
  without a `persona.tenant`. Signing in with the link makes it a member with the roles of the invitation and confirms its address, once.
  Another account, another app, a link that was used or taken back, and one after its time (seven days, or `ttl_sec`) come back with
  `access_denied`.
- Refused, because the lab has no such thing: `enabled_connections` of a new organization (make it without), `connection_id`,
  `user_metadata` and `app_metadata` of an invitation, and `sort`.

## What the app keeps, and what it gets

Only the client id, the client secret and the app's own address change. Kovo makes the first two up once, in `.kovo/.env`:
`KOVO_AUTH0_<NAME>_CLIENT_ID` and `KOVO_AUTH0_<NAME>_CLIENT_SECRET`, with the client's `name` in capitals and `_` for `-`. Hand them over
under the names the app reads. A Next.js app with `@auth0/nextjs-auth0` 4, and an API that checks the token:

```yaml
services:
  web:
    environment:
      AUTH0_DOMAIN: app-a.eu.auth0.com
      AUTH0_CLIENT_ID: ${KOVO_AUTH0_WEB_CLIENT_ID}
      AUTH0_CLIENT_SECRET: ${KOVO_AUTH0_WEB_CLIENT_SECRET}
      AUTH0_SECRET: 7c1e0a94b2d85f3660e1c79ad4283b5f7c1e0a94b2d85f3660e1c79ad4283b5f # made up; seals the app's own cookie
      APP_BASE_URL: ${KOVO_APP_URL}
  api:
    environment:
      ISSUER_BASE_URL: https://app-a.eu.auth0.com
      AUDIENCE: https://api.app-a.test
```

- `APP_BASE_URL` is `${KOVO_APP_URL}`, the address Kovo opens the app at (`kovo guide lab-file`). The callback paths of `redirectUris`
  are taken on it. Version 4 of the library uses `/auth/callback` and starts the sign-in at `/auth/login`; version 3 uses
  `/api/auth/callback` and `/api/auth/login`, `AUTH0_BASE_URL` and `AUTH0_ISSUER_BASE_URL`.
- Every service trusts the lab's certificate for the tenant's host by itself, except Java and a few more: "Faked vendor hosts" in
  `kovo guide external-services`.
- The issuer is `https://<domain>/`, with the slash at the end. Do not change how the app compares it.

Add the accounts with `kovo persona add --all-lab-accounts --login-url '<data.origin>/auth/login' --json`, where `<data.origin>` comes
from the boot (`kovo guide test-accounts`). Kovo proves each password to its own page without sending it.

Give each account a `--verify-path` that shows who is signed in: `/auth/profile` for `@auth0/nextjs-auth0` 4, `/profile` for Auth0's
Express sample, `/api/auth/session` for Auth.js. If the app has changed or removed that route, name another page of its own that does.

## An app that takes the ID token as a form

`express-openid-connect` asks for no code unless the app sets `response_type: 'code'`: the tenant's page posts an ID token to the app
(`response_mode=form_post`). The lab does that too, for `code` and for `id_token`. Such an app often has no client secret; then its entry
in `clients` is `{ "name": "web", "redirectUris": ["/callback"], "public": true }`.

```yaml
services:
  web:
    environment:
      ISSUER_BASE_URL: https://app-a.eu.auth0.com
      CLIENT_ID: ${KOVO_AUTH0_WEB_CLIENT_ID}
      SECRET: 7c1e0a94b2d85f3660e1c79ad4283b5f7c1e0a94b2d85f3660e1c79ad4283b5f # made up; seals the app's own cookie
      BASE_URL: ${KOVO_APP_URL}
```

- The sign-in starts at `/login`, so that is the path of `--login-url`.
- An ID token needs a `nonce`, the scope `openid` and the form; the library sends all three. There is no access token with it.
- **The app's `SameSite=None` cookie comes with the form only when `secureAddress` is set** (`kovo guide lab-file`). Without it the
  library's second cookie does, one without `SameSite`, which the browser sends for two minutes: leave `legacySameSiteCookie` on. If the
  app says that its `auth_verification` cookie was not found, it was off or the sign-in took longer: set `secureAddress`, or start it again.

## What the tokens say

|                                 | In the lab, as at Auth0                                                                                                                                            |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Access token with an `audience` | A JWT for that API, good for 24 hours. With the scope `openid` its `aud` is a list: the API and `https://<domain>/userinfo`. `scope` holds only rights of that API |
| Access token without one        | A text the app cannot read, for `/userinfo` alone. An API refuses it: the app has to ask for the `audience`                                                        |
| ID token                        | For the app itself, good for 10 hours. `name`, `nickname`, `picture` and `updated_at` with the scope `profile`; `email` and `email_verified` with `email`          |
| Refresh token                   | Only with the scope `offline_access`. A renewal gives no new one                                                                                                   |

An API answers 401: compare the `audience` the app asks for with the one the API checks, and both with `apis`. Do not change the API's
check. The picture is a link to Gravatar, which the lab does not reach. Every ID token has a `sid`, the number of the sign-in: a renewal
keeps it, and the next sign-in has another one. An access token stays good for its day whatever happens to the
session: Auth0 means it that way, so it is no flaw of the app.

## Signing out

The app ends its own session and sends the browser to the tenant, which sends it back. `logoutUris` is Auth0's "Allowed Logout URLs", so
list what the app asks for: `@auth0/nextjs-auth0` and `express-openid-connect` return to the app's own address (`/`) unless its code says
otherwise. Write each one out: a `*` is not taken. The lab has no list for the whole tenant, so the app has to send its client id or an ID token.

- `/v2/logout` with `returnTo`: the path has to be the same to the letter, capitals too. The query and the part after `#` do not count.
- `/oidc/logout` with `post_logout_redirect_uri` and `state`, which the discovery document names: here **the query counts too**, so list
  the address with it. `id_token_hint` has to be an ID token of this app; an expired one is fine.
- Without an address the browser goes to the first one listed. Any other address gets a page with status 400 and no redirect: add it to
  `logoutUris` only if the app's own code sends browsers there.
- `/oauth/revoke` ends a refresh token of the client that asks. The access token stays good for its day, as at Auth0.

**The lab's tenant keeps no session of its own**, so after signing out nothing else has to end, and every sign-in asks for the account
again. It asks nobody to confirm signing out, and `logout_hint` and `federated` change nothing.

## A page that the tenant does not answer

The browser's console says "blocked by CORS policy", or the library says "Failed to fetch", and `kovo lab logs kovo-ext --json` has
`refused (204 origin_not_listed)`: the page has an address that no client has in its `redirectUris` or `webOrigins`.
If production allows it, add it to `webOrigins` of the client and boot again. A page may read `/oauth/token`, `/oauth/revoke`, `/userinfo` and what is under `/.well-known/`, without cookies
(`credentials: 'include'` reads nothing).

## What the lab does not have

- The rest of the Management API: clients, tickets, logs, bulk jobs, deleting an organization, and making or changing roles.
- **Company sign-in (connections, SCIM) and second factors.** Reading `guardian/factors` (all off), a user's `authentication-methods`
  (none) and an organization's `enabled_connections` (only the password store) works, and every other call about them, such as creating,
  switching on or enrolling, answers 404. So the app's pages for these open and show none, and what they change stays untested.
- The password store has the id `con_KovoLabUserStore` in every lab. If the app has the id of its default connection in a variable, to
  leave it out of a list, set the variable to that one.
- Auth0's own page to choose an organization.
- An access token without a code (`response_type` with `token`), `code id_token`, and answers after the `#` or to another window
  (`response_mode` `fragment` and `web_message`).
- Auth0's sign-in inside the app's own form (auth0.js, Lock, the password grant), sign-up, password reset and second factors on the
  hosted page, one sign-in for several apps, silent sign-in (`prompt=none` answers `login_required`), device sign-in, token exchange,
  DPoP, mTLS, PAR, HS256, company connections, log streams, limits on tries, and what the tenant's Actions do beside the role claim.

If the app needs one of these to sign in, tell the user that the scan covers only what a visitor without an account reaches. Else name
what stays untested; the ready message lists the main ones.

Every other address of the tenant answers 404. `kovo lab logs kovo-ext --json` shows each request that was refused, by its method and
path, without keys, codes or tokens; `<id>` stands for a value in the path. When the app called an address that the lab does not have
during `kovo persona test`, its answer names it (`data.missingTenantCalls`).

## What Kovo checks at every boot

Before the lab counts as ready, the tenant has to refuse forged tokens, a forged code, a wrong secret, an unknown client, a return address
and an API that are not listed, and a foreign address after signing out. One sign-in request has to end at Kovo's own page. With
`management`, a good token of the app's server has to read the users, and one that is altered, for another API or without the right must
not. Anything else fails the boot.
`data.credentialChecks` lists the checks; those with forged values are in the log too.
