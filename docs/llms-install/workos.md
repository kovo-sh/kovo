# An app that signs its users in with WorkOS (Kovo install guide reference)

Read this before you write the lab file when the app signs people in with WorkOS AuthKit (`@workos-inc/authkit-nextjs`, another
`authkit-*` library, `@workos-inc/node`, or `WORKOS_` variables). It belongs to step 4 of `kovo guide`; the lab file rules are in
`kovo guide lab-file`.

Kovo runs a strict copy of WorkOS's sign-in in the lab. The app stays as it is: it goes on calling WorkOS's address, and the lab leads
that to the copy. You only turn it on. Never write a service for it in the lab file. **Never use the user's own API key**, and never ask
for it: Kovo makes one for the lab.

**An app with `authkit-react` or `authkit-js` needs `secureAddress`**, because it signs in from the browser alone. Set it in
`.kovo/lab.json` (`kovo guide lab-file`, "When the app needs a secure address"), and go on as for any other app: Kovo's own browser signs
the accounts in. Tell the user that a person who opens such a lab in their own browser cannot sign in there yet. The lab does not have
WorkOS's cookies, so a page that is loaded anew may ask for the sign-in again.

## Turn it on in `.kovo/lab.json`

```json
{
  "workos": {
    "redirectUris": ["/callback"],
    "accounts": [
      {
        "email": "ada@app-a.test",
        "password": "lab-ada",
        "persona": { "tenant": "org-a", "privilege": "admin" }
      },
      { "email": "bob@app-b.test", "password": "lab-bob", "persona": { "tenant": "org-b" } }
    ]
  }
}
```

- `redirectUris` are the callback addresses of the app. A path is one on the app's address in the lab; a whole address stays as it is.
  WorkOS compares them to the letter, and so does the lab. An address of another service of the lab has the variable of that service for its host, as in
  `http://${KOVO_HOST_ADMIN}:4000` for service `admin`: that fits every folder, and a boot refuses any other variable there.
- `signOutUris` are the addresses a sign-out may lead to (`returnTo` in the app's code), written the same way. The first one is for a
  sign-out that names none. Without `signOutUris` that is the app's front page.
- `webOrigins` is WorkOS's list under "Configure CORS": whose pages may call it from the browser. Leave it out when only the app's own
  pages do. Else list every address with scheme, host and port, and `/` for the app's own: `["/", "http://${KOVO_HOST_ADMIN}:4000"]`. When
  a page is "blocked by CORS policy", `kovo lab logs kovo-workos --json` has a line with `origin_not_listed`: add the page's address if
  production allows it, and boot again.
- `clientId` only when the app has one in its code: copy it from there. It is public. Without it Kovo makes one.
- `apiHostname` only when the app calls WorkOS by a name of its own (`WORKOS_API_HOSTNAME`), such as `auth.app-a.test`.
- `accounts`, with made-up passwords. Kovo makes one organization for each `persona.tenant` and puts the account in it: `owner` and `admin`
  get the role `admin` there, all others `member`. An account without a tenant is in no organization. `firstName` and `lastName` are the
  person's name. `id` is the user id (`user_...`): give one when the app's seed has rows that belong to it. Without it Kovo makes one from
  the address, the same in every lab.
- `roles` when the app has other roles or asks for permissions: each role with its `slug`, with their permissions in `permissions`. List
  `admin` too if an account gets it, and name any other one as `role` of the account:
  `"roles": [{ "slug": "admin", "permissions": ["posts:write"] }, { "slug": "billing" }]`.
- `organizations` when the seed has rows with an organization's id: `[{ "id": "org_a", "name": "org-a" }]`. `persona.tenant` is then that
  name or id.

New `accounts` are made at the next boot; those there stay as they are. To change one, run `kovo lab down --json` (it deletes the lab's
data) and boot again. After the boot add them all with `kovo persona add --all-lab-accounts --json`. Kovo's own browser signs them in on the
lab's sign-in page, or on the app's own form (next section).

## An app with a sign-in form of its own

Look in the app's code for `authenticateWithPassword` or `authenticateWithMagicAuth`. An app that calls one of them shows its own form and
never leads to WorkOS's page. The lab answers these calls too. Say so in the block:

```json
{
  "workos": {
    "signInPage": "app",
    "redirectUris": ["/callback"],
    "passwordResetUrl": "/reset-password",
    "accounts": [
      {
        "email": "ada@app-a.test",
        "password": "lab-ada",
        "persona": { "tenant": "org-a", "privilege": "admin" }
      },
      { "email": "bob@app-b.test", "password": "lab-bob", "persona": { "tenant": "org-b" } }
    ]
  },
  "signIn": { "mail": [{ "email": "bob@app-b.test", "via": "mail-code" }] }
}
```

- `"signInPage": "app"` makes Kovo's browser use the app's form. Name its page when you add the accounts:
  `kovo persona add --all-lab-accounts --login-url '<data.origin>/login' --json`. Leave `signInPage` out when the app leads to WorkOS's
  page.
- `redirectUris` stays necessary. If the app has no callback address, write `/callback`: nothing leads there.
- `passwordResetUrl` is the app's page for a new password, which the mail of `createPasswordReset` leads to with `?token=...`. Without it
  the link leads to a small page of the lab. A new password ends all sessions of the account.
- **Sign-in with a mailed code** (`createMagicAuth`): list the account under `signIn.mail` too, as Bob above. Kovo then asks the app for a
  code and types the one from the mail. Leave `signIn.mail` out for accounts that use their password.
- All mail goes to the lab's mail catcher: `kovo lab mail --json` lists it. A code has six digits. It is good for 10 minutes and once, only
  the newest one counts, and after three wrong ones it is closed. Ask the app for a new one then.
- `"emailVerified": false` on an account makes the app ask for a mailed code after its password (`email_verification_required`). Use it only
  to try that step by hand: Kovo cannot sign such an account in with a password, and `--all-lab-accounts` leaves it out.

## An app that fills its own tables from WorkOS's events

Look in the app's code for `webhooks.constructEvent`, or a route that reads the header `workos-signature`, and then writes to the app's
database. Such an app knows no user, organization or member until WorkOS tells it, so its pages stay empty without the events. Say where
it takes them:

```json
{
  "workos": {
    "redirectUris": ["/callback"],
    "events": {
      "url": "http://web:3000/api/webhooks/workos",
      "types": ["user.created", "organization.created", "organization_membership.created"],
      "secretEnv": "WORKOS_WEBHOOK_SECRET"
    }
  }
}
```

- `url` is the address of that route inside the lab: a service of the lab file with its port.
- `types` are the events the route handles. The lab has `user.created`, `user.updated`, `user.deleted`, the same three of `organization` and
  of `organization_membership`, `session.created` and `session.revoked`.
- `secretEnv` is the variable the code reads the secret from. Kovo makes the secret in `.kovo/.env` once. Pass it to the service in the lab
  file: `WORKOS_WEBHOOK_SECRET: ${WORKOS_WEBHOOK_SECRET}`.

Once the app answers, the lab tells it of the organizations, users and memberships of `.kovo/lab.json`, in that order, and from then on of
every change. The boot warns (`sign_in_events_not_taken`) when the app did not take one of the first, with the app's answer. The usual causes
are a wrong path or port in `url`, another secret, and a route that fails. Fix it and boot again: Kovo sends those once more.
`kovo lab logs kovo-workos --json` has a line for each try. After a failed try the lab sends an event again, up to three times, so a later
one may arrive first, as at WorkOS.

## The app's settings in the lab file

```yaml
services:
  web:
    environment:
      WORKOS_API_KEY: ${KOVO_WORKOS_API_KEY}
      WORKOS_CLIENT_ID: ${KOVO_WORKOS_CLIENT_ID}
      WORKOS_COOKIE_PASSWORD: a-made-up-lab-password-of-32-or-more-characters
      NEXT_PUBLIC_WORKOS_REDIRECT_URI: ${KOVO_APP_URL}/callback
```

- Kovo makes the key and the client id once, in `.kovo/.env`, and fills in `${KOVO_APP_URL}`. With `clientId` in the block, write that id
  as `WORKOS_CLIENT_ID`: Kovo then makes none. Kovo refuses to boot a lab with another key or client id, since it may be the user's real
  one. Look in the env files of the app too.
- Next.js writes a `NEXT_PUBLIC_` variable into the app when it builds. If the build has a value for it, set the lab's value under
  `build.args` as well.
- **The wrong address after the sign-in:** the last address in the browser is `0.0.0.0` or `localhost`, and the page does not open. In a
  container `handleAuth` builds the address from the name that Next.js listens on. Its setting `baseURL` exists only in the app's code, so
  do not add it. Start Next.js with the name of its container instead, here for service `web`:
  `command: npx next start -H ${KOVO_HOST_WEB}`. It then answers under that name alone, so a `healthcheck` of the service has to ask
  `http://${KOVO_HOST_WEB}:3000` and not `localhost`.
- Do not add `depends_on` for the copy, and do not list `api.workos.com` under `externalServices`.

## What the lab does not have

- sign-up on the hosted page
- sign-in with Google and other providers. A button for it on the app's own form leads to a page that refuses it.
- invitations. `sendInvitation` and the other calls for them answer `404`.
- second factor, passkeys and Radar
- calls of the app's server other than those of its own sign-in forms and for users, organizations, memberships, roles and sessions.
  Another one, such as `sendVerificationEmail` or `verifyEmail`, answers `404`, and so does `organizations.listOrganizationRoles` of
  `@workos-inc/node` 8: WorkOS's description of its API no longer has that address. If the app needs one to show a page, tell the user.
- events other than those for users, organizations, memberships and sessions
- widgets and the Admin Portal
- Directory Sync and single sign-on connections
- AuthKit for MCP clients. Their host is `*.authkit.app`.
- fine-grained authorization, Vault, Pipes and feature flags
- JWT templates
- device sign-in
- limits on tries, other than three for a mailed code
- how easily a password is guessed, and every rule for one from a reset link. The lab takes any there, so a weak password that the app
  accepts is no finding.

The ready message of `kovo lab boot` lists this too, and the scan does not test it. Do not change the app for it: tell the user what stays
untested. `kovo lab logs kovo-workos --json` shows every call and its answer, without keys, tokens or addresses of people.

An access token stays good for up to 5 minutes after the sign-out, at WorkOS and in the lab. That is by design and no mistake of the app.

## The calls of the app's server that the lab has

With the lab's key, and answered as WorkOS does:

- **Users:** list, get (also by external id), create, update, delete. **Sessions:** list those of a user, revoke one.
- **Organizations:** list, get (also by external id), create, update, delete, without domains. **Memberships:** list, get, create, update,
  delete, deactivate, reactivate. **Roles:** list those of the environment and of an organization.
- **Audit log events** are taken and not kept, and no schema is checked.

What to know when the app or its seed uses them:

- A role must be one of `roles`, so list every role the app gives, `admin` too. A membership has one role.
- On the lab's own page a user signs in with a password and `emailVerified: true` alone. A password of `createUser` or `updateUser` has 10
  characters or more, 72 bytes or fewer, and does not contain the address. WorkOS also refuses one that is easy to guess; the lab does not,
  so a password it takes may fail at WorkOS.
- Imported password hashes and domains of an organization are refused with `422`, and the log names the field.
- After a user is deleted, a membership deactivated or a session revoked, nobody can renew that session. A new role is in the next token.
- An account or organization of `.kovo/lab.json` that the app deleted is made again at the next boot.

## What Kovo checks at every boot

Before the lab counts as ready, an account of Kovo's own signs in, its token must fit the published key, and its renewal and a call of the
app's server must work. Then the copy has to refuse a wrong proof of an account, a made-up code, a code used twice or with a wrong
verifier, an unknown client, a made-up key, an address that is not registered, a made-up renewal token, a renewal after the sign-out and a
change to an organization the account is not in. One that is accepted, or one unclear answer, fails the boot. Kovo then removes its account.
`data.credentialChecks` lists the checks. After a change to `workos` in `.kovo/lab.json`, boot the lab again: a restart refuses it.
