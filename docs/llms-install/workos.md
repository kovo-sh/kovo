# An app that signs its users in with WorkOS (Kovo install guide reference)

Read this before you write the lab file when the app signs people in with WorkOS AuthKit (`@workos-inc/authkit-nextjs`, another
`authkit-*` library, `@workos-inc/node`, or `WORKOS_` variables). It belongs to step 4 of `kovo guide`; the lab file rules are in
`kovo guide lab-file`.

Kovo runs a strict copy of WorkOS's sign-in in the lab. The app stays as it is: it goes on calling WorkOS's address, and the lab leads
that to the copy. You only turn it on. Never write a service for it in the lab file. **Never use the user's own API key**, and never ask
for it: Kovo makes one for the lab.

**An app with `authkit-react` or `authkit-js` cannot be signed in to yet.** These sign in from the browser alone, and the copy has no
answer for that. Do not change the app for it, and do not add its accounts as tokens. Tell the user: "Kovo cannot sign in to this app yet,
because it signs its users in from the browser alone. The scan covers only what a visitor without an account reaches."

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
  WorkOS compares them to the letter, and so does the lab.
- `signOutUris` are the addresses a sign-out may lead to (`returnTo` in the app's code), written the same way. The first one is for a
  sign-out that names none. Without `signOutUris` that is the app's front page.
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
lab's sign-in page.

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
- In a container `handleAuth` may lead back to the wrong address. If the app has a setting for its `baseURL`, set it to `${KOVO_APP_URL}`.
- Do not add `depends_on` for the copy, and do not list `api.workos.com` under `externalServices`.

## What the lab does not have

- Apps that sign in from the browser alone (above), and signing up on WorkOS's page.
- A second factor, passkeys, Radar, limits on tries, sign-in on a device, single sign-on connections and Directory Sync.
- **Calls of the app's server other than those below.** An unknown one, such as `sendInvitation`, answers `404`. If the app needs one
  to show a page, tell the user.
- Widgets, the Admin Portal, AuthKit for MCP clients (`*.authkit.app`), fine-grained authorization, Vault, Pipes, feature flags and JWT
  templates.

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
- A user needs a password and `emailVerified: true` to sign in. The password has 10 characters or more, 72 bytes or fewer, and does not
  contain the address. WorkOS also refuses one that is easy to guess; the lab does not, so a password it takes may fail at WorkOS.
- Imported password hashes and domains of an organization are refused with `422`, and the log names the field.
- After a user is deleted, a membership deactivated or a session revoked, nobody can renew that session. A new role is in the next token.
- An account or organization of `.kovo/lab.json` that the app deleted is made again at the next boot.

## What Kovo checks at every boot

Before the lab counts as ready, an account of Kovo's own signs in, its token must fit the published key, and its renewal and a call of the
app's server must work. Then the copy has to refuse a wrong proof of an account, a made-up code, a code used twice or with a wrong
verifier, an unknown client, a made-up key, an address that is not registered, a made-up renewal token, a renewal after the sign-out and a
change to an organization the account is not in. One that is accepted, or one unclear answer, fails the boot. Kovo then removes its account.
`data.credentialChecks` lists the checks. After a change to `workos` in `.kovo/lab.json`, boot the lab again: a restart refuses it.
