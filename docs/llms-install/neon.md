# An app that uses Neon (Kovo install guide reference)

Read this before you write the lab file when the app keeps its data at Neon or signs people in with Neon Auth (`@neon/auth`,
`@neondatabase/auth`, `NEON_AUTH_`-like variables). It belongs to step 4 of `kovo guide`; the lab file rules are in `kovo guide lab-file`.

**Never point the lab at the user's real Neon project**, and never ask for its password or API key.

## The database

Neon is Postgres: run a plain `postgres` container with a `healthcheck` in the lab file, and name it in `.kovo/lab.json`:

```json
{ "neon": { "database": "postgres://app:lab@db:5432/app" } }
```

Give the app one address in the lab file, with the same user, password and database, and always with this host:

```yaml
services:
  web:
    environment:
      DATABASE_URL: postgresql://app:lab@ep-kovo-lab.us-east-1.aws.neon.tech/app?sslmode=require
```

**Every client takes this address**, as at Neon: Neon's own driver and each ordinary one (`pg`, `psql`, `drizzle-kit`, `prisma migrate`).
Kovo answers there and passes everything on to the container. The app's code stays as it is.

- **Leave out `channel_binding=require`**, which Neon's addresses often carry: with it an ordinary client cannot log in to the lab.
- **The lab is less strict than Neon in one thing**: it also takes an ordinary client without TLS, which Neon refuses with "connection is
  insecure". Keep `sslmode=require` in the address, and tell the user when an ordinary client of the app connects without it.
- The address of the container, `postgres://app:lab@db:5432/app` without `sslmode=require`, still works for ordinary clients. Use it for
  one that checks certificates with a store of its own and so refuses the lab's.
- **An app that calls `neon(process.env.DATABASE_URL)` at the top of a file needs the variable in the image build too**, since
  `next build` runs that file. Without it `@neondatabase/serverless` before 1.2.0 throws "No database connection string was provided", and
  Next.js stops with "Failed to collect page data". Pass the same address as `build.args`, and read it with `ARG DATABASE_URL` in the stage
  of the Dockerfile that builds. From 1.2.0 on only a query fails without it. The build reaches no database either way.

  ```yaml
  services:
    web:
      build:
        context: ..
        args:
          DATABASE_URL: postgresql://app:lab@ep-kovo-lab.us-east-1.aws.neon.tech/app?sslmode=require
  ```

- Leave off a switch the app has for local development that sets `neonConfig.fetchEndpoint` or `neonConfig.wsProxy`: the lab needs none.
- An error that starts with `Kovo refused` comes from the lab and says what to correct. Every other database error is Postgres' own.
  `drizzle-kit migrate` can fail without a word: the reason is in the log of the Postgres container.
- Each query over HTTPS takes a connection of Postgres for itself, and so does each WebSocket. When `kovo lab logs kovo-neon --json` says
  that the database has no connection free, start Postgres with more: `command: postgres -c max_connections=300`. That log has no line
  for a query that worked.

Kovo refuses to boot a `neon` lab whose Postgres has `POSTGRES_HOST_AUTH_METHOD: trust`, since that takes every password and Neon does
not. Never use Neon Local instead: it needs the user's API key.

## Neon Auth

Kovo runs it in the lab: Better Auth, which is what Neon runs, with Neon's settings, on the lab's own Postgres in the schema
`neon_auth`. The app keeps its library as it is. This is for apps whose own server talks to Neon Auth, as Next.js apps with
`@neon/auth/next/server` do.

Turn it on with `auth` in `.kovo/lab.json`, always together with `secureAddress`:

```json
{
  "secureAddress": true,
  "neon": {
    "database": "postgres://app:lab@db:5432/app",
    "auth": {
      "organizations": true,
      "accounts": [
        {
          "email": "ada@app-a.test",
          "password": "lab-ada-1",
          "persona": { "tenant": "org-a", "privilege": "admin" }
        },
        { "email": "bob@app-b.test", "password": "lab-bob-1", "persona": { "tenant": "org-b" } }
      ]
    }
  }
}
```

and set these two for the app in the lab file, as they stand here:

```yaml
services:
  web:
    environment:
      NEON_AUTH_BASE_URL: https://ep-kovo-lab.neonauth.us-east-1.aws.neon.tech/neondb/auth
      NEON_AUTH_COOKIE_SECRET: ${KOVO_NEON_COOKIE_SECRET}
```

- **`secureAddress` is part of it.** The app's cookies start with `__Secure-`, and a browser takes those only at a secure address. A page
  with Neon's browser library does not even load at another one. Without the setting the lab boots, but Kovo cannot sign in, and the
  ready message says so. Read what it changes for the app in `kovo guide lab-file`, "When the app needs a secure address".
- `database` is the lab's Postgres: the name of its service as the host, with the user, password and database of the lab file. The app's
  `DATABASE_URL` is the one above.
- Kovo makes `KOVO_NEON_COOKIE_SECRET` once, in `.kovo/.env`. `next build` wants a `NEON_AUTH_COOKIE_SECRET` too: give the image build any
  made-up text of 32 characters. It needs no `NEON_AUTH_BASE_URL`: neither `@neon/auth` nor `@neondatabase/auth` looks at it before the first
  request. When a check of the app's own stops the build without it, pass the address above in `build.args`.
- `organizations`: set `true` when the app uses Neon's organizations. Each `tenant` is then one, with the tenant as its name and, in small
  letters with `-`, as its `slug`. The `privilege` `owner` or `admin` is also the role in it; every other one is `member`.
- **After a sign-in no organization is active**, as at Neon, until the app or `POST /api/auth/organization/set-active` with
  `{"organizationId": "<id>"}` chooses one. A scan has to do that first, or it sees only "choose an organization".
- `"role": "admin"` beside the email makes an account Neon's administrator of the whole app. `id` (a UUID) is for an app whose seed has
  rows with it. `name` and `emailVerified` (without `confirmAddress` `false` when left out, as at Neon) may be given too.
- `trustedOrigins`: more addresses from which the app signs in, as listed at Neon. The app's address in the lab is in already.
  An address of another service of the lab has the variable of that service for its host, as in
  `http://${KOVO_HOST_ADMIN}:4000` for service `admin`: that fits every folder, and a boot refuses any other variable there.
- `confirmAddress`: set `true` when the user's Neon project has "Verify at Sign-up" on. A sign-in with a password then needs a confirmed
  address: without one it gets 403 `EMAIL_NOT_VERIFIED`, and a new code by mail. The accounts here have a confirmed one, but for those with
  `"emailVerified": false`, which `--all-lab-accounts` leaves out.
- `signUp` can only be `true` yet. If production differs, tell the user.
- An account that is there stays as it is. After a change to one or to `confirmAddress`, run `kovo lab down --json` (it deletes the lab's
  data) and boot again.

**Kovo sets the order.** Its service starts once the database is healthy, and everything else in the lab file waits for it, but for the
database and what that waits for. So a seed finds the accounts in `neon_auth."user"` and the organizations, by their `slug`, in
`neon_auth.organization`. Add no `depends_on` for it.

Kovo refuses to boot a lab with another `NEON_AUTH_BASE_URL`, which may be the user's real one, or with a database outside the lab.

The first boot gets the packages from npm (22 MB), once for all labs. `kovo uninstall --purge` removes them.

## Codes and links by mail

What Neon Auth mails goes to the lab's mail catcher: `kovo lab mail --to <address> --latest --json`. Sender and words are Kovo's own, not
Neon's. A code has six digits, is good for 5 minutes, three tries and one use. There are codes to sign in, to confirm an address and for a
new password.

**An app that signs in with a code.** Kovo types it into the app's own form. List each account twice in `.kovo/lab.json`, in
`neon.auth.accounts` as above (with a made-up password, also when the app asks for none) and with its `via`:

```json
{ "signIn": { "mail": [{ "email": "ada@app-a.test", "via": "mail-code" }] } }
```

Then add them all with `--all-lab-accounts` and the page that asks for the address as `--login-url`. When the app has passwords too, give
such an account `"emailVerified": true`: at the first sign-in by code Better Auth takes the password from one whose address was not
confirmed.

**A link for a new password** leads through the app's own `/api/auth` to the page the app names. The lab cannot open it in two cases, so
name it to the user as untested:

- The app has the library's route at another path than `/api/auth`.
- Its library is older than `@neon/auth` 0.10.0 or `@neondatabase/auth` 0.8.1-beta: the link then answers 404.

A code for a new password works in both. The sessions of the account stay after a new password. If "Revoke sessions on password reset" is
on in the user's project, tell the user that the lab does not have it.

## Whose answer it is

**Answers with `x-neon-ret-request-id: kovo-lab-...` come from Better Auth and not from the app**, also when they come through the app's
`/api/auth`. `kovo lab logs kovo-neon --json` shows each answer of Neon Auth by that number, without passwords, cookies, codes or links.

A session cookie that was copied works at the app for up to 5 minutes after the sign-out. That is by design: the app's library keeps the
session for that long (`sessionDataTtl`). Do not call it a mistake of the app.

## What the lab does not have

Name what the app uses of this to the user as untested: `authToken` of the driver (it calls a host that starts with `apiauth.`), the Data
API, a second database or project at Neon, queries that a page in the browser sends itself, pages that talk to Neon Auth directly (Vite,
TanStack), Realtime, Functions and Object Storage, sign-in with Google, GitHub and others, mailed links that sign in or confirm an
address, phone numbers, webhooks, Neon Auth as the provider for other apps, limits on tries, the older Neon Auth (Stack Auth), and Neon's
console and API.

## What Kovo checks at every boot

The driver's two ways and port 5432 each answer a query, and each has to refuse a wrong database password.

With `auth`, two accounts of Kovo's own sign in, read their session, get a token that fits the published key, and one makes an
organization. Then the service has to refuse a wrong password, a made-up and an altered cookie, a session after its sign-out, a sign-in
from a foreign address or from none, with `confirmAddress` one before the address is confirmed, an administrator's call by an ordinary
account, and the reading of a foreign organization. One that is accepted, or one unclear answer, fails the boot. Kovo then removes both
accounts and the organization. `data.credentialChecks` lists the checks.
