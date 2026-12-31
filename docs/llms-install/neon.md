# An app that uses Neon (Kovo install guide reference)

Read this before you write the lab file when the app keeps its data at Neon or signs people in with Neon Auth (`@neon/auth`,
`@neondatabase/auth`, `NEON_AUTH_`-like variables). It belongs to step 4 of `kovo guide`; the lab file rules are in `kovo guide lab-file`.

**Never point the lab at the user's real Neon project**, and never ask for its password or API key.

## The database

Neon is Postgres: run a plain `postgres` container with a `healthcheck` in the lab file and set the app's `DATABASE_URL` to it, without
`sslmode=require`. How the app connects decides whether that is enough:

- **An ordinary client** (`pg`, `postgres`, Prisma or Drizzle on one of them) works, and needs no `neon` block for it.
- **Neon's own driver** (`@neondatabase/serverless`) does not reach the container: it sends queries over HTTPS or a WebSocket, which
  Postgres does not answer. Look for a switch the app already has for local development that picks an ordinary client. If there is none,
  tell the user that Kovo cannot run this app yet. Never patch app code for it, and do not use Neon Local: it needs the user's API key.

## Neon Auth

Kovo runs it in the lab: Better Auth, which is what Neon runs, with Neon's settings, on the lab's own Postgres in the schema
`neon_auth`. The app keeps its library as it is. This is for apps whose own server talks to Neon Auth, as Next.js apps with
`@neon/auth/next/server` do.

**Kovo's own browser cannot sign in to such an app yet.** The app's cookies start with `__Secure-`, and a browser takes those only over
HTTPS, which a lab does not have. Do not change the app for it. Tell the user: "Kovo cannot sign in to this app yet. The scan covers only
what a visitor without an account reaches. Whether one user can reach the data of another stays untested."

Turn it on in `.kovo/lab.json`:

```json
{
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

- `database` is the lab's Postgres: the name of its service as the host, with the user, password and database of the lab file.
- Kovo makes `KOVO_NEON_COOKIE_SECRET` once, in `.kovo/.env`. `next build` wants a `NEON_AUTH_COOKIE_SECRET` too: give the image build any
  made-up text of 32 characters.
- `organizations`: set `true` when the app uses Neon's organizations. Each `tenant` is then one, with the tenant as its name and, in small
  letters with `-`, as its `slug`. The `privilege` `owner` or `admin` is also the role in it; every other one is `member`.
- `"role": "admin"` beside the email makes an account Neon's administrator of the whole app. `id` (a UUID) is for an app whose seed has
  rows with it. `name` and `emailVerified` (`false` when left out, as at Neon) may be given too.
- `trustedOrigins`: more addresses from which the app signs in, as listed at Neon. The app's address in the lab is in already.
- `signUp` can only be `true` and `confirmAddress` only `false` yet. If production differs, tell the user.
- An account that is there stays as it is. After a change to one, run `kovo lab down --json` (it deletes the lab's data) and boot again.

**Kovo sets the order.** Its service starts once the database is healthy, and everything else in the lab file waits for it, but for the
database and what that waits for. So a seed finds the accounts in `neon_auth."user"` and the organizations, by their `slug`, in
`neon_auth.organization`. Add no `depends_on` for it.

Kovo refuses to boot a lab with another `NEON_AUTH_BASE_URL`, which may be the user's real one, or with a database outside the lab.

The first boot gets the packages from npm (22 MB), once for all labs. `kovo uninstall --purge` removes them.

## Whose answer it is

**Answers with `x-neon-ret-request-id: kovo-lab-...` come from Better Auth and not from the app**, also when they come through the app's
`/api/auth`. `kovo lab logs kovo-neon --json` shows each by that number, without passwords, cookies or codes. Codes that Neon Auth mails are
in `kovo lab mail --to <address> --latest --json`.

A session cookie that was copied works at the app for up to 5 minutes after the sign-out. That is by design: the app's library keeps the
session for that long (`sessionDataTtl`). Do not call it a mistake of the app.

## What the lab does not have

Name what the app uses of this to the user as untested: pages that talk to Neon Auth directly (Vite, TanStack), the Data API, Realtime,
Functions and Object Storage, sign-in with Google, GitHub and others, mailed links, phone numbers, webhooks, Neon Auth as the provider for
other apps, limits on tries, the older Neon Auth (Stack Auth), and Neon's console and API.

## What Kovo checks at every boot

Two accounts of Kovo's own sign in, read their session, get a token that fits the published key, and one makes an organization. Then the
service has to refuse a wrong password, a made-up and an altered cookie, a session after its sign-out, a sign-in from a foreign address or
from none, an administrator's call by an ordinary account, and the reading of a foreign organization. One that is accepted, or one unclear
answer, fails the boot. Kovo then removes both accounts and the organization. `data.credentialChecks` lists the checks.
