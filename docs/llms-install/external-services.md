# External services and vendors (Kovo install guide reference)

Read this before the lab file points the app at any third-party service: sign-in, email, payments, source hosting,
chat or any other vendor API. It belongs to step 4 of `kovo guide`; the lab
file rules are in `kovo guide lab-file`.

## The ladder: a fake first

Never let the lab call a real third-party service when a fake can answer. **Clerk is the exception:** when the app's users
sign in with Clerk, advise its test mode first, with a development app that Kovo creates, because the fake cannot sign anyone in
(see "Clerk: test mode first" below). Try these in order, per service:

1. **Sign-in and email: Kovo's own fakes.** `kovo lab boot` runs one mail catcher (SMTP `mock-smtp:2525`, no TLS and no
   login: leave the SMTP user and password unset) and one OpenID Connect sign-in provider (issuer `http://mock-idp:8080`)
   inside every lab. They are up before the app starts and stay up with the lab, so the app reaches them under these names
   while it seeds, while you test accounts and while a scan runs. Kovo's proofs rely on their records. Never add Emulate,
   Mailpit or any other fake for sign-in or email: one fake per service. Point outgoing email at the mail catcher; an app
   that sends through Resend's API uses the `resend` fake of step 2, which hands its mail to the same catcher. When
   the app signs in with Google, Microsoft or OpenID Connect, turn on `signIn` in the lab file (see "Sign-in with Google,
   Microsoft or OpenID Connect" below); until then the provider refuses every sign-in.
   Nobody receives the lab's email. To open a sign-up, invite or password-reset link, run `kovo lab mail --json`: it
   lists each message's sender, recipients, subject, time and links (the anchors of an HTML body and the URLs in a
   plain-text one, not its images or stylesheets). Add `--to <address>` for one recipient, and
   `--latest` for only the newest message with its text (for a code).
2. **Other vendor APIs: Emulate.** [Emulate](https://github.com/vercel-labs/emulate) fakes vendor APIs offline,
   inside the lab. Kovo allows only the Emulate services it can check for accepting bogus credentials: `github` (REST
   API and OAuth apps), `stripe`, `slack`, `clerk`, `aws` (Amazon S3 and S3-compatible object storage only; see "S3
   object storage" below) and `resend` (sending email; see "Email through Resend" below). For any other vendor, use
   step 3 or 4. Use Emulate only when the app's SDK can be pointed at it with config or env alone (a base URL or host
   setting); never patch app code. Supabase is not an Emulate service: Kovo runs its own images, Storage included. Read
   `kovo guide supabase`. Firebase, WorkOS and Auth0 are not either: read `kovo guide firebase`, `kovo guide workos` or
   `kovo guide auth0`. Better Auth is no service but a library in
   the app, so it needs no fake: read `kovo guide better-auth`.
3. **Anything else local: a stand-in container**, such as a database, when neither Kovo nor Emulate covers it. Object
   storage is not one of them: use the `aws` fake. For Neon and Upstash, see their sections below. For a vendor API that nobody fakes, you can write a
   small server yourself, when the app has a setting for the address:
   `kovo guide own-stand-ins` says when that is worth it and what it must do.
4. **Last resort: the real service in test mode.** Use test-mode keys in `.kovo/.env` and list the host in
   `.kovo/lab.json`. Never use anything a test could damage.
5. **None of these fits: leave the service out and name it** under `notCovered` in `.kovo/lab.json` ("Name what the lab does not
   have" in the lab-file page), so that Kovo reports it as untested.

Point the build at the fakes too. Values the framework inlines into client code (Next.js `NEXT_PUBLIC_*`) are fixed
at build time: pass those fake URLs and keys as `build.args` in the lab file (the Dockerfile reads them with `ARG`),
not only as runtime `environment`. The fakes do not run while images build; see "Build-time vendor calls" below.

## Sign-in with Google, Microsoft or OpenID Connect

List each provider the app signs in with under `signIn` in `.kovo/lab.json`, with the app's callback paths (or full
URLs) and the test accounts. Google:

```json
{
  "signIn": {
    "google": { "redirectUris": ["/auth/google/callback"] },
    "accounts": [
      { "email": "ada@app-a.test", "password": "lab-ada", "hd": "app-a.test" },
      { "email": "bob@app-b.test", "password": "lab-bob" }
    ]
  }
}
```

Microsoft, with roles and groups:

```json
{
  "signIn": {
    "microsoft": { "redirectUris": ["/signin-oidc"] },
    "accounts": [
      { "email": "ada@app-a.test", "password": "lab-ada", "roles": ["admin"], "groups": ["eng"] }
    ]
  }
}
```

Auth0 has a page of its own, because the app keeps its tenant's address: read `kovo guide auth0`.

For any other OpenID Connect provider (Okta, Keycloak), use `"oidc"` the same way and set the app's issuer to
`http://mock-idp:8080`. It is plain HTTP inside the lab: a client library that refuses an `http` issuer needs its own setting
that allows one. `"claimNames": { "roles": "roles", "groups": "https://app-a.test/groups" }` renames the role and
group claims; Google sends neither.

This provider's ID token is for the app: its `aud` is the client id. Its access token is for an API, so it never names the
client id by itself. If the app's API checks the `aud` of an access token, set `audience` to what it expects:

```json
{
  "signIn": {
    "oidc": {
      "redirectUris": ["/auth/callback"],
      "audience": "https://api.app-a.test",
      "scopes": ["orders:read"]
    },
    "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada" }]
  }
}
```

- `audience` is a text or a list. The token names it and `http://mock-idp:8080/userinfo`; without the setting, only the
  second. The word `"client"` stands for the app's client id: use it only if the app's real provider names that there.
- `scopes` lists the rights the app's real provider can give. A token gets `openid`, `profile`, `email` and
  `offline_access` when the app asks, and those listed here. Any other is left out, and `scope` in the token answer says what
  was given. List only what these users can get in production: the API believes a right the token names.
- `/userinfo` takes the access token and refuses the ID token.

The API answers 401 since an update of Kovo: set `signIn.oidc.audience` to the audience the API checks. Then run
`kovo lab boot --json` again. Do not change the API's check.

At Google and Microsoft the access token is for their own profile address and takes neither setting.

`kovo lab boot` makes up a client id and secret per provider in `.kovo/.env`. Give the app those, under the names it
reads: `GOOGLE_CLIENT_ID: ${KOVO_GOOGLE_CLIENT_ID}` in the lab file's `environment`. They are
`KOVO_GOOGLE_CLIENT_ID` / `_SECRET`, `KOVO_MICROSOFT_CLIENT_ID` / `_SECRET` / `_TENANT_ID` and `KOVO_OIDC_CLIENT_ID` /
`_SECRET`. Change nothing else for Google and Microsoft: inside the lab their real sign-in hosts lead to Kovo's fake (see
"Faked vendor hosts" below, also for the certificate a Java app needs), never to Google or Microsoft. A callback path is
taken on the lab app's origin (`data.origin`), so the app must build its callback URL from that origin too.

The fake covers the code flow: authorize, token, keys, userinfo or Graph `/v1.0/me`, and Google's `tokeninfo`.
Google's userinfo takes the access token as a bearer header or as `?access_token=`, not both at once. Google accounts
carry `email_verified`, `name`, `given_name`, `family_name`, `picture` (served inside the lab), `locale` and, with
`hd` set, `hd`. It does not cover Google One Tap, `response_mode=form_post` at Google, or other Google and Graph APIs (those
paths answer 404). The boot fails if the fake accepts a forged token, code or client, and stops the lab. If a sign-in comes back to the
app and then fails, read the app's own error with `kovo lab logs --json`. Do not name a service `kovo-ext`, `mock-idp`
or `mock-smtp`: those are Kovo's. To add the accounts to Kovo, see
`kovo guide test-accounts-more`.

At Microsoft the answer may come as a form (`response_mode=form_post`), with a code or, given a `nonce`, with an ID token. The lab is
plain HTTP, so **a `SameSite=None` cookie of the app does not come with that form**: unless its code says otherwise, ASP.NET Core
keeps its sign-in in such cookies alone, fails with "Correlation failed", and cannot be signed in to yet. Do not change the app for it;
tell the user.

## Emulate

Kovo writes `.kovo/emulate/` (a pinned `emulate@0.15.0` image behind Kovo's compatibility layer) on every
`kovo lab boot` once the seed below exists. Do not edit it; commit it with the rest of `.kovo/`. You write the seed
and the compose service.

Add the service to `lab.compose.yml` next to the app. Name the service `emulate`, list in `--service` only the
services the app uses, and mount the seed read-only:

```yaml
services:
  emulate:
    build: ./emulate
    command:
      [
        'start',
        '--host',
        '0.0.0.0',
        '--seed',
        '/cfg/emulate.config.json',
        '--service',
        'github,stripe',
      ]
    volumes:
      - ./emulate.config.json:/cfg/emulate.config.json:ro
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
    healthcheck:
      test:
        [
          'CMD',
          'node',
          '-e',
          "fetch('http://127.0.0.1:4001/rate_limit').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))",
        ]
      interval: 2s
      retries: 30
  app:
    build: ..
    env_file: .env
    environment:
      GITHUB_API_URL: http://emulate:4001
      STRIPE_API_URL: http://emulate:4009
    depends_on:
      emulate: { condition: service_healthy }
```

`kovo lab boot` refuses an `emulate` service (or one built from `.kovo/emulate/`) without `--host 0.0.0.0`, without
`--service`, or not seeded from a read-only `.kovo/emulate.config.json` in which every service sets
`strict_scopes: true`, or that lists a service other than `github`, `stripe`, `slack`, `clerk`, `aws` or `resend` in
`--service`.

Write the seed as JSON in `.kovo/emulate.config.json`. Kovo checks this file; it has no YAML parser, so a YAML seed is
refused. In it, **every service sets `"strict_scopes": true`**, a pinned `port` and
`"baseUrl": "http://emulate:<port>"`. Stripe also needs `api_keys` set to the fake key the app uses. A fake key that
only Emulate accepts is not a secret: write it in the lab file and the seed directly and keep it out of `.kovo/.env`
(`.env` is for real test-mode keys). Kovo refuses a lab whose committed files repeat a value from `.kovo/.env`.
Without `strict_scopes`, Emulate answers an unknown or bogus token as its first seeded user. That fabricates
cross-account access, which would be a false finding, so `kovo lab boot` refuses such a lab. Seed at least two users
per service (two personas), give Stripe objects explicit ids, and set OAuth `redirect_uris` to the app's exact
`http://app:<port>/...` callbacks. Every value in the seed is a made-up fake, never a real credential:

```json
{
  "github": {
    "port": 4001,
    "baseUrl": "http://emulate:4001",
    "strict_scopes": true,
    "users": [
      { "login": "alice", "name": "Alice Owner", "email": "alice@example.test" },
      { "login": "mallory", "name": "Mallory Other", "email": "mallory@example.test" }
    ],
    "oauth_apps": [
      {
        "client_id": "Iv1.labclient",
        "client_secret": "lab_fake_secret",
        "name": "Lab App",
        "redirect_uris": ["http://app:3000/callback/github"]
      }
    ]
  },
  "stripe": {
    "port": 4009,
    "baseUrl": "http://emulate:4009",
    "strict_scopes": true,
    "api_keys": ["sk_test_emulated"],
    "products": [{ "id": "prod_lab", "name": "Lab Widget" }],
    "prices": [
      { "id": "price_lab", "product_name": "Lab Widget", "currency": "usd", "unit_amount": 1500 }
    ]
  }
}
```

Point the app at Emulate through its own settings where it has them: Octokit `baseUrl`, the OAuth authorize and
token URLs, or the SDK's base URL env var. stripe-node has no base-URL env var, and needs none: Kovo routes the API
host of every vendor it fakes to Emulate inside the lab (see "Faked vendor hosts" below), so an app that calls
`https://api.stripe.com` reaches the fake unchanged. Emulate also seeds extra default users (`admin`, `ghost`); they
are not app data.

Slack: add `slack` to `--service` and this block to the seed. The bot token and the OAuth app share one bot user
(`bot_id`, `bot_user_id`); a token's `user_id` takes a user id or a seeded user's `name`. A token without `scopes` gets
every common bot scope; list `scopes` to match the app's real ones:

```json
{
  "slack": {
    "port": 4003,
    "baseUrl": "http://emulate:4003",
    "strict_scopes": true,
    "team": { "name": "Lab Workspace", "domain": "lab-workspace" },
    "users": [
      { "name": "alice", "real_name": "Alice Owner", "email": "alice@example.test" },
      { "name": "mallory", "real_name": "Mallory Other", "email": "mallory@example.test" }
    ],
    "channels": [{ "name": "lab-alerts", "topic": "Lab alerts" }],
    "oauth_apps": [
      {
        "client_id": "12345.67890",
        "client_secret": "lab_fake_secret",
        "app_id": "A000000010",
        "bot_id": "B000000010",
        "bot_user_id": "U000000010",
        "name": "Lab App",
        "redirect_uris": ["http://app:3000/callback/slack"],
        "scopes": ["chat:write", "channels:read", "users:read"]
      }
    ],
    "tokens": [
      {
        "token": "xoxb-lab-bot",
        "type": "bot",
        "user_id": "U000000010",
        "app_id": "A000000010",
        "bot_id": "B000000010",
        "bot_user_id": "U000000010"
      },
      { "token": "xoxp-lab-alice", "type": "user", "user_id": "alice" }
    ]
  }
}
```

Give the app the seeded values under its own variable names (for example `SLACK_BOT_TOKEN: xoxb-lab-bot`). Slack's SDKs
read no base-URL env var and need none: Kovo routes `https://slack.com`, both `/api/*` and the `/oauth/v2/authorize`
page, to the fake. If the app has its own setting for the API URL, `http://emulate:4003/api/` works too (it is
`slackApiUrl` in `@slack/web-api`, `base_url` in Python's `slack_sdk`). Slack ids of seeded users and channels are
new in every new lab (after `kovo lab down`, or when the seed changed): use a channel's name, or the built-in `general` (`C000000001`) when the app needs a fixed channel id.
Incoming webhooks use another host, `hooks.slack.com`, which Kovo does not route: point the app's webhook URL setting at
the built-in `http://emulate:4003/services/T000000001/B000000001/X000000001`, which posts to `general`. In a lab without
`github`, the healthcheck above fetches `http://127.0.0.1:4003/_kovo/health` instead.

### S3 object storage

Add `aws` to `--service`, list the app's buckets in the seed, and list what the app uses in `.kovo/lab.json`:

```json
{
  "aws": {
    "port": 4007,
    "baseUrl": "http://emulate:4007",
    "strict_scopes": true,
    "region": "us-east-1",
    "s3": { "buckets": [{ "name": "app-a-uploads" }] }
  }
}
```

```json
{ "vendors": { "aws": { "uses": ["s3_objects", "s3_presigned_urls"] } } }
```

`kovo lab boot` then makes up one access key in `.kovo/.env`, once. Pass it to the `emulate` service, and to the app under
the names the app reads:

```yaml
services:
  emulate:
    environment:
      KOVO_S3_ACCESS_KEY_ID: ${KOVO_S3_ACCESS_KEY_ID}
      KOVO_S3_SECRET_ACCESS_KEY: ${KOVO_S3_SECRET_ACCESS_KEY}
  app:
    environment:
      AWS_ACCESS_KEY_ID: ${KOVO_S3_ACCESS_KEY_ID}
      AWS_SECRET_ACCESS_KEY: ${KOVO_S3_SECRET_ACCESS_KEY}
      AWS_REGION: us-east-1
```

An app that uses Amazon S3 needs no endpoint setting: Kovo routes `s3.amazonaws.com`, the seed region's
`s3.<region>.amazonaws.com` and each seeded bucket's own host under both to the fake (see "Faked vendor hosts" below). For
an app that needs an endpoint setting (`AWS_ENDPOINT_URL`, `S3_ENDPOINT`):

- When browsers upload or download with presigned URLs, set it to `https://s3.<region>.amazonaws.com`: the URL the app
  hands out must open in Kovo's browser too, which reaches the fake by that name.
- Otherwise `http://emulate:4007` also works, with the app's path-style setting on (`forcePathStyle`,
  `S3_USE_PATH_STYLE`): `<bucket>.emulate` does not resolve.

The fake checks every signature as S3 does (Signature V4, and boto3's older presigned URLs) and refuses unknown keys,
expired URLs and unsigned reads. Set `"public_read": true` on a bucket only when the real one is public; an object the app
uploads with the `public-read` ACL is readable without a signature. Browser uploads pass CORS from any origin. The seed
makes empty buckets, so seed files through the app. In a lab without `github`, use
`fetch('http://127.0.0.1:4007/_kovo/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))` as the healthcheck. Kovo's
layer answers `/_kovo/health` on every service's port, needs no credential there and logs nothing; an unsigned request to `/`
would log a refusal at every check and flood `kovo lab logs`.

### Cloudflare R2

R2 speaks the S3 API at `https://<account id>.r2.cloudflarestorage.com`, with region `auto`
([Cloudflare's page](https://developers.cloudflare.com/r2/api/s3/api/)). So use the `aws` fake above, with the app's R2 buckets in
the seed and `KOVO_S3_ACCESS_KEY_ID` / `KOVO_S3_SECRET_ACCESS_KEY` under the names the app reads. Nobody has tried an R2 app in a
lab yet; this is read from Kovo's own code and Cloudflare's documents:

- **The app has a setting for the address** (such as `R2_ENDPOINT`): set it as the endpoint setting above. The fake checks a
  signature with the region the app signed for, so `auto` can stay.
- **The address is fixed in the code**, or built there from an account id: Kovo does not route `r2.cloudflarestorage.com`, so the
  lab blocks those calls and lists the host in `data.blockedHosts`. Uploads, downloads and presigned URLs do not work; the rest of
  the app can still be tested. Tell the user. The other way is a real test bucket of theirs (step 4 of the ladder), never one with real data.
- **A Worker binding** (`env.BUCKET.put(...)`) and a public bucket address (`r2.dev` or the app's own domain) are not the S3 API:
  the fake serves neither.
- The fake is S3, not R2: it takes calls R2 refuses, such as object versions and the `public-read` ACL. Do not report from the lab that those
  work on R2.

### Email through Resend

For an app that sends mail with Resend (its SDK or `https://api.resend.com`), add `resend` to `--service`, add this block to
the seed, and list what the app uses in `.kovo/lab.json`:

```json
{ "resend": { "port": 4008, "baseUrl": "http://emulate:4008", "strict_scopes": true } }
```

```json
{ "vendors": { "resend": { "uses": ["emails"] } } }
```

`kovo lab boot` then makes up one API key in `.kovo/.env`, once. Pass it to the `emulate` service, and to the app under the
name the app reads, usually `RESEND_API_KEY`:

```yaml
services:
  emulate:
    environment:
      KOVO_RESEND_API_KEY: ${KOVO_RESEND_API_KEY}
  app:
    environment:
      RESEND_API_KEY: ${KOVO_RESEND_API_KEY}
```

The app needs no other setting: Kovo routes `api.resend.com` to the fake (see "Faked vendor hosts" below). The fake refuses
every other key. Each email it accepts goes to the lab's mail catcher, so `kovo lab mail --json` lists it with its links
like mail sent over SMTP. The app may send from any domain. In a lab without `github`, use
`fetch('http://127.0.0.1:4008/_kovo/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))` as the healthcheck.

Never give a lab service a dotted name that looks like a public host: no network alias, `hostname`,
`container_name` or service name such as `api.stripe.com`, `github.com` or `my-app.clerk.accounts.dev`. Kovo's server
joins the lab network and would resolve that name to your container too. `kovo lab boot` refuses any dotted name
unless it ends in `.test`, `.internal` or `.localhost` (for example `stripe.lab.test`); a name without a dot, such as
`emulate`, is always fine. A hardcoded host of a vendor Kovo fakes needs nothing (Kovo routes it); for any other
hardcoded host with no setting to change it, use step 4 of the ladder for that service.

After the app answers, `kovo lab boot` checks every service in `--service` from Kovo's own container on the lab
network: it sends a random credential Kovo never seeded, shaped like the vendor's keys, to a route that needs one
(`github` `GET /user`, `stripe` `GET /v1/customers`, `slack` `POST /api/auth.test`, `clerk` `GET /v1/users`, `aws`
`GET /` signed with a made-up key and with the lab's key id and a made-up secret, `resend` `POST /emails` with a made-up
key and with no key). Only a 401 or 403 (for Slack, `invalid_auth`) passes. A service that answers 2xx accepts any credential, so every
cross-account finding against it would be made up: the boot fails (`data.stage` `health`) and names the service. Any
other answer, or no answer, also fails the boot. A service Kovo cannot check is refused before the lab starts.

Clerk: `CLERK_API_URL` points the backend SDK at Emulate. The publishable key encodes the host of the frontend API, so
encode a dotted lab name (such as `clerk.lab.test`) and add it as a network alias of the `emulate` service
(`networks: { default: { aliases: [clerk.lab.test] } }`); never encode a real Clerk host. Repos sometimes commit a
real Clerk key in `.env`: set both keys explicitly in the lab file (build args and `environment`) so the fakes win.

What the app stores at a stand-in (customers and subscriptions, files, repositories, messages, users, issued tokens) stays
when the lab or the computer restarts, as the app's database does, and `kovo lab down` deletes it. It is in a volume of the
lab, `kovo-stand-in-data-<service>`, that only the sidecar's own user may read. Three things to know:

- A service starts empty again when its part of `.kovo/emulate.config.json`, or `tokens` there, changed: the saved data belongs to the old seed.
- The warning `lab_stand_in_data_lost` after a boot or a restart names a stand-in that started empty, or that could not save the last
  changes before it stopped, and the pages of the app that may fail. The app's database may still hold ids that the
  stand-in no longer knows: `kovo lab down --json`, then `kovo lab boot --json`, starts both clean. A sidecar with an
  image of your own always starts empty.
- Clerk's fake signs with a new key at every start: a user who signed in before it has to sign in again.

A restart checks again that every stand-in refuses made-up credentials (`data.credentialChecks`), on the data it kept. Do not
rebuild or restart it while Kovo is scanning (`docker compose up --build app` recreates it too; add `--no-deps`).

## Neon (Postgres)

Kovo has no Neon fake. Run a plain `postgres` container in the lab file and set the app's `DATABASE_URL` to it. How the app connects
decides whether that is enough; look at its database client. This is read from Neon's documents, and nobody has tried it in a lab yet:

- **An ordinary Postgres client** (`pg`, `postgres`, Prisma or Drizzle on one of them): works, because Neon is Postgres. Drop `sslmode=require` from
  the URL: the plain container has no TLS.
- **Neon's own driver** (`@neondatabase/serverless`): does not reach the container. `neon()` sends each query over HTTPS to
  `https://<host>/sql`, and `Pool` and `Client` use a WebSocket at `<host>/v2`; Postgres answers neither. Look for a switch the
  app already has for local development that picks an ordinary client.
- Neon's guide for [local development](https://neon.com/guides/local-development-with-neon) puts a community proxy
  (`local-neon-http-proxy`) before Postgres. The driver must then be told its address in code (`neonConfig.fetchEndpoint`, `wsProxy`,
  `useSecureWebSocket`), so it helps only an app that already does that. Never patch app code for it.
- Neon Local (`neondatabase/neon_local`) is no stand-in: it is a proxy to a branch in Neon's cloud and needs the user's API key.

## Upstash (Redis)

Kovo has no Upstash fake. An app that uses an ordinary Redis client (`ioredis`, `redis`) needs only a `redis` container. An app that
uses `@upstash/redis` speaks REST, so put a REST front before Redis, as many apps do in their own development setup and as
[Upstash's page](https://upstash.com/docs/redis/sdks/ts/developing) shows. Reuse the app's own compose services when it has them. Nobody has tried
this in a lab yet:

```yaml
services:
  redis:
    image: redis:<version>
  redis-rest:
    image: hiett/serverless-redis-http:<version>
    environment:
      SRH_MODE: env
      SRH_TOKEN: lab_fake_token
      SRH_CONNECTION_STRING: redis://redis:6379
    depends_on: [redis]
  app:
    environment:
      UPSTASH_REDIS_REST_URL: http://redis-rest:80
      UPSTASH_REDIS_REST_TOKEN: lab_fake_token
```

The front is a community project that aims to match Upstash; test what the app uses of it (rate limits, pipelines). It covers Redis only:
Upstash's other services (QStash, Vector, Workflow) are other APIs, which it does not serve.

## Firebase

**Sign-in:** Kovo runs a strict copy of Firebase's sign-in service. Turn it on as `kovo guide firebase` says, and leave the `auth`
emulator out.

**Firestore**, when only the app's pages ask it, or its server (`firebase-admin`, `google-cloud-firestore`, `firebase/firestore` or REST):
Kovo runs it, see "Firestore" in `kovo guide firebase`.

**Firestore in any other way, the Realtime Database, Storage and Functions:** Kovo has nothing for them yet. Run Google's [Firebase
Emulator Suite](https://firebase.google.com/docs/emulator-suite) as a container in the lab, without `auth`. These rules come from the labs
of two real apps and from Google's documents:

- **Use a project id that starts with `demo-`** (such as `demo-app-a`), for the emulators and in the app's Firebase settings, `projectId`
  of the `firebase` block included. Such a project has nothing real behind it, so the emulators stay offline.
- **Make every emulator listen on `0.0.0.0`** (`"host": "0.0.0.0"` for each one under `emulators` in `firebase.json`). Otherwise only
  its own container reaches it.
- **Load the app's own rules files**, the ones its `firebase.json` names for `firestore`, `database` and `storage`. An emulator without
  rules lets everybody read and write everything, so a scan would test nothing of the app.
- **The Realtime Database is named `<project>-default-rtdb`**, such as `demo-app-a-default-rtdb`. A database of any other name has no
  rules at all. Use that name wherever the app or the seed names the database (`?ns=` in its URL).
- **Put what the emulators download into the image** while it builds: the running lab cannot reach the internet.
- **Give each emulator a health check** and let the app and the seed wait for all of them (`condition: service_healthy`).
- **Save the data regularly** to a named volume (`firebase emulators:export <folder> --force`) and start with `--import=<folder>`. Do not
  rely on `--export-on-exit` alone: a computer restart ends the emulators before they save.

Point the app at the emulators with the settings it already has. The Admin SDKs read `FIRESTORE_EMULATOR_HOST` and
`FIREBASE_DATABASE_EMULATOR_HOST`, as host and port without `http://`. In the browser, the app's own code has to call
`connectFirestoreEmulator` and `connectDatabaseEmulator`, with addresses Kovo's browser can open: the service's name in the lab file,
never `localhost`. Never set `FIREBASE_AUTH_EMULATOR_HOST`: the `auth` emulator accepts tokens that nobody issued, so a test with one
proves nothing about the real app, and Kovo refuses a lab that has it beside the `firebase` block.

**What does not work yet:** Kovo's own browser cannot sign in to an app whose page needs Firestore or the Realtime Database. `kovo guide
firebase` says what to tell the user then.

## WorkOS

**Sign-in with AuthKit:** Kovo runs a strict copy of WorkOS's sign-in. Turn it on as `kovo guide workos` says. Kovo has nothing for the
rest of WorkOS (Directory Sync, Admin Portal, Vault and others): name what the app uses of it under `notCovered`.

## A second address of the app

An app may answer at more than one address of its lab: the pages in one container, an API or a sign-in service in another. Scans test
only the addresses the project has. `kovo lab boot` adds a second one by itself when a setting in the lab file (`environment` or
`build.args`) names its URL and the container is built from the app's folder, with a Dockerfile of the app or the one its main container
uses. It adds the container under a name that only this lab has (`http://shop-0123abcd-api:4000` for `http://api:4000`).
`warnings` says so (`lab_address_added`), or why it could not (`lab_address_not_added`). When a page calls the plain name from the
browser, write the added address in the lab file instead, or that call fails in a scan. Add the address of any other container of the
lab, such as a ready-made sign-in service, yourself:

```sh
kovo lab address http://auth:9000 --json
```

It starts no scan. Use the service's name in the lab file and the port it listens on, or better the name that only this lab has, which the
answer gives. Take the plain name only when the app's own code has it fixed: another lab can have it too, and Kovo then runs only one of the
two labs, and starts no scan while the name could lead to the other. The message names the lab to stop. Kovo takes only
the lab's own containers, never one of its fakes and nothing outside the lab. Do not add a stand-in for another company's service: its
flaws are not the app's.

## Vendor choice: fake, test mode or off

For each vendor Kovo fakes (`github`, `stripe`, `slack`, `clerk`, `aws`, `resend`), list in `.kovo/lab.json` `"vendors"` the features
the app code calls:

```json
{ "vendors": { "stripe": { "uses": ["checkout_sessions", "subscriptions"] } } }
```

Fill `uses` from the app code yourself with the ids in the table below; use `other` for a call no feature id names. If
an id is wrong, `kovo lab boot --json` refuses the file and lists the vendor's feature ids. Leave out `use` and `decidedBy`: Kovo
records them. When every listed feature works through Kovo's fake, the boot records `"use": "fake"` and does not ask;
the ready message says so in one line (`Stripe: using Kovo fake; ask to use your test account instead`), and
`data.vendors` lists each vendor with the features the lab does not test.

| Vendor   | Feature id               | Covers                                                      | Kovo's fake                                                          |
| -------- | ------------------------ | ----------------------------------------------------------- | -------------------------------------------------------------------- |
| `github` | `users`                  | User profiles and the signed-in user                        | works                                                                |
| `github` | `repos`                  | Repositories and their contents                             | works                                                                |
| `github` | `issues`                 | Issues, comments and labels                                 | works                                                                |
| `github` | `pulls`                  | Pull requests and reviews                                   | works                                                                |
| `github` | `orgs`                   | Organizations, teams and members                            | works                                                                |
| `github` | `webhooks`               | Repository and organization webhooks                        | works                                                                |
| `github` | `oauth`                  | OAuth app sign-in and token exchange                        | works                                                                |
| `github` | `other`                  | Any other GitHub call                                       | lacks: not checked against the fake                                  |
| `stripe` | `customers`              | Create, read, update and list customers                     | works                                                                |
| `stripe` | `payment_intents`        | One-time payments with PaymentIntents                       | works                                                                |
| `stripe` | `checkout_sessions`      | Checkout Sessions and the hosted Checkout page              | works                                                                |
| `stripe` | `one_time_prices`        | Products and one-time prices                                | works                                                                |
| `stripe` | `inline_prices`          | `price_data` in Checkout, subscriptions and schedules       | works                                                                |
| `stripe` | `expand`                 | The `expand` parameter on any call                          | works                                                                |
| `stripe` | `customer_search`        | `/v1/customers/search`                                      | works                                                                |
| `stripe` | `recurring_prices`       | Prices with `recurring` (plans)                             | works                                                                |
| `stripe` | `subscriptions`          | Create, change and cancel subscriptions                     | works                                                                |
| `stripe` | `subscription_schedules` | Planned subscription changes in phases                      | works                                                                |
| `stripe` | `invoices`               | List, finalize, pay and void invoices                       | works                                                                |
| `stripe` | `invoice_payments`       | The payments recorded on an invoice                         | works                                                                |
| `stripe` | `payment_methods`        | Attach, detach, list and set default                        | works                                                                |
| `stripe` | `billing_portal`         | Portal sessions and the hosted portal page                  | works                                                                |
| `stripe` | `webhooks`               | Signed webhook events sent to the app                       | works                                                                |
| `stripe` | `test_clocks`            | Moving billing time forward                                 | works                                                                |
| `stripe` | `account`                | The `/v1/account` lookup                                    | works                                                                |
| `stripe` | `payment_links`          | Payment Links                                               | lacks: no Payment Links API or page                                  |
| `stripe` | `invoice_items`          | Invoice items, and invoices the app creates itself          | lacks: no invoice items, and no invoice the app creates itself       |
| `stripe` | `subscription_items`     | The `/v1/subscription_items` calls                          | lacks: only the `items` of a subscription                            |
| `stripe` | `quotes`                 | Quotes                                                      | lacks: no Quotes API                                                 |
| `stripe` | `other`                  | Any other Stripe call                                       | lacks: not checked against the fake                                  |
| `slack`  | `chat`                   | Post, update and delete messages (`chat.*`)                 | works                                                                |
| `slack`  | `conversations`          | Channels, DMs, members and history                          | works                                                                |
| `slack`  | `users`                  | User lookups and profiles (`users.*`)                       | works                                                                |
| `slack`  | `oauth`                  | "Add to Slack" install (OAuth v2)                           | works                                                                |
| `slack`  | `events_api`             | Events Slack sends to the app                               | lacks: no Events API delivery to a request URL                       |
| `slack`  | `other`                  | Any other call, such as incoming webhooks or OpenID sign-in | lacks: not checked against the fake                                  |
| `clerk`  | `users`                  | Backend API users                                           | works                                                                |
| `clerk`  | `organizations`          | Organizations, members and invitations                      | works                                                                |
| `clerk`  | `oauth`                  | OAuth sign-in with Clerk as the provider                    | works                                                                |
| `clerk`  | `session_tokens`         | Checking session tokens (`verifyToken`)                     | lacks: minted session tokens fail verifyToken                        |
| `clerk`  | `frontend_api`           | Sign-in widgets and browser SDKs                            | lacks: no Frontend API for the browser widgets                       |
| `clerk`  | `webhooks`               | Clerk events sent to the app                                | lacks: no Svix webhook delivery                                      |
| `clerk`  | `other`                  | Any other Clerk call                                        | lacks: not checked against the fake                                  |
| `aws`    | `s3_objects`             | S3 objects: put, get, copy, delete, list, ranges, metadata  | works                                                                |
| `aws`    | `s3_multipart`           | S3 multipart uploads                                        | works                                                                |
| `aws`    | `s3_presigned_urls`      | Presigned S3 URLs, also from the browser                    | works                                                                |
| `aws`    | `s3_post_uploads`        | Browser form uploads with a signed policy (presigned POST)  | works                                                                |
| `aws`    | `s3_versioning`          | S3 bucket versioning: object versions and delete markers    | works                                                                |
| `aws`    | `s3_bucket_settings`     | Bucket policy, CORS, lifecycle and tag calls                | lacks: bucket policy, CORS, lifecycle and tags answer NotImplemented |
| `aws`    | `other`                  | Any other AWS call, such as SQS, SES or Cognito             | lacks: not checked against the fake                                  |
| `resend` | `emails`                 | Send one email (`emails.send`, `POST /emails`)              | works                                                                |
| `resend` | `emails_batch`           | Send up to 100 emails in one call (`batch.send`)            | works                                                                |
| `resend` | `attachments`            | Files sent with an email as `content`, also inline images   | works                                                                |
| `resend` | `attachments_from_url`   | Files given by URL (`path`)                                 | lacks: an attachment given by `path` is refused                      |
| `resend` | `scheduled_emails`       | Sending later (`scheduled_at`)                              | lacks: an email with `scheduled_at` is refused                       |
| `resend` | `templates`              | Templates stored at Resend                                  | lacks: no stored templates, so an email with `template` is refused   |
| `resend` | `emails_read`            | Get, list, update or cancel sent emails                     | lacks: sent mail is read with `kovo lab mail`, not through the API   |
| `resend` | `domains`                | Sender domains                                              | lacks: no domain calls, and mail from any sender domain is accepted  |
| `resend` | `contacts`               | Contacts, segments, topics and broadcasts                   | lacks: no contacts, segments, topics or broadcasts                   |
| `resend` | `webhooks`               | Resend events sent to the app                               | lacks: no delivery events or inbound mail                            |
| `resend` | `other`                  | Any other Resend call                                       | lacks: not checked against the fake                                  |

Kovo's Stripe fake runs subscriptions, invoices, subscription schedules, test clocks, Checkout and the billing portal,
and signs its webhooks the way Stripe does. If the app verifies Stripe webhooks, set
`"webhookSecretEnv": "STRIPE_WEBHOOK_SECRET"` (the variable the app reads) in `vendors.stripe`: Kovo writes a
`whsec_` secret into `.kovo/.env` once. Then pass that same variable to the app and to the `emulate` service
(`STRIPE_WEBHOOK_SECRET: ${STRIPE_WEBHOOK_SECRET}`), and in the seed's `stripe` block list the app's handler as
`"webhooks": [{ "url": "http://app:<port>/<path>", "secret_env": "STRIPE_WEBHOOK_SECRET" }]`. If the app never
verifies them, give only the `url`: Kovo signs with a secret it makes up.

To test paid features, seed the app's plan as a price with `"recurring": { "interval": "month" }` and the price id the app
uses, then give one test account the plan with `kovo persona subscribe` (see "Give one account a paid plan" in
`kovo guide test-accounts-more`). It works only with Kovo's fake:
in a lab on the user's own Stripe test account Kovo refuses, because it would create customers and subscriptions there
and Stripe cannot send webhooks into the lab.

Otherwise the boot answers `needs_human` with one question per vendor in `data.vendorQuestions`: Kovo's fake (and
what it lacks), the vendor's test mode, or off, with a recommendation. Relay each question to the user as written and
wait. Run the command of the option they pick, `kovo lab vendor <name> --use fake|test|off`, then boot again. Never
pick test mode for the user, and never ask for a key in chat: `--use test` asks the user for the test key at a hidden
prompt in their own terminal (it refuses live keys), saves it to `.kovo/.env` and lists the vendor hosts under
`externalServices`, so the user runs that command themselves.

## Clerk: test mode first

When the app signs users in with Clerk, advise test mode, not the fake: Kovo's Clerk fake has no Frontend API, so the app's
sign-in widgets cannot work through it. In test mode the lab runs on a real Clerk development app. Kovo creates one by itself, and
nobody needs a Clerk account. List `frontend_api` in `uses`, and `organizations` when the app uses Clerk's; the boot then asks
the user, with test mode recommended. `kovo lab vendor clerk --use test` needs no key typed, so you may run it yourself once the
user picks it.

- **It needs** internet: the app and Kovo's sign-in browser call Clerk. Without it nobody can sign in, also in a lab that ran
  before. When `kovo persona test` says that Clerk's address does not answer, check the connection of the computer, not the app.
- **It covers** sign-in with an email and a password, on a page of the app or on Clerk's hosted page, the session tokens, users and
  organizations. A Clerk session token lives 60 seconds. During a scan Kovo keeps the page of each sign-in open, where Clerk's own library
  renews the token; when the page cannot, Kovo signs in again. Do nothing about it.
- **It does not cover** sign-in with Google or another provider, nor every webhook: Clerk cannot deliver them into the lab. Kovo itself
  tells the app about the users, organizations and memberships it makes (below); a handler for deletions, sessions, invitations or changes
  made in Clerk's own dashboard is not tested. Clerk also limits how fast accounts sign in: 5 sign-ins started in 10 seconds. Test the
  accounts in one command, not in several at once.
- **An old Clerk library:** a new Clerk app refuses the sign-in page of an app with `@clerk/nextjs` 4, 5 or 6
  (`clerk_js_outdated`). When the app's lockfile names one, or without a lockfile its `package.json` allows no newer one, the
  question about Clerk says so, and `kovo lab boot` stops before it creates anything and asks for the
  user's own Clerk development keys, because their Clerk app still takes the old library: the user runs
  `kovo lab vendor clerk --use test` in their own terminal and types both keys. Upgrading the library works too.

**Does the app fill its own users table from Clerk's webhooks?** Look in its code for a route that calls `verifyWebhook` (of
`@clerk/nextjs/webhooks`, `@clerk/backend/webhooks` and the like) or `new Webhook(...)` (of `svix` or `standardwebhooks`) and then writes
to the app's database. Such an app does not know an account of Clerk until it gets `user.created`, so an account that signs in still has
no user there. One that keeps its teams the same way knows no member until it gets `organizationMembership.created`, and answers every
team page with 403: list `organizations` in `uses` too. Add `webhooks` to `uses`, the variable the code reads the secret from, and the
address of that route inside the lab, a service of the lab file with its port:

```json
{
  "vendors": {
    "clerk": {
      "uses": ["users", "frontend_api", "webhooks"],
      "webhookSecretEnv": "CLERK_WEBHOOK_SECRET",
      "webhookUrl": "http://web:3000/api/webhooks/clerk"
    }
  }
}
```

The boot writes a `whsec_` secret into `.kovo/.env` once. Pass it to the app in the lab file, under the name its code reads
(`CLERK_WEBHOOK_SECRET: ${CLERK_WEBHOOK_SECRET}`; without an option, `verifyWebhook` reads `CLERK_WEBHOOK_SIGNING_SECRET`). From then on
`kovo persona add --create-in-clerk` tells the app about each account and its organization, signed as Clerk signs, from inside the lab (see "Accounts by
sign-in service" in `kovo guide test-accounts-more`). It works the same on the user's own Clerk keys: nothing of it goes to Clerk.

Each boot takes the first keys it finds:

1. Keys the user typed at that command's hidden prompts in their own terminal (kept in `.kovo/.env`).
2. The app's own development keys: a `pk_test_` and `sk_test_` pair in `.env.development.local`, `.env.local`,
   `.env.development` or `.env`, in the repo root or an app folder of a monorepo, under Clerk's names
   (`CLERK_SECRET_KEY`; `CLERK_PUBLISHABLE_KEY`, also with a prefix such as `NEXT_PUBLIC_`, `VITE_` or `PUBLIC_`). The
   ready message names the file. Kovo never uses live keys, never follows an env file that links outside the repo, and
   never copies or prints the keys: do not open those files or copy the keys yourself.
3. A Clerk development app Kovo creates for this lab (Clerk's accountless app, as `clerk init --accountless` makes;
   nobody signs in to Clerk) and reuses on every later boot. Its keys stay in `~/.kovo/labs/<project>.clerk/`
   (mode 600), never in the repo or its `.env` files.

When app folders hold different pairs, Kovo uses none of them and says so: set `"keysFrom": "apps/web"` (the app's
folder) in `vendors.clerk` of `.kovo/lab.json`. `"keysFrom": "kovo"` always uses an app Kovo creates.

Compose receives the keys of 2 and 3 as `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and
`CLERK_SECRET_KEY`, so pass both to the app in the lab file, the publishable key also as a build arg because
`NEXT_PUBLIC_*` values are inlined at build time:

```yaml
services:
  app:
    build:
      {
        context: ..,
        args: { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: '${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}' },
      }
    environment:
      NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: ${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}
      CLERK_SECRET_KEY: ${CLERK_SECRET_KEY}
```

Map them to other names the same way (`VITE_CLERK_PUBLISHABLE_KEY: ${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}`). The lab may
reach `api.clerk.com` and the app's Frontend API host, which Kovo reads from the publishable key; list neither yourself.
Each boot also registers that Frontend API with Kovo as the lab's sign-in provider: test accounts sign in there, and
Kovo never scans it or sends it any other credential.

In an app Kovo created, each boot tells Clerk the lab's address, so that Clerk's hosted sign-in page can send the browser back, and
turns on organizations when `uses` lists `organizations`. It changes no setting of the user's own instance.

**Organizations.** Once a new Clerk app has them on, every user has to belong to one: until then the app answers the account as
if it were signed out (401). So list `organizations` in `uses` when the app uses them, and give every account a `--tenant` and a
`--privilege`: `kovo persona add` then puts it in the Clerk organization of that name, which Kovo creates when there is none
(`kovo guide test-accounts-more`). When the app's code compares the Clerk role with a word of its own, such as `org:manager`, add
`--clerk-role`.

The ready message's Clerk line says whose keys the lab uses and where they live. `kovo lab down --purge` deletes the keys Kovo kept.

## Faked vendor hosts (transparent mode)

For every vendor whose decision is `"use": "fake"`, the lab's name server answers the vendor's API host
(`api.stripe.com`, `api.github.com`, `github.com`, `slack.com`, `api.clerk.com`, `s3.amazonaws.com`, `api.resend.com`) with `kovo-egress`, which sends HTTPS for it to the
`emulate` service. There, Kovo's layer presents a certificate for that host from a certificate authority Kovo created
for this lab, and hands the request to the matching fake. The app needs no base URL, no proxy setting and no code
change, whatever HTTP client it uses. The ready message lists each route
(`Routed inside the lab: api.stripe.com -> Kovo fake Stripe`), as does `data.vendors[].routes`. A vendor's hosted
pages route the same way (`checkout.stripe.com`, `billing.stripe.com`), so a Checkout or billing portal session's
`url` opens in a browser inside the lab. The CA's private key
stays in Kovo's own folder, never in the repo; do not copy any certificate into the repo.

Every lab service trusts that CA: Kovo mounts it read-only at `/etc/kovo/lab-ca.pem` and sets `NODE_EXTRA_CA_CERTS`
to it, and sets `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` to `/etc/kovo/ca-bundle.pem` (the public roots plus the lab CA,
so real hosts listed below keep working), `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` to the same bundle unless the lab file sets it, and
`SSL_CERT_DIR` to `/etc/kovo/certs` (the same certificates, one per file).
It sets no `SSL_CERT_FILE`, which some apps read as a secret file. That covers Node, Bun, Python (`requests`, `httpx`,
`ssl`), gRPC in Node and Python, curl, Go, Ruby, PHP and .NET on Linux. Other stacks need one line in the lab file, never a change that turns
TLS checks off:

- Java (JVM): run `keytool -importcert -noprompt -cacerts -storepass changeit -alias kovo-lab -file
  /etc/kovo/lab-ca.pem` before the app in the service's `command` (or `entrypoint`), or build a trust store from it
  and pass `-Djavax.net.ssl.trustStore=...` in `JAVA_TOOL_OPTIONS`.
- Deno: set `DENO_CERT: /etc/kovo/lab-ca.pem`.
- Anything with its own CA setting: point it at `/etc/kovo/lab-ca.pem` (adds the lab CA) or `/etc/kovo/ca-bundle.pem`
  (replaces the system store).

Only HTTPS on port 443 is routed to a fake; plain HTTP to a faked host is blocked. Kovo's scan and sign-in browsers
reach the fakes too, whatever way a page gets there (a redirect from the app, a vendor's own redirects, a form post, a
link or script): every connection they open to a faked host goes through the lab gate, never to the real vendor, and
carries no persona password, cookie or token. Kovo checks the lab CA only on its own connections to faked hosts through
that gate; nothing else in Kovo, and no other project, trusts it. Kovo delivers the CA through a short-lived `kovo-trust` service and a volume each service
mounts read-only, so it works in `read_only: true` services; do not name a service or volume `kovo-trust`.

## Build-time vendor calls

Images build before Emulate starts, so the fakes are not reachable while images build. A build step that calls a
faked vendor host (for example prerendering a page that fetches vendor data) is blocked, never sent to the real
vendor, and listed in `data.blockedHosts` with `"phases": ["build"]`. A faked host cannot also be listed in
`externalServices`; `kovo lab boot` refuses that. `github.com` is the exception: it is faked only while the lab runs, for
sign-in with GitHub, so a build that downloads from it may list it in `buildHosts`. What happens next depends on the build:

- If the build keeps going (it logs the failed fetch and renders the page later), nothing to do.
- If the build fails, a fake URL in `build.args` does not help either (no fake runs during the build). Pick, in
  order: render the vendor-backed pages at request time instead of at build time, or skip prerendering them, using a
  build option the framework already has (check its build docs and the app's build config; never an app code
  change); the app's prebuilt image instead of `build:`; or ask the user whether to use the vendor's test mode instead
  (`kovo lab vendor <name> --use test`, which the user runs).
- Pass such a build option through a build arg: a `build.args` value in the lab file that the Dockerfile reads with
  `ARG` and sets for the build command.

## Real services in test mode

List every real host the lab app still calls in `.kovo/lab.json`. Keys go in `.kovo/.env` only:

```json
{ "externalServices": [{ "name": "Maps", "host": "maps.example.com", "mode": "test" }] }
```

`mode` must be `"test"`. `kovo lab boot --json` returns the list in `data.externalServices`. A host only the image
build downloads from (never the running app) goes in `buildHosts` instead, as bare host names:
`{ "buildHosts": ["downloads.example.com"] }`. Kovo writes that list itself from the first image build (lab-file page,
"Build hosts").

## What the lab can reach

A lab reaches only hosts someone allowed: its own services, Kovo's fakes, the hosts listed above, and while images
build, `buildHosts` and package registries (npm, PyPI, Go, crates, RubyGems, Maven, NuGet, Debian/Ubuntu/Alpine
mirrors, with the download and CDN hosts they serve files from). Kovo makes the lab networks internal, each on a fixed
private subnet, and adds its own `kovo-egress` service, the only way out and the lab's name server: every app service
gets compose `dns:` pointing at `kovo-egress` (Kovo replaces any `dns:` in the lab file, and refuses a lab network that sets its own subnet in
`ipam.config`). Lab service names still resolve as usual. A listed host resolves to `kovo-egress`, which forwards
HTTPS by its TLS name and plain HTTP by its Host header to the real host without decrypting it, so any client works
with a listed host, on ports 443 and 80. Services get no proxy settings, so a healthcheck of `127.0.0.1` and calls
between services never leave them; a client that needs another port of a listed host can use
`http://kovo-egress:3128` as its own proxy. Any other name does not resolve. Ports the lab
publishes are served by `kovo-egress`.

`kovo lab boot --json` lists each refused host, whether looked up or requested through the proxy, in
`data.blockedHosts` (`[{ "host", "count", "phases": ["build" | "runtime"], "via" }]`, one entry per host, `via`
listing how it was refused: `proxy` (a proxy request), `dns` (a name lookup), `tls` or `http` (a direct connection))
without failing the boot, and `data.blockedSummary` says what they mean: after a ready boot, that they did not stop
it; after a failed one, which of them may be why: those that the failed build or a failed container asked for (`by` names the
services that asked while the lab ran), latest attempt first.
`data.credentialChecks` lists each made-up credential Kovo sent the fakes (`service`, `tried`, `result`). When one is `accepted`,
the boot fails and stops the lab, and the data in its volumes stays. Point the app at a
fake, or list the host in `.kovo/lab.json` if the app really needs it.

Images build the same way: Kovo builds them with its own Docker buildx builder on a sealed build network whose only
way out and name server is a build `kovo-egress`, so a build step that ignores the proxy settings is blocked and
reported too (`"phases": ["build"]`). Base images do not go through that gate: before the build, the engine pulls
every image the Dockerfiles name (`FROM`, `COPY --from=<image>`, `RUN --mount=from=<image>`) that it does not have yet on
its normal network, so any registry works, and the sealed build reads them from there; `data.baseImageRegistries` lists
the registries they come from. Kovo uses an image that is already there as it is: for a newer one, the user runs
`docker pull <image>`. An image reference must resolve from the Dockerfile text or a `build.args` value that is not secret: one
using a build arg whose value comes from `.kovo/.env` is refused. If buildx cannot set the builder up, the boot fails
with Docker's own error lines instead of building with open network access. When a build fails after the gate
blocked a host, `data.fixBy` is `build_hosts`, not `compose_file`, and `message` gives the exact `buildHosts` value for
`.kovo/lab.json`. When an allowed host answers a plain HTTP download with a redirect to another public host, the build may
follow that redirect chain (reported in `warnings` as `build_redirect_followed`). Kovo cannot see a redirect inside
HTTPS, so list the host it leads to in `buildHosts`. Kovo's own server and scan browser keep their normal name lookups, and Kovo's own probes only ever target the app.
