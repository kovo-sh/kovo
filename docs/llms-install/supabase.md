# An app that uses Supabase (Kovo install guide reference)

Read this before you write the lab file when the app uses Supabase (`@supabase/supabase-js`, `@supabase/ssr`, a
`supabase/` folder, or `SUPABASE_URL`-like variables). It belongs to step 4 of
`kovo guide`; the lab file rules are in `kovo guide lab-file`.

Kovo runs Supabase's own Postgres, Auth, Storage and PostgREST in the lab, behind one gateway, with secrets this lab alone has. You
only turn it on: never write Supabase services in the lab file, never run `supabase start` for it, and never point the lab
at the user's hosted Supabase project.

## Turn it on in `.kovo/lab.json`

```json
{
  "supabase": {
    "auth": { "redirectPaths": ["/auth/callback"] },
    "accounts": [
      {
        "email": "ada@app-a.test",
        "password": "lab-ada",
        "id": "11111111-1111-4111-8111-111111111111"
      },
      { "email": "bob@app-a.test", "password": "lab-bob", "appMetadata": { "role": "admin" } }
    ]
  }
}
```

Kovo creates each of `accounts` with its email confirmed, on every boot, before the seed runs. When the app's own seed makes all its
accounts, set `"accounts": []`. Kovo checks the lab's Supabase with an account of its own, which it removes, and nothing in the
app shows it afterwards. If the app would keep a trace of it, or refuses its sign-in (an Auth hook that lets in only accounts with a
row in a table of the app), Kovo tries the accounts here in their order: the first that signs in is enough. So list one that the app
lets in.
The passwords are made up and committed, like any seeded lab password. Give an account a fixed `id` when `seed.sql` has
rows that belong to it. `appMetadata` is for an app that keeps roles in `app_metadata`; one that keeps them in its own
tables gets them from its seed.

## Copy the app's own settings

Read `supabase/config.toml` and copy what it sets, except `enable_confirmations` (next paragraph). A setting you leave out is the
Supabase CLI's default, and `auth.email.confirm` a hosted project's. The ready result lists each setting with `from` (`lab.json`,
`cli-default` or `hosted-default`) in the `supabase` entry of `data.vendors`. Without a `config.toml`, leave them all out.

**Check in the app's documents what production sets.** `config.toml` is for the developer's own computer, and the hosted project can
differ. Above all, a hosted project asks for a confirmed email address before the first sign-in, and so does the lab.
`enable_confirmations = false` in `config.toml` is what the CLI writes for a developer's computer: do not copy it. Set
`"auth": { "email": { "confirm": false } }` only when the README, the deployment or self-hosting pages or the production settings say
that production does not ask for it ("Confirm email" is off). Otherwise leave `confirm` out: without it anyone signs up with an address
that is not theirs, and Kovo may report what production does not allow.

| `config.toml`                                                                                                                                       | `supabase` in `.kovo/lab.json`                                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `db.major_version`                                                                                                                                  | `postgres`: 17 (the default) or 15                                                                                             |
| `db.seed.sql_paths`                                                                                                                                 | `seed`: the files themselves, relative to the `supabase` folder, no patterns (default `["seed.sql"]` when it exists)           |
| `api.schemas`, `extra_search_path`, `max_rows`, `auto_expose_new_tables`                                                                            | `api.schemas`, `extraSearchPath`, `maxRows`, `autoExposeNewTables`                                                             |
| `auth.additional_redirect_urls`                                                                                                                     | `auth.redirectPaths`: only the paths on the app; drop `localhost`                                                              |
| `auth.jwt_expiry`, `enable_signup`, `enable_anonymous_sign_ins`, `enable_manual_linking`                                                            | `auth.jwtExpiry`, `enableSignup`, `anonymousSignIns`, `manualLinking`                                                          |
| `auth.enable_refresh_token_rotation`, `refresh_token_reuse_interval`                                                                                | `auth.refreshTokenRotation`, `refreshTokenReuseInterval`                                                                       |
| `auth.minimum_password_length`, `password_requirements`                                                                                             | `auth.minimumPasswordLength`, `passwordRequirements`                                                                           |
| `auth.email.enable_signup`, `enable_confirmations`, `double_confirm_changes`, `secure_password_change`, `max_frequency`, `otp_length`, `otp_expiry` | `auth.email.enableSignup`, `confirm`, `doubleConfirmChanges`, `securePasswordChange`, `maxFrequency`, `otpLength`, `otpExpiry` |
| `auth.email.smtp.admin_email`                                                                                                                       | `auth.email.adminEmail` (the rest of `smtp` is replaced by Kovo's mail catcher)                                                |
| `auth.email.template.<name>.subject`, `content_path`                                                                                                | `auth.email.template.<name>`: `subject`, `contentPath`, see "Sign-in and email"                                                |
| `auth.mfa.max_enrolled_factors`, `auth.mfa.totp.enroll_enabled`, `verify_enabled`                                                                   | `auth.mfa.maxEnrolledFactors`, `totpEnroll`, `totpVerify`                                                                      |
| `auth.rate_limit.anonymous_users`, `token_refresh`, `sign_in_sign_ups`, `token_verifications`                                                       | `auth.rateLimit.anonymousUsers`, `tokenRefresh`, `signInSignUps`, `tokenVerifications`                                         |
| `auth.hook.<name>.uri` that starts with `pg-functions://`                                                                                           | `auth.hooks`: `customAccessToken`, `beforeUserCreated`, `passwordVerificationAttempt` or `mfaVerificationAttempt`              |
| `auth.external.google`, `auth.external.azure`, `auth.external.github`                                                                               | `auth.external`: `["google", "azure", "github"]`, see below                                                                    |
| `storage.file_size_limit`                                                                                                                           | `storage.fileSizeLimit`, such as `"50MiB"` (the default)                                                                       |
| `storage.buckets.<name>.public`, `file_size_limit`, `allowed_mime_types`                                                                            | `storage.buckets.<name>`: `public`, `fileSizeLimit`, `allowedMimeTypes`                                                        |

If the folder is not `supabase` at the repo root (a monorepo), set `dir`, such as `"dir": "packages/db/supabase"`.

A bucket is `"storage": { "buckets": { "avatars": { "public": true, "fileSizeLimit": "5MiB", "allowedMimeTypes": ["image/png"] } } }`.
Kovo creates or updates each one after the seed, on every boot. A bucket the app's own SQL inserts needs no entry.

List every other setting the app turns on in `unmapped`, by its `config.toml` name (`["auth.sms.twilio"]`). The lab runs
without it and Kovo reports it as untested: tell the user. **Not in the lab yet:** Realtime, Edge Functions, Storage image
transformations, bucket files (`objects_path`) and HTTP Auth hooks.

Kovo reads the `supabase` folder and the schema files, not the app's code. So the ready message names Realtime only when the SQL sets it
up, and Edge Functions only when `functions/` has one. **Look in the app's code for the rest:** `.channel(` is Realtime,
`functions.invoke(` an Edge Function, and `transform:` in a Storage call an image transformation. List each one it uses under
`notCovered` in `.kovo/lab.json` (see "Name what the lab does not have" in the lab-file page), and tell the user. Do not mention a part
that the app does not use.

## Point the app at it

Tell Kovo which service and port the app is before the first boot (see "The app's own public URL" in the lab-file page):

```sh
kovo lab boot --plan --service web --port 3000 --json
```

`${KOVO_SUPABASE_URL}` is the one Supabase URL, for the browser and the server alike (`data.supabase.url` shows it). Kovo fills it in
for each folder, so never write the address itself; the keys come from `.kovo/.env`, where Kovo writes them on the first boot. Use the app's own variable names:

```yaml
services:
  web:
    build:
      context: ..
      args:
        NEXT_PUBLIC_SUPABASE_URL: ${KOVO_SUPABASE_URL}
        NEXT_PUBLIC_SUPABASE_ANON_KEY: ${KOVO_SUPABASE_ANON_KEY}
    environment:
      NEXT_PUBLIC_SUPABASE_URL: ${KOVO_SUPABASE_URL}
      NEXT_PUBLIC_SUPABASE_ANON_KEY: ${KOVO_SUPABASE_ANON_KEY}
      SUPABASE_SERVICE_ROLE_KEY: ${KOVO_SUPABASE_SERVICE_ROLE_KEY}
    expose: ['3000']
```

- `KOVO_SUPABASE_PUBLISHABLE_KEY` and `KOVO_SUPABASE_SECRET_KEY` are the new-style `sb_publishable_` and `sb_secret_` keys.
- `KOVO_SUPABASE_DB_URL` is the Postgres address, for an app that also connects directly.
- `KOVO_SUPABASE_JWT_SECRET` is the "Legacy JWT secret" of the Supabase dashboard, for an app that reads it (often as
  `SUPABASE_JWT_SECRET`): see the next section.
- An app that reaches Supabase Storage over S3 uses the endpoint `${KOVO_SUPABASE_URL}/storage/v1/s3`, region `local`, path-style
  addresses, and the keys `KOVO_SUPABASE_S3_ACCESS_KEY_ID` and `KOVO_SUPABASE_S3_SECRET_ACCESS_KEY`. The `aws` fake is for
  Amazon S3 itself and has no part in this.
- Set every Supabase variable the app reads: a committed `.env` may name the hosted project, which the lab blocks.
- Pass only the public values as `build.args`. The stack does not run while images build, so a page that queries Supabase
  at build time must be rendered at run time.
- Never paste the Supabase CLI's local keys: every lab has its own, and Kovo replaces those.
- Do not add `depends_on` for Supabase. Kovo makes every service of the lab file wait for it.

## An app that checks tokens with the JWT secret

Like a new hosted project, the lab signs the tokens of signed-in users with a private key of its own (ES256) and publishes the public
key at `<data.supabase.url>/auth/v1/.well-known/jwks.json`. `supabase.auth.getClaims()`, `getUser()` and a check against that address
work with nothing to set.

A project from before signing keys has one shared secret for everything. **The sign:** the app's own server code passes the JWT secret
(`SUPABASE_JWT_SECRET` or the app's name for it) to a function that _verifies_ a user's token, such as `jwtVerify`, `jwt.verify` or
`jwt.decode` with `HS256`, and has no other way to check one. With a signing key that check refuses every signed-in user, so production
still signs with the old secret. Then set the name the dashboard has for it:

```json
{ "auth": { "legacyJwtSecret": true } }
```

It goes in `supabase`, next to `accounts`. Leave it out in every other case: when the variable is only listed in an example file, when
the app only _signs_ tokens of its own with the secret (the lab accepts those either way), or when it can check with the published key
too. The `anon` and `service_role` keys work the same with both. Do not copy `auth.signing_keys_path` from `config.toml`: the lab makes
its own key.

## Migrations and seed

Kovo applies `supabase/migrations/<digits>_<name>.sql` in order, once each, then `supabase.seed` once. A later boot applies
only new migrations. To run a changed seed, or a migration you edited, run `kovo lab down --json` first (it deletes the
lab's data). Put a lab-only seed in `<repo>/.kovo/`, not in the app's `supabase` folder, and list it by its path from the
`supabase` folder: `"seed": ["../.kovo/seed.sql"]`. If the app has its own seed files, list them first:
`["seed.sql", "../.kovo/seed.sql"]`. An app that creates its tables another way (Drizzle, Prisma)
runs its own migration in a one-shot service with `DATABASE_URL: ${KOVO_SUPABASE_DB_URL}`, and seeds there too.

If the app's docs say to load one SQL file instead of the migrations (a baseline or a dump), name it in `schemaFiles`, by its
path from the `supabase` folder. Files run in the order you list them, once, and may be anywhere in the repo
(`"../db/schema.sql"`). The migrations folder then does not run. If it has migrations newer than the file, set
`migrationsAfter` to the last version the file holds, and Kovo runs every later one after it:

```json
{ "schemaFiles": ["baseline.sql"], "migrationsAfter": "20261101000000" }
```

Both go in `supabase`, next to `accounts`.

`migrationsAfter` must be the version of a migration in the folder, digit for digit. If the app deleted the migrations the file
holds, set `"0"`: every migration still there runs. The `note` of the `supabase` entry in `data.vendors` says how many were left
out: check that number.

`skipMigrations`, the seed and the accounts work as with migrations. If a statement
fails, `message` names the file and the line. After you change a loaded file or the list, run `kovo lab down --json` first.

When a migration fails, `message` names it and `data.logs` has the SQL error. Do not edit the app's SQL. If it needs a part
the lab does not run (such as a `realtime` table), add its version to `supabase.skipMigrations` (`["005"]`): `message` has the whole
value to set, with every later migration that would stop for want of Realtime too. Kovo lists each
skipped migration as untested: tell the user. Skip nothing else: a later migration may build on a skipped one, and then
`message` says which. Migrations that create buckets or policies on `storage.objects` run as they are.

## Sign-in and email

Supabase Auth sends its mail to Kovo's mail catcher: `kovo lab mail --json` lists the links and codes.

The `accounts` of the lab file can sign in at once. Someone who signs up in the lab cannot until the address is confirmed: Auth
answers `email_not_confirmed`. Run `kovo lab mail --to <address> --latest --json` and open the link of that mail in the lab, or type its
code where the app asks for one. Then the account signs in.

If `config.toml` sets `auth.email.template.<name>`, copy it: the app may need the links of its own mails, such as the one that
resets a password. The names are `invite`, `confirmation`, `recovery`, `magic_link`, `email_change` and `reauthentication`.
`contentPath` is `content_path` as `config.toml` has it, from the folder that holds `supabase`, and must stay in the repo:

```json
{
  "auth": {
    "email": {
      "template": {
        "recovery": {
          "subject": "Reset your password",
          "contentPath": "./supabase/templates/recovery.html"
        }
      }
    }
  }
}
```

After you edit a template, boot the lab again. Auth sends its standard mail, with no error, for a template it cannot parse:
look at one mail of each kind the app sends.

For Google or Microsoft sign-in through Supabase, name the provider in both places. Leave `redirectUris` out unless the app
also signs in with that provider by itself:

```json
{
  "signIn": { "google": {}, "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada" }] },
  "supabase": {
    "auth": { "external": ["google"], "redirectPaths": ["/auth/callback"] },
    "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada" }]
  }
}
```

Supabase's name for Microsoft is `azure`; its `signIn` name is `microsoft`.

For GitHub sign-in through Supabase, set `"external": ["github"]` and use Kovo's GitHub fake, not `signIn`: add
`"vendors": { "github": { "uses": ["oauth", "users"] } }`, the `emulate` service, and in `.kovo/emulate.config.json` one
`github.oauth_apps` entry whose `redirect_uris` has `<data.supabase.url>/auth/v1/callback`
(`kovo guide external-services` has the layout). That file takes no variables, so a clone in another folder needs its own address there. Kovo gives that entry's
made-up client id and secret to Supabase Auth. The fake's sign-in page has one button per user in `github.users`, and no
password.

Add the test accounts to Kovo (one command: `kovo persona add --all-lab-accounts`) as
`kovo guide test-accounts` says.

## What Kovo checks at every boot

Before the lab counts as ready, Kovo sends the stack forged credentials (tokens signed with the Supabase CLI's public
secret, made-up and published keys, the anon key where `service_role` is needed, a wrong password, a changed signed URL, made-up and
published S3 keys, the default database password). Auth, the data API and Storage each also get a token signed with another key
pair, one that names an unknown key, one signed with the public key as if it were a shared secret, an unsigned one and an expired one.
Any that is accepted fails the boot.
Kovo then stops the lab, and the data in its volumes stays.
`data.credentialChecks` lists them. Kovo sends them again when it restarts a stopped lab. After a change to `supabase` in
`.kovo/lab.json`, boot the lab again: a restart refuses it. The gateway is part of
the scan, like the app: a table anyone can read with the anon key is a real finding, because that key is in every browser.

The gateway refuses what a hosted project refuses, with 401: the list of tables (`GET /rest/v1/`) without the secret or
`service_role` key, and an `sb_secret_` key in a request whose `User-Agent` is a browser's. If the app's server passes its visitor's
`User-Agent` on to Supabase with that key, it fails in production too.
