# What `docs/llms-install/neon.md` must say

- Never the user's real project; a plain Postgres. «**Never point the lab at the user's real Neon project**» «run a plain `postgres` container»
- One address for every client: the block, and the address for the app. «{ "neon": { "database": "postgres://app:lab@db:5432/app" } }» «DATABASE_URL: postgresql://app:lab@ep-kovo-lab.us-east-1.aws.neon.tech/app?sslmode=require» «**Every client takes this address**, as at Neon» «The app's code stays as it is.»
- What the address leaves out, and where the lab is less strict than Neon. «**Leave out `channel_binding=require`**» «it also takes an ordinary client without TLS, which Neon refuses»
- When a client needs the address of the container. «checks certificates with a store of its own»
- What the driver's part refuses, and whose words those are. «An error that starts with `Kovo refused` comes from the lab» «`authToken` of the driver» «a second database or project at Neon»
- What the image build needs of the driver's address, and what not of Neon Auth's. «at the top of a file needs the variable in the image build too**» «It needs no `NEON_AUTH_BASE_URL`»
- What the log says when the database is full. «that the database has no connection free, start Postgres with more: `command: postgres -c max_connections=300`»
- `secureAddress` belongs to the block, and where the guide says what it changes. «**`secureAddress` is part of it.**» «"secureAddress": true,» «"When the app needs a secure address"»
- The block, the address and the cookie secret for the app. «NEON_AUTH_BASE_URL: https://ep-kovo-lab.neonauth.us-east-1.aws.neon.tech/neondb/auth» «NEON_AUTH_COOKIE_SECRET: ${KOVO_NEON_COOKIE_SECRET}»
- Organizations come from the tenants, roles from the privilege. «Each `tenant` is then one» «every other one is `member`»
- No organization is active after a sign-in. «**After a sign-in no organization is active**, as at Neon» «A scan has to do that first»
- The order of starting; a seed finds accounts and organizations. «**Kovo sets the order.**» «So a seed finds the accounts»
- What a boot refuses. «which may be the user's real one, or with a database outside the lab»
- Whose answers the request ids mark, and the copied cookie that works for 5 minutes. «come from Better Auth and not from the app**» «That is by design»
- What the lab does not have, and the checks at every boot. «Name what the app uses of this to the user as untested» «One that is accepted, or one unclear answer, fails the boot.»
- When a password needs a confirmed address, and which accounts have one. «set `true` when the user's Neon project has "Verify at Sign-up" on» «403 `EMAIL_NOT_VERIFIED`, and a new code by mail» «which `--all-lab-accounts` leaves out»
- Where the mail is, and how an account signs in with a code. «`kovo lab mail --to <address> --latest --json`» «A code has six digits, is good for 5 minutes, three tries and one use» «"via": "mail-code"» «Better Auth takes the password from one whose address was not»
- The link for a new password, and when the lab cannot open it. «**A link for a new password** leads through the app's own `/api/auth`» «The lab cannot open it in two cases»
