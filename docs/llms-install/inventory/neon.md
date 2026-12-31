# What `docs/llms-install/neon.md` must say

- Never the user's real project; a plain Postgres, at the container's address for an ordinary client. «**Never point the lab at the user's real Neon project**» «run a plain `postgres` container» «It gets the address of the container»
- Neon's own driver: how to tell it, the block and the address for the app. «**Neon's own driver**: `@neondatabase/serverless`, `drizzle-orm/neon-http`» «{ "neon": { "database": "postgres://app:lab@db:5432/app" } }» «DATABASE_URL: postgresql://app:lab@ep-kovo-lab.us-east-1.aws.neon.tech/app»
- An app with both; which client the migration tools take. «**An app can have both.**» «`drizzle-kit` takes `pg` when it is installed»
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
