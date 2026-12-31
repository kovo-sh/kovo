# What `docs/llms-install/test-accounts.md` must say

## Step 4: app and lab boot

- After a switch, add the accounts again. «with `--login-url` at the new `data.origin`»

## Test accounts (reference)

- Personas; never the user's real account. «Never use the user's own real account.»
- Project and repo flags for persona commands. «`--project <id>`» «also pass `--repo <path>` to `kovo lab boot`»
- Pick the accounts from the app's code. «Before asking for anything, read the app's sign-in code»
- Which accounts for tenants and roles. «`--privilege viewer|member|editor|admin|owner`» «Roles but no tenants»
- Tell the user which accounts in one sentence. «I'll test with three accounts»
- Create the accounts in the lab seed with made-up passwords on stdin. «made-up, lab-only passwords» «--secret-stdin --json»
- Mark accounts verified in the seed. «mark the accounts verified»
- `persona list` coverage. «`data.coverage.missing`» «`data.coverage.accounts.duplicates`» «A thin set never blocks a scan»
- Persona kinds. «`--kind header --header-name X-Api-Key`»
- Sign-in page URL on the lab origin. «`--login-url "<data.origin>/account/login"`»
- Never run `--secret-prompt`; stdin only for lab passwords or a named file. «Never run `--secret-prompt` yourself.»
- Test each account. «kovo persona test alice --json»
- Scan with personas; the scan envelope's persona fields. «`data.personas.approved`» «A scan without `--persona` runs signed out.»
- A paid and a free account are a pair of their own in the coverage. «`data.personas[].entitlement`»
- When the second page is needed, too. «Read `kovo guide test-accounts-more` too when:»
- Coverage counts only accounts whose last test was `ok`, and one user once. «`data.coverage.accounts.notWorking`» «whose `--verify-path` answered the same user id»
- An app that makes its first user the admin: that account signs in first. «Some apps make the first user who ever signs in the admin»
- An account that repeats another needs a different user, not a fresh secret. «`data.duplicateOf`»
- A throttled test is a wait, not an error. «Status `rate_limited` (exit 11) is not an `error`»
- Every account of the lab file in one command, with its tenant and privilege from `persona` there. «kovo persona add --all-lab-accounts» «Kovo does not guess a tenant or privilege» «`supabase.accounts`, `firebase.accounts`, `neon.auth.accounts` or `workos.accounts`»
- The first sentence of a test of several accounts counts what Kovo knows; "cannot tell yet" is no failed sign-in. «is no failed sign-in»
- An agency with client companies: companies are tenants, staff one `superadmin` inside one of them. «name each **company** as a tenant» «Kovo compares roles only inside one tenant»
- Compare the role the app says with the label. «`data.checks[].appSays`» «get the same answer about themselves»
