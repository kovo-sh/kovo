# Test accounts (personas) (Kovo install guide reference)

Read this before the first scan, and before you write the lab seed when the app has sign-in. It
belongs to step 5 of `kovo guide`.

The most serious bugs, such as one user reading or changing another user's data, only show up when Kovo is signed
in. Kovo calls a test account a persona. Never use the user's own real account. Run these in the app's repo: they act
on the lab's project (or pass `--project <id>`). For a second app, also pass `--repo <path>` to `kovo lab boot` and
`kovo lab down`: without it they act on the app chosen in setup, not the current directory.

This page is enough for an app with a form for an email or username and a password. Read `kovo guide test-accounts-more` too when:

- the app signs in with Google, Microsoft, Auth0, OpenID Connect, GitHub, Clerk, Supabase or Firebase;
- it mails a link or a code, or asks for a second factor;
- its API reads only a token and no cookie;
- it sells paid plans;
- a test below is not `ok`, and `message` and `remediation` do not settle it.

## Pick the accounts from the app's code

Before asking for anything, read the app's sign-in code, its user, role and organization models, and its seed data.
Learn whether the app has tenants (organizations, teams, workspaces) and roles (admin and member, owner and viewer):

- No roles: two accounts in different tenants. In an app without tenants, two separate users, each with its own
  `--tenant` (for example `--tenant user-a` and `--tenant user-b`).
- Roles: three accounts: an admin and an ordinary member in tenant A, and a member in tenant B. This covers one tenant
  reaching into another, a member doing what only an admin may, and two people in the same tenant. Give each account
  its role with `--privilege viewer|member|editor|admin|owner`.
- Roles but no tenants: two accounts with different roles (for example an admin and a member), both with the same
  `--tenant` (for example `--tenant app`), each with its `--privilege`.
- Two levels, such as an agency whose staff serve several client companies: `--tenant` is one flat name, so name each
  **company** as a tenant, and add one staff account inside one of the companies with `--role superadmin`. That role tells Kovo
  that staff may see every company. For companies A and B, four accounts test both borders (pass each password as below):

  ```sh
  kovo persona add --handle staff --tenant client-a --privilege owner --role superadmin --kind login --email staff@app-a.test --json
  kovo persona add --handle admin-a --tenant client-a --privilege admin --kind login --email admin-a@app-a.test --json
  kovo persona add --handle member-a --tenant client-a --privilege member --kind login --email member-a@app-a.test --json
  kovo persona add --handle admin-b --tenant client-b --privilege admin --kind login --email admin-b@app-a.test --json
  ```

  A against B is the border between companies, and `admin-a` against `staff` the one between a client's admin and the agency. Do
  not give staff a tenant of their own: Kovo compares roles only inside one tenant. With several agencies in the app, Kovo does
  not test this way whether the staff of one reach the companies of another: tell the user so.

- Paid plans (the app sells subscriptions through Stripe): one of these accounts gets a paid plan and at least one
  stays free, so Kovo can check that paid features are closed to free accounts. See "Give one account a paid plan" in
  `kovo guide test-accounts-more`.

Tell the user in one plain sentence which accounts and why, for example: "I'll test with three accounts, an admin and
a member in one organization and a member in another, so Kovo can check that nobody reaches data or actions they
should not." Testing every role in every tenant is a later, opt-in deep scan.

## Create the accounts in the lab when you can

The lab app is a throwaway copy. When the lab's seed (the `seed.sql` or `seed.sh` your lab file runs, or the Emulate
seed) can create the accounts, create them there with made-up, lab-only passwords instead of asking the user. Like a
fake Emulate key, a made-up lab password is not a secret: it lives in the committed seed, never in `.kovo/.env`. Pass
it on stdin, never as a `kovo` argument:

```sh
printf '%s' '<lab password>' | kovo persona add --handle ada --tenant org-a --privilege admin --kind login \
  --email ada@app-a.test --secret-stdin --json
```

PowerShell has no `printf`. There, on one line (Kovo ignores the line ending PowerShell adds; keep a made-up password to
ASCII letters, digits and punctuation, because Windows PowerShell 5.1 changes other characters in a pipe):

```powershell
'<lab password>' | & "$HOME\.kovo\bin\kovo.cmd" persona add --handle ada --tenant org-a --privilege admin --kind login --email ada@app-a.test --secret-stdin --json
```

Write every other `printf` example of the guide the same way there. **Quoting on Windows:** `kovo` is a batch file, so
PowerShell drops the quotes around a value and `cmd.exe` then runs what follows a `&`. Put double quotes inside the single
ones: `--login-url '"<data.origin>/login?next=/inbox&tab=1"'`. The commands Kovo prints are already quoted: use them as they
are. Never pass a value that holds a `"` or a `%` this way: pick another path or URL. Kovo prints a `<placeholder>` for such
a value; replace it before you run the line.

Some apps make the first user who ever signs in the admin or owner, whatever the seed or the identity provider says. Look
for that in the sign-up or sign-in code. In such an app, add and test the admin account first, alone, and only then the
others: the first `kovo persona test` is the first sign-in.

Ask the user for accounts only when the lab cannot create them (for example sign-in through a real identity
provider). If the app requires a verified email, mark the accounts verified in the seed: Kovo's mail catcher keeps
the verification email, but nobody opens its link.

## Add every account of the lab file in one command

When `.kovo/lab.json` lists the accounts (`signIn.accounts`, `signIn.mail`, `supabase.accounts`, `firebase.accounts`,
`neon.auth.accounts` or `workos.accounts`), give each one a `persona` with what Kovo should know of it, then add them all at once. The
passwords come from that file, so pass none:

```json
{
  "email": "ada@app-a.test",
  "password": "lab-ada",
  "persona": { "tenant": "org-a", "privilege": "admin" }
}
```

```sh
kovo persona add --all-lab-accounts --login-url '<data.origin>/login' --json
```

`persona` takes `tenant`, `privilege`, `role` and `handle`, each optional. Without a `handle`, Kovo takes the part of the address
before the `@`. Kovo does not guess a tenant or privilege from `roles` or `appMetadata`. `--login-url`, `--email-field`,
`--password-field`, `--verify-path` and `--origin` go for every account: when one signs in on another page, add that one by itself first (its own command below).
`data.accounts` has one row per account, with `result` `added`, `already_there` or `failed` (and the `reason`). Run the command
again after a fix or a new account: it adds only what is missing and leaves every other account as it is. To change one, remove it
first. Then test them all with the command in `remediation`.

**After `secureAddress` in `.kovo/lab.json` was turned on or off** the lab has another project, without the accounts. Run the command that
the boot names (`kovo persona add --all-lab-accounts`), with `--login-url` at the new `data.origin`, and add every other account again.
Turned back, the lab has its old project and the accounts in it.

## Check what the project already has

```sh
kovo persona list --json
```

Without `--project`, `kovo persona` commands use the lab booted for the current folder, else the app chosen in setup.
`data.personas` lists the accounts the project already has. `data.coverage` says whether they cover the pairs above:
`covered`, or `thin` with `data.coverage.missing` (`cross_tenant`, `privilege`) and a one-line `data.coverage.hint`.
Two accounts with different roles in one tenant are `covered` with `data.coverage.notApplicable: ["cross_tenant"]`:
right for an app with roles but no tenants; an app with tenants still needs a member in another tenant. Each account
must be a different user: two handles that sign in with the same email (in any letter case) or the same username are
listed in `data.coverage.accounts.duplicates` and count once. A subscribed account shows its plan in
`data.personas[].entitlement`; a paid and a free account cover the `entitlement` pair, and when every account is paid
that pair is in `data.coverage.missing`.

Only accounts that sign in count: one whose last `kovo persona test` is missing or was not `ok` is in
`data.coverage.accounts.notWorking` with the `command` that tests it. Run each, fix what it names, then list again. A `command`
of null means the same test would answer the same: `remediation` has the commands that name another request.
Two accounts that sent the same credential, or whose `--verify-path` answered the same user id, are duplicates too.
`kovo persona add` returns the same `data.coverage`, and both `add` and `test` list the accounts it repeats in
`data.duplicateOf`: a fresh secret never fixes that, so replace the account with a different user. `test` never signs in an
account whose sign-in email or username another one already has: its `data.check.outcome` is `duplicate`.
Kovo cannot tell other cookie, token or `--storage-state` accounts apart, so it lists them in
`data.coverage.accounts.unconfirmed`: make sure each one is a different user. A thin set
never blocks a scan: add the missing account if you can, else tell the user in one sentence what the scan cannot
check.

## Add each missing account

A real secret (password, cookie, token) is never an argument, and never ask for it in chat:

- Email and password: `kovo persona add --handle alice --tenant org-a --privilege member --kind login --email
  alice@example.com --json`
- Username and password: when the app's sign-in form asks for a username, pass `--username alice` instead of `--email`
  (exactly one of the two). Usernames are compared exactly, so `Alice` and `alice` count as two accounts.
- Cookie header, bearer token, or an API key header: `--kind cookie`, `--kind bearer`, or
  `--kind header --header-name X-Api-Key` instead of `--kind login --email …`, each with `--verify-path /<path>`: a path
  only a signed-in user can open, which every later test of the account uses
- Sign-in page: Kovo opens the app root (`data.origin`) to sign in. When the sign-in page is anywhere else, pass its
  absolute URL on the lab origin: `data.origin` from `kovo lab boot --json` plus the page's path, e.g.
  `--login-url "<data.origin>/account/login"`. A URL on any other origin (such as the compose service name
  `http://web:3000`) is refused.
- A form behind a button, or several forms on the page: add the account as usual. When Kovo then cannot sign in, see "The form on
  the sign-in page" in `kovo guide test-accounts-more`.

Without a secret, `kovo persona add` returns `needs_human` with the same command ending in `--secret-prompt`
in `remediation[].command`. Give that line to the user in full: they run it in their own terminal and type the secret
at a hidden prompt. Never run `--secret-prompt` yourself. Use `--secret-stdin` only for a made-up lab password (above)
or when the secret is already in a file the user named (`kovo persona add … --secret-stdin --json < <file>`).

## Check that each account signs in

```sh
kovo persona test alice --json
```

`ok` means Kovo signed in. Any other result carries `message` and `remediation` for that outcome: follow them.

**Compare the role too.** When the check page says who is signed in, the answer has one line per account in the app's own words, next
to how you added it: `ada (added as org-a, admin): role: MEMBER, email: ada` (in `message` for one account, in
`data.checks[].appSays` for several). A wrong seed shows here and nowhere else, and a scan would then compare the wrong roles, so test
all accounts in one command and correct the seed or the labels first. `message` warns when accounts you added with different
tenants or privileges get the same answer about themselves; when only their tenants differ, that is right for an app without
tenants. When it says that the page does not show who is signed in, name one that
does.

**Several accounts.** Name them all in one command (`kovo persona test ada alice bob --json`): Kovo waits as long as the app asks between
them and answers one entry per account in `data.checks`. `message` starts with how many sign in, do not, or are not known yet ("Kovo
cannot tell yet whether 3 of 3 personas sign in" is no failed sign-in). Accounts with the same problem are named together in `message`,
with one `remediation` for all of them; an entry has its own `message` only when the account repeats another one.

**`inconclusive`** (exit 7) asks for a request the app answers differently signed in: a page only signed-in users can open
(`--verify-path '/<path>'`), best one that returns the signed-in user's own record. When the page itself sent one
that named the account in that sign-in, `message` names it. Else find it in the app's code
and replace `<path>` in the suggested command; ask the user for one if the code does not tell you. When the API takes only POST, see
that section of `kovo guide test-accounts-more`.

**`rate_limited`.** Status `rate_limited` (exit 11) is not an
`error`: the app is throttling sign-ins, so the account and its secret are fine. Wait `data.check.retryAfterSec` seconds, then test
again, as often as the app asks; when that is null, no header named a wait and `message` quotes what the app said, which may
name one. In a test of several accounts Kovo does that itself: an entry whose `rateLimit` is not null waited `rateLimit.waitedSec` seconds
and shows its second result.

## Scan signed in

```sh
kovo scan --persona ada --persona alice --persona bob --json --no-wait
```

`kovo scan` in the repo uses the lab's project. Its envelope lists the project's accounts in
`data.personas.available`, the ones it signed in as in `data.personas.approved`, and their pairs in
`data.personas.coverage` (as above). A scan without `--persona` runs signed out.
