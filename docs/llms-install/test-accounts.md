# Test accounts (personas) (Kovo install guide reference)

Read this before the first scan, and before you write the lab seed when the app has sign-in. It
belongs to step 5 of `kovo guide`.

The most serious bugs, such as one user reading or changing another user's data, only show up when Kovo is signed
in. Kovo calls a test account a persona. Never use the user's own real account. Run these in the app's repo: they act
on the lab's project (or pass `--project <id>`). For a second app, also pass `--repo <path>` to `kovo lab boot` and
`kovo lab down`: without it they act on the app chosen in setup, not the current directory.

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
  stays free, so Kovo can check that paid features are closed to free accounts. See "Give one account a paid plan".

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

Write the other `printf` examples on this page the same way there. **Quoting on Windows:** `kovo` is a batch file, so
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

### Add every account of the lab file in one command

When `.kovo/lab.json` lists the accounts (`signIn.accounts`, `signIn.mail`, `supabase.accounts`, `firebase.accounts` or `workos.accounts`,
all described below), give each one a `persona` with what Kovo should know of it, then add them all at once. The passwords come from that
file, so pass none:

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

### Accounts by sign-in service

An app that signs in with Google, Microsoft, Auth0 or OpenID Connect gets its accounts from `signIn.accounts` in
`.kovo/lab.json` (see `kovo guide external-services`, for Auth0 `kovo guide auth0`). Give each
one the `roles` and `groups` the app maps to its own roles: they arrive as claims in the ID token and userinfo. Then add
the same email and password as a persona, with `--login-url` set to the app's own URL that starts that sign-in:

```sh
printf '%s' 'lab-ada' | kovo persona add --handle ada --tenant org-a --privilege admin --kind login \
  --email ada@app-a.test --login-url '<data.origin>/auth/google' --secret-stdin --json
```

The URL may redirect to the provider or be a page with a control that leads there, also beside a password form: for an
account `signIn.accounts` lists, Kovo follows that control, whatever its label, and never fills in the form. Kovo proves
the password to the fake provider without sending it there.

When the sign-in page offers more than one provider, Kovo takes the first control that leads to any of them. To choose,
give the account a `provider`, one of those `signIn` turns on (`google`, `microsoft`, `oidc` or `auth0`):

```json
{ "email": "ada@app-a.test", "password": "lab-ada", "roles": ["admin"], "provider": "oidc" }
```

`kovo persona add` saves the choice with the account: after changing it, boot the lab again, then remove the persona and add
it again. Google sends no roles or groups: `kovo lab boot` warns (`google_sends_no_roles`) about an account that lists some
but can only sign in through Google. Set those in the app's own data instead. Auth0 sends them only under a name that
`signIn.claimNames` gives; without one the boot warns with `auth0_sends_no_roles`.

An app that signs in through Supabase Auth gets its accounts from `supabase.accounts` in `.kovo/lab.json` (see
`kovo guide supabase`). Kovo creates them when the lab boots, so add
each one with the same email and password and the app's own sign-in page, all at once with `--all-lab-accounts` (above) or one by one:

```sh
printf '%s' 'lab-ada' | kovo persona add --handle ada --tenant org-a --privilege admin --kind login \
  --email ada@app-a.test --login-url '<data.origin>/login' --secret-stdin --json
```

Leave `--origin` out: Kovo then adds the app's origin first and the Supabase gateway second, and the page needs both. Kovo
signs in and checks the account at the app, never at the gateway.

An app that signs in with Firebase gets its accounts from `firebase.accounts` in `.kovo/lab.json` (see `kovo guide firebase`). The lab
makes them at its first start. Add them in the same two ways, with the same email and password and the app's own sign-in page. An account
with `"disabled": true` is left out of `--all-lab-accounts`, since it cannot sign in.

An app that signs in with WorkOS gets its accounts from `workos.accounts` (see `kovo guide workos`). Here `persona.tenant` and
`persona.privilege` also decide the account's organization and role in the lab. They sign in on the lab's own sign-in page, so added one
by one they need no other flag than their email and password either.

A tenant or role comes from the app's own data: its seed (give the account a fixed `id` there), or the account's
`appMetadata`. An app that offers only an emailed link or code has no password to add: see "Accounts that sign in by mailed
link or code" below.

An app that runs Better Auth itself keeps its accounts in its own database: create them in the seed. In production it takes three
sign-ins or sign-ups in 10 seconds, so a seed that signs people up through the app has to wait (`kovo guide better-auth`).

A lab that runs Clerk in test mode (see
`kovo guide external-services`) creates its accounts in
Clerk with no secret from anyone: add `--create-in-clerk` instead of a secret source, and Kovo creates the user (or gives
an existing one a new password) through Clerk's Backend API with a password it makes up and keeps:

```sh
kovo persona add --handle ada --tenant org-a --privilege admin --kind login --email ada@example.com --create-in-clerk --json
```

Use a real-looking domain such as `example.com`: Clerk refuses `.test` addresses. Kovo signs the user up as a Clerk test
address (`ada+clerk_test@example.com`), so when Clerk asks a new device for an email code after the password, Kovo's
sign-in answers with Clerk's fixed development code and no email is sent. Kovo's sign-in browser may reach the app's
Clerk Frontend API (registered by `kovo lab boot` as the persona's sign-in provider) and the hosted sign-in page of that same
Clerk instance (`https://<instance>.accounts.dev`, when the app redirects there) only to sign in; they are never
scanned and never receive other credentials.

**Clerk's organizations.** When `uses` of `vendors.clerk` in `.kovo/lab.json` lists `organizations`, the account also joins the Clerk
organization that has the name of its `--tenant`. Kovo creates it when there is none, so to use one that the app's seed made, give its
exact name. `--privilege owner` and `admin` become Clerk's `org:admin`, all others `org:member`. An outsider gets a tenant of its own,
never none: in a new Clerk app an account without an organization is treated as signed out (401). An account that is in the organization
already keeps the role it has there. The answer has the organization's id in Clerk and the role in `data.clerkOrganization`. A new Clerk
app allows 5 members in each organization, and Kovo says so when Clerk refuses a sixth. In a Clerk app Kovo created, `kovo persona add`
without `--create-in-clerk`, and `--all-lab-accounts`, do the same for every account that Clerk has already. An account an older Kovo
added is in no organization: remove it and add it again.

**A Clerk role of the app's own.** Search the app's code for the roles it compares: `has({ role: 'org:manager' })`, `orgRole`, or the
`role` of a membership event. When one is neither `org:admin` nor `org:member`, add the account that should have it with that role, or no
account reaches what the role opens:

```sh
kovo persona add --handle mia --tenant org-a --privilege editor --clerk-role org:manager --kind login --email mia@example.com \
  --create-in-clerk --json
```

Kovo keeps the role with the account. In a Clerk app Kovo created, it makes the role when it is missing, and an account that is in the
organization already gets it: for an account you added before, run `kovo persona remove`, then add it with the option. In the user's own
Clerk instance Kovo adds no role and leaves members the role they have: it uses a role that is there, else it says which there are, and
the user adds the role in Clerk. When the code checks permissions instead (`has({ permission: 'org:invoices:manage' })`), a role that Kovo
made has none, and the check fails. Kovo does not guess them: tell the user that what those permissions open is not tested, or use the
user's own Clerk instance, whose roles have theirs.

Clerk's Next.js library ends a sign-in with a POST to the app. Kovo does not send it, as it sends no write of a signed-in page:
it opens the app's first page again and, when that gives no session, the address of the sign-in page (`--login-url`). The library
picks up the session on either one, so a `ClerkProvider` on the page that `--login-url` names is enough: change nothing in the app for this.
`kovo persona test` does not warn of that POST. It is in `data.check.heldBack` with `makesNothing: true`: it calls a function of the app's
server without any argument, before the page has the session, so the app cannot know whom it is about.

**The app's own users table.** When the app fills it from Clerk's webhooks, set `webhookSecretEnv` and `webhookUrl` in `vendors.clerk` and
boot before you add the accounts (see `kovo guide external-services`, "Clerk"). `kovo persona add --create-in-clerk` then also sends the
app `user.created`, or `user.updated` when Clerk had the user already and Kovo gave it a new password. When `uses` lists `organizations`,
it then sends `organization.created` if Kovo made the organization, and `organizationMembership.created` (`organizationMembership.updated`
when Kovo changed the role). `data` of each event is what Clerk says of the object; the event has no `event_attributes`. The app's answer
is in `data.webhooks.deliveries` (of an HTML page, its title). `error` with `data.webhooks` means the app did not take an event, and the
account itself stays: fix the cause that `message` names, then run the same command again: it sends all of them, also about an
organization Clerk had before. An app that has no use for events about organizations may refuse them, which does no harm. A 2xx only says
that the app took it: check that the user, and its team, are in the app's data.

When the lab's data was deleted and made anew (`kovo lab down`), the app has forgotten its users, but Kovo and Clerk have not. The ready
message of the next boot then names the accounts and a command for each (`clerk_users_not_in_app` in `data.warnings`), and later answers
of `kovo lab boot` and `kovo setup` repeat it for each account until the app took `user.created` for it. So run the same `kovo persona add
... --create-in-clerk` command again for each account, without removing it first: it leaves the account as it is and sends `user.created`
again, and the organization and the membership too. `--all-lab-accounts` creates no user in Clerk, so it sends nothing.

**Admins named by user id.** Some apps list their admins by Clerk user id in a setting (for example `ADMIN_USER_IDS`), and that id
exists only once the user is made. So, in this order: add the account, put its id (`data.clerkUserId` in the answer) in that
setting in the lab file, then run `kovo lab boot --json` again and test the account. The id stays the same when you remove the
account and add it again with the same email. With Supabase there is nothing to wait for: give the account a fixed `id` in
`supabase.accounts`.

When the lab runs on the user's own Clerk development keys (the ready message names the file), the account is created
in the user's own Clerk development instance and stays there until they delete it: tell the user. Clerk sends no email
to its `+clerk_test` address, and Kovo answers the email-code step there too. Kovo never answers a code for any other
address, so when you add an account that already exists in Clerk by its email, use a `+clerk_test` one. If the user turned
off test mode in their Clerk instance, it refuses the code: ask them to turn it on, or set `"keysFrom": "kovo"` in
`vendors.clerk` of `.kovo/lab.json`, boot again and add the accounts again.

Other sign-in through a third-party provider that is not OIDC (such as GitHub OAuth) goes through Emulate (see
`kovo guide external-services`), seeded with the same
users. When Kovo cannot sign in such an account (`kovo persona test` is not `ok`), fall back to a cookie account:
`kovo persona add --kind cookie`, with the signed-in session cookie given as any other secret (below).

### Accounts that sign in by mailed link or code

Some apps have no passwords: the sign-in page asks for an email and mails a link to open or a code to type (Auth.js email,
Better Auth magic link or email OTP, Supabase magic link). Add such an account with `--sign-in-via mail-link` or
`--sign-in-via mail-code`, and no secret from anyone:

```sh
kovo persona add --handle ada --tenant org-a --privilege admin --kind login --email ada@app-a.test \
  --login-url '<data.origin>/login' --sign-in-via mail-link --json
```

Each time Kovo signs the account in, it types the email into that page, waits for the message the app sends to that address
after that, and opens its link or types its code. This works only in a lab: Kovo reads the mail from the lab's own catcher
(`kovo lab mail`), never from a real mailbox, and it opens only a link to one of the account's lab origins. So set the app's own public
URL (such as `AUTH_URL` or `NEXT_PUBLIC_APP_URL`) to `${KOVO_APP_URL}` in the lab file. Create the user in the seed, unless the app signs up
whoever asks for a link.

The page may have a form for a password too: Kovo sends the one that takes the address alone. When every form it shows also asks for a
password, Kovo presses the page's controls, such as a tab, to find that form. Name its page with `--login-url` when one press does not
show it, or when Kovo names several controls that open one: a form to reset a password looks the same.

You can mark the accounts in `.kovo/lab.json` instead of passing the flag. Give a `hint` when the mail has more than one link
to the app, or more than one word that could be the code: a part of the link that signs in, or the words right before the code
(`kovo lab mail --to ada@app-a.test --latest` shows them):

```json
{
  "signIn": {
    "mail": [
      { "email": "ada@app-a.test", "via": "mail-link", "hint": "/api/auth/callback" },
      { "email": "bob@app-a.test", "via": "mail-code", "hint": "Your code is" }
    ]
  }
}
```

`kovo persona add` saves the hint with the account: after changing it, remove the persona and add it again. The link must sign
the account in when it is opened, or by one press: when its page shows one form without a field, with one button that leads to the app,
Kovo presses that once. With a field to fill in or several forms it presses nothing and says what the page shows. Before the press that
page can send no write, so a script that signs in by a write of its own does not work. For a code, the
page must show one input with `autocomplete="one-time-code"` (or `otp` as a word of its name). An app that works another way needs a
cookie account (below).

### Token accounts for an API that ignores cookies

A browser sign-in gives Kovo a session cookie. Some APIs never read it and take only a token in a header (for example
`X-Api-Key` or an access-token header). As a fallback for such an API, add token accounts: have the lab seed store a
made-up token for each user (in the column or table where the app keeps API tokens, hashed the way the app hashes them),
then pass the same token on stdin and name the header the app reads:

```sh
printf '%s' '<made-up lab token>' | kovo persona add --handle ada-api --tenant org-a --privilege admin --kind header \
  --header-name X-Api-Key --verify-path /api/me --secret-stdin --json
```

For `Authorization: Bearer <token>` use `--kind bearer` without `--header-name`. Always pass `--verify-path` with a path
that answers only a signed-in caller, best the one that returns the current user: without it every test of a token account
is `inconclusive`, and Kovo could not see that two tokens belong to one user. When the API takes only POST, leave it out and
test the account with `--verify` instead (see "When the API takes only POST" below).

## Give one account a paid plan (Stripe)

Only in a lab that runs Kovo's fake Stripe. Kovo does not guess how the app connects a Stripe customer to its user: read
the app's code first. Look at its checkout route (what it passes to `checkout.sessions.create`), its Stripe webhook
handler (which field it uses to find the user) and its user or organization model (a `stripeCustomerId` or similar
column). Take the price id from the app's plan config; it must be in the seed's `stripe.prices` with its `recurring`
interval. Then pick one mode:

- **The webhook handler finds the user by the customer's email, or by customer or subscription metadata: api mode.**
  Kovo creates the Stripe customer with the account's email and your fields, pays with a test card and creates the
  subscription. Use the exact field names the app reads, and the user's or organization's id from the lab's seed or
  database as the value:

  ```sh
  kovo persona subscribe ada --price price_pro --customer-metadata userId=user_ada --json
  kovo persona subscribe ada --price price_pro --subscription-metadata orgId=org_a --trial-days 14 --json
  ```

  For an account that signs in by username, also pass `--email <its email in the app>`.

- **The app records the link itself during checkout** (`client_reference_id`, session metadata, or a customer id it saves
  before it redirects): **checkout mode.** Kovo signs in as the account, opens the path you give and pays in the fake
  Checkout page, so the app's own code makes the link:

  ```sh
  kovo persona subscribe ada --price price_pro --checkout-path '/api/checkout?plan=pro' --json
  ```

  The path must redirect to Checkout when a signed-in user opens it. Kovo presses no button in the app, so when checkout
  starts only from a form or a button (a POST), use api mode with the fields that checkout route sets.

Both modes wait for the fake to send its webhooks and list each one with the app's answer in
`data.webhooks.deliveries`. `error` means the app refused at least one (a wrong handler URL, a different webhook secret, a
customer it cannot link): fix that and run the same command again. It creates nothing twice, sends the refused webhooks
again, and adds linking fields you corrected. A 2xx answer only says the app took the webhook, not that it found the
user: check that the account now has the plan, for example with `kovo persona test ada --verify-path /<paid page>`.

**Keep one account free**: do not subscribe every account. When the plan belongs to a whole organization, the free account
must be in another one. The subscription stays over a restart of the lab. When a boot or a restart
warns `lab_stand_in_data_lost` for Stripe, run the command again.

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
- Mailed link or code, no password: `--email` with `--sign-in-via mail-link` or `--sign-in-via mail-code`, in a lab only (see
  "Accounts that sign in by mailed link or code" above)
- Cookie header, bearer token, or an API key header: `--kind cookie`, `--kind bearer`, or
  `--kind header --header-name X-Api-Key` instead of `--kind login --email …`, each with `--verify-path /<path>`: a path
  only a signed-in user can open, which every later test of the account uses
- Sign-in page: Kovo opens the app root (`data.origin`) to sign in. When the sign-in page is anywhere else, pass its
  absolute URL on the lab origin: `data.origin` from `kovo lab boot --json` plus the page's path, e.g.
  `--login-url "<data.origin>/account/login"`. A URL on any other origin (such as the compose service name
  `http://web:3000`) is refused.
- Form behind a button: on a local lab it needs no `--login-url`. Kovo presses the page's controls and uses the one that opens
  the form. If several open different forms, Kovo names them and types nothing: pass the address that shows the right form, or
  use `--storage-state <file>`. When the message names an element that takes the click, turn that window off for the lab.
- Several forms on the sign-in page, such as one that makes an account beside one that signs in: Kovo takes the one on top, else
  the one with nothing left to fill in beside the account's email and password (a form that also asks for a name comes later),
  else the first that asks for both. When the password is refused, the message describes the forms and says into which one Kovo
  typed. If that is the wrong one, name the fields of the right one by their `name` in the page:
  `--email-field login --password-field secret`. When the page asks for the email alone first, `--password-field` is the field
  of the page after it, and `--email-field` is often enough. `remediation` has the command. Kovo keeps both with the account.
- Sign-in through SSO, OAuth or MFA: ask the user to sign in once in their own browser and export Playwright's
  `storageState.json`, then run `kovo persona add --handle bob --tenant org-b --storage-state <file> --json`.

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

Without `--verify-path` or `--verify` it sends the saved request (from `kovo persona add --verify-path`, or the last test that
named one and was `ok`), else it opens `/`. When `/` looks the same signed out, it tries the requests the signed-in page sent
itself and saves the first one the app answers differently signed in.
**An app with a second address** (pages at one, API at another) needs no extra step when both are in the project and the account
has both: Kovo also tries what the page asked there and saves the request with its address; to name one yourself, add
`--origin <that address>` to `--verify-path`.
`inconclusive` (exit 7) asks for a request the app answers differently signed in: a page only signed-in users can open
(`--verify-path '/<path>'`) or a POST (below), best one that returns the signed-in user's own record. When the page itself sent one
that named the account in that sign-in, `message` names it. Else find it in the app's code
and replace `<path>` in the suggested command; ask the user for one if the code does not tell you.
An account whose last test was `ok` still counts after an `inconclusive` one: `data.check.lastGoodAt` is the page of that good test.
Kovo also tries the request with made-up credentials of the same form, because an app that takes any credential proves no account. One
is enough when the app refuses it. When only the pages differ, a check takes up to 15 answers of the app, 6 of them to made-up ones.
When the app gives that one the same answer, name a path that shows who is signed in or, if every path answers it, make the lab
check credentials (its real sign-in service, or an emulator that refuses unknown ones), then boot it and test again.
Testing again without a new request answers the same, so Kovo then reuses the session of its last sign-in instead of signing in again. Another request, a
new lab boot or `--fresh` makes it sign in again. If the app's API does not read the browser session at all, use a token account: see
"Token accounts for an API that ignores cookies" above. When `message` says Kovo blocked a request the sign-in page needs, the problem is
in Kovo: do not change `--login-url` or the secret. Follow `remediation`: when Kovo's rule for what a sign-in page may send refused
it (`refusedBy` `write_gate` in `data.check.signIn.blockedRequests`), an update may not help, so add the account another way: remove
it, then add it again with `--storage-state <file>` or `--kind cookie` (see "Add each missing account" above). When it says Kovo did not let the page send the credentials to an origin, the account
was added without that origin: remove it and add it again without `--origin`. When `remediation` says that the address is that of a lab in
another folder, the lab file is the cause, not the account: write `${KOVO_APP_URL}` there. When it says Kovo did not follow a redirect of the
sign-in (`refusedBy` `redirect_address`), the app led to an address this account may not go to: follow `remediation`. When it says the account signed in but the page refused the session,
follow `remediation`: when Clerk has organizations on, the account may belong to none, and otherwise the API may read only a token (see
"Token accounts for an API that ignores cookies" above). `error` with `data.check.outcome` `refused` means Kovo would not send the secret
to that address, so the secret is fine: do not remove the account. Status `rate_limited` (exit 11) is not an
`error`: the app is throttling sign-ins, so the account and its secret are fine. Wait `data.check.retryAfterSec` seconds, then test
again, as often as the app asks; when that is null, no header named a wait and `message` quotes what the app said, which may
name one. `data.check.session` says whether Kovo `reused` the session it held or `signed_in` for this check.
`data.check.heldBack` lists what Kovo kept the page from sending while the account signed in all the same: the app may lack what such a
request would have made, so let the lab's seed make it if the app needs it. One with `makesNothing: true` can have made nothing: do
nothing about it.
To test several accounts, name them all
in one command (`kovo persona test ada alice bob --json`): Kovo waits as long as the app asks between them and answers one
entry per account in `data.checks`. `message` starts with how many sign in, do not, or are not known yet ("Kovo cannot tell yet
whether 3 of 3 personas sign in" is no failed sign-in). Accounts with the same problem are named together in `message`, with one `remediation`
for all of them; an entry has its own `message` only when the account repeats another one. An entry whose `rateLimit` is not null was rate limited first: Kovo waited
`rateLimit.waitedSec` seconds and tested it again, and the entry shows that second result. `data.check.httpStatus` is the
status of `data.check.path`, null when the sign-in failed before Kovo opened that page (`data.check.signIn` then has the
sign-in page and its status). `data.check.outcome` `page_missing` means the check page answered 404 or 405: the path is wrong, or
takes another method, so keep the account and its secret and name another request. `page_refused` means the account signed in and
the page answered 403, likely for its role. When you named that page for this one test and the page of the account's last good test still
answers, that good test stays and the account still counts (`data.check.stillGoodAt` is its page). When Kovo cannot tell the role from
a dead session, the refusal is recorded, and the account does not count until a test is `ok`.

### When the API takes only POST (tRPC, GraphQL, RPC)

Some apps show the same page signed in and signed out, and their API answers only POST. Find the call in the app's code that
returns the current user, and name it with its JSON body:

```sh
kovo persona test ada bob carol --verify 'POST /api/auth.info' --verify-body '{}' --verify-read-only --json
```

Kovo sends the same POST signed in and signed out, more than once, and compares the answers. It cannot see whether a POST
changes data, so read the handler first: `--verify-read-only` is your word that it only reads, and Kovo records it with the
check. Without it Kovo sends nothing. In PowerShell the quotes inside a JSON body get lost, so pipe the body and pass `-`:

```powershell
'{"id":1}' | & "$HOME\.kovo\bin\kovo.cmd" persona test ada bob carol --verify '"POST /api/auth.info"' --verify-body - --verify-read-only --json
```

`--verify-body` is `{}` when you leave it out; never put a secret in it. A POST that passes
is saved, so later tests of the account need no flags. Kovo sends one only to an app in a local lab.

## Scan signed in

```sh
kovo scan --persona ada --persona alice --persona bob --json --no-wait
```

`kovo scan` in the repo uses the lab's project. Its envelope lists the project's accounts in
`data.personas.available`, the ones it signed in as in `data.personas.approved`, and their pairs in
`data.personas.coverage` (as above). A scan without `--persona` runs signed out.
