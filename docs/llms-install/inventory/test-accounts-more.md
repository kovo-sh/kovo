# What `docs/llms-install/test-accounts-more.md` must say

## External services (reference)

- Accounts created in the user's own Clerk instance stay there. «in the user's own Clerk development instance and stays there until they delete it»

## Supabase (reference)

- Accounts of a Supabase app come from `supabase.accounts`. «gets its accounts from `supabase.accounts` in `.kovo/lab.json`»

## Neon (reference)

- Where the accounts are. «has its accounts in `neon.auth.accounts` in `.kovo/lab.json`»

## WorkOS sign-in (reference)

- Accounts of a WorkOS app come from `workos.accounts`. «gets its accounts from `workos.accounts`»

## Auth0

- Its accounts, their provider name and the warning. «`oidc` or `auth0`» «for Auth0 `kovo guide auth0`»

## Better Auth

- Its accounts come from the seed. «An app that runs Better Auth itself keeps its accounts in its own database»

## Test accounts (reference)

- Non-OIDC sign-in through Emulate; cookie fallback. «`kovo persona add --kind cookie`»
- SSO/OAuth/MFA via storage state. «--storage-state <file> --json»
- `refused`: the secret is fine; keep the account. «do not remove the account»
- Apps with paid plans: subscribe one account, keep one free. «**Keep one account free**»
- What every app with a sign-in needs is on the first page. «of this page, read the section that fits the app, or the problem»
- An app that needs a secure address takes its accounts like any other. «takes its accounts like any other once `secureAddress` is set»
- Read how the app links a Stripe customer to a user, then pick api or checkout mode. «read the app's code first» «--customer-metadata userId=user_ada» «--checkout-path '/api/checkout?plan=pro'»
- Token accounts for an API that ignores cookies: seed a made-up token, name its header and a verify path. «have the lab seed store a made-up token for each user» «--header-name X-Api-Key --verify-path /api/me»
- An app with its API at a second address: Kovo tries it by itself; how to name it. «**An app with a second address**» «saves the request with its address»
- An undecided test takes nothing from an account whose last one was `ok`. «still counts after an `inconclusive` one»
- An API that takes only POST: name a read-only request from the app's code. «--verify 'POST /api/auth.info' --verify-body '{}' --verify-read-only» «is your word that it only reads»
- A request Kovo blocked is a Kovo problem, not the URL or the secret. «says Kovo blocked a request the sign-in page needs»
- An account added without an origin its sign-in uses: add it again without `--origin`. «says Kovo did not let the page send the credentials to an origin»
- Accounts of a Google, Microsoft or OIDC app come from `signIn.accounts`, with roles and groups, and sign in from the URL that starts it. «`signIn.accounts`» «with `--login-url` set to the app's own URL that starts that sign-in»
- A sign-in page with both a password form and a provider control: a listed account follows the control. «Kovo follows that control, whatever its label»
- With several providers on the page, an account's `provider` picks one; Google sends no roles. «give the account a `provider`» «`google_sends_no_roles`»
- An undecided check never signs in twice; `--fresh` does. «Kovo then reuses the session of its last sign-in instead of signing in again»
- Admins an app names by Clerk user id: add, set, boot again. «add the account, put its id (`data.clerkUserId` in the answer) in that setting»
- Clerk's organizations come from the tenant and the privilege; five members in each. «organization that has the name of its `--tenant`» «allows 5 members in each organization» «remove it and add it again»
- The end of a Clerk sign-in needs no change in the app. «a `ClerkProvider` on the page that `--login-url` names is enough» «change nothing in the app for this» «does not warn of that POST»
- When the app's code compares the Clerk role with a word of its own: `--clerk-role`, and what it does in whose Clerk app; permissions are not guessed. «When one is neither `org:admin` nor `org:member`» «--clerk-role org:manager» «Kovo adds no role and leaves members the role they have» «a role that Kovo made has none»
- An app with a users table of its own hears of each account; after new lab data the answers of boot and setup name the command that tells it again, until the app took the event. «`data.webhooks.deliveries`» «`clerk_users_not_in_app` in `warnings`» «until the app took `user.created` for it» «run the same `kovo persona add ... --create-in-clerk` command again for each account, without removing it first»
- A role refusal on a page named for one test keeps the last good one. «that good test stays and the account still counts»
- A form behind a button needs no `--login-url`; several forms, or a window over the control. «Kovo presses the page's controls and uses the one that opens the form» «Kovo names them and types nothing» «turn that window off for the lab»
- A page with several forms that could be the sign-in: the one that Kovo can fill in completely is the sign-in, the refusal describes them, and the names of the fields pick one. «Kovo takes the one on top» «nothing left to fill in beside the account's email and password» «`--email-field login --password-field secret`» «says into which one Kovo typed»
- A mailed-link account on a page that also has a password form. «Kovo sends the one that takes the address alone» «Kovo presses the page's controls, such as a tab, to find that form»
- The page behind a mailed link may have one button; what Kovo leaves alone there. «one form without a field, with one button that leads to the app» «it presses nothing and says what the page shows» «a script that signs in by a write of its own does not work»
