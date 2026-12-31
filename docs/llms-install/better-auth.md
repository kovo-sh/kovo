# Apps that run Better Auth themselves (Kovo install guide reference)

Read this before you write the lab file when the app's own server calls `betterAuth(...)`. It belongs to step 4 of `kovo guide`.
The facts are from the source of Better Auth 1.7.31; an app's own settings in `betterAuth({ ... })` win over them.

## Variables in the lab file

```yaml
environment:
  BETTER_AUTH_URL: ${KOVO_APP_URL}
  BETTER_AUTH_SECRET: made-up-for-this-lab-7Qx2mV9tKd4Lw8Rz
```

- **`BETTER_AUTH_URL` is the lab's address of the app**: write `${KOVO_APP_URL}`, which Kovo fills in for each folder (lab-file page).
  Without it a production build gives its cookies the `Secure` flag. The lab is plain HTTP, so the browser drops them: the sign-in
  answers 200 and the next page is signed out. A `baseURL` in the code wins over the variable, so set what the code reads there.
  With `advanced.useSecureCookies: true` in the code the cookies stay `Secure` whatever the address: leave the app as it is and set
  `secureAddress` in `.kovo/lab.json` (`kovo guide lab-file`, "When the app needs a secure address").
- When the app's pages read an address of their own, such as `NEXT_PUBLIC_BETTER_AUTH_URL`, pass `${KOVO_APP_URL}` in `build.args` too.
- **`trustedOrigins`** holds the origin of `BETTER_AUTH_URL` already. When pages at another address of the lab call Better Auth, add
  that origin with `BETTER_AUTH_TRUSTED_ORIGINS` (`http://${KOVO_HOST_ADMIN}:3001` for service `admin`; separated by commas, no
  spaces). A 403 with `Invalid origin` means one is missing.
- **`BETTER_AUTH_SECRET` is made up**, at least 32 characters, and goes directly in the lab file. Never take the real one. Keep it
  the same on later boots: a new one ends every session. Without one a production build refuses to run ("You are using the default
  secret"); when the image build stops with that, pass it in `build.args` too.

## Mail

Better Auth sends no mail itself: the app's own functions do, such as `sendResetPassword`, `sendVerificationEmail` or `sendMagicLink`.
Point the mailer they use at Kovo's mail catcher (SMTP `mock-smtp:2525`, or the `resend` fake), as `kovo guide external-services` says,
and read the mail with `kovo lab mail --json`. For accounts that sign in by a mailed link or code, see
`kovo guide test-accounts-more`.

## Google

Turn on `signIn.google` in `.kovo/lab.json` with Better Auth's callback path, `/api/auth/callback/google` (another `basePath` in the code
changes its start), and give the app `KOVO_GOOGLE_CLIENT_ID` and `KOVO_GOOGLE_CLIENT_SECRET` under the names its code reads. The
sign-in starts with a POST, so `--login-url` is the app's page with the Google button, not an address under `/api/auth`.

## Three sign-ins in 10 seconds

In production Better Auth takes three requests in 10 seconds to each sign-in or sign-up path from one address, then answers 429 with
`X-Retry-After`. That is no wrong password. Test all accounts in one `kovo persona test ada alice bob --json`: Kovo waits as long as the
app asks. A seed that signs people up through the app has to wait 10 seconds after every third one.

## The `Origin` header is no permission check

Better Auth compares `Origin` (else `Referer`) with `trustedOrigins` on requests to its own paths that may change something:

- **A request without `Origin` that is refused proves no guard.** With a cookie the answer is 403 `Missing or null Origin`, whoever asks.
  Send it again with `Origin` set to the app's address: only that answer says whether the account may do it.
- **One that passes is no flaw of the app.** With no cookie, no `Origin` and no browser headers (`Sec-Fetch-Site`), Better Auth lets it
  through on purpose: it comes from a program such as `curl`, not from another website that uses somebody's session.

## An old version

`old_better_auth` in `warnings` means that a lockfile names a version before 1.7.16. The lab runs all the same. Tell the user, and
offer to update the library before the scan: a finding may come from the library and not from the app.
