# What `docs/llms-install/better-auth.md` must say

- `BETTER_AUTH_URL` is the lab's address; without it a production build's cookies are dropped. «**`BETTER_AUTH_URL` is the lab's address of the app**» «The lab is plain HTTP, so the browser drops them»
- Which origins are trusted, and how to add one without a change of the code. «`BETTER_AUTH_TRUSTED_ORIGINS`»
- The secret is made up and stays the same. «**`BETTER_AUTH_SECRET` is made up**» «a new one ends every session»
- Mail goes to the catcher, Google through `signIn.google`. «Point the mailer they use at Kovo's mail catcher» «`/api/auth/callback/google`»
- Three sign-ins in 10 seconds in production; a seed has to wait. «then answers 429 with `X-Retry-After`» «wait 10 seconds after every third one»
- What a request without `Origin` says about a guard. «**A request without `Origin` that is refused proves no guard.**» «**One that passes is no flaw of the app.**»
- The warning about an old version stops nothing. «`old_better_auth` in `warnings`»
- Cookies that stay `Secure` need `secureAddress`, not a change of the app. «leave the app as it is and set `secureAddress`»
