# What `docs/llms-install/workos.md` must say

- The app stays as it is; never the user's key or environment. «it goes on calling WorkOS's address» «**Never use the user's own API key**»
- An app that signs in from the browser alone needs `secureAddress`; what a person's own browser cannot do yet. «**An app with `authkit-react` or `authkit-js` needs `secureAddress`**» «in their own browser cannot sign in there yet»
- The block: addresses as paths, a public client id, another host name. «A path is one on the app's address in the lab» «`clientId` only when the app has one in its code»
- Tenants are organizations; roles and their permissions. «`owner` and `admin` get the role `admin` there, all others `member`» «with their permissions»
- The two variables, and the app's own address. «WORKOS_API_KEY: ${KOVO_WORKOS_API_KEY}» «NEXT_PUBLIC_WORKOS_REDIRECT_URI: ${KOVO_APP_URL}/callback» «Kovo refuses to boot a lab with another key»
- New accounts need a boot only; changed ones a new lab. «New `accounts` are made at the next boot»
- An access token outlives the sign-out by design. «stays good for up to 5 minutes after the sign-out»
- Which calls of the app's server the lab has, and what an app needs to know of them. «The calls of the app's server that the lab has» «A role must be one of `roles`» «WorkOS also refuses one that is easy to guess; the lab does not» «those of its own sign-in forms»
- The checks at every boot. «One that is accepted, or one unclear answer, fails the boot.»
- An app with a sign-in form of its own: how to know it, and what to say in the block. «Look in the app's code for `authenticateWithPassword` or `authenticateWithMagicAuth`» «`"signInPage": "app"` makes Kovo's browser use the app's form»
- Codes by mail and the link for a new password. «list the account under `signIn.mail` too» «`passwordResetUrl` is the app's page for a new password»
- An address nobody confirmed is for the app's own step, not for Kovo's accounts. «Kovo cannot sign such an account in with a password»
- An app that fills its tables from WorkOS's events: how to know it, the block, what the boot says. «Look in the app's code for `webhooks.constructEvent`» «Pass it to the service in the lab file» «Fix it and boot again: Kovo sends those once more.»
- The wrong address after the sign-in: how one sees it, and the way without a change of the app. «the last address in the browser is `0.0.0.0` or `localhost`» «npx next start -H ${KOVO_HOST_WEB}»
- The address of a second app service, for every folder. «An address of another service of the lab has the variable of that service for its host» «a boot refuses any other variable there»
- Whose pages may call WorkOS from the browser, how a refused one shows, and that a reload may ask again. «`webOrigins` is WorkOS's list under "Configure CORS"» «has a line with `origin_not_listed`» «a page that is loaded anew may ask for the sign-in again»
