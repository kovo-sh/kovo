# What `docs/llms-install/external-services.md` must say

## External services (reference)

- Never call a real service when a fake can answer. «Never let the lab call a real third-party service when a fake can answer.»
- Kovo's own OIDC and mail fakes; one fake per service. «issuer `http://mock-idp:8080`» «SMTP `mock-smtp:2525`» «no TLS and no login» «one fake per service»
- The fakes run in every lab, from before the app starts. «inside every lab» «They are up before the app starts and stay up with the lab»
- Emulate covers only six vendors; config only, never patch code. «`github` (REST API and OAuth apps), `stripe`, `slack`, `clerk`, `aws`» «and `resend` (sending email» «never patch app code»
- A stand-in container for other local services. «**Anything else local: a stand-in container**»
- Last resort: the real service in test mode. «**Last resort: the real service in test mode.**»
- Point the build at the fakes too (build args). «Point the build at the fakes too.» «`NEXT_PUBLIC_*`»
- Kovo writes `.kovo/emulate/`; do not edit, commit it. «`emulate@0.15.0`» «Do not edit it; commit it with the rest of `.kovo/`.»
- The `emulate` compose service. «Name the service `emulate`» «'/cfg/emulate.config.json'»
- Emulate services Kovo refuses. «not seeded from a read-only `.kovo/emulate.config.json`»
- JSON seed; strict scopes; Stripe keys. «**every service sets `"strict_scopes": true`**» «a YAML seed is refused» «Stripe also needs `api_keys`»
- A fake Emulate key is not a secret. «A fake key that only Emulate accepts is not a secret»
- Two users per service, explicit ids, exact redirect URIs. «Seed at least two users per service»
- Point the app at Emulate through its settings; vendor hosts are routed. «stripe-node has no base-URL env var»
- Emulate's default users are not app data. «(`admin`, `ghost`)»
- No dotted public-looking names. «`kovo lab boot` refuses any dotted name unless it ends in `.test`, `.internal` or `.localhost`»
- The bogus-credential check per fake. «Only a 401 or 403 (for Slack, `invalid_auth`) passes.»
- Clerk keys encode a lab host. «never encode a real Clerk host»
- Emulate keeps its data over a restart; never restart it during a scan. «stays when the lab or the computer restarts» «`lab_stand_in_data_lost`» «add `--no-deps`»
- List vendor features in `lab.json`. «`"vendors"`» «Fill `uses` from the app code yourself»
- Vendor questions and the command the user runs. «`kovo lab vendor <name> --use fake|test|off`» «it refuses live keys»
- Faked vendor hosts route inside the lab. «Routed inside the lab: api.stripe.com -> Kovo fake Stripe»
- Every lab service trusts the lab CA. «`/etc/kovo/lab-ca.pem`» «`NODE_EXTRA_CA_CERTS`» «repeat its value in the lab file»
- Java and Deno trust lines; never turn TLS checks off. «keytool -importcert» «`DENO_CERT: /etc/kovo/lab-ca.pem`» «never a change that turns TLS checks off»
- Only HTTPS 443 is routed; `kovo-trust` is reserved. «Only HTTPS on port 443 is routed to a fake» «do not name a service or volume `kovo-trust`»
- Never copy a certificate into the repo. «do not copy any certificate into the repo»
- Build-time vendor calls and what to do. «Build-time vendor calls» «Pass such a build option through a build arg»
- Real hosts in test mode go in `externalServices`. «`mode` must be `"test"`» «`data.externalServices`»
- Build-only hosts go in `buildHosts`. «`{ "buildHosts": ["downloads.example.com"] }`»
- The egress gate. «service, the only way out and the lab's name server» «forwards HTTPS by its TLS name and plain HTTP by its Host header»
- Refused hosts are reported. «`data.blockedHosts`» «`data.blockedSummary`»
- Sealed image builds; base images pulled outside. «instead of building with open network access» «`data.baseImageRegistries`»
- Base image references never come from secrets. «one using a build arg whose value comes from `.kovo/.env` is refused»
- A host the build gate blocked is fixed in `buildHosts`. «`data.fixBy` is `build_hosts`, not `compose_file`»
- Point the app's Stripe webhook secret at the lab. «`"webhookSecretEnv": "STRIPE_WEBHOOK_SECRET"`» «"secret_env": "STRIPE_WEBHOOK_SECRET"»
- Clerk test mode uses the app's own development keys first; how to choose otherwise. «Each boot takes the first keys it finds» «`"keysFrom": "apps/web"`» «`"keysFrom": "kovo"`»
- Clerk is the exception to "a fake first": test mode with an app Kovo creates; what it needs, covers and does not. «**Clerk is the exception:**» «advise test mode, not the fake» «**It needs** internet» «5 sign-ins started in 10 seconds» «lives 60 seconds» «Kovo keeps the page of each sign-in open»
- An old Clerk library needs the user's own development keys. «with `@clerk/nextjs` 4, 5 or 6» «asks for the user's own Clerk development keys»
- In a new Clerk app every account needs an organization. «every user has to belong to one» «give every account a `--tenant` and a `--privilege`»
- See from the app's code whether it needs Clerk's events, and where Kovo sends them. «a route that calls `verifyWebhook`» «then writes to the app's database» «"webhookUrl": "http://web:3000/api/webhooks/clerk"» «no member until it gets `organizationMembership.created`» «a handler for deletions, sessions, invitations or changes made in Clerk's own dashboard is not tested»
- Seed a recurring price; paid test accounts only through the fake. «`kovo persona subscribe`» «It works only with Kovo's fake»
- Every vendor feature id, what it covers and whether the fake has it (`tests/llms-install-vendor-ids.test.mjs` compares the table with the code). «| Vendor | Feature id» «with the ids in the table below»
- Seed Slack; how the app reaches the fake. «"token": "xoxb-lab-bot"» «`http://emulate:4003/api/` works too» «`hooks.slack.com`, which Kovo does not route»
- The address of another service of the lab, for every folder. «An address of another service of the lab has the variable of that service for its host» «a boot refuses any other variable there»
- Google, Microsoft and OIDC sign-in: `signIn` in the lab file with callback paths and test accounts. «turn on `signIn` in the lab file» «"google": { "redirectUris": ["/auth/google/callback"] }» «set the app's issuer to `http://mock-idp:8080`» «needs its own setting that allows one»
- The access token names the API's audience, never the client id by itself; rights must be listed; what to do when the API answers 401 after an update. «The API answers 401 since an update of Kovo: set `signIn.oidc.audience` to the audience the API checks.» «The word `"client"` stands for the app's client id» «Any other is left out»
- The made-up client id and secret come from `.kovo/.env`. «`GOOGLE_CLIENT_ID: ${KOVO_GOOGLE_CLIENT_ID}`»
- Microsoft's answer as a form, and the apps that need a secure address for it. «cookie of the app comes with that form only when `secureAddress` is set**» «answers "Correlation failed". Do not change the app for it.»
- What the sign-in fake does not cover. «It does not cover Google One Tap»
- What a Google account carries; where an app error after the sign-in shows. «Google accounts carry `email_verified`, `name`, `given_name`, `family_name`, `picture`» «read the app's own error with `kovo lab logs --json`»
- S3 object storage uses the `aws` fake: seeded buckets, one minted key, endpoint setting or real hosts. «Object storage is not one of them: use the `aws` fake.» «KOVO_S3_ACCESS_KEY_ID: ${KOVO_S3_ACCESS_KEY_ID}»
- Read the email the lab's app sent. «run `kovo lab mail --json`» «`--latest` for only the newest message with its text»
- Services get no proxy; the fakes' credential checks are in the boot data. «Services get no proxy settings» «`data.credentialChecks`»
- Mail through Resend uses the `resend` fake: one minted key, no other setting, read with `kovo lab mail`. «RESEND_API_KEY: ${KOVO_RESEND_API_KEY}» «Each email it accepts goes to the lab's mail catcher»
- Firebase's databases, Storage and Functions: Google's emulators in a container, without `auth`, offline, with the app's own rules and the right database name. «**Use a project id that starts with `demo-`**» «**Make every emulator listen on `0.0.0.0`**» «**Load the app's own rules files**» «A database of any other name has no rules at all»
- Firebase emulators: a health check each, and data saved regularly. «**Give each emulator a health check**» «a computer restart ends the emulators before they save»
- Never Firebase's `auth` emulator; and the apps Kovo's browser cannot sign in to yet. «accepts tokens that nobody issued» «Kovo's own browser cannot sign in to an app whose page needs the Realtime Database, or a Firestore that is not Kovo's.»
- A second address of the app: the boot adds what the lab file names, `kovo lab address` any other container. «kovo lab address http://auth:9000 --json» «Kovo takes only the lab's own containers»
- A vendor API that nobody fakes: a small server of your own, when the app has an address setting. «For a vendor API that nobody fakes, you can write a small server yourself»

## Supabase (reference)

- The vendor page leads to the Supabase page. «Supabase is not an Emulate service»
- `github.com` is faked at run time only. «a build that downloads from it may list it in `buildHosts`»

## Firebase sign-in (reference)

- The vendor page leads to the Firebase page, and leaves the `auth` emulator out. «Turn it on as `kovo guide firebase` says»
- The vendor page leads there for pages and the calls of the app's server, and to Google's emulator for the rest. «"Firestore" in `kovo guide firebase`» «a finding about a rule is seen live and judged against the source, not proven»

## Neon (reference)

- The vendor page leads there. «is in `kovo guide neon`»

## WorkOS sign-in (reference)

- The vendor page leads there, and says that the rest of WorkOS is not in the lab. «Turn it on as `kovo guide workos` says»

## Auth0

- The vendor page leads there; the plain issuer is for other providers. «Auth0 has a page of its own» «For any other OpenID Connect provider (Okta, Keycloak)»

## Better Auth

- Better Auth needs no fake. «Better Auth is no service but a library in the app»
