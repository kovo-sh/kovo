# An app that signs its users in with Firebase (Kovo install guide reference)

Read this before you write the lab file when the app signs people in with Firebase (`firebase/auth`, `firebase-admin`, or
`FIREBASE_`-like variables). It belongs to step 4 of `kovo guide`; the lab file rules are in `kovo guide lab-file`.

Kovo runs a strict copy of Firebase's sign-in service in the lab. The app stays as it is: it goes on calling Google's addresses, and
the lab leads them to the copy. You only turn it on. Never write a service for it in the lab file, and never point the lab at the
user's real Firebase project.

**Kovo's own browser cannot sign in there yet.** The app's users can sign up and in, and the app's server can check their tokens, but
`kovo persona add` cannot use such an account. If the app has another way to sign in, use that one for the test accounts
(`kovo guide test-accounts`). If not, tell the user that the scan covers only what a visitor without an account reaches.

## Turn it on in `.kovo/lab.json`

```json
{
  "firebase": {
    "projectId": "app-a",
    "webKey": "AIza...",
    "authDomain": "app-a.firebaseapp.com",
    "signInMethods": ["password", "emailLink"],
    "hideAddresses": true,
    "accounts": [
      {
        "email": "ada@app-a.test",
        "password": "lab-ada",
        "id": "ada",
        "claims": { "role": "admin" }
      },
      { "email": "bob@app-a.test", "password": "lab-bob" }
    ]
  }
}
```

- `projectId`, `webKey` and `authDomain` are the app's own `projectId`, `apiKey` and `authDomain`, from its Firebase config. Copy them:
  the service takes exactly this web key. It is no secret, because it stands in every page of the app
  ([Google says so](https://firebase.google.com/docs/projects/api-keys)). If the code has none, make one up (`AIza` and 35 letters
  or digits) and set the app's own variable to it in the lab file. `authDomain` is `<projectId>.firebaseapp.com` when left out.
- **Never copy the user's service account key**, and never ask for it. The lab makes one of its own.
- `signInMethods`: what the app offers, `password` (the default) and `emailLink` (sign-in by a mailed link). Leave out what the lab does
  not have: `google` is refused for now, because its window does not open in the lab yet.
- `hideAddresses` is Firebase's "email enumeration protection", on in new projects and here. Set `false` only when the app's
  documents say that production has it off.
- `accounts` are made at the lab's first start, with made-up passwords of at least 6 characters. `id` is the user's `uid`: give one
  when the app's seed has rows that belong to it. `claims` are custom claims, `name` is the display name, and `"emailVerified": false`
  makes an account whose address is not confirmed. After a change to `accounts`, run `kovo lab down --json` (it deletes the lab's
  data) and boot again.

## The app's own server

The app's server gets its rights from a service account key. In the lab it is a file that every service finds at the same place:

```yaml
services:
  web:
    environment:
      GOOGLE_APPLICATION_CREDENTIALS: /etc/kovo-firebase/service-account.json
```

An app that reads the key from a variable of its own gets it from that file when it starts, such as
`command: sh -c 'FIREBASE_SERVICE_ACCOUNT="$$(cat /etc/kovo-firebase/service-account.json)" exec node server.js'`.

- **Never set `FIREBASE_AUTH_EMULATOR_HOST`.** With it Google's library takes tokens that nobody signed, which production does not.
  Kovo refuses to boot such a lab. The app's pages must not call `connectAuthEmulator` either.
- Do not add `depends_on` for it. Kovo makes every service of the lab file wait.
- Do not list Google's sign-in addresses under `externalServices`: a host leads to one place.
- Use `firebase-admin` 14 or newer, or the library of another language. Older versions of `firebase-admin` can check tokens in the lab, but
  they ask for their own access at an address that the lab does not answer, so calls such as `revokeRefreshTokens`,
  `setCustomUserClaims` and `createSessionCookie` fail. Do not change the app for it: tell the user what stays untested.

## Mail

Mail to reset a password, to confirm an address and to sign in goes to the lab's mail catcher:
`kovo lab mail --to <address> --latest --json`. Its links open in the lab, on a small page of Kovo's own at `authDomain`. That page does
what the link says and goes on to the address the app named (`url` in the app's code), if that is the app's own address in the lab.
Firebase refuses to send a link that leads anywhere else (`auth/unauthorized-continue-uri`): if the app builds that address from a
setting, set it to the lab's address of the app (`kovo lab boot --plan --service web --port 3000 --json` says it before the first boot).

## What the lab does not have

Sign-in with Google and other providers, by phone and with a second factor, and App Check. The ready message lists them, and the scan does
not test them. **Firestore, the Realtime Database, Storage and Functions are not part of it.** When the app needs one, run Google's
emulator for it as "Firebase" in `kovo guide external-services` says, with the same project id, and leave its `auth` emulator out.

A call that the service does not know is refused with `UNEXPECTED_PARAMETER` or `404`. `kovo lab logs kovo-firebase --json` shows
every call and its answer, without keys or tokens. Without that name the command shows only the app's own services.

## What Kovo checks at every boot

Before the lab counts as ready, an account of Kovo's own signs in, and its token and its renewal must work. Then the service has
to refuse a token that was changed, one without a signature, one signed with another key and one that has expired, a made-up renewal
token, `Bearer owner` (which Google's emulator takes for the administrator), a renewal after the administrator signed the account
out, and a web key that is not the app's. One that is accepted, or one unclear answer, fails the boot. Kovo then removes its account.
`data.credentialChecks` lists the checks. Kovo makes them again when it restarts a stopped lab. After a change to `firebase` in
`.kovo/lab.json`, boot the lab again: a restart refuses it.
