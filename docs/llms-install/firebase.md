# An app that signs its users in with Firebase (Kovo install guide reference)

Read this before you write the lab file when the app signs people in with Firebase (`firebase/auth`, `firebase-admin`, or
`FIREBASE_`-like variables). It belongs to step 4 of `kovo guide`; the lab file rules are in `kovo guide lab-file`.

Kovo runs a strict copy of Firebase's sign-in service in the lab. The app stays as it is: it goes on calling Google's addresses, and
the lab leads them to the copy. You only turn it on. Never write a service for it in the lab file, and never point the lab at the
user's real Firebase project.

**Kovo's own browser signs in there with an email and a password.** List the test accounts under `accounts` below, and after the boot add
them all with `kovo persona add --all-lab-accounts --json`, or one by one as any account with a password (`kovo guide test-accounts`).
An account that signs in with a mailed link or with Google cannot be a test account yet. If the app offers nothing else, tell the user
that the scan covers only what a visitor without an account reaches.

**A page that needs Firestore while it signs somebody in works, when the lab has Firestore** ("Firestore" below). It may read and listen
there, and write the account's own record: a document with the account's user id in its path, such as `users/<user id>`. Any other record
that the page has to write to get on must be there before: let the lab's seed make it.

**An app whose page needs the Realtime Database cannot be signed in to yet.** That is a page that reads or writes it from the browser
(`firebase/database` in the page's code) while it signs somebody in or right after. The app's server may use it. Do not change the app for
it, and do not add its accounts as tokens (`--kind bearer`). Tell the user: "Kovo cannot sign in to this app yet, because its pages talk to
the Realtime Database directly. The scan covers only what a visitor without an account reaches. Whether one user can reach the data of
another stays untested."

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
        "claims": { "role": "admin" },
        "persona": { "tenant": "org-a", "privilege": "admin" }
      },
      { "email": "bob@app-a.test", "password": "lab-bob", "persona": { "tenant": "org-b" } }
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
  makes an account whose address is not confirmed. `persona` says who the account is to Kovo (`handle`, `tenant`, `privilege`, `role`),
  for `--all-lab-accounts`; the service never gets it. An account with `"disabled": true` cannot sign in, so that command leaves it out.
  After a change to `accounts`, run `kovo lab down --json` (it deletes the lab's
  data) and boot again.

## Firestore

**Kovo supports Firestore**: the lab has it, and a scan tests the app's security rules. It is Google's own emulator, which judges the app's security rules as
production does, behind a strict server of Kovo's that takes only the lab's own tokens. **Turn it on only when all that asks Firestore is
one of these**: the app's server, with Google's libraries (`firebase-admin`, `@google-cloud/firestore`, Python's `google-cloud-firestore`),
with `firebase/firestore` or `firebase/firestore/lite`, or by REST; or the app's pages (`firebase/firestore`). Listening (`onSnapshot`)
works in a browser and on a server, and so do pages that the server builds, such as those of Next.js. These do not work with it yet:

- `BulkWriter`, `recursiveDelete`, `getPartitions`, pipelines, `explain`, `findNearest` and reads at an earlier time (`readTime`): the lab
  refuses them with `UNIMPLEMENTED`;
- a query whose index is missing: the lab answers it, and production refuses it.

For an app that needs one of the two leave the block out and run the emulator yourself ("Firebase" in `kovo guide
external-services`), or tell the user what stays untested.

```json
{
  "firebase": {
    "projectId": "app-a",
    "webKey": "AIza...",
    "firestore": { "rules": "firestore.rules" }
  }
}
```

- `rules` is the app's own rules file, by its path in the repo (`firebase.json` names it under `firestore`). **Never write rules yourself**:
  the scan would test yours. If the repo has none, ask the user for the text: Firebase console, Firestore, Rules. Save what they paste,
  unchanged, as `.kovo/firestore.rules`, and name it by that path: `"firestore": { "rules": ".kovo/firestore.rules" }`. Google takes at
  most 256 KB, and so does Kovo. A mistake in the file fails the boot, with its line and column. After a change to it, boot the lab again.
- `indexes` is not there yet, and Kovo refuses it.
- The app stays as it is and calls `firestore.googleapis.com`. **Never set `FIRESTORE_EMULATOR_HOST`** with this block: with it Google's
  library sends the word `owner` in place of a token. Kovo refuses to boot such a lab.
- The first boot downloads the emulator from Google (140 MB) and a Java image (110 MB), once for all labs. `kovo uninstall --purge` removes
  that file again, unless another Kovo or a container there uses it.
- A server library needs nothing but the lab's service account key ("The app's own server" below). For its certificates Kovo sets
  `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, unless the lab file does.
- An access token that the app's server asks for with the scope `https://www.googleapis.com/auth/datastore` alone opens Firestore and no
  accounts, as in production.
- **The data stays when the lab stops.** Kovo saves it when a boot is done and when the lab stops, so a crash or a power cut loses what
  changed since the last of the two. So does a stop when saving takes longer than the lab has to stop, as with very much data. After each
  of these the next start warns since when changes are lost: tell the user. A lab that an older Kovo booted does not save yet: its stop says that this data is lost. After a stop every document has the time of the new start as its `createTime` and `updateTime`. When
  Kovo says that the lab's Firestore started empty, `kovo lab boot --force --json` runs the lab's seed again.
- Another `projectId` starts empty, without documents and with the `accounts` of the lab file. A changed rules file keeps the data.
  `kovo lab down --json` deletes it with the rest of the lab's data.
- When Kovo's Firestore server itself crashes, it starts again within seconds and has its data.
- A request of more than 18 MiB is refused, as at Google.
- `kovo lab logs kovo-firestore --json` shows every call and its answer, without tokens or documents.

At every boot Kovo proves from the lab's networks that nothing but its own server reaches the emulator.

### How a scan tests it

A boot with `firestore` gives the project a second address, `http://<lab>-firestore:8080` (with `secureAddress`
`http://firestore.<lab>.localhost:8080`). It has the same data behind the same rules and
answers plain calls (REST), without listening. **A scan reads and writes there as each test account**, with the newest ID token of the
user whom the lab's sign-in service (or the answer of a JSON login) named in this account's sign-in, and as a visitor without one. No
other token goes there: not a guest's that the page also holds, no session cookie, no token of another project. Google's own address is
never part of the project.

- **An account has only the addresses it was added with.** One that is older than this address is not tested there: the boot warns with
  `accounts_without_gateway`, names it and gives the commands that remove it and add it again. Run them.
- `kovo persona test` says "No request of a scan goes to ... as this account" when Kovo cannot tell whose token an account holds, as when
  the app's own server signs the user in and the page never asks the lab's sign-in service. An account that is added with the app's JSON
  login, or with an ID token itself, is asked for there: use one of these if the scan has to test Firestore as this user.
- When a check of an account cannot tell whether it is signed in, as in an app without a server of its own, `kovo persona test` may name
  a document with the account's user id in its path. Check with it only if the rules let nobody else read it.
- **With a `supabase` block beside it** the scan asks Supabase's address and not this one: tell the user that Firestore is not tested by
  requests. The ready message says so too.
- `gateway_needs_newer_server`: Firestore is not tested by requests until Kovo's server is updated. Run the commands in the warning.
- A boot without `firestore` takes the address out of the project again (`old_gateway_removed`). Accounts that still name it go on
  working at the app's address.
- A finding there comes with a command that asks the lab, and names the address that the app's pages use in production.

**A finding about a rule is seen live and judged against the source.** Kovo sent the request as a test account and the lab answered it,
such as a member of one organization who reads a task of another. That the app did not mean to allow it is a judgment: Kovo's reviewer
reads the rules file and the rest of the app's code, such as a server that gives the same tasks to members only. So these findings are in
`data.liveVerified` and not among the proven ones. Tell the user both halves: what was seen, and which lines it was judged by.

What a scan does not find there, or not surely:

- **Data that nothing in the app says is private.** If the rules let everybody who is signed in read a collection, and no other rule, no
  server code and no page treats it as private, there is nothing to judge by. Ask the user which collections are private.
- **A session that has ended.** After signing out, and when an account is switched off or deleted, a token opens Firestore until its hour is
  over. The real service does the same, so that alone is no finding.
- What the list above names as not working yet.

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
An app that has the project id, the email address and the private key in three variables gets each from the same file. Use the app's own
names for them, and its own start command:

```yaml
services:
  web:
    command:
      - sh
      - -c
      - |
        key() { node -p "require('/etc/kovo-firebase/service-account.json').$$1"; }
        export FIREBASE_PROJECT_ID="$$(key project_id)"
        export FIREBASE_CLIENT_EMAIL="$$(key client_email)"
        export FIREBASE_PRIVATE_KEY="$$(key private_key)"
        exec node server.js
```

The key then has real line breaks, which also suits an app that replaces `\n` in it.

- **Never set `FIREBASE_AUTH_EMULATOR_HOST`.** With it Google's library takes tokens that nobody signed, which production does not.
  Kovo refuses to boot such a lab. The app's pages must not call `connectAuthEmulator` either.
- Do not add `depends_on` for it. Kovo makes every service of the lab file wait.
- Do not list Google's sign-in addresses under `externalServices`: a host leads to one place.
- The app keeps its version of `firebase-admin`: 11, 12, 13 and 14 all work. A server that checks tokens with a plain JWT library works
  too, whether it reads the keys from `www.googleapis.com` or finds them through `https://securetoken.google.com/<projectId>`.
- The lab has the calls that check a token or make a session cookie, `createCustomToken`, `getUser`, `createUser`, `listUsers` (without
  password hashes), `updateUser`, `deleteUser`, `setCustomUserClaims`, `revokeRefreshTokens` and the mail links.
- `updateUser` changes the email address, whether it is confirmed, the password, the name, the photo address (`photoURL`) and whether the
  account is disabled. After a new address the account signs in with that one only, and it stays confirmed if the old one was.
- **It refuses** a phone number of an account, second factors, `importUsers` and `deleteUsers`, and a photo that a page sets with
  `updateProfile`. Do not change the app for it: tell the user what stays untested.

## An app that insists on https

The lab is plain HTTP. An app may send `upgrade-insecure-requests` in its `Content-Security-Policy`, or mark its cookies `Secure`. A person
who opens such a lab in their own browser can then see buttons that do nothing, or is signed out at once, because the browser asks for the
scripts over https or drops the cookie. **Kovo's own browser is not affected**, so sign-in and scans work. If the user wants to click
through the lab themselves, look in the app's code for what turns the two on. Often it is the app's public address (set it to
`${KOVO_APP_URL}`) or a switch of its own, such as `FORCE_HTTPS` or `COOKIE_SECURE`: set that in the lab file. When only
`NODE_ENV=production` decides it, leave the app as it is and tell the user why the buttons do nothing.

## What Kovo's browser sends there

Its pages may sign the account in once, read the account and read the project's settings. The page Kovo signs in with may also ask for a
fresh token (`getIdToken(true)`). Kovo refuses everything else at the service: a new account, a changed password or address, and mail. So
a scan does not test the app's pages for signing up or changing an account.

A session ends after an hour. During a scan Kovo keeps the page of each sign-in open, where the app's own Firebase library renews the
session; when the page cannot, Kovo signs in again. The pages that the scan itself opens get no fresh token: a page that asks for one on
every visit stays signed in, but the call to its server that waits for that token is never made. Tell the user.

After the sign-in the page may hand its token over to the app: apps swap it for a cookie that way, or make the person in their own
database. That request has to carry the ID token of this sign-in, as `Authorization` (`Bearer ...`) or as a value in the body or the query
(`?token=...`), never as a part of its path. The refresh token may stand beside it, but is not enough alone. Once the app has answered it
without an error, the page may send it again, also with a fresh token, but only to the same address with the same method.

**An app may also tell its own server who signed in, without the token**, as a server action that gets the user's id, email address and
name does. A script of the page may send one such request. It has to carry the user id of the account that signed in (`uid`) **and** its
email address, as two whole values of the body or the query. One of the two alone is not enough, and neither is the id inside a longer text
or in the path. An account whose user id is its email address cannot be told of this way. Once the app has answered the request without an
error, only exactly the same one may leave again, with the same headers and body. A page may do both, hand its token over and tell who
signed in, in either order.

The request without the ID token does not leave with the password or a one-time code anywhere in it, or with a token of the account in its
address, its body or a header. **A token in a cookie of the app does not hold it back**, because the browser adds the cookies to every request
to the app. But a token in a cookie alone hands nothing over: the request still has to say who signed in. Beside the ID token
Kovo looks for none of these, so the page may post the library's whole user object. Both requests have to come from a page of the app itself.
A form that posts the ID token may stand on a page with `Referrer-Policy: no-referrer`, as Helmet sets it, when that is the page of the
sign-in itself and not one in a frame. When the app gives no answer, that request is not sent again. Every other write to the app is refused.

At the lab's Firestore the page may read and listen the whole time. From the moment the account has its token until the sign-in is over,
it may also **write the account's own record**, as often as it likes: every document it names must have the account's user id as the id of
a document in its path (`users/<user id>`, `users/<user id>/visits/1`), and a field of that record may be deleted too (`deleteField()`).
Kovo waits until each such change is made. Still held back are a change of any other document, a batch with one such document in it, every
delete of a document, transactions, and whatever the page wants to change before the account has signed in or after the sign-in is over.

**The pages that the scan itself opens read, listen and save there.** A page asks as the account it was opened for, a page without one as
a visitor, so each shows and saves what the app's rules let it. A change waits while a test of the scan holds the data, so a button may
take a moment. Kovo still holds back a change in a visit that may only read, one of the record of an account that the scan's tests sign in
with, and one at a place that the scan leaves out. The scan is told of each: a button that does nothing then is no fault of the app. What a page saves
is no proof by itself: a finding about a rule always comes from a request of the scan's own.

If `kovo persona test` says that Kovo blocked a request the sign-in page needs, read its reason in
`data.check.signIn.blockedRequests`. For Firestore it names the place of the document that the page wanted to change, without its id, if its names are plain ones: let
the lab's seed make that record, boot with `--force` and test again. A page that saves something else before it goes on cannot be signed in
to yet. Do not change the app for it: tell the user. A session made by hand (`--storage-state`) does not help: outside the lab a browser
asks the real Google.

**An account may sign in although Kovo held back a request of its page**, such as a write to another address.
`kovo persona test` then says that the app may lack what this request would have made, and `data.check.heldBack` lists each one with its
reason. See in the app's code what it makes. If the app needs that, such as a record of the person, let the lab's seed make it.

If `kovo persona test` says that Firebase accepted the password and the app did not finish its sign-in, do not change the password. The
message has the app's answer to the token and the outside hosts that the page or the app's server asked in vain. An app whose server
waits for Firestore needs it in the lab: see "Firestore" above.

## Mail

Mail to reset a password, to confirm an address and to sign in goes to the lab's mail catcher:
`kovo lab mail --to <address> --latest --json`. Its links open in the lab, on a small page of Kovo's own at `authDomain`. That page does
what the link says and goes on to the address the app named (`url` in the app's code), if that is the app's own address in the lab.
Firebase refuses to send a link that leads anywhere else (`auth/unauthorized-continue-uri`): if the app builds that address from a
setting, set it to the lab's address of the app (`kovo lab boot --plan --service web --port 3000 --json` says it before the first boot).

## What the lab does not have

Sign-in with Google and other providers, by phone and with a second factor, and App Check. The ready message of `kovo lab boot` and
the closing message of `kovo setup` list them, and the scan does not test them. **The Realtime Database, Storage and Functions are not
part of it**, and Firestore only as "Firestore" above says. When the app needs one, run Google's emulator for it as "Firebase" in
`kovo guide external-services` says, with the same project id, and leave its `auth` emulator out.

A call that the service does not know is refused with `UNEXPECTED_PARAMETER` or `404`. `kovo lab logs kovo-firebase --json` shows
every call and its answer, without keys or tokens. Without that name the command shows only the app's own services.

## What Kovo checks at every boot

Before the lab counts as ready, an account of Kovo's own signs in, and its token and its renewal must work. Then the service has
to refuse a token that was changed, one without a signature, one signed with another key and one that has expired, a made-up renewal
token, `Bearer owner` (which Google's emulator takes for the administrator), a renewal after the administrator signed the account
out, a web key that is not the app's, and whoever claims to be the lab's service account without its key, at each address that gives a
server its access. One that is accepted, or one unclear answer, fails the boot. Kovo then removes its account.
`data.credentialChecks` lists the checks. Kovo makes them again when it restarts a stopped lab. After a change to `firebase` in
`.kovo/lab.json`, boot the lab again: a restart refuses it.
