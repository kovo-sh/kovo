# Writing a small stand-in (Kovo install guide reference)

Read this when the app calls a service that Kovo has nothing for. First look in
https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/external-services.md: a stand-in never replaces Kovo's own fakes for
sign-in, email and the vendors listed there. The core guide is
https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install.md (step 4).

A stand-in is a server of about 100 lines, in one file, that answers as the vendor does. It is there so that the app's own code
runs in a scan.

## Write one, or leave the service off

**Write one** when the app stores or shows data of that service per user or per team (a connected account, imported records), or does
not start without it, and the app calls only a few addresses of it.

**Leave the service off** (its variables unset, see the lab-file page) when any of these is true:

- The app works without it, and what is lost is small: analytics, error reports, a chat widget.
- The address is fixed in the app's code or its SDK. Kovo refuses the vendor's name in a lab file, so the app never reaches your stand-in.
  Never change app code for it.
- You would have to guess how the vendor answers, because it has no public documentation.
- What the app needs is the service's real work (a language model's answers, a map). Then ask the user about the real service in test
  mode (step 4 of the ladder in the external-services page).

## How the app gets there

Give the stand-in a plain service name (`crm`) and set the app's own address settings (`CRM_API_URL`) to `http://crm:<port>`. If a client
insists on a name with a dot, add a network alias that ends in `.test`, such as `crm.lab.test`. There is no HTTPS: an app that accepts only
`https` addresses cannot use a stand-in.

Kovo's browsers open the app and Kovo's own fakes, not your stand-in: a consent page there does not open in a sign-in or a scan. So **let the
lab's seed connect the accounts** (below), and do not add the stand-in with `kovo lab address`: its flaws are not the app's.

## Rules

1. **Only the calls the app makes.** Search the app's code for them. Answer every other path with 404, so a missing one shows in the log.
2. **Answers from the vendor's public documentation**, with its status codes, field names and error bodies. Do not derive them from what the
   app's code expects: that would hide the app's mistakes.
3. **Refuse a wrong key.** A missing, made-up or expired key or token gets the vendor's 401, and so does a token of the wrong kind. A stand-in
   that accepts everything makes one account's data readable with any key, and Kovo then reports flaws the app does not have. Kovo checks this for
   its own fakes only, so test yours yourself.
4. **Data per account.** Have at least two accounts with different records. A token reaches the records of its own account, and an unknown id or
   one of another account gets the vendor's answer for it, usually 404.
5. **React to the stop signal.** Node as the first process of a container ignores `SIGTERM` without a handler, and every stop then takes 10 seconds.
6. **Keep the data over a restart** when the app stores ids or tokens of it: write them to a named volume. Otherwise the app's database names
   things that the stand-in no longer knows. `kovo lab down` deletes both.
7. **A health check,** and `condition: service_healthy` in the app's `depends_on`.
8. **Made-up keys only.** They are no secrets: write them in the lab file, not in `.kovo/.env`.

**Tell the user what it does not cover.** When you say that the lab is ready, name each stand-in you wrote, the calls it answers, and what is
therefore not tested, for example: "I wrote a small stand-in for the CRM: connecting an account and reading contacts. Its webhooks and the real
CRM are not tested." Kovo does not know of it, so its own messages do not say this.

## Example: connect an account

The common OAuth flow: a consent page, a code that works once, an access token and a refresh token. Change the paths, fields and errors to
the vendor's. When the app sends a `code_challenge` (PKCE), check it as the vendor does. `.kovo/stand-ins/crm.mjs`:

```js
import { randomUUID } from 'node:crypto'
import { readFileSync, renameSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'

const { PORT, DATA_FILE, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI } = process.env
const CONTACTS = { 'acct-a': [{ id: 'a-1', name: 'Ada' }], 'acct-b': [{ id: 'b-1', name: 'Bob' }] }

// Every code and token this server gave out: { kind, account, until }.
let grants = {}
try {
  grants = JSON.parse(readFileSync(DATA_FILE, 'utf8'))
} catch (error) {
  if (error.code !== 'ENOENT') throw error
}
function save() {
  writeFileSync(`${DATA_FILE}.new`, JSON.stringify(grants))
  renameSync(`${DATA_FILE}.new`, DATA_FILE)
}
function give(kind, account, seconds) {
  const value = randomUUID()
  grants[value] = { kind, account, until: Date.now() + seconds * 1000 }
  save()
  return value
}
function find(kind, value) {
  const grant = Object.hasOwn(grants, value) ? grants[value] : null
  return grant?.kind === kind && grant.until > Date.now() ? grant : null
}

async function answer(req) {
  const url = new URL(req.url, 'http://crm')
  const query = url.searchParams
  let body = ''
  for await (const chunk of req) body += chunk
  const form = new URLSearchParams(body)

  if (url.pathname === '/health') return [200, { ok: true }]

  if (url.pathname === '/oauth/authorize') {
    if (query.get('client_id') !== CLIENT_ID || query.get('redirect_uri') !== REDIRECT_URI)
      return [400, { error: 'invalid_request' }]
    if (req.method !== 'POST') {
      const buttons = Object.keys(CONTACTS).map(
        id => `<button name="account" value="${id}">Allow as ${id}</button>`,
      )
      return [
        200,
        `<form method="post">${buttons.join('')}<button name="account" value="">Deny</button></form>`,
      ]
    }
    const account = form.get('account')
    const back = new URL(REDIRECT_URI)
    if (Object.hasOwn(CONTACTS, account)) back.searchParams.set('code', give('code', account, 600))
    else back.searchParams.set('error', 'access_denied')
    if (query.has('state')) back.searchParams.set('state', query.get('state'))
    return [302, '', { location: back.href }]
  }

  if (url.pathname === '/oauth/token' && req.method === 'POST') {
    if (form.get('client_id') !== CLIENT_ID || form.get('client_secret') !== CLIENT_SECRET)
      return [401, { error: 'invalid_client' }]
    const kinds = {
      authorization_code: ['code', form.get('code')],
      refresh_token: ['refresh', form.get('refresh_token')],
    }
    const type = form.get('grant_type')
    if (!Object.hasOwn(kinds, type)) return [400, { error: 'unsupported_grant_type' }]
    const [kind, value] = kinds[type]
    const grant = find(kind, value)
    if (!grant || (kind === 'code' && form.get('redirect_uri') !== REDIRECT_URI))
      return [400, { error: 'invalid_grant' }]
    delete grants[value] // Each works once.
    const access_token = give('access', grant.account, 3600)
    const refresh_token = give('refresh', grant.account, 90 * 86400)
    return [200, { access_token, refresh_token, token_type: 'Bearer', expires_in: 3600 }]
  }

  if (url.pathname.startsWith('/v3/')) {
    const grant = find('access', /^Bearer (.+)$/.exec(req.headers.authorization)?.[1])
    if (!grant) return [401, { error: 'invalid_token' }]
    const mine = CONTACTS[grant.account]
    if (url.pathname === '/v3/contacts') return [200, mine]
    const one = mine.find(contact => url.pathname === `/v3/contacts/${contact.id}`)
    if (one) return [200, one]
  }
  return [404, { error: 'not_found' }]
}

const server = createServer(async (req, res) => {
  const [status, body, headers] = await answer(req).catch(error => [500, { error: String(error) }])
  if (req.url !== '/health') console.log(req.method, req.url.split('?')[0], status)
  const type = typeof body === 'string' ? 'text/html' : 'application/json'
  res.writeHead(status, { 'content-type': type, ...headers })
  res.end(typeof body === 'string' ? body : JSON.stringify(body))
})
server.listen(PORT, () => console.log('ready on port', server.address().port))
process.on('SIGTERM', () => process.exit(0))
```

In `lab.compose.yml`. The volume is at `/home/node` because that folder belongs to the user `node` in this image:

```yaml
services:
  crm:
    image: node:22-bookworm-slim
    user: node
    command: ['node', '/srv/crm.mjs']
    environment:
      PORT: '4100'
      DATA_FILE: /home/node/grants.json
      CLIENT_ID: lab-crm-client
      CLIENT_SECRET: lab-crm-secret
      REDIRECT_URI: http://shop-0123abcd-web:3000/integrations/crm/callback # data.origin, then the app's callback path
    volumes:
      - ./stand-ins/crm.mjs:/srv/crm.mjs:ro
      - crm-data:/home/node
    read_only: true
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
    healthcheck:
      test:
        [
          'CMD',
          'node',
          '-e',
          "fetch('http://127.0.0.1:4100/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))",
        ]
      interval: 2s
      retries: 30
  web:
    environment:
      CRM_API_URL: http://crm:4100
      CRM_CLIENT_ID: lab-crm-client
      CRM_CLIENT_SECRET: lab-crm-secret
    depends_on:
      crm: { condition: service_healthy }
volumes:
  crm-data: {}
```

**Connect the test accounts in the seed**, each to an account of its own. A one-shot service that waits for the app (lab-file page, "Seed test
data") signs in to the app as the test account, starts the connect there, and keeps the address the app redirects to. It sends
`POST account=acct-a` to that address, then opens the `location` it gets back with the app's cookies. The app's own callback does the rest.
