/**
 * recall-49e4d54c02: a bearer-only sign-in on an app whose API is another allowlisted origin. The app keeps something in
 * web storage and calls no API while it signs in, so the wire never shows the bearer going there; the session must still
 * carry it to the API. A token whose `aud` is another app's stays away from it. A gateway of the lab that takes the tokens of
 * one user gets that one of the account that signed in, also beside cookies, and nothing else.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { labGatewayOf } from '../src/domain.ts'
import { accountOfSession, frameForGateway } from '../src/server/boundary/custody/lab-gateway.ts'
import { frameForSessionOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import { commitPersonaSessionSnapshot } from '../src/server/boundary/custody/session-snapshot-store.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { scriptedFirebase } from './helpers/scripted-firebase-service.ts'
import { type PageScript, scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'
import { heldSessionOf } from './helpers/session-file-state.ts'

const AUDIENCE = 'app-a'
const ISSUER = 'https://issuer.test/app-a'
const OPAQUE = 'pX7vQ2mKz9RbT4wLc8NdY1sHf6JgA3eU'
const jwt = (claims: Record<string, unknown>): string => {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const exp = Math.floor(Date.now() / 1000) + 3600
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ exp, sub: 'ada', ...claims })}.c2lnbmF0dXJlLWJ5dGVz`
}

/** The app (serves the sign-in) and its API, which answers `/orders/1` only to `token()` and issues it at `/token`. */
async function split(t: TestContext, token: (api: string) => string) {
  let accepted = ''
  const app = await listenDisposable(t, (req, res) => {
    req.resume()
    res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  const api = await listenDisposable(t, (req, res) => {
    req.resume()
    const issues = req.url === '/token'
    const known = req.headers.authorization === `Bearer ${accepted}`
    const status = issues || (known && req.url === '/orders/1') ? 200 : known ? 404 : 401
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(issues ? JSON.stringify({ access_token: accepted }) : '{}')
  })
  accepted = token(api.origin)
  return { app: app.origin, api: api.origin, token: accepted }
}

/** Sign in at the app and read the session back from its file; the API's answers to what it attaches there. */
async function signIn(
  t: TestContext,
  { app, api }: { readonly app: string; readonly api: string },
  script: {
    readonly stored: string
    readonly signedIn?: PageScript['signedIn']
    readonly cookies?: PageScript['cookies']
    /** The API takes the ID tokens for this audience alone. */
    readonly audience?: string
    /** The ID token that the lab's sign-in service answers the page with; without one the page never asks it. */
    readonly given?: string
  },
) {
  const storage = [{ origin: app, localStorage: [{ name: 'auth', value: script.stored }] }]
  const signedIn = script.signedIn ?? (async () => {})
  const gateway = labGatewayOf({
    ...{ kind: 'gateway', origin: api, publicHeaders: [] },
    ...(script.audience
      ? { tokens: { kind: 'audience', audience: script.audience, issuer: ISSUER } }
      : {}),
  })
  const { given } = script
  assert.ok(gateway.kind === 'gateway')
  const session = await signInAt(app, {
    gateway,
    ...(given === undefined ? {} : { vendorRoutes: await scriptedFirebase(t, () => given) }),
    launchBrowser: scriptedSignInBrowser(app, {
      ...{ signedIn, cookies: script.cookies ?? [], storage },
      ...(given === undefined ? {} : { asksFirebase: true }),
    }),
  })
  if (session instanceof Error) throw session
  const dir = mkdtempSync(join(tmpdir(), 'kovo-split-api-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'session.json')
  commitPersonaSessionSnapshot(path, session)
  const held = heldSessionOf(path)
  // As `buildPersonaHeader` does for every request.
  const frame = (at: string) => {
    const origin = requireCanonicalOrigin(at)
    const own = frameForSessionOrigin(held, [app, api], origin)
    return own === null ? null : frameForGateway(own, gateway, origin, accountOfSession(held))
  }
  const get = async (route: string) =>
    (await fetch(api + route, { headers: frame(api)?.headers ?? {} })).status
  return { frame, get, held }
}

for (const [name, token] of [
  ['no audience', () => jwt({ scope: 'read' })],
  ['the API as its audience', (api: string) => jwt({ aud: ['account', `${api}/v1`] })],
] as const) {
  test(`a stored token with ${name} reaches the API origin the sign-in never called`, async t => {
    const apps = await split(t, token)
    const { frame, get } = await signIn(t, apps, { stored: apps.token })
    assert.equal(await get('/orders/1'), 200)
    assert.equal(await get('/orders/2'), 404, 'signed in, and still refused what is not there')
    assert.ok(JSON.stringify(frame(apps.app)?.storage).includes(apps.token))
    assert.equal(frame(apps.api)?.storage, null, 'web storage stays with the origin that holds it')
  })
}

test('an opaque bearer the page sent to its own origin reaches the API beside unrelated storage', async t => {
  const apps = await split(t, () => OPAQUE)
  const { get } = await signIn(t, apps, {
    stored: 'dark-theme',
    signedIn: send => send('GET', '/me', { authorization: `Bearer ${OPAQUE}` }),
  })
  assert.equal(await get('/orders/1'), 200)
})

test('a token for a named audience goes to the API that issued it, and to no other origin', async t => {
  const apps = await split(t, () => jwt({ aud: 'authenticated' }))
  const issued = await signIn(t, apps, {
    stored: apps.token,
    signedIn: send => send('POST', `${apps.api}/token`, {}),
  })
  assert.equal(await issued.get('/orders/1'), 200)
  // Clean twin: the same token, but this API neither issued it nor is named by it.
  const elsewhere = await signIn(t, apps, { stored: apps.token })
  assert.equal(elsewhere.frame(apps.api), null)
  assert.equal(await elsewhere.get('/orders/1'), 401)
})

test('an API origin that was sent its own bearer keeps it', async t => {
  const apps = await split(t, () => OPAQUE)
  const { frame, get } = await signIn(t, apps, {
    stored: jwt({ scope: 'openid' }),
    signedIn: send => send('GET', `${apps.api}/orders/1`, { authorization: `Bearer ${OPAQUE}` }),
  })
  assert.equal(frame(apps.api)?.headers.Authorization, `Bearer ${OPAQUE}`)
  assert.equal(await get('/orders/1'), 200)
})

// --- An API that is a gateway for the tokens of one user ---

const issuedTo = (sub: string, more: Record<string, unknown> = {}) =>
  jwt({ iss: ISSUER, aud: AUDIENCE, sub, ...more })
const SESSION_COOKIE = [{ name: 'sid', value: 'Tk7qVx7Lm2Rz9Wb4Yc' }]

test('each account asks the gateway with its own token, and nobody signed in with none', async t => {
  const apps = await split(t, () => issuedTo('ada'))
  const [ada, bob] = [issuedTo('ada'), issuedTo('bob')]
  const signedIn = await Promise.all(
    [ada, bob].map(token => signIn(t, apps, { stored: token, given: token, audience: AUDIENCE })),
  )
  for (const [at, token] of [ada, bob].entries()) {
    const { frame } = signedIn[at]!
    assert.deepEqual(frame(apps.api), {
      ...{ headers: { Authorization: `Bearer ${token}` }, cookies: [], storage: null },
    })
  }
  const nobody = await signIn(t, apps, {
    ...{ stored: 'dark-theme', audience: AUDIENCE, cookies: SESSION_COOKIE },
  })
  assert.equal(nobody.frame(apps.api), null)
})

test('an account with cookies has its token at the gateway, and at the app what it has without one', async t => {
  const token = issuedTo('ada')
  const apps = await split(t, () => token)
  const account = { stored: token, cookies: SESSION_COOKIE }
  const [{ frame, get }, without] = await Promise.all([
    signIn(t, apps, { ...account, given: token, audience: AUDIENCE }),
    signIn(t, apps, account),
  ])
  assert.equal(await get('/orders/1'), 200)
  assert.deepEqual(frame(apps.api)?.headers, { Authorization: `Bearer ${token}` })
  assert.deepEqual(frame(apps.app), without.frame(apps.app))
  assert.equal(frame(apps.app)?.headers.Cookie, 'sid=Tk7qVx7Lm2Rz9Wb4Yc')
})

for (const [name, token] of [
  ['of another project', jwt({ aud: 'app-b' })],
  ['of a longer project name', jwt({ aud: `${AUDIENCE}-staging` })],
  ['without an audience', jwt({ scope: 'read' })],
  ['of an OIDC provider', jwt({ aud: ['https://api.app-a.test', 'https://idp.test/userinfo'] })],
  ['that says nothing of itself', OPAQUE],
] as const)
  test(`a token ${name} never goes to the gateway, not even if the page sends it there`, async t => {
    const apps = await split(t, () => token)
    const send: PageScript['signedIn'] = async to => {
      const authorization = `Bearer ${token}`
      await to('GET', '/me', { authorization })
      await to('GET', `${apps.api}/orders/1`, { authorization })
    }
    const signIns = [[], SESSION_COOKIE].map(async cookies => {
      const options = { stored: token, signedIn: send, cookies }
      const [gated, open] = await Promise.all([
        signIn(t, apps, { ...options, given: token, audience: AUDIENCE }),
        signIn(t, apps, options),
      ])
      assert.equal(gated.frame(apps.api), null)
      assert.ok(gated.frame(apps.app), 'the account is still signed in at the app')
      // The same token, where the API has no such rule.
      assert.equal(open.frame(apps.api)?.headers.Authorization, `Bearer ${token}`)
    })
    await Promise.all(signIns)
  })

test('beside a token for another service, the gateway gets the one issued for it', async t => {
  const token = issuedTo('ada')
  const apps = await split(t, () => token)
  const { frame } = await signIn(t, apps, {
    ...{ stored: token, given: token, audience: AUDIENCE },
    signedIn: send => send('GET', '/me', { authorization: `Bearer ${OPAQUE}` }),
  })
  assert.equal(frame(apps.api)?.headers.Authorization, `Bearer ${token}`)
  assert.equal(frame(apps.app)?.headers.Authorization, `Bearer ${OPAQUE}`)
})

test('of all that a page holds the gateway gets the last token of whoever its sign-in named, and nothing when it named nobody', async t => {
  const now = Math.floor(Date.now() / 1000)
  const [given, renewed] = [issuedTo('ada', { iat: now }), issuedTo('ada', { iat: now + 60 })]
  const apps = await split(t, () => renewed)
  // A guest's of the same project, issued after both, and one of the same user from another issuer.
  const guest = issuedTo('guest', { iat: now + 120 })
  const cookie = issuedTo('ada', { iss: 'https://session.issuer.test/app-a', iat: now + 120 })
  const page = {
    stored: JSON.stringify({ guest, cookie, renewed }),
    audience: AUDIENCE,
    signedIn: (send =>
      send('GET', '/me', { authorization: `Bearer ${guest}` })) as PageScript['signedIn'],
  }
  const named = await signIn(t, apps, { ...page, given })
  assert.equal(named.frame(apps.api)?.headers.Authorization, `Bearer ${renewed}`)
  assert.deepEqual(named.held.signedInAs, { issuer: ISSUER, subject: 'ada' })
  const unnamed = await signIn(t, apps, page)
  assert.equal(unnamed.frame(apps.api), null)
  assert.ok(unnamed.frame(apps.app), 'the account is still signed in at the app')
})
