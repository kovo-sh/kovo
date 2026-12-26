/**
 * pmr-304b81a13d4e: the credential-login capture manifest (`browserLoginStrategy` -> `session.custodyManifest`)
 * must survive `finishSession` -> `commitPersonaSessionSnapshot` -> `readVerifiedSessionFile`, the path
 * `resolveRunPersonas` reads to feed run custody facts. A sign-in that leaves only a bearer keeps the web storage its
 * pages open signed in with, each origin's own and never another's.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { commitPersonaSessionSnapshot } from '../src/server/boundary/custody/session-snapshot-store.ts'
import { readVerifiedSessionFile } from '../src/server/boundary/custody/vault-credential-files.ts'
import { frameForSessionOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import type {
  ObservedCustodyManifest,
  PlaywrightStorageState,
} from '../src/server/boundary/custody/vault-types.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { type PageScript, scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'

const manifest: ObservedCustodyManifest = {
  v: 1,
  capturedAt: 1_700_000_000_000,
  refreshTuples: [{ origin: 'http://app-a.test:3000', method: 'POST', path: '/api/sign-in' }],
  loginEntryRoutes: [],
  sessionEndRoutes: [],
  truncated: false,
}

test('credential-login custody manifest round-trips through the persona session file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-custody-'))
  try {
    const path = join(dir, 'persona', 'session.json')
    const written = commitPersonaSessionSnapshot(path, {
      headerType: 'cookie',
      value: 'sid=minted-value',
      adapterUsed: 'login',
      custodyManifest: manifest,
    })
    assert.deepEqual(written.custodyManifest, manifest)
    assert.deepEqual(readVerifiedSessionFile(path)?.session.custodyManifest, manifest)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a session minted without a login capture persists no custody manifest', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-custody-'))
  try {
    const path = join(dir, 'persona', 'session.json')
    commitPersonaSessionSnapshot(path, { headerType: 'bearer', value: 'tok', adapterUsed: 'json' })
    assert.equal(readVerifiedSessionFile(path)?.session.custodyManifest, undefined)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

const EXP = Math.floor(Date.now() / 1000) + 3600
const jwt = (claims: Record<string, unknown>): string => {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ exp: EXP, ...claims })}.c2lnbmF0dXJlLWJ5dGVz`
}
const TOKEN_A = jwt({ sub: 'ada', aud: 'app-a', scope: 'read' })
const TOKEN_B = jwt({ sub: 'ada', aud: 'app-b', scope: 'read' })

/** An app that signs anybody in without a cookie and answers `/me` only to its own token. */
async function serve(t: TestContext, token: string): Promise<string> {
  const server = createServer((req, res) => {
    const signsIn = req.url === '/auth/sign_in'
    const allowed = signsIn || req.headers.authorization === `Bearer ${token}`
    req.resume()
    res.writeHead(allowed ? 200 : 403, { 'content-type': 'application/json' }).end('{}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** Sign in at app A as an account of both apps, then read the session back from its persona file. */
async function signInAndReload(
  t: TestContext,
  apps: { readonly a: string; readonly b: string },
  storage: PlaywrightStorageState['origins'],
  signedIn: PageScript['signedIn'] = async () => {},
) {
  const session = await signInAt(apps.a, {
    gateway: { origin: apps.b, publicHeaders: [] },
    launchBrowser: scriptedSignInBrowser(apps.a, { signedIn, cookies: [], storage }),
  })
  if (session instanceof Error) throw session
  const dir = mkdtempSync(join(tmpdir(), 'kovo-login-custody-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'session.json')
  commitPersonaSessionSnapshot(path, session)
  const reloaded = readVerifiedSessionFile(path)?.session
  assert.ok(reloaded)
  const frame = (origin: string) =>
    frameForSessionOrigin(reloaded, [apps.a, apps.b], requireCanonicalOrigin(origin))
  const me = async (origin: string) =>
    (await fetch(`${origin}/me`, { headers: frame(origin)?.headers ?? {} })).status
  return { session: reloaded, frame, me }
}

type Held = Omit<PlaywrightStorageState['origins'][number], 'origin'>
const heldIn: Record<string, (token: string) => Held> = {
  localStorage: value => ({ localStorage: [{ name: 'auth', value }] }),
  sessionStorage: value => ({ localStorage: [], sessionStorage: [{ name: 'auth', value }] }),
  indexedDB: accessToken => ({
    localStorage: [],
    indexedDB: [
      {
        ...{ name: 'auth', version: 1 },
        stores: [{ name: 'users', records: [{ key: 'me', value: { accessToken } }] }],
      },
    ],
  }),
}

for (const [plane, held] of Object.entries(heldIn)) {
  test(`a bearer-only sign-in keeps the token its app holds in ${plane}, for that app alone`, async t => {
    const apps = { a: await serve(t, TOKEN_A), b: await serve(t, TOKEN_B) }
    const { session, frame, me } = await signInAndReload(t, apps, [
      { origin: apps.a, ...held(TOKEN_A) },
    ])
    assert.equal(session.headerType, 'bearer')
    assert.equal(session.value, TOKEN_A)
    assert.equal(session.expiresAt, EXP * 1000)
    assert.ok(JSON.stringify(frame(apps.a)?.storage).includes(TOKEN_A), 'its page opens signed in')
    assert.equal(await me(apps.a), 200)
    // Clean twin: app B is allowlisted too, but nothing of app A's reaches it.
    assert.equal(frame(apps.b), null)
    assert.equal(await me(apps.b), 403)
  })
}

test('each app of one sign-in gets its own stored token; an app outside the allowlist gives none', async t => {
  const apps = { a: await serve(t, TOKEN_A), b: await serve(t, TOKEN_B) }
  const foreign = jwt({ sub: 'ada', aud: 'elsewhere', scope: 'read' })
  const { session, frame, me } = await signInAndReload(t, apps, [
    { origin: 'https://elsewhere.example', ...heldIn.localStorage!(foreign) },
    { origin: apps.b, ...heldIn.indexedDB!(TOKEN_B) },
    { origin: apps.a, ...heldIn.localStorage!(TOKEN_A) },
  ])
  assert.deepEqual([await me(apps.a), await me(apps.b)], [200, 200])
  assert.ok(!JSON.stringify(frame(apps.a)).includes(TOKEN_B))
  assert.ok(!JSON.stringify(frame(apps.b)).includes(TOKEN_A))
  assert.ok(!JSON.stringify(session).includes(foreign))
})

test('a stored token never replaces the bearer the page itself sent', async t => {
  const apps = { a: await serve(t, TOKEN_A), b: await serve(t, TOKEN_B) }
  const stale = jwt({ sub: 'ada', aud: 'app-a', scope: 'read', stale: true })
  for (const held of Object.values(heldIn)) {
    const { session, frame, me } = await signInAndReload(
      t,
      apps,
      [{ origin: apps.a, ...held(stale) }],
      send => send('GET', '/me', { authorization: `Bearer ${TOKEN_A}` }),
    )
    assert.equal(session.value, TOKEN_A)
    assert.equal(frame(apps.a)?.headers.Authorization, `Bearer ${TOKEN_A}`)
    assert.equal(await me(apps.a), 200)
  }
})

test('a bearer-only sign-in that stored nothing stays a plain bearer', async t => {
  const apps = { a: await serve(t, TOKEN_A), b: await serve(t, TOKEN_B) }
  const { session } = await signInAndReload(t, apps, [], send =>
    send('GET', '/me', { authorization: `Bearer ${TOKEN_A}` }),
  )
  assert.equal(session.value, TOKEN_A)
  assert.equal(session.bundle, undefined)
})

/** An app that signs in with the password and then the code `accepts`; what it was sent as codes. */
async function codeApp(t: TestContext, accepts: string) {
  const codes: unknown[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const { code } = JSON.parse(raw || '{}') as { code?: string }
    if (req.url === '/auth/code') codes.push(code)
    const ok = req.url !== '/auth/code' || code === accepts
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' }).end('{}')
  })
  return { origin, codes }
}
const SID = { name: 'sid', value: 'loopback_session_0123456789abcdef' }
const landed = { signedIn: async () => {}, cookies: [SID] }

for (const oneTimeCode of [true, 'segmented'] as const) {
  test(`a one-time code is typed key by key and signs in (${String(oneTimeCode)})`, async t => {
    const app = await codeApp(t, '424242')
    const launchBrowser = scriptedSignInBrowser(app.origin, { ...landed, oneTimeCode })
    const session = await signInAt(app.origin, { launchBrowser })
    if (session instanceof Error) throw session
    assert.equal(session.value, `sid=${SID.value}`)
    assert.deepEqual(app.codes, ['424242'], 'every digit reached the app, once')
  })

  test(`a wrong one-time code stays MFA_REQUIRED (${String(oneTimeCode)})`, async t => {
    const app = await codeApp(t, '999999')
    const launchBrowser = scriptedSignInBrowser(app.origin, { ...landed, oneTimeCode })
    const refused = await signInAt(app.origin, { launchBrowser, timeoutMs: 1_000 })
    assert.ok(refused instanceof PersonaAuthError)
    assert.equal(refused.code, 'MFA_REQUIRED')
    assert.deepEqual(app.codes, ['424242'])
  })
}

test('a sign-in page without a form is submitted by its one button, for the code as well', async t => {
  const app = await codeApp(t, '424242')
  const script = { ...landed, formless: true, oneTimeCode: 'segmented' } as const
  const launchBrowser = scriptedSignInBrowser(app.origin, script)
  const session = await signInAt(app.origin, { launchBrowser })
  if (session instanceof Error) throw session
  assert.equal(session.value, `sid=${SID.value}`)
  assert.deepEqual(app.codes, ['424242'])
})
