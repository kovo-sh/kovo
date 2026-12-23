/**
 * A persona test nobody named a check page for, on an app whose default page is the same signed in or out (loopback, no
 * Chromium). The signed-in page's own `GET`s decide: one the app answers `2xx` with the session and `401` or a login
 * redirect without it is the check page, and is saved; a public API, a `403` or a `400` leaves the test inconclusive.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  signedInPageGets,
  witnessPathsOn,
} from '../src/server/boundary/auth/signed-in-page-gets.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PEER_EMAIL, signInPeer } from './helpers/peer-sign-in.ts'
import { scriptedSignInBrowser, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'witness-pass-51c9'
const TOKEN = 'Tk7qVx7Lm2Rz9Wb4Yc'
const PEER_TOKEN = 'Pq3nHs8Pd3Kf6Gj1Qa'

interface Answer {
  readonly status: number
  readonly location?: string
  readonly body?: unknown
}

/** A single-page app: one shell for every page, and `api` answers `GET /api/*`. The persona is tested on it. */
async function spa(
  t: TestContext,
  app: {
    readonly api: (path: string, headers: IncomingHttpHeaders) => Answer
    readonly page: PageScript
    readonly verifyPath?: string
  },
) {
  const asked: string[] = []
  let signIns = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const path = req.url!
    if (req.method === 'POST') {
      const peer = raw.includes(PEER_EMAIL)
      if (!peer) signIns += 1
      const issued = { 'x-session-token': peer ? PEER_TOKEN : TOKEN }
      res.writeHead(200, { 'content-type': 'application/json', ...issued }).end('{}')
      return
    }
    asked.push(path)
    if (!path.startsWith('/api/')) {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<div id="app"></div>')
      return
    }
    const { status, location, body = {} } = app.api(path, req.headers)
    res.writeHead(status, {
      'content-type': 'application/json',
      ...(location === undefined ? {} : { location }),
    })
    res.end(JSON.stringify(body))
  })
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-signed-in-witness-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Signed-in witness', seeds: [origin] },
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [origin], authKind: 'login', secret: PASSWORD, canaryMarkers: [] },
    loginConfig: {
      ...{ adapter: 'browser_session', email: EMAIL },
      ...(app.verifyPath === undefined ? {} : { verifyPath: app.verifyPath }),
    },
  })
  const peerPage = page({ 'x-session-token': PEER_TOKEN }, ['/api/profile'])
  await signInPeer({ storage, projectId, origin, password: PASSWORD, ...peerPage })
  asked.length = 0
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, app.page),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const persona = () => listProjectPersonas(storage, projectId).find(p => p.id === personaId)
  return {
    check: (path?: string) =>
      testPersonaAuth(
        storage,
        broker,
        { projectId, personaId, ...(path === undefined ? {} : { path }) },
        manager,
      ),
    saved: () => persona()?.loginConfig?.verifyPath,
    recorded: () => persona()?.signInCheck,
    signIns: () => signIns,
    asked,
  }
}

const TOKEN_HEADER = { 'x-session-token': TOKEN }
const COOKIE = `sid=${TOKEN}`
const cookies = [{ name: 'sid', value: TOKEN }]
/** The signed-in page asks for `paths` in turn, with `headers`. */
const page = (
  headers: Record<string, string>,
  paths: readonly string[],
  held: PageScript['cookies'] = [],
): PageScript => ({
  signedIn: async send => {
    for (const path of paths) await send('GET', path, headers)
  },
  cookies: held,
})

test('a single-page app with a token-header API tests ok without a verify path, and the path is saved', async t => {
  const accounts = new Map([
    [TOKEN, EMAIL],
    [PEER_TOKEN, PEER_EMAIL],
  ])
  const app = await spa(t, {
    api: (path, headers) => {
      const email = accounts.get(String(headers['x-session-token']))
      if (path === '/api/config') return { status: 200, body: { id: 4 } }
      return email === undefined ? { status: 401 } : { status: 200, body: { id: 4, email } }
    },
    page: page(TOKEN_HEADER, ['/api/config', '/api/profile', '/api/later']),
  })
  const first = await app.check()
  assert.deepEqual(
    [first.outcome, first.path, first.status],
    ['ok', '/api/profile', 200],
    first.authHint,
  )
  assert.match(
    first.authHint,
    /GET \/ looks the same signed out, so Kovo checked GET \/api\/profile/,
  )
  assert.ok(!JSON.stringify(first).includes(TOKEN))
  assert.equal(app.saved(), '/api/profile')
  assert.deepEqual([app.recorded()?.outcome, app.recorded()?.path], ['ok', '/api/profile'])
  assert.ok(app.recorded()?.accountKeys.some(key => key.startsWith('user:')))

  // The saved path is the check page from now on: the held session answers it, with no new sign-in.
  const second = await app.check()
  assert.deepEqual([second.outcome, second.path], ['ok', '/api/profile'], second.authHint)
  assert.equal(app.signIns(), 1)
})

test('a cookie session is proven the same way, by a 401 or a login redirect', async t => {
  for (const refusal of [{ status: 401 }, { status: 302, location: '/login' }]) {
    const app = await spa(t, {
      api: (_path, headers) =>
        headers.cookie === COOKIE ? { status: 200, body: { id: 7 } } : refusal,
      page: page({ cookie: COOKIE }, ['/api/workspaces/7?tab=all'], cookies),
    })
    const { outcome, path, authHint } = await app.check()
    assert.deepEqual([outcome, path], ['ok', '/api/workspaces/7?tab=all'], authHint)
    assert.equal(app.saved(), '/api/workspaces/7?tab=all')
    // Every member of workspace 7 gets that record: its id never makes two personas one user.
    const keys = app.recorded()?.accountKeys ?? []
    assert.deepEqual([keys.length, keys.some(key => key.startsWith('user:'))], [1, false])
  }
})

test('a public API, or any refusal that is no sign-in refusal, stays inconclusive and saves nothing', async t => {
  const signedOut: Answer[] = [
    { status: 200 },
    { status: 403 },
    { status: 400 },
    { status: 404 },
    { status: 429 },
    { status: 302, location: '/teams' },
  ]
  for (const answer of signedOut) {
    const app = await spa(t, {
      api: (_path, headers) =>
        headers.cookie === COOKIE ? { status: 200, body: { id: 4 } } : answer,
      page: page({ cookie: COOKIE }, ['/api/profile'], cookies),
    })
    const { outcome, path } = await app.check()
    assert.deepEqual([outcome, path], ['inconclusive', '/'], JSON.stringify(answer))
    assert.equal(app.saved(), undefined)
    assert.ok(app.asked.filter(asked => asked === '/api/profile').length >= 2, 'it was replayed')
  }
})

test('a GET the app refuses the replayed session too proves nothing', async t => {
  let answered = 0
  const app = await spa(t, {
    // The page's own request is the only one ever accepted.
    api: () => ({ status: (answered += 1) === 1 ? 200 : 401 }),
    page: page({ cookie: COOKIE }, ['/api/once'], cookies),
  })
  const { outcome, path } = await app.check()
  assert.deepEqual([outcome, path, app.saved()], ['inconclusive', '/', undefined])
})

test('a check page somebody named is never replaced, and only paths the page asked for are requested', async t => {
  const api = (_path: string, headers: IncomingHttpHeaders): Answer => ({
    status: headers.cookie === COOKIE ? 200 : 401,
  })
  const signedIn = page({ cookie: COOKIE }, ['/api/profile'], cookies)
  const named = await spa(t, { api, page: signedIn })
  const byFlag = await named.check('/account')
  assert.deepEqual([byFlag.outcome, byFlag.path], ['inconclusive', '/account'])
  assert.equal(named.saved(), undefined)
  const stored = await spa(t, { api, page: signedIn, verifyPath: '/account' })
  const byPersona = await stored.check()
  assert.deepEqual([byPersona.outcome, byPersona.path], ['inconclusive', '/account'])
  assert.equal(stored.saved(), '/account')

  const silent = await spa(t, { api, page: page({}, [], cookies) })
  assert.equal((await silent.check()).outcome, 'inconclusive')
  assert.deepEqual([...new Set(silent.asked)], ['/'])
})

test('only documents and data the page asked for after the sign-in can be a check page', () => {
  const APP = 'http://app-a.test:3000'
  const get = (path: string, over: Partial<CapturedExchange> = {}): CapturedExchange => ({
    ...{ method: 'GET', url: APP + path, requestHeaders: {}, responseHeaders: {}, status: 200 },
    ...over,
  })
  const signIn = (status: number) =>
    get('/login', { method: 'POST', status, requestBody: JSON.stringify({ password: PASSWORD }) })
  const urls = signedInPageGets(
    [
      get('/api/visitor'),
      signIn(401),
      get('/api/still-out'),
      signIn(200),
      get('/app', { resourceType: 'document' }),
      get('/app.js', { resourceType: 'script' }),
      get('/logo.png', { resourceType: 'image' }),
      get('/api/visitor', { resourceType: 'fetch' }),
      get('/api/me', { resourceType: 'fetch' }),
      get('/api/me', { resourceType: 'xhr' }),
      get('/api/gone', { status: 404 }),
      get('/api/search', { method: 'POST' }),
    ],
    [EMAIL, PASSWORD, ''],
  )
  assert.deepEqual(urls, [`${APP}/app`, `${APP}/api/me`])
  assert.deepEqual(signedInPageGets([get('/api/me')], [PASSWORD]), [], 'no sign-in was seen')

  const paths = witnessPathsOn(
    [
      ...[`${APP}/`, `${APP}/api/me#top`, `${APP}//elsewhere.test/x`, `${APP}/api/x?q=\\`],
      ...[`http://api.app-a.test:3000/me`, `${APP}/api/feed?ticket=${TOKEN}`],
      ...[`${APP}/${'a'.repeat(600)}`, `${APP}/api/teams?page=1`],
    ],
    APP,
    '/',
    path => !path.includes(TOKEN),
  )
  assert.deepEqual(paths, ['/api/me', '/api/teams?page=1'])
})
