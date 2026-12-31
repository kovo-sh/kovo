/**
 * A persona test nobody named a check page for, on an app whose default page is the same signed in or out (loopback, no
 * Chromium). The signed-in page's own `GET`s decide: one the app answers `2xx` with the session and differently without it
 * is the check page, and is saved, also at a second address of the app; a public API, or an app that throttles the comparison, leaves the test inconclusive.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { LabGateway } from '../src/domain.ts'
import { accountAnswers, accountReadOf } from '../src/server/boundary/auth/account-answers.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  signedInPageGets,
  witnessPagesOn,
} from '../src/server/boundary/auth/signed-in-page-gets.ts'
import { createProjectPersona, listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { projectAssets } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'witness-pass-51c9'
const TOKEN = 'Tk7qVx7Lm2Rz9Wb4Yc'
/** What the `n`th sign-in issues. */
const tokenOf = (n: number) => `${TOKEN}${n}`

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
    /** The sign-in page, when it is not the app's first one. */
    readonly loginPath?: string
    /** Answers the page's own `POST`s under `/api/`. */
    readonly post?: Answer
    /** The app's other addresses. */
    readonly elsewhere?: readonly string[]
  },
) {
  const asked: string[] = []
  let signIns = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const _chunk of req);
    const path = req.url!
    if (req.method === 'POST' && path.startsWith('/api/')) {
      const { status, body } = app.post!
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      return
    }
    if (req.method === 'POST') {
      signIns += 1
      const issued = { 'x-session-token': tokenOf(signIns) }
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
  const origins = [origin, ...(app.elsewhere ?? [])]
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Signed-in witness', seeds: origins },
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: origins, authKind: 'login', secret: PASSWORD, canaryMarkers: [] },
    loginConfig: {
      ...{ adapter: 'browser_session', email: EMAIL },
      ...(app.verifyPath === undefined ? {} : { verifyPath: app.verifyPath }),
      ...(app.loginPath === undefined ? {} : { loginUrl: origin + app.loginPath }),
    },
  })
  const manager = new PersonaAuthManager({
    launchBrowser: scriptedSignInBrowser(origin, app.page),
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const persona = () => listProjectPersonas(storage, projectId).find(p => p.id === personaId)
  return {
    check: (path?: string, at?: string) =>
      testPersonaAuth(
        storage,
        broker,
        {
          ...{ projectId, personaId },
          ...(path === undefined ? {} : { path }),
          ...(at === undefined ? {} : { origin: at }),
        },
        manager,
      ),
    saved: () => persona()?.loginConfig?.verifyPath,
    recorded: () => persona()?.signInCheck,
    signIns: () => signIns,
    persona,
    loseAddress: (lost: string) => {
      const { id: assetId } = storage.db
        .select()
        .from(projectAssets)
        .all()
        .find(({ origin: listed }) => listed === lost)!
      storage.projectsRepo.deleteProjectAsset({ requestId: randomUUID(), projectId, assetId })
    },
    addAddress: (origin: string) =>
      storage.projectsRepo.addProjectAsset({
        ...{ requestId: randomUUID(), projectId, origin, source: 'API', thirdParty: false },
        includeSubdomains: false,
      }),
    asked,
  }
}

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
  const accounts = new Map([1, 2].map(n => [tokenOf(n), EMAIL]))
  const app = await spa(t, {
    api: (path, headers) => {
      const email = accounts.get(String(headers['x-session-token']))
      if (path === '/api/config') return { status: 200, body: { id: 4 } }
      return email === undefined ? { status: 401 } : { status: 200, body: { id: 4, email } }
    },
    page: {
      signedIn: async (send, { res }) => {
        const headers = { 'x-session-token': res.headers.get('x-session-token')! }
        for (const path of ['/api/config', '/api/profile', '/api/later'])
          await send('GET', path, headers)
      },
      cookies: [],
    },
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
  assert.equal(app.signIns(), 2, 'the pair of the first check')
})

test('a cookie session is proven the same way, by any answer that differs signed out', async t => {
  const refusals: Answer[] = [
    ...[{ status: 401 }, { status: 403 }, { status: 400 }, { status: 404 }, { status: 200 }],
    ...[
      { status: 302, location: '/login' },
      { status: 302, location: '/teams' },
    ],
  ]
  for (const refusal of refusals) {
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

test('a public API, or a throttled comparison, stays inconclusive and saves nothing', async t => {
  const signedOut: Answer[] = [{ status: 200, body: { id: 4 } }, { status: 429 }]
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

test('an undecided check names the request of the page that named the account', async t => {
  const api = (path: string, headers: IncomingHttpHeaders): Answer =>
    headers.cookie === COOKIE
      ? { status: 200, body: path === '/api/me' ? { user: { email: EMAIL } } : { id: 4 } }
      : { status: 401 }
  const posts = (body: string): PageScript => ({
    signedIn: async send => {
      const headers = { cookie: COOKIE, 'content-type': 'application/json' }
      await send('POST', '/api/session', headers, body)
      for (const path of ['/api/config', '/api/me']) await send('GET', path, headers)
    },
    cookies,
  })
  // A page that somebody named is the only one checked, so the page's own read is still to be named.
  const named = await spa(t, { api, page: posts('{}'), post: { status: 200, body: { ok: true } } })
  const byGet = await named.check('/account')
  assert.deepEqual(
    [byGet.outcome, byGet.accountRead],
    ['inconclusive', { kind: 'page', path: '/api/me' }],
  )
  assert.equal((await named.check('/api/me')).outcome, 'ok')

  // Every read is public, and the app answered the page's `POST` with the user id of the token in it.
  const claims = Buffer.from(JSON.stringify({ sub: 'Uq81fZ' })).toString('base64url')
  const idToken = `${Buffer.from('{"alg":"RS256"}').toString('base64url')}.${claims}.c2lnbmF0dXJl`
  const open = () => ({ status: 200, body: { id: 4 } })
  for (const [uid, expected] of [
    ['Uq81fZ', '/api/session'],
    ['somebody-else', null],
  ] as const) {
    const post = { status: 200, body: { uid } }
    const app = await spa(t, { api: open, page: posts(JSON.stringify({ idToken })), post })
    const { outcome, origin, accountRead } = await app.check()
    assert.equal(outcome, 'inconclusive')
    const address = { kind: 'address', method: 'POST', url: `${origin}${expected}` }
    assert.deepEqual(accountRead, expected === null ? null : address)
  }
})

test('an app that never took the new sign-in for one is not said to have let a session expire', async t => {
  const app = await spa(t, {
    api: () => ({ status: 302, location: '/login' }),
    loginPath: '/login',
    page: page({}, [], cookies),
  })
  const { outcome, session, authHint } = await app.check('/api/profile')
  assert.deepEqual([outcome, session], ['expired', 'signed_in'])
  assert.match(authHint, /does not take the browser that just signed in for signed in \(/)
  assert.doesNotMatch(authHint, /expired/i)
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
  const APP = requireCanonicalOrigin('http://app-a.test:3000')
  const get = (path: string, over: Partial<CapturedExchange> = {}): CapturedExchange => ({
    requestBody: { kind: 'empty' },
    ...{ method: 'GET', url: APP + path, requestHeaders: {}, responseHeaders: {}, status: 200 },
    ...over,
  })
  const signIn = (status: number) =>
    get('/login', {
      ...{ method: 'POST', status },
      requestBody: { kind: 'text', text: JSON.stringify({ password: PASSWORD }) },
    })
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
  // One the signed-out page was answered too is tried last: only the comparison can tell whether it is public.
  assert.deepEqual(urls, [`${APP}/app`, `${APP}/api/me`, `${APP}/api/visitor`])
  assert.deepEqual(signedInPageGets([get('/api/me')], [PASSWORD]), [], 'no sign-in was seen')

  const pages = witnessPagesOn(
    [
      ...[`${APP}/`, `${APP}/api/me#top`, `${APP}//elsewhere.test/x`, `${APP}/api/x?q=\\`],
      ...[`http://api.app-a.test:3000/me`, `${APP}/api/feed?ticket=${TOKEN}`],
      ...[`${APP}/${'a'.repeat(600)}`, `${APP}/api/teams?page=1`],
    ],
    [APP],
    { origin: APP, path: '/' },
    path => !path.includes(TOKEN),
  )
  assert.deepEqual(
    pages,
    ['/api/me', '/api/teams?page=1'].map(path => ({ origin: APP, path })),
  )
})

// --- An app at two addresses ---

/** The pages of the app are at one address, all alike; its API is at `api`. `outside` belongs to somebody else. */
async function twoAddresses(t: TestContext) {
  const now = { signedOut: 401, session: 200, open: ['/config'] }
  /** What Kovo itself asked: the page marks its own requests. */
  const asked = { api: [] as string[], outside: [] as string[] }
  const serve = (log: string[]) =>
    listenDisposable(t, async (req, res) => {
      for await (const _chunk of req);
      if (req.headers['x-by'] !== 'page') log.push(req.url!)
      const known = req.headers.cookie === COOKIE
      const status = now.open.includes(req.url!) ? 200 : known ? now.session : now.signedOut
      const body = status === 200 && req.url === '/auth/me' ? { id: 7, email: EMAIL } : {}
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    })
  const api = (await serve(asked.api)).origin
  const outside = (await serve(asked.outside)).origin
  const app = await spa(t, {
    api: () => ({ status: 200 }),
    page: page(
      { cookie: COOKIE, 'x-by': 'page' },
      [`${outside}/auth/me`, `${api}/config`, `${api}/auth/me`],
      cookies,
    ),
    elsewhere: [api],
  })
  return { ...app, api, outside, now, askedOf: asked }
}

test('a page that reads its user at the second address of the app is checked there, now and next time', async t => {
  const app = await twoAddresses(t)
  const first = await app.check()
  assert.deepEqual(
    [first.outcome, first.origin, first.path],
    ['ok', app.api, '/auth/me'],
    first.authHint,
  )
  assert.ok(first.authHint.includes(`checked GET ${app.api}/auth/me, which`), first.authHint)
  assert.deepEqual(app.persona()?.verifyRequest, {
    ...{ method: 'GET', path: '/auth/me', origin: app.api },
  })
  assert.deepEqual([app.recorded()?.outcome, app.recorded()?.origin], ['ok', app.api])
  assert.equal(app.saved(), undefined, 'the path is none of the first address')
  assert.equal(app.askedOf.api[0], '/config', 'in the order the page asked')

  app.asked.length = 0
  const signIns = app.signIns()
  const second = await app.check()
  assert.deepEqual([second.outcome, second.origin, second.path], ['ok', app.api, '/auth/me'])
  assert.deepEqual([app.asked, app.signIns()], [[], signIns], 'only the saved request, no sign-in')
  assert.deepEqual(app.askedOf.outside, [], 'an address outside the project is never asked')
})

test('a saved request at an address the project lost counts for nothing', async t => {
  const app = await twoAddresses(t)
  assert.equal((await app.check()).outcome, 'ok')
  app.loseAddress(app.api)
  app.askedOf.api.length = 0
  const { outcome, origin, path, lastGoodAt } = await app.check()
  assert.deepEqual([outcome, path, lastGoodAt], ['inconclusive', '/', null])
  assert.notEqual(origin, app.api)
  assert.deepEqual(app.askedOf.api, [])
  assert.equal(app.recorded()?.outcome, 'inconclusive')

  // With another address to look at, it is no longer the same undecided check.
  app.addAddress(app.api)
  assert.deepEqual([(await app.check()).outcome, app.recorded()?.origin], ['ok', app.api])
})

test('an address the project does not list counts for a check asked there, and for no other', async t => {
  const app = await twoAddresses(t)
  const first = app.persona()!.originAllowlist[0]
  app.loseAddress(app.api)
  app.now.open.push('/')

  // While the account read tells nothing, the check is undecided, and remembers each address it looked at.
  app.now.signedOut = 200
  assert.equal((await app.check(undefined, app.api)).outcome, 'inconclusive')
  const key = JSON.parse(app.recorded()!.undecided!)
  assert.deepEqual(key, [app.api, 'default', 'GET', '/', first, app.api])
  const named = await app.check('/config', app.api)
  assert.deepEqual(named.accountRead, { kind: 'page', path: '/auth/me', origin: app.api })

  app.now.signedOut = 401
  const there = await app.check(undefined, app.api)
  assert.deepEqual([there.outcome, there.origin, there.path], ['ok', app.api, '/auth/me'])

  // Neither a plain check nor one asked at an address the account may not use goes there.
  app.askedOf.api.length = 0
  for (const at of [undefined, app.outside]) {
    const { outcome, origin, path } = await app.check(undefined, at)
    assert.deepEqual([outcome, origin, path], ['inconclusive', first, '/'])
  }
  assert.deepEqual(app.askedOf, { api: [], outside: [] })
})

test('an undecided check leaves the good one, and a refusal does not', async t => {
  const app = await twoAddresses(t)
  assert.equal((await app.check()).outcome, 'ok')
  const good = app.recorded()
  app.now.signedOut = 200
  const there = await app.check()
  assert.deepEqual([there.outcome, there.lastGoodAt], ['inconclusive', '/auth/me'], there.authHint)
  // A page named at the first address: the answer says where the good check was, and which read would tell.
  const named = await app.check('/account')
  assert.deepEqual([named.outcome, named.lastGoodAt], ['inconclusive', `${app.api}/auth/me`])
  assert.deepEqual(named.accountRead, { kind: 'page', path: '/auth/me', origin: app.api })
  const { undecided, ...kept } = app.recorded()!
  assert.deepEqual(kept, good)
  assert.ok(undecided?.includes('/account'), 'the same check would not sign in again')

  app.now.signedOut = 401
  app.now.session = 401
  const refused = await app.check()
  assert.deepEqual([refused.outcome, refused.lastGoodAt], ['expired', null], refused.authHint)
  assert.deepEqual([app.recorded()?.outcome, app.recorded()?.origin], ['expired', app.api])
})

test('a request saved before addresses were kept is asked at the first one', async t => {
  const app = await spa(t, {
    api: (_path, headers) => ({ status: headers.cookie === COOKIE ? 200 : 401 }),
    page: page({ cookie: COOKIE }, [], cookies),
    verifyPath: '/api/me',
    elsewhere: ['http://127.0.0.1:4391'],
  })
  const { outcome, origin, path } = await app.check()
  assert.deepEqual([outcome, path], ['ok', '/api/me'])
  assert.equal(origin, app.persona()?.originAllowlist[0])
  assert.equal(app.saved(), '/api/me')
})

test("an app without a server: the check proposes the account's own document at the lab's gateway", async t => {
  const APP = requireCanonicalOrigin('http://app-a.test:3000')
  const outside = 'https://data.example.test'
  const dataPath = '/v1/projects/app-a/databases/(default)/documents'
  const claims = Buffer.from(JSON.stringify({ sub: 'Uq81fZ' })).toString('base64url')
  const token = `${Buffer.from('{"alg":"RS256"}').toString('base64url')}.${claims}.c2lnbmF0dXJl`
  const gateway: LabGateway = {
    kind: 'gateway',
    ...{ origin: 'http://app-a-data:8080', publicHeaders: [], tokens: { kind: 'as_sent' } },
    calledAs: { kind: 'other', origin: outside, dataPath },
  }
  const channel = `${outside}/google.firestore.v1.Firestore/Listen/channel`
  const asked = (method: string, url: string, sent: string | null = null): CapturedExchange =>
    ({
      ...{ method, url, resourceType: 'fetch', responseHeaders: {} },
      requestHeaders: {
        authorization: `Bearer ${token}`,
        'content-type': url === channel ? 'application/x-www-form-urlencoded' : 'application/json',
      },
      requestBody: sent === null ? { kind: 'empty' } : { kind: 'text', text: sent },
    }) as unknown as CapturedExchange
  const signIn = asked('POST', `${APP}/login`, JSON.stringify({ email: EMAIL, password: PASSWORD }))
  const listen = (...documents: string[]) =>
    new URLSearchParams({
      count: '1',
      req0___data__: JSON.stringify({ addTarget: { documents: { documents } } }),
    })
  const named = 'projects/app-a/databases/(default)/documents'
  const proposed = (exchange: CapturedExchange, of: LabGateway = gateway) => {
    const answers = accountAnswers([signIn, exchange], {
      ...{ typed: [EMAIL, PASSWORD], signInName: EMAIL, gateway: of },
      isApp: origin => origin === APP,
    })
    const origins = [APP, gateway.origin].map(requireCanonicalOrigin)
    const checked = { checked: { origin: APP, path: '/' }, triedGets: true }
    return accountReadOf(answers, origins, checked, () => true)
  }
  const own = { kind: 'record', path: `${dataPath}/users/Uq81fZ`, origin: gateway.origin }
  for (const exchange of [
    asked('GET', `${outside}${dataPath}/users/Uq81fZ`),
    asked('POST', channel, String(listen(`${named}/users/Uq81fZ`))),
  ]) {
    assert.deepEqual(proposed(exchange), own)
    assert.equal(proposed(exchange, { kind: 'none' }), null)
    assert.equal(proposed(exchange, { ...gateway, calledAs: { kind: 'itself' } }), null)
  }
  // Somebody else's document, a list, and the same path at another address.
  for (const exchange of [
    asked('GET', `${outside}${dataPath}/users/Bx27kQ`),
    asked('GET', `${outside}${dataPath}/users`),
    asked('GET', `https://other.example.test${dataPath}/users/Uq81fZ`),
    asked('POST', channel, String(listen(`${named}/teams/north`))),
  ])
    assert.equal(proposed(exchange), null)
})
