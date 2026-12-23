/**
 * A browser sign-in to an app whose API reads only its own token headers (loopback, no Chromium: the fake page sends real
 * HTTP requests the way the app's script would; `tests/ui/session-token-headers-real-browser.test.ts` runs a real one):
 *   - headers whose values the sign-in issued become the persona's attested session, so the persona tests ok;
 *   - their values never reach an answer, an error or a log line, and never ride a cross-origin redirect;
 *   - a header the app does not need to know who is signed in (a project or team selector beside a cookie or a token) is
 *     never captured, and neither is one no replayed `GET` could prove;
 *   - a request-shaping header, or one a signed-out request already sent, is never captured;
 *   - a throttled sign-in is `rate_limited` with its wait even when the manager is another module copy (production loads
 *     the runtime natively and the RPC handlers from the SSR bundle);
 *   - a session the app still accepts is reused; one it no longer accepts is replaced by one new sign-in.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { issuedSessionHeaders } from '../src/server/boundary/auth/issued-session-headers.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import type { PlaywrightFormBrowserLike } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { withEnv } from './helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'token-header-pass-51c9'

/** An app whose sign-in answers with token headers and whose API reads only those. */
async function tokenHeaderApp(t: TestContext, limited: { retryAfterSec: number | null }) {
  const other: IncomingMessage[] = []
  const { origin: otherOrigin } = await listenDisposable(t, (req, res) => {
    other.push(req)
    res.end('elsewhere')
  })
  let signIns = 0
  const live = new Map<string, string>()
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) =>
    res
      .writeHead(status, { 'content-type': 'application/json', ...headers })
      .end(JSON.stringify(body))
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.method === 'POST' && req.url === '/auth/sign_in') {
      signIns += 1
      if (limited.retryAfterSec !== null)
        return json(res, 429, {}, { 'retry-after': String(limited.retryAfterSec) })
      const body = JSON.parse(raw) as Record<string, string>
      if (body.email !== EMAIL || body.password !== PASSWORD) return json(res, 401, {})
      const issued = {
        'access-token': `Tk${signIns}qVx7Lm2Rz9Wb4Yc`,
        client: `Cl${signIns}nHs8Pd3Kf6Gj1Qa`,
      }
      live.set(issued['access-token'], issued.client)
      return json(
        res,
        200,
        { data: { id: 4, email: EMAIL, workspace: 'ws-7Hq2Lk9Zx4Vb' } },
        { ...issued, uid: EMAIL, 'set-cookie': 'locale=en; Path=/' },
      )
    }
    if (!req.url?.startsWith('/api/')) {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<div id="app"></div>')
      return
    }
    const h = req.headers
    const signedIn = live.get(String(h['access-token'])) === h.client && h.uid === EMAIL
    if (!signedIn) return json(res, 401, { error: 'unauthenticated' })
    if (req.url === '/api/elsewhere')
      return void res.writeHead(302, { location: `${otherOrigin}/landing` }).end()
    json(res, 200, { id: 4, echo: [h['access-token'], h.client] })
  })
  return {
    ...{ origin, otherOrigin, other, live },
    signIns: () => signIns,
  }
}

type Send = (
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string,
) => Promise<{ res: Response; body: string }>

/** What an app's own script does once its sign-in answered, and the cookies the browser then holds. */
interface PageScript {
  readonly signedIn: (send: Send, answer: { res: Response; body: string }) => Promise<unknown>
  readonly cookies: ReadonlyArray<{ name: string; value: string }>
}

const TOKEN_PAGE: PageScript = {
  signedIn: (send, { res, body }) => {
    const { data } = JSON.parse(body) as { data: { workspace: string } }
    return send('GET', '/api/profile', {
      'access-token': res.headers.get('access-token')!,
      client: res.headers.get('client')!,
      uid: res.headers.get('uid')!,
      'x-build': 'b-19Fk3Qz8Wm',
      // Issued by the sign-in too, but a tenant selector is request shaping, never a credential.
      'x-workspace-id': data.workspace,
    })
  },
  cookies: [],
}

/** A sign-in page over real HTTP: submitting the password form runs the app's script (sign in, then its API calls). */
function tokenHeaderBrowser(
  origin: string,
  script: PageScript,
): () => Promise<PlaywrightFormBrowserLike> {
  return async () => {
    const listeners: Array<(value: unknown) => void> = []
    const filled = new Map<string, string>()
    let signedIn = false
    const send: Send = async (method, path, headers, body) => {
      const res = await fetch(origin + path, { method, headers, ...(body ? { body } : {}) })
      const text = await res.text()
      const request = {
        ...{ url: () => origin + path, method: () => method, resourceType: () => 'fetch' },
        ...{ headers: () => headers, allHeaders: async () => headers },
        ...{ postData: () => body ?? null, isNavigationRequest: () => false, frame: () => null },
      }
      const respHeaders = Object.fromEntries(res.headers)
      const response = {
        ...{ url: () => origin + path, status: () => res.status, request: () => request },
        ...{ headers: () => respHeaders, allHeaders: async () => respHeaders },
        ...{ text: async () => text, frame: () => null },
      }
      for (const listener of listeners) listener(response)
      return { res, body: text }
    }
    const submit = async () => {
      const { res, body } = await send(
        'POST',
        '/auth/sign_in',
        { 'content-type': 'application/json', 'x-build': 'b-19Fk3Qz8Wm' },
        JSON.stringify({ email: filled.get('email'), password: filled.get('password') }),
      )
      if (!res.ok) return
      signedIn = true
      await script.signedIn(send, { res, body })
    }
    const locator = (selector: string) => {
      const field = selector.includes('one-time-code')
        ? null
        : selector.includes('type="password"') || selector.includes('current-password')
          ? 'password'
          : selector.includes('email')
            ? 'email'
            : null
      const shown = () => field !== null && !signedIn
      const self = {
        count: async () => (shown() ? 1 : 0),
        ...{ first: () => self, and: () => self, filter: () => self },
        isVisible: async () => shown(),
        waitFor: async ({ state }: { state: string }) => {
          if (shown() !== (state === 'visible')) throw new Error(`not ${state}`)
        },
        fill: async (value: string) => void filled.set(field!, value),
        click: submit,
        press: submit,
      }
      return self
    }
    const page = {
      goto: async () => null,
      waitForTimeout: async () => {},
      waitForLoadState: async () => {},
      url: () => `${origin}/${signedIn ? 'app' : ''}`,
      ...{ locator, getByRole: () => fakeRoleButtons(), mainFrame: () => null, frames: () => [] },
      on: (event: string, listener: (value: unknown) => void) => {
        if (event === 'response') listeners.push(listener)
      },
      evaluate: async () => [],
      close: async () => {},
    }
    const cookies = script.cookies.map(cookie => ({
      ...cookie,
      ...{ domain: new URL(origin).hostname, path: '/', expires: -1 },
      ...{ httpOnly: true, secure: false, sameSite: 'Lax' },
    }))
    const context = {
      ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
      ...{ newPage: async () => page, cookies: async () => cookies, close: async () => {} },
    }
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as PlaywrightFormBrowserLike
  }
}

function lab(
  t: TestContext,
  origins: string[],
  secret = PASSWORD,
  verify: { verifyPath?: string } = { verifyPath: '/api/profile' },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-token-headers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Token headers', seeds: origins },
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: origins, authKind: 'login', secret, canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session', email: EMAIL, ...verify },
  })
  const options = (origin: string, script = TOKEN_PAGE) => ({
    ...{ launchBrowser: tokenHeaderBrowser(origin, script), timeoutMs: 2_000 },
    resolveHost: async () => ['127.0.0.1'],
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  return { storage, projectId, personaId, options, broker, input: { projectId, personaId } }
}

test('an app that reads only its own token headers tests ok, and one sign-in serves every later test', async t => {
  const logged: string[] = []
  t.mock.method(console, 'info', (line: unknown) => void logged.push(String(line)))
  const app = await tokenHeaderApp(t, { retryAfterSec: null })
  const { storage, broker, input, options, projectId, personaId } = lab(t, [app.origin])
  const manager = new PersonaAuthManager(options(app.origin))

  const first = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(first.outcome, 'ok', first.authHint)
  assert.equal(app.signIns(), 1)
  const second = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(second.outcome, 'ok', second.authHint)
  assert.match(second.authHint, /reused the session/)
  assert.equal(app.signIns(), 1, 'the held session still works: no second sign-in')

  const resolved = resolveRunPersonas(storage, projectId, [personaId])
  const framed = buildPersonaHeader(resolved.get('ada')!, app.origin)!
  const [[token, client]] = [...app.live] as [[string, string]]
  assert.deepEqual(framed, { 'access-token': token, client, uid: EMAIL })
  const secrets = personaSecrets(resolved).map(secret => secret.value)
  for (const value of [token, client, EMAIL]) {
    assert.ok(secrets.includes(value), 'every captured value is a redaction needle')
    assert.ok(!JSON.stringify([first, second, logged]).includes(value))
  }
  assert.ok(logged.some(line => line.includes('auth.session_headers.captured')))

  // The app ends the session: only its own answer decides, so the next test signs in once more.
  app.live.clear()
  const third = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(third.outcome, 'ok', third.authHint)
  assert.equal(app.signIns(), 2)
})

test('captured headers are attested persona custody, redacted, and never reach another origin or an anonymous request', async t => {
  const app = await tokenHeaderApp(t, { retryAfterSec: null })
  const { storage, broker, input, options, projectId, personaId } = lab(t, [
    app.origin,
    app.otherOrigin,
  ])
  await testPersonaAuth(storage, broker, input, new PersonaAuthManager(options(app.origin)))
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const grant = {
    ...{ origin: app.origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
    ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
  }
  const get = (pathAndQuery: string, persona?: string) =>
    broker.executeHttp(
      {
        ...{ origin: app.origin, method: 'GET', pathAndQuery, followRedirects: true },
        ...{ hopCustody: 'shared_explore', ...(persona ? { persona } : {}) },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const [[token, client]] = [...app.live] as [[string, string]]

  const own = await get('/api/profile', 'ada')
  assert.equal(own.status, 200)
  assert.deepEqual([...(own.wireCredentialProvenance?.vaultHeaderNames ?? [])].sort(), [
    ...['access-token', 'client', 'uid'],
  ])
  for (const value of [token, client]) assert.ok(!JSON.stringify(own).includes(value))
  assert.equal((await get('/api/profile')).status, 401, 'an anonymous request carries none of them')

  await get('/api/elsewhere', 'ada')
  assert.equal(app.other.length, 1, 'the redirect was followed')
  for (const name of ['access-token', 'client', 'uid'])
    assert.equal(app.other[0]?.headers[name], undefined, name)
  assert.equal(buildPersonaHeader(personas.get('ada')!, app.otherOrigin), null)
})

const SESSION = 'Sx7Lm2Rz9Wb4YcQv'
const PROJECT = 'proj-9f8e7d6c5b4a3210'

/** An app that answers sign-in with a session and a project id, and `GET /api/*` by `answer`; and its signed-in persona. */
async function selectorApp(
  t: TestContext,
  app: {
    readonly answer: (headers: IncomingMessage['headers'], path: string) => number
    readonly page: PageScript
    readonly verifyPath?: string
  },
) {
  const replays: IncomingMessage['headers'][] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    for await (const chunk of req) void chunk
    const signIn = req.method === 'POST' && req.url === '/auth/sign_in'
    if (!signIn) replays.push(req.headers)
    const status = signIn ? 200 : app.answer(req.headers, req.url!)
    res.writeHead(status, {
      'content-type': 'application/json',
      ...(status === 302 ? { location: req.headers['x-session-token'] ? '/teams' : '/login' } : {}),
    })
    res.end(JSON.stringify(signIn ? { token: SESSION, projectId: PROJECT } : {}))
  })
  const { verifyPath } = app
  const made = lab(t, [origin], PASSWORD, verifyPath === undefined ? {} : { verifyPath })
  const manager = new PersonaAuthManager(made.options(origin, app.page))
  const signIn = () => manager.authenticatePersona(made.storage, made.projectId, made.personaId)
  /** The credential headers of the persona, and the ones the broker attests on a request of its own. */
  const custody = async () => {
    const personas = resolveRunPersonas(made.storage, made.projectId, [made.personaId])
    const sent = await made.broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery: '/api/me', followRedirects: false },
        ...{ hopCustody: 'shared_explore', persona: 'ada' },
      },
      {
        ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
        ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
      },
      AbortSignal.timeout(5_000),
    )
    return {
      header: buildPersonaHeader(personas.get('ada')!, origin),
      attested: sent.wireCredentialProvenance?.vaultHeaderNames ?? [],
      needles: personaSecrets(personas).map(secret => secret.value),
    }
  }
  return { signIn, custody, replays }
}

const get =
  (...requests: Array<Record<string, string>>): PageScript['signedIn'] =>
  async send => {
    for (const headers of requests) await send('GET', '/api/me', headers)
  }

test('a project id the sign-in returned beside a cookie session is never a persona credential', async t => {
  const cookie = `sid=${SESSION}`
  // Whether or not the app also insists on the selector, the cookie is what signs the persona in.
  for (const missingSelector of [200, 400, 401]) {
    const app = await selectorApp(t, {
      answer: headers =>
        headers.cookie !== cookie ? 401 : headers['x-project-id'] ? 200 : missingSelector,
      page: {
        signedIn: get({ cookie, 'x-project-id': PROJECT }),
        cookies: [{ name: 'sid', value: SESSION }],
      },
    })
    await app.signIn()
    const { header, attested, needles } = await app.custody()
    assert.deepEqual(header, { Cookie: cookie })
    assert.ok(!attested.some(name => name.toLowerCase() === 'x-project-id'))
    assert.ok(!needles.includes(PROJECT))
    assert.equal(app.replays[1]?.cookie, undefined, 'the replay carries the candidate alone')
    assert.equal(app.replays[1]?.['x-project-id'], PROJECT)
  }
})

test('only the header whose absence signs the persona out is captured, not the selector beside it', async t => {
  // 302: the app redirects to a team picker without the team, and to sign-in without the token.
  for (const [missingTeam, missingToken] of [
    [200, 401],
    [400, 401],
    [403, 401],
    [302, 302],
  ] as const) {
    const app = await selectorApp(t, {
      answer: headers =>
        headers['x-session-token'] !== SESSION
          ? missingToken
          : headers['x-team-id'] === PROJECT
            ? 200
            : missingTeam,
      page: {
        signedIn: get({ 'x-session-token': SESSION, 'x-team-id': PROJECT }),
        cookies: [],
      },
    })
    await app.signIn()
    const { header, attested, needles } = await app.custody()
    assert.deepEqual(header, { 'x-session-token': SESSION }, `missing team: ${missingTeam}`)
    assert.deepEqual(attested, ['x-session-token'])
    assert.ok(!needles.includes(PROJECT))
  }
})

test('a header-only session token is captured, past a public page and from the verify path alone', async t => {
  const answer = (headers: IncomingMessage['headers'], path: string) =>
    path === '/api/public' || headers['x-session-token'] === SESSION ? 200 : 401
  const token = { 'x-session-token': SESSION }
  const pages: Array<{ signedIn: PageScript['signedIn']; verifyPath?: string }> = [
    { signedIn: get(token) },
    {
      signedIn: async send => {
        await send('GET', '/api/public', token)
        await send('GET', '/api/me', token)
      },
    },
    { signedIn: send => send('POST', '/api/query', token, '{}'), verifyPath: '/api/me' },
  ]
  for (const { signedIn, ...verify } of pages) {
    const app = await selectorApp(t, { answer, page: { signedIn, cookies: [] }, ...verify })
    await app.signIn()
    const { header, attested } = await app.custody()
    assert.deepEqual(header, token)
    assert.deepEqual(attested, ['x-session-token'])
  }
})

test('without a GET that proves it, no issued header is captured', async t => {
  const token = { 'x-session-token': SESSION }
  const signedInOnly = (headers: IncomingMessage['headers']) =>
    headers['x-session-token'] === SESSION ? 200 : 401
  const pages: Array<[PageScript['signedIn'], (headers: IncomingMessage['headers']) => number]> = [
    // Only a `POST`; only a refused `GET`; only a public `GET`.
    [send => send('POST', '/api/query', token, '{}'), signedInOnly],
    [get(token), () => 404],
    [get(token), () => 200],
  ]
  for (const [signedIn, answer] of pages) {
    const alone = await selectorApp(t, { answer, page: { signedIn, cookies: [] } })
    await assert.rejects(alone.signIn(), /no replayed GET proved/)
    const beside = await selectorApp(t, {
      answer,
      page: { signedIn, cookies: [{ name: 'locale', value: 'en' }] },
    })
    await beside.signIn()
    assert.deepEqual((await beside.custody()).header, { Cookie: 'locale=en' })
  }
})

/** A second copy of the source graph, as `scripts/serve.ts` and the SSR bundle are two copies in production. */
async function otherCopy() {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      const found = next(specifier, context)
      const copied = context.parentURL?.endsWith('?copy') && found.url.includes('/src/')
      return copied ? { ...found, url: `${found.url}?copy` } : found
    },
  })
  const url = new URL('../src/server/boundary/auth/persona-auth.ts?copy', import.meta.url).href
  const other = (await import(url)) as { PersonaAuthManager: typeof PersonaAuthManager }
  const switchUrl = new URL('../src/server/kill-switch.ts?copy', import.meta.url).href
  const copy = (await import(switchUrl)) as {
    KillSwitchTrippedError: typeof KillSwitchTrippedError
  }
  hooks.deregister()
  return { other, copy }
}

test('a throttled sign-in is rate_limited with its wait, also from another module copy of the manager', async t => {
  const app = await tokenHeaderApp(t, { retryAfterSec: 201 })
  const { storage, broker, input, options } = lab(t, [app.origin])
  const { other, copy } = await otherCopy()
  assert.notEqual(other.PersonaAuthManager, PersonaAuthManager)
  assert.notEqual(copy.KillSwitchTrippedError, KillSwitchTrippedError)
  const tripped = new copy.KillSwitchTrippedError(new GlobalKillSwitch().status())
  assert.ok(tripped instanceof KillSwitchTrippedError, 'a kill-switch trip keeps its type too')
  assert.ok(!(new Error('other') instanceof KillSwitchTrippedError))
  for (const Manager of [PersonaAuthManager, other.PersonaAuthManager]) {
    const result = await testPersonaAuth(storage, broker, input, new Manager(options(app.origin)))
    assert.deepEqual([result.outcome, result.retryAfterSec], ['rate_limited', 201], result.authHint)
    assert.match(result.authHint, /POST .*\/auth\/sign_in with HTTP 429 and asked to wait 201 s/)
  }
})

test('a wrong password is rejected with what the page showed, also from another module copy of the manager', async t => {
  const app = await tokenHeaderApp(t, { retryAfterSec: null })
  const { storage, broker, input, options } = lab(t, [app.origin], 'not-the-password-51c9')
  const { other } = await otherCopy()
  for (const Manager of [PersonaAuthManager, other.PersonaAuthManager]) {
    const result = await testPersonaAuth(storage, broker, input, new Manager(options(app.origin)))
    assert.deepEqual([result.outcome, result.retryAfterSec], ['rejected', null], result.authHint)
    assert.ok(result.signIn, 'the page details are kept')
    assert.match(
      JSON.stringify(result.signIn.errorResponses),
      /auth\/sign_in.*401|401.*auth\/sign_in/,
    )
  }
})

const APP = 'http://app-a.test:3000'

/** One captured exchange; `issued` / `sent` are its response and request headers. */
function exchange(
  method: string,
  path: string,
  sent: Record<string, string>,
  answer: { issued?: Record<string, string>; body?: unknown; requestBody?: unknown } = {},
): CapturedExchange {
  return {
    ...{ method, url: APP + path, requestHeaders: sent, status: 200 },
    responseHeaders: answer.issued ?? {},
    ...(answer.body === undefined ? {} : { responseBody: JSON.stringify(answer.body) }),
    ...(answer.requestBody === undefined
      ? {}
      : { requestBody: JSON.stringify(answer.requestBody) }),
  }
}

const captured = (exchanges: CapturedExchange[], inScope = true) =>
  Object.fromEntries(
    [
      ...issuedSessionHeaders({
        ...{ exchanges, typed: [EMAIL, PASSWORD] },
        issuesSessions: origin => origin === APP,
        receivesCredentials: () => inScope,
      }),
    ].map(([origin, { headers }]) => [origin, Object.fromEntries(headers)]),
  )

test('only a value the sign-in issued is a candidate: never a shaping, trace, signed-out or guessed header', () => {
  const token = 'Zk4vQ9sLw2Xn7Rb1'
  const signIn = (issued: Record<string, string>, body: unknown = {}) =>
    exchange(
      'POST',
      '/login',
      {},
      { issued, body, requestBody: { email: EMAIL, password: PASSWORD } },
    )
  const page = (sent: Record<string, string>) => exchange('GET', '/api/me', sent)

  // A token and the user id beside it, both from the JSON body.
  const body = { token, user: { id: 42, locale: 'en' } }
  assert.deepEqual(
    captured([signIn({}, body), page({ 'x-user-token': token, 'x-user-id': '42' })]),
    {
      [APP]: { 'x-user-token': token, 'x-user-id': '42' },
    },
  )
  // The same id without a credential beside it is page state, not a session.
  assert.deepEqual(captured([signIn({}, body), page({ 'x-user-id': '42', 'x-lang': 'en' })]), {})
  // `Authorization` under another scheme; a Bearer one keeps its own path.
  assert.deepEqual(captured([signIn({}, body), page({ authorization: `Token ${token}` })]), {
    [APP]: { Authorization: `Token ${token}` },
  })
  assert.deepEqual(captured([signIn({}, body), page({ authorization: `Bearer ${token}` })]), {})
  // Shaping and trace names, whatever they carry.
  for (const name of ['x-csrf-token', 'x-tenant-id', 'x-forwarded-user', 'x-request-id'])
    assert.deepEqual(captured([signIn({ [name]: token }, body), page({ [name]: token })]), {}, name)
  // A header the signed-out page already sent; a value nobody issued; one only `Set-Cookie` issued.
  const build = { 'x-build': token }
  assert.deepEqual(captured([page(build), signIn({}, body), page(build)]), {})
  assert.deepEqual(captured([signIn({}), page({ 'x-user-token': token })]), {})
  const cookie = { 'set-cookie': `sid=${token}; Path=/` }
  assert.deepEqual(captured([signIn(cookie), page({ 'x-user-token': token })]), {})
  // No sign-in request in the capture, or an origin the persona's credentials may not go to.
  assert.deepEqual(captured([page({ 'x-user-token': token })]), {})
  assert.deepEqual(captured([signIn({}, body), page({ 'x-user-token': token })], false), {})
})
