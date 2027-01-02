/**
 * A browser sign-in to an app whose API reads only its own token headers (loopback, no Chromium: the fake page sends real
 * HTTP requests the way the app's script would; `tests/ui/session-token-headers-real-browser.test.ts` runs a real one):
 *   - headers whose values the sign-in issued become the persona's attested session, so the persona tests ok;
 *   - their values never reach an answer, an error or a log line, and never ride a cross-origin redirect;
 *   - a header the app does not need to know who is signed in (a project or team selector beside a cookie or a token) is
 *     never captured, and neither is one no replayed `GET` could prove (`issued-session-header-proof.test.ts` has the full
 *     matrix);
 *   - an RFC framing header, or one a signed-out request already sent, is never captured;
 *   - a throttled sign-in is `rate_limited` with its wait even when the manager is another module copy (production loads
 *     the runtime natively and the RPC handlers from the SSR bundle);
 *   - a session the app still accepts is reused; one it no longer accepts is replaced by one new sign-in.
 */
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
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
import { createCustodyExchangeRecorder } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  captureV9ExchangeCustody,
  isPersonaOwnedHeader,
  personaVaultHeaderNames,
} from '../src/server/engine/exchange-custody-helpers.ts'
import { toBrokerRequest } from '../src/server/engine/live-egress.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'
import { CREDENTIAL_PROVENANCE_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { issuedHeaderLab, type IssuedHeaderApp } from './helpers/issued-header-lab.ts'
import {
  ScriptedSignInManager,
  scriptedSignInBrowser,
  type PageScript,
} from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'token-header-pass-51c9'

/** An app whose sign-in answers with token headers and whose API reads only the `access-token` one. */
async function tokenHeaderApp(t: TestContext, limited: { retryAfterSec: number | null }) {
  const other: IncomingMessage[] = []
  const { origin: otherOrigin } = await listenDisposable(t, (req, res) => {
    other.push(req)
    res.end('elsewhere')
  })
  let signIns = 0
  /** The account each live token signs in. */
  const live = new Map<string, string>()
  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) =>
    res
      .writeHead(status, { 'content-type': 'application/json', ...headers })
      .end(JSON.stringify(body))
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    if (req.method === 'POST' && req.url === '/auth/sign_in') {
      const body = JSON.parse(raw) as Record<string, string>
      signIns += 1
      if (limited.retryAfterSec !== null)
        return json(res, 429, {}, { 'retry-after': String(limited.retryAfterSec) })
      const { email } = body
      if (email !== EMAIL || body.password !== PASSWORD) return json(res, 401, {})
      const issued = {
        'access-token': `Tk${signIns}qVx7Lm2Rz9Wb4Yc`,
        client: `Cl${signIns}nHs8Pd3Kf6Gj1Qa`,
      }
      live.set(issued['access-token'], email)
      return json(
        res,
        200,
        { data: { id: 4, email, workspace: 'ws-7Hq2Lk9Zx4Vb' } },
        { ...issued, uid: email, 'set-cookie': 'locale=en; Path=/' },
      )
    }
    if (!req.url?.startsWith('/api/')) {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<div id="app"></div>')
      return
    }
    const h = req.headers
    const email = live.get(String(h['access-token']))
    if (email === undefined) return json(res, 401, { error: 'unauthenticated' })
    if (req.url === '/api/elsewhere')
      return void res.writeHead(302, { location: `${otherOrigin}/landing` }).end()
    // The answer repeats the token, as a session endpoint does: only its status is ever read.
    json(res, 200, { token: h['access-token'], client: h.client, user: { email } })
  })
  return {
    ...{ origin, otherOrigin, other, live },
    signIns: () => signIns,
    /** The token of the last sign-in. */
    token: () => [...live.keys()].at(-1)!,
  }
}

const TOKEN_PAGE: PageScript = {
  signedIn: (send, { res, body }) => {
    const { data } = JSON.parse(body) as { data: { workspace: string } }
    return send('GET', '/api/session', {
      'access-token': res.headers.get('access-token')!,
      // Issued by the sign-in too, but the app answers without them: never a credential.
      client: res.headers.get('client')!,
      uid: res.headers.get('uid')!,
      'x-build': 'b-19Fk3Qz8Wm',
      'x-workspace-id': data.workspace,
    })
  },
  cookies: [],
}

function lab(
  t: TestContext,
  origins: string[],
  secret = PASSWORD,
  verify: { verifyPath?: string } = { verifyPath: '/api/session' },
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-token-headers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Token headers', seeds: origins },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: origins, authKind: 'login', secret, canaryMarkers: [] },
    loginConfig: { adapter: 'browser_session', email: EMAIL, ...verify },
  })
  const network = { timeoutMs: 2_000, resolveHost: async () => ['127.0.0.1'] }
  const options = (origin: string) => ({
    ...network,
    launchBrowser: scriptedSignInBrowser(origin, TOKEN_PAGE),
  })
  const manager = (origin: string) => new ScriptedSignInManager(origin, TOKEN_PAGE, network)
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const input = { projectId, personaId }
  return { storage, projectId, personaId, options, manager, broker, input }
}

test('an app that reads only its own token headers tests ok, and one pair of sign-ins serves every later test', async t => {
  const logged: string[] = []
  t.mock.method(console, 'info', (line: unknown) => void logged.push(String(line)))
  const app = await tokenHeaderApp(t, { retryAfterSec: null })
  const { storage, broker, input, projectId, personaId, ...signIn } = lab(t, [app.origin])
  const manager = signIn.manager(app.origin)

  const first = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(first.outcome, 'ok', first.authHint)
  assert.equal(app.signIns(), 2)
  const second = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(second.outcome, 'ok', second.authHint)
  assert.match(second.authHint, /reused the session/)
  assert.equal(app.signIns(), 2, 'the held session still works: no second sign-in')

  const resolved = resolveRunPersonas(storage, projectId, [personaId])
  const framed = buildPersonaHeader(resolved.get('ada')!, requireCanonicalOrigin(app.origin))!
  const token = app.token()
  assert.deepEqual(framed, { 'access-token': token })
  const secrets = personaSecrets(resolved).map(secret => secret.value)
  assert.ok(secrets.includes(token), 'a captured value is a redaction needle')
  assert.ok(!JSON.stringify([first, second, logged]).includes(token))
  assert.ok(logged.some(line => line.includes('auth.session_headers.captured')))

  // The app ends the session: only its own answer decides, so the next test signs in once more.
  app.live.delete(token)
  const third = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(third.outcome, 'ok', third.authHint)
  assert.equal(app.signIns(), 3)
})

test('captured headers are attested persona custody, redacted, and never reach another origin or an anonymous request', async t => {
  const app = await tokenHeaderApp(t, { retryAfterSec: null })
  const { storage, broker, input, manager, projectId, personaId } = lab(t, [
    app.origin,
    app.otherOrigin,
  ])
  await testPersonaAuth(storage, broker, input, manager(app.origin))
  const personas = resolveRunPersonas(storage, projectId, [personaId])
  const grant = {
    ...{ origin: app.origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
    ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
  }
  const get = (pathAndQuery: string, persona?: string) =>
    broker.executeHttp(
      {
        ...{ origin: app.origin, method: 'GET', pathAndQuery, followRedirects: true },
        ...{
          hopCustody: 'shared_explore',
          egress: { plane: 'script_http', roundId: null } as const,
          ...(persona ? { persona } : {}),
        },
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const token = app.token()

  const own = await get('/api/session', 'ada')
  assert.equal(own.status, 200)
  assert.deepEqual(own.wireCredentialProvenance?.vaultHeaderNames, ['access-token'])
  assert.ok(!JSON.stringify(own).includes(token))
  assert.equal((await get('/api/session')).status, 401, 'an anonymous request carries none of them')

  await get('/api/elsewhere', 'ada')
  assert.equal(app.other.length, 1, 'the redirect was followed')
  assert.equal(app.other[0]?.headers['access-token'], undefined)
  assert.equal(
    buildPersonaHeader(personas.get('ada')!, requireCanonicalOrigin(app.otherOrigin)),
    null,
  )
})

const PROJECT = 'proj-9f8e7d6c5b4a3210'
const session = (n: number) => `Sx7Lm2Rz9Wb4YcQv${n}`
const isSession = (value: unknown) => /^Sx7Lm2Rz9Wb4YcQv\d+$/.test(String(value))
const JUNK = [{ name: 'locale', value: 'en' }]

test('only the header whose absence signs the persona out is captured, not the selector beside it', async t => {
  // 302: the app redirects to a team picker without the team, and to sign-in without the token.
  const redirect = (location: string) => ({ status: 302, headers: { location } })
  for (const [missingTeam, missingToken] of [
    [{ status: 200 }, { status: 401 }],
    [{ status: 400 }, { status: 401 }],
    [{ status: 403 }, { status: 401 }],
    [redirect('/teams'), redirect('/login')],
  ] as const) {
    const lab = await issuedHeaderLab(t, {
      issue: n => ({ 'x-session-token': session(n), 'x-team-id': PROJECT }),
      answer: headers => {
        if (!isSession(headers['x-session-token'])) return missingToken
        return headers['x-team-id'] === PROJECT ? { status: 200 } : missingTeam
      },
    })
    await lab.signIn()
    const { result } = await lab.send('/api/me')
    assert.deepEqual(lab.header(), { 'x-session-token': session(2) }, String(missingTeam.status))
    assert.deepEqual(lab.companions(), missingTeam.status === 200 ? {} : { 'x-team-id': PROJECT })
    assert.deepEqual(result.wireCredentialProvenance?.vaultHeaderNames, ['x-session-token'])
    assert.ok(lab.needles().includes(PROJECT), 'issued, so redacted')
  }
})

test('a header-only session token is captured past a public page, a page that needs a cookie, and from the verify path alone', async t => {
  const answer: IssuedHeaderApp['answer'] = (headers, path) =>
    path === '/api/public' ||
    (path === '/api/boot' ? headers.cookie === 'boot=1' : isSession(headers['x-session-token']))
      ? { status: 200 }
      : { status: 401 }
  const apps: Array<Partial<IssuedHeaderApp>> = [
    { pages: ['/api/public', '/api/me'] },
    { pages: ['/api/boot', '/api/me'], cookies: [{ name: 'boot', value: '1' }] },
    { pages: ['POST /api/query'], login: { verifyPath: '/api/me' } },
  ]
  for (const app of apps) {
    const issue = (n: number) => ({ 'x-session-token': session(n) })
    const lab = await issuedHeaderLab(t, { issue, answer, ...app })
    await lab.signIn()
    assert.equal(lab.header()!['x-session-token'], session(2), String(app.pages))
  }
})

test('without a GET that proves it, no issued header is captured, and a harmless cookie is no session either', async t => {
  const signedInOnly: IssuedHeaderApp['answer'] = headers => ({
    status: isSession(headers['x-session-token']) ? 200 : 401,
  })
  // Only a `POST`; only a refused `GET`; only a public `GET`.
  const apps: Array<Pick<IssuedHeaderApp, 'pages' | 'answer'>> = [
    { pages: ['POST /api/query'], answer: signedInOnly },
    { answer: () => ({ status: 404 }) },
    { answer: () => ({ status: 200 }) },
  ]
  for (const app of apps)
    for (const cookies of [[], JUNK]) {
      const issue = (n: number) => ({ 'x-session-token': session(n) })
      const lab = await issuedHeaderLab(t, { issue, cookies, ...app })
      await assert.rejects(lab.signIn(), /no replayed GET proved.*no_private_witness/)
      assert.equal(lab.signIns(), 1, 'a second sign-in could not tell more')
      assert.equal(lab.persona().session, null)
    }
})

test('a proven vault header is persona-owned: a caller copy never reaches the broker or the trace', async t => {
  const lab = await issuedHeaderLab(t, {
    issue: n => ({ 'x-app-sid': session(n) }),
    answer: headers => ({ status: isSession(headers['x-app-sid']) ? 200 : 401 }),
  })
  await lab.signIn()
  const persona = lab.persona()
  const names = personaVaultHeaderNames(persona, lab.origin)
  assert.deepEqual(names, ['x-app-sid'])
  assert.ok(isPersonaOwnedHeader('x-app-sid', names))
  assert.ok(!isPersonaOwnedHeader('x-app-sid', []))
  assert.ok(!isPersonaOwnedHeader('x-project-id', names))
  for (const name of ['authorization', 'proxy-authorization', 'cookie'])
    assert.ok(isPersonaOwnedHeader(name, []))
  const routed = { ...persona, routingHeaders: custodyHeaderMap({ 'X-Tenant-Id': 'default' }) }
  assert.deepEqual(personaVaultHeaderNames(routed, lab.origin), ['x-app-sid'])

  const sent = { 'X-App-Sid': 'caller-copy', 'x-project-id': PROJECT }
  const { brokerReq } = toBrokerRequest(
    { run: { id: 'r' }, grant: { personas: new Map([['ada', persona]]) }, secrets: [] } as never,
    {
      ...{ origin: lab.origin, method: 'GET', path: '/api/me', principalId: 'ada' },
      headers: sent,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    () => {},
  )
  assert.deepEqual(brokerReq.headers, { 'x-project-id': PROJECT })
  const { recorded } = captureV9ExchangeCustody({
    callerRequestHeaders: asRawCallerHeaders(sent),
    ...{ exchangeId: 'x', usePersona: true, responseBody: '{}' },
    ...{ responseHeaders: {}, timestampMs: 1, brokerResult: (await lab.send('/api/me')).result },
  })
  assert.notEqual(recorded.requestHeaders?.['x-app-sid'], 'caller-copy')
  assert.equal(recorded.requestHeaders?.['x-project-id'], PROJECT)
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
    requestBody:
      answer.requestBody === undefined
        ? { kind: 'empty' }
        : { kind: 'text', text: JSON.stringify(answer.requestBody) },
  }
}

const captured = (exchanges: CapturedExchange[], inScope = true) =>
  Object.fromEntries(
    [
      ...issuedSessionHeaders({
        exchanges,
        signIn: { kind: 'typed_credentials', typed: [EMAIL, PASSWORD] },
        issuesSessions: origin => origin === APP,
        receivesCredentials: () => inScope,
      }),
    ].map(([origin, { headers }]) => [origin, Object.fromEntries(headers)]),
  )

test('every value the sign-in issued is a candidate, whatever its name or shape: never a framing, signed-out or guessed one', () => {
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
  // Neither the shape of a value nor a tenant or trace name decides here: only the replay does.
  const unjudged: Array<Record<string, string>> = [
    { 'x-user-id': '42', 'x-lang': 'en' },
    { 'x-tenant-id': token },
    { 'x-request-id': token },
  ]
  for (const sent of unjudged)
    assert.deepEqual(captured([signIn({}, body), page(sent)]), { [APP]: sent })
  // `Authorization` under another scheme; a Bearer one keeps its own path.
  assert.deepEqual(captured([signIn({}, body), page({ authorization: `Token ${token}` })]), {
    [APP]: { Authorization: `Token ${token}` },
  })
  assert.deepEqual(captured([signIn({}, body), page({ authorization: `Bearer ${token}` })]), {})
  // Q2c: wrapped the same way in a header of the app's own; but never the typed pair itself, though the app repeats the
  // account name.
  const pair = (text: string) => Buffer.from(text).toString('base64')
  for (const value of [`Token ${token}`, `Token token="${token}"`, pair(`${EMAIL}:${token}`)])
    assert.deepEqual(captured([signIn({}, body), page({ 'x-custom-auth': value })]), {
      [APP]: { 'x-custom-auth': value },
    })
  const typedPair = { 'x-custom-auth': `Basic ${pair(`${EMAIL}:${PASSWORD}`)}` }
  assert.deepEqual(captured([signIn({}, { ...body, email: EMAIL }), page(typedPair)]), {})
  // Framing names, whatever they carry.
  for (const name of ['x-csrf-token', 'x-forwarded-user', 'accept-language', 'proxy-connection'])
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

test('a session header issued by a request after the sign-in is a candidate; an echoed one of the page never is', () => {
  const token = 'Zk4vQ9sLw2Xn7Rb1'
  const signIn = exchange(
    'POST',
    '/login',
    {},
    { requestBody: { email: EMAIL, password: PASSWORD } },
  )
  const trade = exchange('GET', '/api/session', {}, { body: { session: token } })
  const page = (sent: Record<string, string>, body?: unknown) =>
    exchange('GET', '/api/me', sent, { body })
  const sent = { 'x-app-session': token }
  assert.deepEqual(captured([signIn, trade, page(sent)]), { [APP]: sent })
  // Before the sign-in, or from an answer that failed, nothing is issued.
  assert.deepEqual(captured([trade, signIn, page(sent)]), {})
  assert.deepEqual(captured([signIn, { ...trade, status: 403 }, page(sent)]), {})
  // An app that repeats a header the page chose issued nothing, however often the page sends it again.
  const device = { 'x-device': 'device-5f2c81aa' }
  const echo = page(device, { device: device['x-device'] })
  assert.deepEqual(captured([signIn, echo]), {})
  assert.deepEqual(captured([signIn, echo, echo]), {})
  assert.deepEqual(captured([signIn, echo, trade, page({ ...device, ...sent })]), { [APP]: sent })
})

/** Sign in to an app that gives its session header in a second request; `issue` is the value of the `n`th one. */
async function tradedSession(
  t: TestContext,
  issue: (n: number) => string,
  cookies: ReadonlyArray<{ name: string; value: string }> = [],
) {
  let issued = 0
  const current = new Set<string>()
  const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join('; ')
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    const trades = req.url === '/api/session'
    if (trades) current.add(issue((issued += 1)))
    const sent = String(req.headers['x-app-session'])
    const allowed =
      req.url !== '/api/me' || (cookie === '' ? current.has(sent) : req.headers.cookie === cookie)
    res.writeHead(allowed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(trades ? { session: issue(issued) } : {}))
  })
  const jar: Record<string, string> = cookie === '' ? {} : { cookie }
  return await signInAt(origin, {
    launchBrowser: scriptedSignInBrowser(origin, {
      cookies,
      signedIn: async send => {
        const { body } = await send('GET', '/api/session', jar)
        const { session: value } = JSON.parse(body) as { session: string }
        await send('GET', '/api/me', { ...jar, 'x-app-session': value })
      },
    }),
  })
}

test('a two-step sign-in keeps the x-app-session its second request issued', async t => {
  const held = await tradedSession(t, session)
  if (held instanceof Error) throw held
  assert.ok(JSON.stringify(held.headerCustody?.minted).includes('x-app-session'))
  assert.ok(JSON.stringify(held).includes(session(2)), 'the second sign-in of the pair is kept')
})

test('a static header value from a second request is refused as repeated, and cookies stay the session', async t => {
  const refused = await tradedSession(t, () => PROJECT)
  assert.ok(refused instanceof Error)
  assert.match(refused.message, /repeated_value/)
  const sid = { name: 'sid', value: 'loopback_session_0123456789abcdef' }
  const held = await tradedSession(t, () => PROJECT, [sid])
  if (held instanceof Error) throw held
  assert.equal(held.headerType, 'cookie')
  assert.equal(held.value, `sid=${sid.value}`)
  assert.deepEqual(held.headerCustody?.minted, {})
})

/** A cookie app whose `POST /rpc` answers with a workspace id the page then sends back; `GET /api/session` is `probe`'s. */
async function laterSelector(
  t: TestContext,
  by: 'sign_in' | 'data_call',
  probe: (headers: IncomingMessage['headers']) => number = () => 200,
) {
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    const issues = req.url === (by === 'sign_in' ? '/auth/sign_in' : '/rpc')
    const status = req.url === '/api/session' ? probe(req.headers) : 200
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(issues ? { workspace: PROJECT } : {}))
  })
  const sid = { name: 'sid', value: 'loopback_session_0123456789abcdef' }
  const jar = { cookie: `${sid.name}=${sid.value}` }
  return await signInAt(origin, {
    launchBrowser: scriptedSignInBrowser(origin, {
      cookies: [sid],
      signedIn: async send => {
        await send('POST', '/rpc', jar, '{}')
        const selected = { ...jar, 'x-workspace-id': PROJECT }
        await send('POST', '/rpc', selected, '{}')
        await send('GET', '/api/session', selected)
      },
    }),
  })
}

test('a selector a later data call issued never costs a cookie session no page can prove', async t => {
  const held = await laterSelector(t, 'data_call')
  if (held instanceof Error) throw held
  assert.equal(held.headerType, 'cookie')
  assert.equal(held.value, 'sid=loopback_session_0123456789abcdef')
  assert.deepEqual(held.headerCustody?.minted, {}, 'the selector is no credential')
})

test('cookies stay unproven beside a header the sign-in issued, or one a private page answered to', async t => {
  const signInIssued = await laterSelector(t, 'sign_in')
  assert.ok(signInIssued instanceof Error)
  assert.match(signInIssued.message, /no_private_witness/)
  // The page reads the header and never the cookie, so the cookie is no session, whoever issued the header.
  const headerOnly = await laterSelector(t, 'data_call', headers =>
    headers['x-workspace-id'] === PROJECT ? 200 : 401,
  )
  assert.ok(headerOnly instanceof Error)
  assert.match(headerOnly.message, /repeated_value/)
})

test('a harmless cookie never stands in for a session header a second request issued, whatever signed-out GETs answer', async t => {
  /** Signs in in two steps; only `x-app-session` is ever a credential. `probe` answers `GET /api/me` without it. */
  const signIn = async (probe: number | 'no_get' | 'dropped', issue = session) => {
    let trades = 0
    const live = new Set<string>()
    const { origin } = await listenDisposable(t, (req, res) => {
      req.resume()
      const allowed = live.has(String(req.headers['x-app-session']))
      if (req.url === '/api/trade') live.add(issue((trades += 1)))
      // The page's own request is answered; every replay of it (which carries no `x-page`) loses its connection.
      if (probe === 'dropped' && req.url === '/api/me' && !req.headers['x-page'])
        return void req.socket.destroy()
      const refusal = typeof probe === 'number' ? probe : 401
      const status = req.url === '/api/me' && !allowed ? refusal : 200
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(req.url === '/api/trade' ? { session: issue(trades) } : {}))
    })
    const jar = { cookie: 'locale=en' }
    const held = await signInAt(origin, {
      launchBrowser: scriptedSignInBrowser(origin, {
        cookies: JUNK,
        signedIn: async send => {
          const { body } = await send('POST', '/api/trade', jar, '{}')
          const { session: value } = JSON.parse(body) as { session: string }
          const sent = { ...jar, 'x-app-session': value, 'x-page': '1' }
          await send('POST', '/rpc', sent, '{}')
          if (probe !== 'no_get') await send('GET', '/api/me', sent)
        },
      }),
    })
    return { held, trades }
  }
  const refuses = async (
    probe: Parameters<typeof signIn>[0],
    reason: RegExp,
    signIns: number,
    issue = session,
  ) => {
    const { held, trades } = await signIn(probe, issue)
    assert.ok(held instanceof Error, String(probe))
    assert.match(held.message, reason)
    assert.equal(trades, signIns, String(probe))
  }
  await Promise.all([
    // The page opens to the header and not to the cookie: no second sign-in is needed to refuse the cookie.
    ...[403, 404, 400].map(status => refuses(status, /no_private_witness/, 1)),
    // A value that repeats changes nothing about that, and a replay that failed told nothing.
    refuses(403, /no_private_witness/, 1, () => PROJECT),
    refuses('dropped', /replay_failed/, 1),
    // No replay at all, or only of a public page: the second sign-in shows that the header is minted.
    refuses('no_get', /no_private_witness/, 2),
    refuses(200, /no_private_witness/, 2),
  ])
  // The twin only a repeated value tells from it: a workspace id, so the cookies are the session.
  const { held, trades } = await signIn('no_get', () => PROJECT)
  if (held instanceof Error) throw held
  assert.equal(trades, 2)
  assert.equal(held.headerType, 'cookie')
  assert.deepEqual(held.headerCustody?.minted, {})
})

test('a page that retries a refused write for as long as it is open leaves room for the next session header', async () => {
  const recorder = createCustodyExchangeRecorder()
  const refuse = (url: string, headers: Record<string, string>) =>
    recorder.onRefused({ method: 'POST', url }, toLosslessHeaderList(headers))
  for (let i = 0; i <= CREDENTIAL_PROVENANCE_BUDGET.maxExchanges; i += 1)
    refuse(`${APP}/poll?t=${i}`, { 'x-session': 'one' })
  refuse(`${APP}/poll`, { 'x-session': 'two' })
  refuse('http://api.app-a.test:3000/poll', { 'x-session': 'one' })
  const { exchanges, truncated } = await recorder.settle()
  assert.equal(truncated, false)
  assert.deepEqual(
    exchanges.map(({ url, requestHeaders }) => [new URL(url).host, requestHeaders['x-session']]),
    [
      ['app-a.test:3000', 'one'],
      ['app-a.test:3000', 'two'],
      ['api.app-a.test:3000', 'one'],
    ],
  )
})
