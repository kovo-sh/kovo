/**
 * A browser sign-in to an app whose API reads only its own token headers (loopback, no Chromium: the fake page sends real
 * HTTP requests the way the app's script would; `tests/ui/session-token-headers-real-browser.test.ts` runs a real one):
 *   - headers whose values the sign-in issued become the persona's attested session, so the persona tests ok;
 *   - their values never reach an answer, an error or a log line, and never ride a cross-origin redirect;
 *   - a header the app does not need to know who is signed in (a project or team selector beside a cookie or a token) is
 *     never captured, and neither is one no replayed `GET` could prove;
 *   - an RFC framing header, or one a signed-out request already sent, is never captured;
 *   - a value two accounts were issued is tenant context: no persona keeps it, even when the app answers 401 without it;
 *   - without another account to compare with, or when the app refuses every swap, no header is captured at all;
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
import { PEER_EMAIL, signInPeer } from './helpers/peer-sign-in.ts'
import { scriptedSignInBrowser, type PageScript } from './helpers/scripted-sign-in-browser.ts'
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
      if (body.email !== PEER_EMAIL) signIns += 1
      if (limited.retryAfterSec !== null)
        return json(res, 429, {}, { 'retry-after': String(limited.retryAfterSec) })
      const { email } = body
      if ((email !== EMAIL && email !== PEER_EMAIL) || body.password !== PASSWORD)
        return json(res, 401, {})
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
    // A page that repeats a header value proves nothing about it: only `/api/echo` does.
    const echo = req.url === '/api/echo' ? { echo: [h['access-token'], h.client] } : {}
    json(res, 200, { id: 4, email, ...echo })
  })
  return {
    ...{ origin, otherOrigin, other, live },
    signIns: () => signIns,
    tokenOf: (email: string) => [...live].find(([, account]) => account === email)![0],
  }
}

const TOKEN_PAGE: PageScript = {
  signedIn: (send, { res, body }) => {
    const { data } = JSON.parse(body) as { data: { workspace: string } }
    return send('GET', '/api/profile', {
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
    ...{ launchBrowser: scriptedSignInBrowser(origin, script), timeoutMs: 2_000 },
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
  const { origin } = app
  await signInPeer({ storage, projectId, origin, password: PASSWORD, ...TOKEN_PAGE })
  const manager = new PersonaAuthManager(options(origin))

  const first = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(first.outcome, 'ok', first.authHint)
  assert.equal(app.signIns(), 1)
  const second = await testPersonaAuth(storage, broker, input, manager)
  assert.equal(second.outcome, 'ok', second.authHint)
  assert.match(second.authHint, /reused the session/)
  assert.equal(app.signIns(), 1, 'the held session still works: no second sign-in')

  const resolved = resolveRunPersonas(storage, projectId, [personaId])
  const framed = buildPersonaHeader(resolved.get('ada')!, app.origin)!
  const token = app.tokenOf(EMAIL)
  assert.deepEqual(framed, { 'access-token': token })
  const secrets = personaSecrets(resolved).map(secret => secret.value)
  assert.ok(secrets.includes(token), 'a captured value is a redaction needle')
  assert.ok(!JSON.stringify([first, second, logged]).includes(token))
  assert.ok(logged.some(line => line.includes('auth.session_headers.captured')))

  // The app ends the session: only its own answer decides, so the next test signs in once more.
  app.live.delete(token)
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
  const { origin } = app
  await signInPeer({ storage, projectId, origin, password: PASSWORD, ...TOKEN_PAGE })
  await testPersonaAuth(storage, broker, input, new PersonaAuthManager(options(origin)))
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
  const token = app.tokenOf(EMAIL)

  const own = await get('/api/echo', 'ada')
  assert.equal(own.status, 200)
  assert.deepEqual(own.wireCredentialProvenance?.vaultHeaderNames, ['access-token'])
  assert.ok(!JSON.stringify(own).includes(token))
  assert.equal((await get('/api/profile')).status, 401, 'an anonymous request carries none of them')

  await get('/api/elsewhere', 'ada')
  assert.equal(app.other.length, 1, 'the redirect was followed')
  assert.equal(app.other[0]?.headers['access-token'], undefined)
  assert.equal(buildPersonaHeader(personas.get('ada')!, app.otherOrigin), null)
})

const SESSION = 'Sx7Lm2Rz9Wb4YcQv'
const PROJECT = 'proj-9f8e7d6c5b4a3210'

/**
 * An app that answers sign-in with a session and a project id, and `GET /api/*` by `answer`; and its signed-in persona.
 * Unless `alone`, the account `bea` signed in first: its values are the persona's with a `-bea` suffix, `answer` treats
 * them alike, and a `2xx` names the account whose session the request carried.
 */
async function selectorApp(
  t: TestContext,
  app: {
    readonly answer: (headers: IncomingMessage['headers'], path: string) => number
    readonly page: PageScript
    readonly verifyPath?: string
    readonly token?: string
    readonly alone?: true
  },
) {
  const values = [app.token ?? SESSION, PROJECT]
  const toPeer = (text: string) =>
    values.reduce((out, value) => out.replaceAll(value, `${value}-bea`), text)
  const fromPeer = (text: string) => text.replaceAll('-bea', '')
  const replays: IncomingMessage['headers'][] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const signIn = req.method === 'POST' && req.url === '/auth/sign_in'
    if (!signIn) replays.push(req.headers)
    const sent = JSON.stringify(req.headers)
    const status = signIn ? 200 : app.answer(JSON.parse(fromPeer(sent)), req.url!)
    res.writeHead(status, {
      'content-type': 'application/json',
      ...(status === 302 ? { location: req.headers['x-session-token'] ? '/teams' : '/login' } : {}),
    })
    const issued = JSON.stringify({ token: values[0], projectId: PROJECT })
    const email = sent.includes(`${values[0]}-bea`) ? PEER_EMAIL : EMAIL
    if (signIn) res.end(raw.includes(PEER_EMAIL) ? toPeer(issued) : issued)
    else res.end(JSON.stringify(status === 200 ? { email } : {}))
  })
  const { verifyPath } = app
  const made = lab(t, [origin], PASSWORD, verifyPath === undefined ? {} : { verifyPath })
  if (!app.alone) {
    const signedIn: PageScript['signedIn'] = (send, answer) =>
      app.page.signedIn(
        (method, path, headers, body) =>
          send(method, path, JSON.parse(toPeer(JSON.stringify(headers))), body),
        answer,
      )
    const { storage, projectId } = made
    await signInPeer({ storage, projectId, origin, password: PASSWORD, signedIn })
    replays.length = 0
  }
  const manager = new PersonaAuthManager(made.options(origin, app.page))
  const signIn = () => manager.authenticatePersona(made.storage, made.projectId, made.personaId)
  const persona = () =>
    resolveRunPersonas(made.storage, made.projectId, [made.personaId]).get('ada')!
  /** The credential headers of the persona, and the ones the broker attests on a request of its own. */
  const send = () => {
    const personas = new Map([['ada', persona()]])
    return made.broker.executeHttp(
      {
        ...{ origin, method: 'GET', pathAndQuery: '/api/me', followRedirects: false },
        ...{
          hopCustody: 'shared_explore',
          egress: { plane: 'script_http', roundId: null } as const,
          persona: 'ada',
        },
      },
      {
        ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
        ...{ secrets: personaSecrets(personas), canRead: () => true, audit: () => {} },
      },
      AbortSignal.timeout(5_000),
    )
  }
  const custody = async () => {
    const sent = await send()
    const personas = new Map([['ada', persona()]])
    return {
      header: buildPersonaHeader(personas.get('ada')!, origin),
      attested: sent.wireCredentialProvenance?.vaultHeaderNames ?? [],
      needles: personaSecrets(personas).map(secret => secret.value),
    }
  }
  return { origin, persona, signIn, send, custody, replays }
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

test('a lone issued header is not captured without another account to compare with, token or selector', async t => {
  // Each app answers 401 without the header, so its own answers cannot tell a session token from a project id.
  for (const [name, value] of [
    ['x-project-id', PROJECT],
    ['x-session-token', SESSION],
  ] as const) {
    const answer = (headers: IncomingMessage['headers']) => (headers[name] === value ? 200 : 401)
    const signedIn = get({ [name]: value })
    const bare = await selectorApp(t, { answer, page: { signedIn, cookies: [] }, alone: true })
    await assert.rejects(bare.signIn(), /no replayed GET proved/)
    const cookies = [{ name: 'locale', value: 'en' }]
    const beside = await selectorApp(t, { answer, page: { signedIn, cookies }, alone: true })
    await beside.signIn()
    const { header, attested, needles } = await beside.custody()
    assert.deepEqual(header, { Cookie: 'locale=en' })
    assert.ok(!attested.includes(name))
    assert.ok(!needles.includes(value))
    assert.deepEqual(personaVaultHeaderNames(beside.persona(), beside.origin), ['cookie'])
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

test('a short custom session token is captured, and a witness that needs a cookie hands over to a later one', async t => {
  const short = { 'x-app-sid': 's_19' }
  const answer = (headers: IncomingMessage['headers'], path: string) =>
    path !== '/api/boot' && headers['x-app-sid'] === 's_19' ? 200 : 401
  const boot: PageScript['signedIn'] = send =>
    send('GET', '/api/boot', { ...short, cookie: 'boot=1' })
  const pages: Array<{ signedIn: PageScript['signedIn']; verifyPath?: string }> = [
    { signedIn: get(short) },
    { signedIn: async (...page) => [await boot(...page), await get(short)(...page)] },
    { signedIn: boot, verifyPath: '/api/me' },
  ]
  for (const { signedIn, ...verify } of pages) {
    const app = await selectorApp(t, {
      // The page itself reaches `/api/boot` with its cookie; a replay carries none.
      answer: (headers, path) => (headers.cookie === 'boot=1' ? 200 : answer(headers, path)),
      page: { signedIn, cookies: [] },
      token: 's_19',
      ...verify,
    })
    await app.signIn()
    const { header, attested, needles } = await app.custody()
    assert.deepEqual(header, short)
    assert.deepEqual(attested, ['x-app-sid'])
    assert.ok(needles.includes('s_19'), 'a short proven token is still redacted')
  }
})

test('headers that do not sign the persona in without the redundant ones beside them are not captured', async t => {
  // Either session header will do, so neither is necessary; the device id alone signs nobody in.
  const app = await selectorApp(t, {
    answer: h =>
      h['x-device'] === PROJECT && (h['x-sid-a'] ?? h['x-sid-b']) === SESSION ? 200 : 401,
    page: {
      signedIn: get({ 'x-sid-a': SESSION, 'x-sid-b': SESSION, 'x-device': PROJECT }),
      cookies: [{ name: 'locale', value: 'en' }],
    },
  })
  await app.signIn()
  assert.deepEqual((await app.custody()).header, { Cookie: 'locale=en' })
})

interface Account {
  readonly handle: string
  readonly token: string
  readonly project: string
}

/** An app that answers `401` unless a request carries both a session token and a project id; and its accounts. */
async function jointApp(
  t: TestContext,
  accounts: readonly Account[],
  answer: (user: Account, project: string) => { status: number; body: unknown },
  sentAs: (projectId: string) => string = projectId => projectId,
) {
  const emailOf = ({ handle }: Account) => `${handle}@app-a.test`
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = (status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'POST') {
      const { email } = JSON.parse(raw) as { email: string }
      const user = accounts.find(account => emailOf(account) === email)!
      return void reply(200, { token: user.token, projectId: user.project })
    }
    const user = accounts.find(({ token }) => token === req.headers['x-session'])
    const project = req.headers['x-project-id']
    if (!user || typeof project !== 'string') return void reply(401, {})
    const { status, body } = answer(user, project)
    reply(status, body)
  })
  const page: PageScript = {
    signedIn: (send, { body }) => {
      const { token, projectId } = JSON.parse(body) as { token: string; projectId: string }
      return send('GET', '/api/me', {
        ...{ 'x-session': token, 'x-project-id': sentAs(projectId) },
      })
    },
    // Keeps a sign-in that proves no header on record, for the next account to compare with.
    cookies: [{ name: 'locale', value: 'en' }],
  }
  const made = lab(t, [origin], PASSWORD, {})
  const ids = new Map(
    accounts.map(account => [
      account.handle,
      createProjectPersona(made.storage, {
        ...{ requestId: randomUUID(), projectId: made.projectId, handle: account.handle },
        ...{ roleLabel: 'Member', originAllowlist: [origin], authKind: 'login' as const },
        ...{ secret: PASSWORD, canaryMarkers: [] },
        loginConfig: { adapter: 'browser_session', email: emailOf(account) },
      }).id,
    ]),
  )
  const manager = new PersonaAuthManager(made.options(origin, page))
  return {
    signIn: (handle: string) =>
      manager.authenticatePersona(made.storage, made.projectId, ids.get(handle)!),
    header: (handle: string) =>
      buildPersonaHeader(
        resolveRunPersonas(made.storage, made.projectId, [ids.get(handle)!]).get(handle)!,
        origin,
      ),
  }
}

const BEA = { handle: 'bea', token: 'Bq8Tn4Wc6Hs1Kd3V', project: PROJECT }
const CAL = { handle: 'cal', token: 'Cz5Jm9Xr2Lf7Pg0N', project: PROJECT }

const NONE = { Cookie: 'locale=en' }
const signedInAs = (user: Account) => ({
  status: 200,
  body: { email: `${user.handle}@app-a.test` },
})

test('a project id two accounts share is no credential, though the app answers 401 without it', async t => {
  for (const order of ['in turn', 'at once']) {
    const app = await jointApp(t, [BEA, CAL], signedInAs)
    if (order === 'at once') await Promise.all([app.signIn('bea'), app.signIn('cal')])
    else {
      await app.signIn('bea')
      assert.deepEqual(app.header('bea'), NONE, 'no other account yet: neither header is guessed')
      await app.signIn('cal')
      assert.deepEqual(app.header('cal'), { ...NONE, 'x-session': CAL.token })
    }
    for (const { handle, token } of [BEA, CAL]) {
      assert.ok(!('x-project-id' in app.header(handle)!), order)
      await app.signIn(handle)
      assert.deepEqual(app.header(handle), { ...NONE, 'x-session': token }, order)
    }
  }
})

test('a captured header is withdrawn once a later account is issued the same value', async t => {
  const guest = { handle: 'dee', token: BEA.token, project: PROJECT }
  const app = await jointApp(t, [BEA, CAL, guest], signedInAs)
  for (const handle of ['cal', 'bea']) await app.signIn(handle)
  assert.deepEqual(app.header('bea'), { ...NONE, 'x-session': BEA.token })
  await app.signIn('dee')
  for (const handle of ['bea', 'dee']) assert.deepEqual(app.header(handle), NONE)
})

test('of joint headers that differ between accounts, only the one that switches who is signed in is captured', async t => {
  const own = { ...CAL, project: 'proj-0a1b2c3d4e5f6071' }
  const open = await jointApp(t, [BEA, own], signedInAs)
  for (const handle of ['bea', 'cal', 'bea']) await open.signIn(handle)
  for (const { handle, token } of [BEA, own])
    assert.deepEqual(open.header(handle), { ...NONE, 'x-session': token })

  // The app refuses every mix of two accounts, as it would for a token and a project id: neither is told apart.
  const bound = await jointApp(t, [BEA, own], (user, project) =>
    project === user.project ? signedInAs(user) : { status: 401, body: {} },
  )
  // Someone is signed in for either mix, but the app never says who.
  const mute = await jointApp(t, [BEA, own], () => ({ status: 200, body: {} }))
  for (const app of [bound, mute]) {
    for (const handle of ['bea', 'cal', 'bea']) await app.signIn(handle)
    for (const handle of ['bea', 'cal']) assert.deepEqual(app.header(handle), NONE)
  }
})

test('a proven vault header is persona-owned: a caller copy never reaches the broker or the trace', async t => {
  const app = await selectorApp(t, {
    answer: headers => (headers['x-app-sid'] === SESSION ? 200 : 401),
    page: { signedIn: get({ 'x-app-sid': SESSION }), cookies: [] },
  })
  await app.signIn()
  const persona = app.persona()
  const names = personaVaultHeaderNames(persona, app.origin)
  assert.deepEqual(names, ['x-app-sid'])
  assert.ok(isPersonaOwnedHeader('x-app-sid', names))
  assert.ok(!isPersonaOwnedHeader('x-app-sid', []))
  assert.ok(!isPersonaOwnedHeader('x-project-id', names))
  for (const name of ['authorization', 'proxy-authorization', 'cookie'])
    assert.ok(isPersonaOwnedHeader(name, []))
  const routed = { ...persona, routingHeaders: { 'X-Tenant-Id': 'default' } }
  assert.deepEqual(personaVaultHeaderNames(routed, app.origin), ['x-app-sid'])

  const sent = { 'X-App-Sid': 'caller-copy', 'x-project-id': PROJECT }
  const { brokerReq } = toBrokerRequest(
    { run: { id: 'r' }, grant: { personas: new Map([['ada', persona]]) }, secrets: [] } as never,
    {
      origin: app.origin,
      method: 'GET',
      path: '/api/me',
      principalId: 'ada',
      headers: sent,
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
    },
    () => {},
  )
  assert.deepEqual(brokerReq.headers, { 'x-project-id': PROJECT })
  const { recorded } = captureV9ExchangeCustody({
    ...{ exchangeId: 'x', usePersona: true, sentRequestHeaders: sent, responseBody: '{}' },
    ...{ responseHeaders: {}, timestampMs: 1, brokerResult: await app.send() },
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
  for (const name of ['x-csrf-token', 'x-forwarded-user', 'accept-language'])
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

test('a selector the app names in its answer is no credential, wrapped behind a scheme or not', async t => {
  for (const wrap of [(id: string) => id, (id: string) => `Token ${id}`]) {
    const own = { ...CAL, project: 'proj-0a1b2c3d4e5f6071' }
    // Each project belongs to one account, so another one's selector does show another account.
    const app = await jointApp(
      t,
      [BEA, own],
      (_user, project) => {
        const of = [BEA, own].find(account => wrap(account.project) === project)
        if (of === undefined) return { status: 401, body: {} }
        const { status, body } = signedInAs(of)
        return { status, body: { ...body, project: of.project } }
      },
      wrap,
    )
    for (const handle of ['bea', 'cal', 'bea']) await app.signIn(handle)
    for (const handle of ['bea', 'cal'])
      assert.ok(!('x-project-id' in app.header(handle)!), wrap('project'))
  }
})
