/**
 * A signed-in page's token goes only where that page sends it (real manager, broker and custody over loopback servers, no
 * Chromium). The app has parts that take different credentials and answers `401` to one it does not expect, also beside one
 * it takes. The sign-in check and a scan's requests carry what the page or the app showed, a refused request stays
 * refused, and the made-up control carries the same kinds of credential as the account.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setImmediate as nextTurn } from 'node:timers/promises'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { CUSTODY_MANIFEST } from '../src/server/boundary/custody/custody-manifest-schema.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { QuiesceHoldKind } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { ScriptedSignInManager } from './helpers/scripted-sign-in-browser.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { valueOf } from './helpers/result-arms.ts'

const RUN = 'run-token-place'
const EMAIL = 'ada@app-a.test'
const SID = 'Sd4mWq8Zt1Lk6Vb3Np'
const COOKIE = `sid=${SID}`
const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url')
/** The token the `n`th sign-in issues. */
const tokenOf = (n: number) => `${part({ alg: 'HS256' })}.${part({ sub: 'u-7', n })}.c2lnbmF0dXJl`

/** What a request carried, as the app reads it: a value it issued, one it did not, or none. */
type Seen = 'good' | 'bad' | 'none'
interface Asked {
  readonly method: string
  readonly path: string
  readonly cookie: Seen
  readonly token: Seen
}
type Rule = (cookie: Seen, token: Seen, method: string) => boolean

/** A part that takes the cookie and refuses any token beside it. */
const cookieOnly: Rule = (cookie, token) => cookie === 'good' && token === 'none'
const tokenNeeded: Rule = (_cookie, token) => token === 'good'
const bothNeeded: Rule = (cookie, token) => cookie === 'good' && token === 'good'
/** A part that refuses a request with cookies. */
const tokenAlone: Rule = (cookie, token) => cookie === 'none' && token === 'good'
/** Reads are open to everyone, a write needs the token. */
const openReads: Rule = (_cookie, token, method) => method === 'GET' || token === 'good'
/** Open to everyone, and still no friend of a token it does not know. */
const openButNoToken: Rule = (_cookie, token) => token === 'none'

interface AppA {
  /** The rule of each part, by the path it starts with. */
  readonly parts: Readonly<Record<string, Rule>>
  /** What the signed-in page asks for, with the token or without; its cookies always ride. */
  readonly page: readonly (readonly [
    path: string,
    sends: 'token' | 'no_token',
    method?: 'GET' | 'POST',
  ])[]
  /** Runs before the app answers a request; `cut`: the connection ends without an answer. */
  readonly before?: (one: Asked) => Promise<'answer' | 'cut'>
}

const show = ({ cookie, token }: Asked) =>
  [cookie === 'none' ? '' : `${cookie} cookie`, token === 'none' ? '' : `${token} token`]
    .filter(Boolean)
    .join(' + ') || 'nothing'

async function appA(t: TestContext, { parts, page, before }: AppA) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let signIns = 0
  let sessionIsDead = false
  const asked: Asked[] = []
  const elsewhere: IncomingHttpHeaders[] = []
  let answersSeen = 0
  const seenOf = ({ cookie, authorization }: IncomingHttpHeaders) => {
    const good = !sessionIsDead
    const token = `Bearer ${tokenOf(signIns)}`
    const seen: { cookie: Seen; token: Seen } = {
      cookie: !cookie ? 'none' : good && cookie === COOKIE ? 'good' : 'bad',
      token: !authorization ? 'none' : good && authorization === token ? 'good' : 'bad',
    }
    return seen
  }
  const server = createServer(async (req, res) => {
    for await (const _chunk of req);
    const path = req.url!.split('?')[0]!
    const reply = (status: number, body: unknown = {}) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (path === '/auth/sign_in') {
      signIns += 1
      return void reply(200, { token: tokenOf(signIns) })
    }
    if (path === '/') return void res.writeHead(200).end('<div id="app"></div>')
    const seen: Asked = { method: req.method!, path, ...seenOf(req.headers) }
    asked.push(seen)
    if ((await before?.(seen)) === 'cut') return void req.socket.destroy()
    const rule = Object.entries(parts).find(([part]) => path.startsWith(part))?.[1]
    if (rule === undefined) return void reply(404)
    if (!rule(seen.cookie, seen.token, seen.method))
      return void reply(401, { error: 'unauthorized' })
    reply(200, { id: 7, email: seen.cookie === 'none' && seen.token === 'none' ? null : EMAIL })
  })
  server.on('upgrade', (req, socket) => {
    asked.push({ method: 'UPGRADE', path: req.url!, ...seenOf(req.headers) })
    socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n')
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const other = await listenDisposable(t, (req, res) => {
    elsewhere.push(req.headers)
    res.writeHead(401).end()
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-token-place-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Token place', seeds: [origin, other.origin] },
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Owner' },
    ...{
      originAllowlist: [origin, other.origin],
      authKind: 'login',
      secret: 'token-place-pass-51c9',
    },
    ...{ canaryMarkers: [], loginConfig: { adapter: 'browser_session', email: EMAIL } },
  })
  const manager = new ScriptedSignInManager(
    origin,
    {
      signedIn: async (send, { body }) => {
        const { token } = JSON.parse(body) as { token: string }
        for (const [path, sends, method = 'GET'] of page)
          await send(method, path, {
            cookie: COOKIE,
            ...(sends === 'token' ? { authorization: `Bearer ${token}` } : {}),
          })
      },
      cookies: [{ name: 'sid', value: SID }],
    },
    {
      ...{ timeoutMs: 2_000, killSwitch: new GlobalKillSwitch() },
      resolveHost: async () => ['127.0.0.1'],
    },
  )
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  /** What the app was asked while `act` ran. */
  const during = async <T>(act: () => Promise<T>) => {
    const from = asked.length
    const result = await act()
    return { result, asked: asked.slice(from) }
  }
  const grant = () => {
    const personas = resolveRunPersonas(storage, projectId, [personaId])
    return {
      ...{ origin, tier: 2 as const, maxRpsPerOrigin: 50, allowLocalLab: true, personas },
      ...{ secrets: personaSecrets(personas), canRead: () => true },
      audit: (kind: string) => void (answersSeen += kind === 'observed' ? 1 : 0),
    }
  }
  return {
    elsewhere,
    /** Everything the app was asked so far. */
    asked,
    /** Until the broker has read `count` answers of the app and acted on the last one. */
    answersRead: async (count: number) => {
      while (answersSeen < count) await nextTurn()
      await nextTurn()
    },
    /** A hold of `worker` on the app, and how it ends. */
    hold: async (worker: string, kind: QuiesceHoldKind = 'exclusive_prove') => {
      const scope = { runId: RUN, assignmentId: worker, origin }
      const leaseToken = valueOf(await broker.acquireQuiesceHold(scope, null, kind))
      return {
        request: { assignmentId: worker, leaseToken },
        end: () => void broker.releaseQuiesceLease(RUN, leaseToken),
      }
    },
    signIns: () => signIns,
    /** The sessions Kovo holds outside any run. */
    held: () => brokerRunStateCounts(broker, 'default').sessionJars,
    endSession: () => void (sessionIsDead = true),
    signIn: () => manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    check: (path: string) =>
      during(() => testPersonaAuth(storage, broker, { projectId, personaId, path }, manager)),
    /** One request of a scan as ada. */
    send: (
      path: string,
      over: Partial<BrokerHttpRequest> = {},
      signal: AbortSignal = AbortSignal.timeout(5_000),
    ) =>
      during(() =>
        broker.executeHttp(
          {
            ...{ origin, method: 'GET', pathAndQuery: path, persona: 'ada', runId: RUN },
            hopCustody: 'shared_explore',
            egress: { plane: 'script_http', roundId: null },
            ...over,
          },
          grant(),
          signal,
        ),
      ),
    openSocket: (path: string) =>
      during(() =>
        broker.probeWebsocket(
          {
            ...{ origin, pathAndQuery: path, timeoutMs: 1_500, persona: 'ada' },
            custody: {
              ...{ kind: 'run', runId: RUN, assignmentId: 'w1', lane: null, forkDial: null },
              ...{ roundId: null, allowSessionDestructive: false },
            },
          },
          grant(),
          AbortSignal.timeout(5_000),
        ),
      ),
    otherOrigin: other.origin,
  }
}

/** Cookies everywhere, a token for one part of the app, `401` for a token anywhere else. */
const ONE_TOKEN_PART: AppA = {
  parts: { '/desk/api/': cookieOnly, '/social/': tokenNeeded },
  page: [
    ['/social/v1/feed', 'token'],
    ['/desk/api/me', 'no_token'],
  ],
}

test('an account is verified where the page sends its cookies alone, also by the made-up control', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const { result, asked } = await app.check('/desk/api/me')
  assert.equal(result.outcome, 'ok', result.authHint)
  assert.equal(app.signIns(), 1, 'the good session is not called refused')
  assert.deepEqual([...new Set(asked.map(show))].sort(), ['bad cookie', 'good cookie', 'nothing'])
})

test('an account is verified on a path of that part the page never used, once the app was asked', async t => {
  const app = await appA(t, { ...ONE_TOKEN_PART, page: [['/social/v1/feed', 'token']] })
  await app.signIn()
  const { result, asked } = await app.check('/desk/api/me')
  assert.equal(result.outcome, 'ok', result.authHint)
  assert.equal(app.signIns(), 1)
  assert.deepEqual(asked.slice(0, 4).map(show), [
    'good cookie + good token',
    'good cookie',
    'nothing',
    'good cookie',
  ])
  assert.ok(
    asked.slice(1).every(({ token }) => token === 'none'),
    'a made-up token neither',
  )
})

test('a check that asks the app gives its sessions back, whether the account passes or is refused', async t => {
  const app = await appA(t, { ...ONE_TOKEN_PART, page: [['/social/v1/feed', 'token']] })
  await app.signIn()
  const passed = await app.check('/desk/api/me')
  assert.equal(passed.result.outcome, 'ok', passed.result.authHint)
  assert.equal(app.held(), 0)
  app.endSession()
  const refused = await app.check('/desk/api/me')
  assert.equal(refused.result.outcome, 'expired')
  assert.equal(app.held(), 0)
})

test('a scan sends the token where the page did, and the answer says exactly what it carried', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const admin = await app.send('/desk/api/me')
  assert.equal(admin.result.status, 200)
  assert.deepEqual(admin.asked.map(show), ['good cookie'])
  assert.deepEqual(admin.result.wireCredentialProvenance?.vaultHeaderNames, [])
  assert.deepEqual(admin.result.wireCredentialProvenance?.vaultCookieNames, ['sid'])
  const social = await app.send('/social/v1/feed')
  assert.equal(social.result.status, 200)
  assert.deepEqual(social.asked.map(show), ['good cookie + good token'])
  assert.deepEqual(social.result.wireCredentialProvenance?.vaultHeaderNames, ['authorization'])
})

test('a request that must not sign in again still learns which credentials that part takes', async t => {
  const app = await appA(t, { parts: { '/api': cookieOnly }, page: [['/live', 'token']] })
  await app.signIn()
  const { result, asked } = await app.send('/api/me', { disableAutoReauth: true })
  assert.equal(result.status, 200)
  assert.deepEqual(asked.map(show), [
    'good cookie + good token',
    'good cookie',
    'nothing',
    'good cookie',
  ])
  assert.equal(app.signIns(), 1)
})

test('a request that must not sign in again keeps its refusal once the session has ended', async t => {
  const app = await appA(t, { parts: { '/api': cookieOnly }, page: [['/live', 'token']] })
  await app.signIn()
  app.endSession()
  const { result, asked } = await app.send('/api/me', { disableAutoReauth: true })
  assert.equal(result.status, 401)
  assert.equal(app.signIns(), 1)
  assert.ok(asked.every(({ cookie, token }) => cookie !== 'good' && token !== 'good'))
  const again = await app.send('/api/me', { disableAutoReauth: true })
  assert.equal(again.result.status, 401)
  assert.equal(again.asked.length, 1, 'the same session is asked about once')
})

test('a part the page never used is asked about once, and a write there is accepted once', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const write = await app.send('/desk/api/posts', {
    ...{ method: 'POST', body: '{"title":"a"}', headers: { 'content-type': 'application/json' } },
  })
  assert.equal(write.result.status, 200)
  const posts = write.asked.filter(({ method }) => method === 'POST')
  assert.deepEqual(posts.map(show), ['good cookie + good token', 'good cookie'])
  assert.ok(
    write.asked.some(({ method }) => method === 'GET'),
    'the app is asked by reads alone',
  )
  const next = await app.send('/desk/api/tags/4')
  assert.equal(next.result.status, 200)
  assert.deepEqual(next.asked.map(show), ['good cookie'])
  // The part with the token is untouched by what was learned beside it.
  assert.deepEqual((await app.send('/social/v1/likes')).asked.map(show), [
    'good cookie + good token',
  ])
})

test('a read the page sends without the token says nothing of a write to the same path', async t => {
  const app = await appA(t, {
    parts: { '/api/posts': openReads, '/api/': tokenNeeded },
    page: [
      ['/api/me', 'token'],
      ['/api/posts', 'no_token'],
    ],
  })
  await app.signIn()
  const { result, asked } = await app.send('/api/posts', { method: 'POST' })
  assert.equal(result.status, 200)
  assert.deepEqual(asked.map(show), ['good cookie + good token'])
  // The read itself still goes out as the page sent it.
  assert.deepEqual((await app.send('/api/posts')).asked.map(show), ['good cookie'])
  assert.equal(app.signIns(), 1, 'the good session is not called refused')
})

test('a write to a path the page only read is still accepted where the app refuses any token', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const { result, asked } = await app.send('/desk/api/me', { method: 'POST' })
  assert.equal(result.status, 200)
  const posts = asked.filter(({ method }) => method === 'POST')
  assert.deepEqual(posts.map(show), ['good cookie + good token', 'good cookie'])
  assert.equal(app.signIns(), 1)
})

test('what the app says of reads never takes the token from a write the page sends with it', async t => {
  const app = await appA(t, {
    parts: {
      '/api/posts': (cookie, token, method) =>
        (method === 'GET' ? cookieOnly : tokenNeeded)(cookie, token, method),
    },
    page: [['/api/posts', 'token', 'POST']],
  })
  await app.signIn()
  const read = await app.send('/api/posts')
  assert.equal(read.result.status, 200)
  assert.equal(show(read.asked.at(-1)!), 'good cookie')
  const write = await app.send('/api/posts', { method: 'POST' })
  assert.equal(write.result.status, 200)
  assert.deepEqual(write.asked.map(show), ['good cookie + good token'])
})

test('a stored sign-in from before uses named their method still loads, without those uses', () => {
  const use = { origin: 'https://app-a.test', path: '/api/posts', place: 'cookie' }
  const named = { ...use, method: 'GET' }
  const { credentialUses } = CUSTODY_MANIFEST.parse({
    ...{ v: 1, capturedAt: 1, refreshTuples: [], truncated: false },
    credentialUses: [use, named],
  })
  assert.deepEqual(credentialUses, [named])
})

test('a page that refuses everything says nothing of the pages beside it', async t => {
  const app = await appA(t, {
    parts: { '/desk/api/staff': () => false, ...ONE_TOKEN_PART.parts },
    page: [['/social/v1/feed', 'token']],
  })
  await app.signIn()
  assert.equal((await app.send('/desk/api/staff')).result.status, 401)
  const { result, asked } = await app.send('/desk/api/posts')
  assert.equal(result.status, 200)
  assert.equal(show(asked.at(-1)!), 'good cookie')
})

test('a page that needs the token among pages that refuse it is asked about by itself', async t => {
  const app = await appA(t, {
    parts: { '/desk/api/export': tokenNeeded, ...ONE_TOKEN_PART.parts },
    page: [['/social/v1/feed', 'token']],
  })
  await app.signIn()
  assert.equal((await app.send('/desk/api/posts')).result.status, 200)
  for (const [path, carried] of [
    ['/desk/api/export', 'good cookie + good token'],
    ['/desk/api/posts', 'good cookie'],
    ['/desk/api/tags', 'good cookie'],
  ] as const) {
    const { result, asked } = await app.send(path)
    assert.equal(result.status, 200, path)
    assert.equal(show(asked.at(-1)!), carried, path)
  }
})

test('a token the page sends everywhere goes everywhere, with no question asked', async t => {
  const app = await appA(t, {
    parts: { '/api/': tokenNeeded },
    page: [
      ['/api/me', 'token'],
      ['/api/teams', 'token'],
    ],
  })
  await app.signIn()
  for (const path of ['/api/me', '/api/orders']) {
    const { result, asked } = await app.send(path)
    assert.equal(result.status, 200)
    assert.deepEqual(asked.map(show), ['good cookie + good token'])
  }
  assert.equal((await app.check('/api/me')).result.outcome, 'ok')
})

test('a part that needs the cookie and the token gets both', async t => {
  const app = await appA(t, {
    parts: { '/api/': bothNeeded, '/desk/api/': cookieOnly },
    page: [
      ['/api/me', 'token'],
      ['/desk/api/me', 'no_token'],
    ],
  })
  await app.signIn()
  for (const path of ['/api/me', '/api/orders'])
    assert.deepEqual((await app.send(path)).asked.map(show), ['good cookie + good token'])
  assert.equal((await app.check('/api/me')).result.outcome, 'ok')
})

test('a part that takes the token alone gets it without the cookies', async t => {
  const app = await appA(t, {
    parts: { '/v2/': tokenAlone, '/api/': tokenNeeded },
    page: [['/api/me', 'token']],
  })
  await app.signIn()
  const { result, asked } = await app.send('/v2/me')
  assert.equal(result.status, 200)
  assert.equal(show(asked.at(-1)!), 'good token')
  assert.deepEqual(result.wireCredentialProvenance?.cookieNames, [])
  const check = await app.check('/v2/me')
  assert.equal(check.result.outcome, 'ok', check.result.authHint)
  assert.ok(check.asked.some(one => show(one) === 'bad token'))
})

test('a token that changes with each sign-in keeps its places and is sent with its new value', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  assert.equal((await app.send('/desk/api/posts')).result.status, 200)
  await app.signIn()
  assert.deepEqual((await app.send('/desk/api/posts')).asked.map(show), ['good cookie'])
  assert.deepEqual((await app.send('/social/v1/feed')).asked.map(show), [
    'good cookie + good token',
  ])
})

test('a refused request stays refused, and the check says what was tried and names no cause', async t => {
  const app = await appA(t, { ...ONE_TOKEN_PART, page: [['/social/v1/feed', 'token']] })
  await app.signIn()
  app.endSession()
  const scan = await app.send('/desk/api/me')
  assert.equal(scan.result.status, 401)
  const again = await app.send('/desk/api/me')
  assert.equal(again.result.status, 401)
  assert.equal(again.asked.length, 1, 'the same session is asked about once')
  const { result } = await app.check('/desk/api/me')
  assert.equal(result.outcome, 'expired')
  assert.match(
    result.authHint,
    /HTTP 401 to the session cookies and the token together, HTTP 401 to the session cookies alone, HTTP 401 to the token alone: the answers do not say why/,
  )
})

test('a page open to everyone but a token proves no account, and the check says so', async t => {
  const app = await appA(t, {
    parts: { '/public/': openButNoToken, '/social/': tokenNeeded },
    page: [['/social/v1/feed', 'token']],
  })
  await app.signIn()
  const { result } = await app.check('/public/site')
  assert.equal(result.outcome, 'expired')
  assert.match(result.authHint, /HTTP 200 to neither \(signed out\): the page is open to everyone/)
  assert.equal((await app.send('/public/site')).result.status, 401)
})

test('the token never goes to another address of the account', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  await app.send('/social/v1/feed')
  await app.send('/social/v1/feed', { origin: app.otherOrigin })
  assert.ok(app.elsewhere.length > 0)
  assert.ok(app.elsewhere.every(({ authorization }) => authorization === undefined))
})

test('an altered token goes to the app even where the page sends none, so its refusal is about that token', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const { result, asked } = await app.send('/desk/api/me', { authMutation: { kind: 'alg_none' } })
  assert.equal(result.status, 401)
  assert.deepEqual(asked.map(show), ['good cookie + bad token'])
})

test('a token of the caller never takes the place of the one that is left out', async t => {
  const app = await appA(t, ONE_TOKEN_PART)
  await app.signIn()
  const headers = { authorization: `Bearer ${part({ alg: 'none' })}.${part({ sub: 'u-8' })}.` }
  const { asked } = await app.send('/desk/api/me', { headers })
  assert.deepEqual(asked.map(show), ['good cookie'])
})

test('a socket opens with the credentials that part of the app takes', async t => {
  const app = await appA(t, {
    ...ONE_TOKEN_PART,
    page: [...ONE_TOKEN_PART.page, ['/desk/api/live', 'no_token']],
  })
  await app.signIn()
  assert.deepEqual((await app.openSocket('/desk/api/live')).asked.map(show), ['good cookie'])
  assert.deepEqual((await app.openSocket('/social/live')).asked.map(show), [
    'good cookie + good token',
  ])
})

/**
 * Three requests of a scan refused at one page: the first asks the app about it, and the other two wait for its answer.
 * The app holds its answer to the first `holds` reads that carry the cookie alone until `answer` is called for them.
 */
async function threeRefused(t: TestContext, ofSecond: Partial<BrokerHttpRequest> = {}, holds = 1) {
  const questions = Array.from({ length: holds }, () => ({
    came: Promise.withResolvers<void>(),
    answer: Promise.withResolvers<'answer' | 'cut'>(),
  }))
  let came = 0
  const app = await appA(t, {
    ...ONE_TOKEN_PART,
    page: [['/social/v1/feed', 'token']],
    before: async one => {
      const question = show(one) === 'good cookie' ? questions[came++] : undefined
      question?.came.resolve()
      return question === undefined ? 'answer' : await question.answer.promise
    },
  })
  t.after(() => questions.forEach(({ answer }) => answer.resolve('answer')))
  await app.signIn()
  const hold = await app.hold('w1')
  const from = app.asked.length
  const send = (request: Partial<BrokerHttpRequest> = {}) => {
    const caller = new AbortController()
    const signal = AbortSignal.any([caller.signal, AbortSignal.timeout(5_000)])
    const status = app.send('/desk/api/me', request, signal).then(({ result }) => result.status)
    // Each test reads it later; a rejection before that is no unhandled one.
    status.catch(() => {})
    return { status, cancel: () => caller.abort(new Error('this caller left')) }
  }
  const first = send(hold.request)
  await questions[0]!.came.promise
  const second = send(ofSecond)
  const third = send()
  await app.answersRead(3)
  return {
    ...{ first, second, third, questions, endFirstHold: hold.end, send },
    asked: () => app.asked.slice(from).map(show),
  }
}
const BOTH = 'good cookie + good token'
const REFUSED = [BOTH, BOTH, BOTH]

test('the first of three that wait for one answer is cancelled: the others still get it, asked once more', async t => {
  const { first, second, third, questions, asked } = await threeRefused(t)
  first.cancel()
  assert.equal(await first.status, 401, 'its own refusal, already there')
  assert.deepEqual(await Promise.all([second.status, third.status]), [200, 200])
  questions[0]!.answer.resolve('answer')
  assert.deepEqual(asked().sort(), [
    // The read that was cancelled, the one that asked again, and the two requests themselves.
    ...['good cookie', 'good cookie', ...REFUSED, 'good cookie', 'good cookie'].sort(),
    'nothing',
  ])
})

test('nobody asks the app once all that wait for the answer are cancelled, and a later request may', async t => {
  const { first, second, third, asked, send } = await threeRefused(t)
  for (const one of [first, second, third]) one.cancel()
  assert.deepEqual(await Promise.all([first.status, second.status, third.status]), [401, 401, 401])
  assert.deepEqual(asked(), [BOTH, 'good cookie', BOTH, BOTH])
  assert.equal(await send().status, 200)
})

test('a cancelled request that waits settles as its own refusal, and the question goes on', async t => {
  const { first, second, third, questions, asked } = await threeRefused(t)
  second.cancel()
  assert.equal(await second.status, 401, 'while the app still thinks')
  questions[0]!.answer.resolve('answer')
  assert.deepEqual(await Promise.all([first.status, third.status]), [200, 200])
  assert.equal(asked().filter(one => one === 'nothing').length, 1, 'asked once')
})

test('a request that waits longer than its own time limit settles as its own refusal', async t => {
  const refused = await threeRefused(t, { timeoutMs: 1_500 })
  const { first, second, third, questions, asked } = refused
  assert.equal(await second.status, 401, 'while the app still thinks')
  questions[0]!.answer.resolve('answer')
  assert.deepEqual(await Promise.all([first.status, third.status]), [200, 200])
  assert.equal(asked().filter(one => one === 'nothing').length, 1, 'asked once')
})

test('an app that fails during the question leaves every request its own refusal, asked once', async t => {
  const { first, second, third, questions, asked } = await threeRefused(t)
  questions[0]!.answer.resolve('cut')
  assert.deepEqual(await Promise.all([first.status, second.status, third.status]), [401, 401, 401])
  assert.deepEqual(asked(), [BOTH, 'good cookie', BOTH, BOTH])
})

test('an app that fails when the next one asks leaves the rest their own refusals', async t => {
  const { first, second, third, questions, asked } = await threeRefused(t, {}, 2)
  first.cancel()
  // Or the second one settles before it asked: then this fails at once.
  await Promise.race([questions[1]!.came.promise, second.status])
  questions[1]!.answer.resolve('cut')
  assert.deepEqual(await Promise.all([first.status, second.status, third.status]), [401, 401, 401])
  assert.deepEqual(asked(), [BOTH, 'good cookie', BOTH, BOTH, 'good cookie'])
})

test('a hold that ends during the question costs only the request that had it', async t => {
  const { first, second, third, questions, endFirstHold } = await threeRefused(t)
  endFirstHold()
  questions[0]!.answer.resolve('answer')
  assert.deepEqual(await Promise.all([first.status, second.status, third.status]), [401, 200, 200])
})

test('a request in a burst hold asks by itself, not behind a question its own hold keeps waiting', async t => {
  const question = {
    came: Promise.withResolvers<void>(),
    answer: Promise.withResolvers<'answer'>(),
  }
  let held = false
  const app = await appA(t, {
    ...ONE_TOKEN_PART,
    page: [['/social/v1/feed', 'token']],
    before: async one => {
      if (held || show(one) !== 'good cookie') return 'answer'
      held = true
      question.came.resolve()
      return await question.answer.promise
    },
  })
  t.after(() => question.answer.resolve('answer'))
  await app.signIn()
  const outside = app.send('/desk/api/me')
  await question.came.promise
  // The burst waits for the read on the wire; the next read of that question then waits for the burst to end.
  const holding = app.hold('w2', 'exclusive_burst')
  question.answer.resolve('answer')
  const burst = await holding
  const inside = await app.send('/desk/api/me', { ...burst.request, timeoutMs: 1_500 })
  assert.equal(inside.result.status, 200, 'answered while its own hold is still open')
  burst.end()
  assert.equal((await outside).result.status, 200)
})

test('a page whose question met a failing app is asked about again by the next request', async t => {
  let failures = 1
  const app = await appA(t, {
    ...ONE_TOKEN_PART,
    page: [['/social/v1/feed', 'token']],
    before: async one => (show(one) === 'good cookie' && failures-- > 0 ? 'cut' : 'answer'),
  })
  await app.signIn()
  assert.equal((await app.send('/desk/api/me')).result.status, 401)
  assert.equal((await app.send('/desk/api/me')).result.status, 200)
  assert.deepEqual((await app.send('/desk/api/me')).asked.map(show), ['good cookie'])
})
