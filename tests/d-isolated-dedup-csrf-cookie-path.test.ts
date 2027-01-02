/**
 * Rung-1 loopback (< 2s, no mocks): isolated re-mint dedup, CSRF custody across a re-auth, and cookie path precedence,
 * over a real 127.0.0.1 app and the real `RequestBroker` pipeline.
 *
 * 1. A8-06: a late 401 of an already replaced isolated login retries on the newer cached login (one login, not two); a
 *    later expiry, a login a sibling exchange ended, and another origin's login still mint their own.
 * 2. A8-07: a session-bound CSRF token never rides beside the session that replaced its own, in any worker's sub-map;
 *    a double-submit token whose cookie the jar still holds survives.
 * 3. A8-08: a name held at several paths sends the longest path that reaches the request, from the vault, an isolated
 *    login and the jar alike.
 */
import { ASKED_BY_HOST } from '../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, test, type TestContext } from 'node:test'
import type { MintedPersonaSession, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import {
  cookieHeaderPairs,
  selectVaultHopCookies,
} from '../src/server/boundary/transport/broker-hop-cookies.ts'
import { parseCookieHeaderPairs } from '../src/server/boundary/transport/broker-jar-cookies.ts'
import {
  IsolatedSessionCache,
  isolatedSessionToPersonaHeaders,
  mintedSessionToIsolatedResult,
} from '../src/server/broker-session-isolation.ts'
import { CANONICAL_LOGIN, loginIn } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import type { IsolatedMintResult } from '../src/server/boundary/auth/isolated-mint-target.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HANDLE = 'member'

interface Seen {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly cookie: string
  readonly csrf: string | null
}

/** App state: live sessions with their session-bound CSRF token; every login mints a new session. */
const sessions = new Map<string, string>()
const seen: Seen[] = []
let logins = 0
/** Holds the answer of `/slow` until released, so its 401 lands after a sibling's re-mint settled. */
let slowGate: Promise<void> = Promise.resolve()

const cookieOf = (header: string, name: string): string | undefined =>
  cookieHeaderPairs(header).find(([n]) => n === name)?.[1]

async function answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
  req.resume()
  await once(req, 'end')
  const url = new URL(req.url ?? '/', `http://${req.headers.host}`)
  const cookie = req.headers.cookie ?? ''
  const header = req.headers['x-csrf-token'] ?? req.headers['x-pair']
  const csrf = typeof header === 'string' ? header : null
  const reply = (status: number, body: string, headers: Record<string, string | string[]> = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(body)
  }
  if (url.pathname === '/login') {
    logins += 1
    const sid = `sess-${logins}-${randomUUID()}`
    sessions.set(sid, `csrf-${logins}-${randomUUID()}`)
    return reply(200, JSON.stringify({ sid }))
  }
  seen.push({ origin: url.origin, method: req.method ?? '', path: url.pathname, cookie, csrf })
  if (url.pathname.startsWith('/app') || url.pathname === '/other') {
    const rotated = url.searchParams.get('rotate')
    return reply(200, '{}', rotated === null ? {} : { 'set-cookie': [rotated] })
  }
  const token = sessions.get(cookieOf(cookie, 'sid') ?? '')
  const alive = token !== undefined
  if (url.pathname === '/slow') await slowGate
  if (!alive) return reply(401, '{"error":"unauthenticated"}')
  if (url.pathname === '/settings')
    return reply(200, `<html><head><meta name="csrf-token" content="${token}"></head></html>`, {
      'content-type': 'text/html',
    })
  if (url.pathname === '/pair')
    return reply(200, '{}', { 'set-cookie': ['pair=ds-1-abcdef; Path=/'] })
  if (url.pathname === '/sign-out') {
    sessions.delete(cookieOf(cookie, 'sid') ?? '')
    return reply(200, '{}', { 'set-cookie': ['sid=; Path=/; Max-Age=0'] })
  }
  if (url.pathname === '/save' && csrf !== token) return reply(403, '{"error":"csrf"}')
  return reply(200, '{"ok":true}')
}

const servers: Server[] = []
let origin = ''
let otherOrigin = ''

before(async () => {
  const origins: string[] = []
  for (let i = 0; i < 2; i += 1) {
    const server = createServer((req, res) => void answer(req, res))
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    servers.push(server)
    origins.push(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)
  }
  origin = origins[0]!
  otherOrigin = origins[1]!
})
after(async () => {
  for (const server of servers) {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
})
beforeEach(() => {
  sessions.clear()
  seen.length = 0
  logins = 0
  slowGate = Promise.resolve()
})

/** One real login round trip against the app. */
async function login(at: string): Promise<string> {
  const res = await fetch(`${at}/login`, { method: 'POST' })
  const body = (await res.json()) as { sid: string }
  return body.sid
}

const cookieSession = (value: string): MintedPersonaSession => ({
  ...{ headerType: 'cookie', value, adapterUsed: 'json-login', updatedAt: Date.now() },
})

function harness(
  t: TestContext,
  session: MintedPersonaSession,
  mintIsolatedSession: (at: string) => Promise<IsolatedMintResult>,
) {
  const runId = `w2a-d-${randomUUID()}`
  const persona: ResolvedPersona = {
    ...{ id: 'p-member', handle: HANDLE, roleLabel: 'member', authKind: 'login', headerName: null },
    ...{ originAllowlist: [origin, otherOrigin], secret: '', canaryMarkers: [], session },
  }
  const grant: Grant = {
    canRead: o => o === origin || o === otherOrigin,
    audit: () => undefined,
    ...{ allowLocalLab: true, maxRpsPerOrigin: 500, tier: 3 },
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([[HANDLE, persona]]),
  }
  const broker = new SealedRunBroker({
    transportConfig: { http2: false },
    reauth: async () => {
      persona.session = cookieSession(`sid=${await login(origin)}`)
      return { kind: 'refreshed' } as const
    },
    mintIsolatedSession: input => mintIsolatedSession(input.origin ?? origin),
  })
  t.after(() => {
    broker.disposeRun(runId)
    broker.closeTransport()
  })
  const send = (pathAndQuery: string, extra: Partial<BrokerHttpRequest> = {}) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin,
          method: 'GET',
          pathAndQuery,
        },
        ...{ personaHandle: HANDLE, runId },
        ...extra,
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  return { send }
}

const isolatedLogin = async (at: string): Promise<IsolatedMintResult> =>
  mintedLogin({
    headers: { Cookie: `sid=${await login(at)}` },
  })
const wire = (path: string): Seen[] => seen.filter(s => s.path === path)
const sids = (path: string) => wire(path).map(s => cookieOf(s.cookie, 'sid'))
const until = async (done: () => boolean): Promise<void> => {
  while (!done()) await new Promise(resolve => setImmediate(resolve))
}

test('A8-06: a late 401 of a replaced isolated login reuses the newer login instead of minting a third', async t => {
  const h = harness(t, cookieSession('sid=shared-unused'), isolatedLogin)
  const iso = { session: 'round-a' }
  assert.equal((await h.send('/me', iso)).status, 200)
  assert.equal(logins, 1)
  const [g0] = [...sessions.keys()]
  let release: () => void = () => {}
  slowGate = new Promise<void>(resolve => (release = resolve))
  sessions.delete(g0!)

  const late = h.send('/slow', iso) // rides G0; its 401 is held until the sibling's re-mint settled
  await until(() => wire('/slow').length === 1)
  assert.equal((await h.send('/me', iso)).status, 200, 'the first 401 re-mints G1')
  assert.equal(logins, 2)
  const [g1] = [...sessions.keys()]
  release()
  assert.equal((await late).status, 200)
  assert.equal(logins, 2, 'the late 401 never logs in again')
  assert.deepEqual(sids('/slow'), [g0, g1], 'the late exchange retries on G1')

  // A genuine expiry of G1 still mints G2: the exchange rode the cached login itself.
  sessions.delete(g1!)
  assert.equal((await h.send('/me', iso)).status, 200)
  assert.equal(logins, 3)
})

test('A8-06: each origin keeps its own isolated login; an expiry on one never evicts or adopts the other', async t => {
  const h = harness(t, cookieSession('sid=shared-unused'), isolatedLogin)
  const iso = { session: 'round-b' }
  await h.send('/me', iso)
  const [a0] = [...sessions.keys()]
  await h.send('/me', { ...iso, origin: otherOrigin })
  const b0 = [...sessions.keys()].at(-1)
  assert.equal(logins, 2)
  sessions.delete(a0!)
  assert.equal((await h.send('/me', iso)).status, 200)
  assert.equal(logins, 3, 'the newer login of the other origin never stands in')
  await h.send('/me', { ...iso, origin: otherOrigin })
  assert.equal(logins, 3)
  const onOther = seen.filter(s => s.origin === otherOrigin).map(s => cookieOf(s.cookie, 'sid'))
  assert.deepEqual(onOther, [b0, b0])
})

test('A8-06: login times are strictly ordered, and a login ended by a sibling exchange is never reused', async () => {
  const cache = new IsolatedSessionCache()
  let n = 0
  const mint = async () => mintedLogin({ headers: { Cookie: `sid=${(n += 1)}-abcdefgh` } })
  const login = loginIn(mint, CANONICAL_LOGIN, ASKED_BY_HOST)
  const key = { runId: 'r', sessionKey: 'k', personaHandle: HANDLE, origin }
  const at = async (served: { mintedAt: number; deadSince: number | null } | null) => {
    const out = served ? await cache.remint(key, served, login) : await cache.getOrMint(key, login)
    assert.ok(out.kind === 'session')
    return out.lookup
  }
  const g0 = await at(null)
  const g1 = await at({ mintedAt: g0.mintedAt, deadSince: null })
  assert.ok(g1.mintedAt > g0.mintedAt, 'two logins in one millisecond still order')
  const reused = await at({ mintedAt: g0.mintedAt, deadSince: null })
  assert.deepEqual([reused.fresh, reused.mintedAt], [false, g1.mintedAt])
  assert.equal(cache.loginOf(key, reused.headers)?.mintedAt, g1.mintedAt)
  assert.equal(cache.loginOf(key, g0.headers), null)
  const g2 = await at({ mintedAt: g0.mintedAt, deadSince: g1.mintedAt })
  assert.deepEqual([g2.fresh, n], [true, 3], 'G1 died after its login: a new one is minted')
})

test('A8-07: a re-auth drops session-bound CSRF tokens of every worker; the next page read re-arms', async t => {
  const h = harness(t, cookieSession(`sid=${await login(origin)}`), isolatedLogin)
  const [s1] = [...sessions.keys()]
  const t1 = sessions.get(s1!)
  const bound = (assignmentId: string) => ({ assignmentId, csrfBind: true as const })
  const save = (assignmentId: string) =>
    h.send('/save', { ...bound(assignmentId), method: 'POST', body: 'a=1' })
  for (const worker of ['w1', 'w2']) {
    await h.send('/settings', bound(worker))
    assert.equal((await save(worker)).status, 200, 'the harvested token rides its own session')
  }
  sessions.delete(s1!)
  await save('w1') // 401 -> re-auth -> retried on S2
  await save('w2')
  const [s2] = [...sessions.keys()]
  assert.notEqual(s2, s1)
  const onS2 = () => wire('/save').filter(s => cookieOf(s.cookie, 'sid') === s2)
  assert.equal(onS2().length, 2)
  assert.ok(
    onS2().every(s => s.csrf !== t1),
    'the token of S1 never rides beside S2',
  )
  await h.send('/settings', bound('w1'))
  assert.equal((await save('w1')).status, 200)
  assert.equal((await save('w2')).status, 200, 'a sibling worker pairs with the re-armed token')
  assert.equal(onS2().at(-1)?.csrf, sessions.get(s2!))
})

test('A8-07: a double-submit token whose cookie the jar still holds survives the re-auth', async t => {
  const h = harness(t, cookieSession(`sid=${await login(origin)}`), isolatedLogin)
  const bound = { csrfBind: true as const }
  await h.send('/pair', bound)
  // The app's own page JS echoes the cookie: the jar learns the pair (no cookie or header name is known up front).
  await h.send('/submit', {
    ...{ ...bound, method: 'POST', body: 'a=1', headers: { 'x-pair': 'ds-1-abcdef' } },
    browserInitiator: { kind: 'app_js', resourceType: 'fetch' },
  })
  sessions.clear()
  assert.equal((await h.send('/submit', { ...bound, method: 'POST', body: 'a=1' })).status, 200)
  const retried = seen.at(-1)
  assert.equal(cookieOf(retried?.cookie ?? '', 'pair'), 'ds-1-abcdef')
  assert.equal(retried?.csrf, 'ds-1-abcdef', 'the learned echo still rides beside its cookie')
  assert.equal(logins, 2)
})

/** A login whose session rotated under `/app` beside its stale root cookie. */
const pathSession = (): MintedPersonaSession => {
  const domain = '127.0.0.1'
  return {
    ...cookieSession(''),
    bundle: {
      cookies: [
        { name: 'sid', value: 'OLD-root-value', domain, path: '/' },
        { name: 'sid', value: 'NEW-app-value', domain, path: '/app' },
        { name: 'pref', value: 'dark-theme', domain, path: '/' },
      ],
    },
  }
}

for (const plane of ['shared', 'isolated'] as const) {
  test(`A8-08: the ${plane} vault sends the longest path reaching the request, each name once`, async t => {
    const h = harness(t, plane === 'shared' ? pathSession() : cookieSession('sid=x'), async at => {
      const session = mintedSessionToIsolatedResult(pathSession(), [at], at, { kind: 'none' })
      assert.ok(session)
      return mintedLogin(session)
    })
    const scope = plane === 'shared' ? {} : { session: 'round-c' }
    await h.send('/app/orders', scope)
    await h.send('/other', scope)
    assert.equal(wire('/app/orders')[0]?.cookie, 'sid=NEW-app-value; pref=dark-theme')
    assert.equal(wire('/other')[0]?.cookie, 'sid=OLD-root-value; pref=dark-theme')
  })
}

test('A8-08: the jar sends its longest-path entry, and a root rotation never shadows a /app vault cookie', async t => {
  const h = harness(t, pathSession(), isolatedLogin)
  const bound = { csrfBind: true as const }
  const set = (cookie: string) => `/app/x?rotate=${encodeURIComponent(cookie)}`
  await h.send(set('tab=deep-value; Path=/app'), bound)
  await h.send(set('tab=root-value; Path=/'), bound) // written last, less specific
  await h.send(set('sid=ROOT-rotated; Path=/'), bound)
  await h.send('/app/orders', bound)
  const sent = wire('/app/orders')[0]?.cookie ?? ''
  assert.equal(cookieOf(sent, 'tab'), 'deep-value')
  assert.equal(cookieOf(sent, 'sid'), 'NEW-app-value')
  assert.equal(cookieHeaderPairs(sent).length, 3)
  await h.send(set('sid=APP-rotated; Path=/app'), bound)
  await h.send('/app/again', bound)
  assert.equal(cookieOf(wire('/app/again')[0]?.cookie ?? '', 'sid'), 'APP-rotated')
})

test('A8-08: codec: first pair of a repeated name wins; an unscoped pair always rides', () => {
  assert.deepEqual(
    [...parseCookieHeaderPairs('sid=NEW; a=1; sid=OLD')],
    [
      ['sid', 'NEW'],
      ['a', '1'],
    ],
  )
  const scoped = [{ name: 'sid', value: 'NEW', path: '/app', domain: null }]
  const at = (path: string) => [
    ...selectVaultHopCookies('sid=NEW; flat=1', scoped, new URL(path, origin)).cookies.keys(),
  ]
  assert.deepEqual(at('/app/x'), ['sid', 'flat'])
  assert.deepEqual(at('/application'), ['flat'])
  // An isolated login keeps its repeated names verbatim; only names the header lacks are appended.
  const headers = { cookie: 'sid=NEW; sid=OLD' }
  assert.deepEqual(isolatedSessionToPersonaHeaders({ headers, cookies: { sid: 'OLD', b: '2' } }), {
    Cookie: 'sid=NEW; sid=OLD; b=2',
  })
})
