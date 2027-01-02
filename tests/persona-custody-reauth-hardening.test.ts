/**
 * Rung-1 loopback (< 1s, no mocks): persona custody + re-auth hardening over a real 127.0.0.1 app and the real
 * `RequestBroker` pipeline.
 *
 * 1. Production `Execution` run custody (`ExecutionPersonaCustody`): ONE run binding rotates the session pool on an
 *    adopted (escrowed) credential, with the adopted token's OWN `exp`, and a concurrent session-file write never
 *    clobbers the adopted token (`mtimeMs` / `ino` pinned at adopt).
 * 2. Liveness parity with `session-liveness.ts`: a `302` login redirect, a soft-200 login shell, a `419` and a `403`
 *    `invalid_token` challenge on the liveness GET each confirm death and re-mint (never `alive` / drift / inconclusive).
 * 3. A shared re-auth flight heals the custody generation exactly once; a joiner of another origin rebuilds its own
 *    headers instead of replaying the leader's.
 * 4. A `browser_session` password login minting a JWT carries a refresh cadence; an expired warm session refreshes
 *    proactively at run start.
 * 5. An isolated session's re-login hands its credential to a shared session it evicted, as its first login does; a
 *    shared session that survives the re-login keeps its own.
 */
import { asAuthBrowserDriver, inFormField } from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import { LOGIN_AFFORDANCES } from '../src/server/boundary/auth/login-affordances.ts'
import {
  fingerprintLoginShell,
  PersonaSessionKeeper,
} from '../src/server/boundary/auth/session-liveness.ts'
import { createProjectPersona, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { personaSessionKeeperKey } from '../src/server/broker-session-isolation.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { recoveredWith } from '../src/server/boundary/transport/broker-reauth-recovery.ts'
import {
  createCustodyHost,
  type CustodyExchange,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { runPersonaSessionSentinel } from '../src/server/boundary/transport/persona-session-sentinel.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { Store } from '../src/server/store.ts'
import { loopbackLoginProject } from './helpers/persona-loopback-login-lab.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNATTRIBUTED_GENERATION } from '../src/server/boundary/auth/persona-auth-types.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
/** A JWT of the loopback `member` principal expiring `expSec` from now (escrow adopts only its own `sub`). */
const jwt = (expSec: number): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.` +
  `${b64u({ sub: 'member', exp: Math.floor(Date.now() / 1000) + expSec, jti: randomBytes(6).toString('hex') })}.` +
  randomBytes(18).toString('base64url')
const expMs = (token: string): number =>
  (JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString()) as { exp: number }).exp *
  1000

const ALIVE_HTML =
  '<!doctype html><html><body><h1>orders for member</h1><p>3 open</p></body></html>'
const SHELL_HTML =
  '<!doctype html><html><body><form action="/login"><input type="password"></form></body></html>'

/** How the app answers a persona whose session died, on the liveness route `/app`. */
type DeadAnswer = '302' | 'shell' | '419' | '403'

/** Loopback app: bearer JWTs in `valid`; `/app` (HTML) is the liveness route, anonymous always `401`. */
const valid = new Set<string>()
let deadAnswer: DeadAnswer = '302'
let onRequest: (path: string, token: string | null) => void = () => {}
let origin = ''
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.resume()
  req.on('end', () => {
    const path = (req.url ?? '/').split('?')[0]!
    const token = /^Bearer\s+(\S+)$/.exec(req.headers.authorization ?? '')?.[1] ?? null
    onRequest(path, token)
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (path === '/login') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end(SHELL_HTML)
    }
    if (token === null) return json(401, { error: 'unauthenticated' })
    const alive = valid.has(token)
    if (path === '/app') {
      if (alive) {
        res.writeHead(200, { 'content-type': 'text/html' })
        return res.end(ALIVE_HTML)
      }
      switch (deadAnswer) {
        case '302':
          res.writeHead(302, { location: '/login' })
          return res.end()
        case 'shell':
          res.writeHead(200, { 'content-type': 'text/html' })
          return res.end(SHELL_HTML)
        case '419':
          return json(419, { error: 'reauthenticate' })
        case '403':
          res.setHeader('www-authenticate', 'Bearer error="invalid_token"')
          return json(403, { error: 'forbidden' })
      }
    }
    if (!alive) return json(401, { error: 'unauthenticated' })
    if (path === '/api/account/regenerate' && req.method === 'POST') {
      valid.delete(token)
      const next = jwt(3600)
      valid.add(next)
      return json(200, { ok: true, token: next })
    }
    return json(200, { ok: true, path })
  })
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(r => server.close(() => r()))
})

type LoginHandlers = Pick<
  ConstructorParameters<typeof SealedRunBroker>[0] & object,
  'mintIsolatedSession' | 'reauth'
>

function harness(
  t: TestContext,
  runId: string,
  persona: ResolvedPersona,
  logins: LoginHandlers = {},
) {
  const { store: storage, events } = realRunStore(after, { runs: [runId], expectNoCanary: true })
  const grant: Grant = {
    canRead: o => o === origin,
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map([[persona.handle, persona]]),
  }
  const broker = new SealedRunBroker({ transportConfig: { http2: false }, storage, ...logins })
  t.after(() => {
    broker.disposeRun(runId)
    broker.closeTransport()
  })
  const send = (method: 'GET' | 'POST', pathAndQuery: string, session?: string) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin,
          method,
          pathAndQuery,
        },
        ...{ personaHandle: persona.handle, runId },
        ...(session === undefined ? {} : { session }),
        ...(method === 'POST'
          ? { body: '{}', headers: { 'content-type': 'application/json' } }
          : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  return { broker, events, send, kinds: () => events().map(e => e.kind) }
}

test('1. production run custody rotates the pool with the adopted JWT exp; a concurrent file write never clobbers it', async t => {
  const runId = `p1-binding-${randomUUID()}`
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p1-custody-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const token0 = jwt(3600)
  valid.add(token0)
  const staleExpiry = Date.now() - 60_000
  const session0 = {
    headerType: 'bearer' as const,
    value: token0,
    adapterUsed: 'json',
    expiresAt: staleExpiry,
  }
  const sessionPath = join(dir, 'session.json')
  writeFileSync(sessionPath, JSON.stringify(session0), { mode: 0o600 })
  const persona: ResolvedPersona = {
    ...{ id: 'p-member', handle: 'member', roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'login', headerName: null, secret: '', canaryMarkers: [] },
    ...{ sessionPath, session: { ...session0 } },
  }
  const h = harness(t, runId, persona)
  const pool = new PersonaSessionPool()
  pool.register('member', { session: { ...session0 }, allowlist: [origin], runId }, runId)
  const custody = new ExecutionPersonaCustody(h.broker, pool)
  custody.bind(runId)
  custody.bind(runId) // idempotent: every grant / session start of the run shares ONE binding
  t.after(() => custody.release(runId))
  // A concurrent writer persists the old snapshot while the custody proves the escrowed candidate (before it adopts).
  onRequest = (path, token) => {
    if (path !== '/api/me' || token === null || token === token0) return
    writeFileSync(sessionPath, JSON.stringify({ ...session0, updatedAt: Date.now() }), {
      mode: 0o600,
    })
    chmodSync(sessionPath, 0o600)
  }
  t.after(() => (onRequest = () => {}))

  assert.equal((await h.send('GET', '/api/me')).status, 200, 'the JSON liveness route answers 2xx')
  assert.equal((await h.send('POST', '/api/account/regenerate')).status, 200)
  const healed = await h.send('GET', '/api/orders')
  assert.equal(healed.status, 200, 'confirmed death adopts the escrowed rotation and retries')
  const adopted = persona.session?.value ?? ''
  assert.notEqual(adopted, token0)
  assert.ok(valid.has(adopted))
  assert.equal(persona.session?.expiresAt, expMs(adopted), 'the adopted token carries its OWN exp')
  assert.equal(pool.session('member', runId)?.value, adopted, 'the run binding rotated the pool')
  assert.equal(pool.session('member', runId)?.expiresAt, expMs(adopted))
  assert.equal(
    pool.isExpired('member', runId),
    false,
    'the stale expiry never re-expires the adoption',
  )
  assert.ok(h.kinds().includes('auth.rotation_escrow_adopted'))
  // The session file still holds the dead token0: the adopted credential stays on the wire.
  assert.equal((await h.send('GET', '/api/orders')).status, 200)
  assert.equal(persona.session?.value, adopted)
})

for (const answer of ['302', 'shell', '419', '403'] as const) {
  test(`2. liveness GET answering ${answer} confirms death and re-mints (never alive / drift)`, async t => {
    deadAnswer = answer
    const runId = `p1-liveness-${answer}-${randomUUID()}`
    const token = jwt(3600)
    valid.add(token)
    const persona = livenessPersona(token)
    const h = harness(t, runId, persona)
    let mints = 0
    const reauth = remintReauth(() => (mints += 1))
    const unbind = h.broker.bindRunPersonaCustody(runId, { reauth, pool: new PersonaSessionPool() })
    t.after(unbind)

    assert.equal((await h.send('GET', '/app')).status, 200, 'the liveness template answers 2xx')
    valid.delete(token)
    const res = await h.send('GET', '/api/orders')
    assert.equal(
      res.status,
      200,
      `the ${answer} liveness answer is a confirmed death: re-minted + retried`,
    )
    assert.equal(mints, 1)
    assert.ok(
      !h.kinds().includes('broker.persona_auth.privilege_drift'),
      'a session expiry is never drift',
    )
    assert.ok(!h.kinds().includes('broker.persona_auth.degraded'))
  })
}

test('2b. a soft-200 login shell on the liveness GET itself re-mints instead of proving the session alive', async t => {
  deadAnswer = 'shell'
  const runId = `p1-soft200-${randomUUID()}`
  const token = jwt(3600)
  valid.add(token)
  const persona = livenessPersona(token)
  const h = harness(t, runId, persona)
  let mints = 0
  const reauth = remintReauth(() => (mints += 1))
  t.after(h.broker.bindRunPersonaCustody(runId, { reauth, pool: new PersonaSessionPool() }))

  assert.equal((await h.send('GET', '/app')).status, 200)
  valid.delete(token)
  const res = await h.send('GET', '/app')
  assert.equal(res.status, 200)
  assert.match(
    res.body,
    /orders for member/,
    'retried with the re-minted credential (not the login shell)',
  )
  assert.equal(mints, 1)
})

test('3. one shared re-auth flight heals the custody once; a joiner of another origin rebuilds its own headers', async () => {
  const custody = new PersonaAuthCustody()
  const keeper = new PersonaSessionKeeper()
  const runKey = `p1-joiner-${randomUUID()}`
  const personaKey = personaSessionKeeperKey(runKey, 'member', null)
  const host = createCustodyHost({
    ...{ personaHandle: 'member', persona: undefined, callerSignal: undefined },
    request: {
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/' },
    },
    send: async () => assert.fail('a broker-wide refresh never probes liveness'),
    registerSecret: () => {},
    event: () => {},
    now: () => 50_000,
  })
  let release: () => void = () => {}
  const held = new Promise<void>(r => (release = r))
  let refreshes = 0
  const sentinel = (exchangeOrigin: string) => {
    const exchange: CustodyExchange = {
      ...{ runKey, personaKey, handle: 'member', persona: undefined, origin: exchangeOrigin },
      ...{ pathAndQuery: '/api/orders', template: `${exchangeOrigin}/api/orders`, method: 'GET' },
      ...{
        mutating: false,
        status: 401,
        startedAt: 40_000,
        callerAuthHeaders: [],
        withheldAuthHeaders: [],
        declared: false,
      },
      wireCookies: { sent: new Map(), jarAdopts: false },
      servedGeneration: UNATTRIBUTED_GENERATION,
    }
    return runPersonaSessionSentinel({
      ...{ keeper, custody, exchange, signal: { expired: true, reason: 'http_401' }, lease: null },
      ...{ callerRevocation: false, autoReauth: true, livenessProbe: false, host },
      ...{ sessionEnded: false, flightHost: () => host },
      response: { headers: {}, body: '', mediaType: 'application/json' },
      personaHeaders: { Authorization: 'Bearer stale' },
      refresh: async () => {
        refreshes += 1
        await held
        return recoveredWith({ Authorization: 'Bearer leader-origin-token' }, 'rotated')
      },
      callerSignal: undefined,
      initialOrigin: exchangeOrigin,
      forkLogin: null,
      clearJar: () => {},
    })
  }
  const leader = sentinel('http://app-a.test')
  await new Promise(r => setTimeout(r, 5))
  const sameOrigin = sentinel('http://app-a.test')
  const otherOrigin = sentinel('http://app-b.test')
  await new Promise(r => setTimeout(r, 5))
  release()
  const [l, same, other] = await Promise.all([leader, sameOrigin, otherOrigin])
  assert.equal(refreshes, 1, 'single-flighted')
  assert.deepEqual(l, recoveredWith({ Authorization: 'Bearer leader-origin-token' }, 'rotated'))
  assert.deepEqual(same, recoveredWith({ Authorization: 'Bearer leader-origin-token' }, 'rotated'))
  assert.deepEqual(
    other,
    recoveredWith(null),
    'the cross-origin joiner rebuilds for its own origin',
  )
  assert.equal(
    custody.supersedingGeneration({ personaKey, startedAt: 0 }),
    1,
    'ONE custody generation per refresh flight (never one per joiner)',
  )
})

test('3b. a run-bound recover caller joining a broker-wide flight on the same keeper key keeps its heal', async () => {
  const custody = new PersonaAuthCustody()
  const keeper = new PersonaSessionKeeper()
  const runKey = `p1-crosspath-${randomUUID()}`
  const personaKey = personaSessionKeeperKey(runKey, 'member', null)
  const host = createCustodyHost({
    ...{ personaHandle: 'member', persona: undefined, callerSignal: undefined },
    request: {
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ origin: 'http://app-a.test', method: 'GET', pathAndQuery: '/' },
    },
    send: async () => assert.fail('the joiner never runs its own recover task'),
    registerSecret: () => {},
    event: () => {},
    now: () => 50_000,
  })
  let release: () => void = () => {}
  const held = new Promise<void>(r => (release = r))
  const exchange: CustodyExchange = {
    ...{ runKey, personaKey, handle: 'member', persona: undefined, origin: 'http://app-a.test' },
    ...{ pathAndQuery: '/api/orders', template: 'http://app-a.test/api/orders', method: 'GET' },
    ...{
      mutating: false,
      status: 401,
      startedAt: 40_000,
      callerAuthHeaders: [],
      withheldAuthHeaders: [],
      declared: false,
    },
    wireCookies: { sent: new Map(), jarAdopts: false },
    servedGeneration: UNATTRIBUTED_GENERATION,
  }
  const sentinel = () =>
    runPersonaSessionSentinel({
      ...{ keeper, custody, exchange, signal: { expired: true, reason: 'http_401' }, lease: null },
      ...{ callerRevocation: false, autoReauth: true, livenessProbe: false, host },
      ...{ sessionEnded: false, flightHost: () => host },
      response: { headers: {}, body: '', mediaType: 'application/json' },
      personaHeaders: { Authorization: 'Bearer stale' },
      refresh: async () => {
        await held
        return recoveredWith({ Authorization: 'Bearer healed' }, 'rotated')
      },
      callerSignal: undefined,
      initialOrigin: 'http://app-a.test',
      forkLogin: null,
      clearJar: () => {},
    })
  // Leader B: no run binding yet, so it starts the broker-wide refresh flight.
  const broker = sentinel()
  await new Promise(r => setTimeout(r, 5))
  // Caller A: a run-bound reauth sends it straight to the custody-recover flight on the SAME keeper key.
  const reauth: PersonaReauth = { kind: 'static_unrecoverable', reason: 'no_refresh_handler' }
  custody.bindings.set(runKey, {
    reauth: new Map([['member', reauth]]),
    pool: new PersonaSessionPool(),
  })
  const recoverJoiner = sentinel()
  await new Promise(r => setTimeout(r, 5))
  release()
  const [b, a] = await Promise.all([broker, recoverJoiner])
  assert.deepEqual(b, recoveredWith({ Authorization: 'Bearer healed' }, 'rotated'))
  assert.deepEqual(
    a,
    recoveredWith({ Authorization: 'Bearer healed' }, 'rotated'),
    'the recover-path joiner reads the shared flight result, never drops the heal',
  )
})

test('4a. a browser_session password login minting a JWT carries a refresh cadence; a plain cookie does not', async t => {
  for (const [label, sid, wantCadence] of [
    ['jwt', jwt(600), true],
    ['opaque', `opaque_${randomBytes(12).toString('hex')}`, false],
  ] as const) {
    const app = await formLoginApp(t, sid)
    const { storage, projectId, personaId } = loopbackLoginProject(t, app)
    const manager = new PersonaAuthManager({
      launchBrowser: async () => formLoginBrowser(app),
      resolveHost: async () => ['127.0.0.1'],
    })
    t.after(() => manager.stopAll())
    const result = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
    assert.equal(result.adapterUsed, 'browser_session', label)
    if (wantCadence) {
      assert.ok(
        result.refreshIntervalSec !== undefined &&
          result.refreshIntervalSec >= 30 &&
          result.refreshIntervalSec <= 240,
        `${label}: cadence ${result.refreshIntervalSec} inside the browser band`,
      )
    } else assert.equal(result.refreshIntervalSec, undefined, label)
  }
})

test('4b. an expired warm session refreshes proactively at run start; a live one does not', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p1-preflight-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const app = 'https://app-a.test'
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Preflight',
    seeds: [app],
  })
  for (const [label, firstExpSec, wantPreflight] of [
    ['expired', -120, true],
    ['live', 3600, false],
  ] as const) {
    const created = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: `member_${label}`,
      roleLabel: 'Member',
      originAllowlist: [app],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: `${label}@app-a.test`,
        loginUrl: `${app}/api/login`,
        tokenJsonPath: 'access_token',
        refreshUrl: `${app}/api/refresh`,
        refreshIntervalSec: 3600,
      },
      secret: 'Preflight!Pass99',
      canaryMarkers: [],
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'preflight',
      capabilityTier: 2,
      approvedPersonaIds: [created.id],
      ...{
        budgetUsd: 5,
        budgetRequests: 0,
        maxRpsPerOrigin: 5,
        workerConcurrency: 1,
        workerMaxTurns: 5,
      },
    })
    const minted: string[] = []
    const manager = new PersonaAuthManager({
      // The app's token endpoint (outer HTTP edge): the first login hands out a token `firstExpSec` from now.
      fetchImpl: async () => {
        const token = jwt(minted.length === 0 ? firstExpSec : 3600)
        minted.push(token)
        return Response.json({
          access_token: token,
          refresh_token: `refresh_${minted.length}_value`,
        })
      },
      sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
    })
    t.after(() => manager.stopAll())
    await manager.startRunRefreshers(storage, runId, projectId, [created.id])
    storage.flushNow()
    const preflight = storage
      .eventsAfter(runId, 0, 1_000)
      .filter(e => e.kind === 'persona.session_expired_preflight')
    const handle = `member_${label}`
    if (wantPreflight) {
      assert.equal(preflight.length, 1, label)
      assert.equal(minted.length, 2, `${label}: login + one proactive refresh`)
      assert.equal(manager.sessions.session(handle, runId)?.value, minted[1])
      assert.equal(manager.sessions.isExpired(handle, runId), false)
    } else {
      assert.equal(preflight.length, 0, label)
      assert.equal(minted.length, 1, `${label}: no refresh of a live session`)
    }
    manager.stopRunRefreshers(runId, 'run')
  }
})

for (const mode of ['single', 'concurrent'] as const) {
  test(`5. an isolated re-login on a ${mode}-session app leaves the shared persona live without a re-mint`, async t => {
    const runId = `p1-relogin-${mode}-${randomUUID()}`
    const live = new Set<string>()
    const login = () => {
      if (mode === 'single') for (const old of live) valid.delete(old)
      const token = jwt(3600)
      live.add(token)
      valid.add(token)
      return token
    }
    const persona: ResolvedPersona = {
      ...{ id: 'p-member', handle: 'member', roleLabel: 'member', originAllowlist: [origin] },
      ...{ authKind: 'bearer', headerName: null, secret: login(), canaryMarkers: [] },
    }
    const isolated: string[] = []
    let sharedLogins = 0
    const h = harness(t, runId, persona, {
      mintIsolatedSession: async () => {
        const token = login()
        isolated.push(token)
        return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
      },
      reauth: async () => {
        sharedLogins += 1
        persona.secret = login()
        return { kind: 'refreshed' }
      },
    })
    // The first isolated login precedes every shared 2xx, so it cannot tell whether it evicted the shared session.
    assert.equal((await h.send('GET', '/api/me', 'round-a')).status, 200)
    assert.ok(!h.kinds().includes('broker.persona_session_concurrency_classified'))
    assert.equal((await h.send('GET', '/api/me')).status, 200)
    const sharedBefore = persona.secret
    const loginsBefore = sharedLogins
    assert.equal(loginsBefore, mode === 'single' ? 1 : 0)
    // The isolated session ends (the single-session app ended it at the shared login); its next request logs in again.
    valid.delete(isolated[0]!)
    assert.equal((await h.send('GET', '/api/me', 'round-a')).status, 200)
    assert.equal(isolated.length, 2, 'the isolated session logged in again')

    const classified = h
      .events()
      .find(e => e.kind === 'broker.persona_session_concurrency_classified')
    assert.ok(classified, 'the re-login settles whether the app keeps one session')
    const adopted = h.kinds().includes('broker.persona_auth.cookie_escrow_adopted')
    assert.equal(adopted, mode === 'single')
    assert.equal(persona.secret, mode === 'single' ? isolated[1] : sharedBefore)
    assert.equal((await h.send('GET', '/api/me')).status, 200)
    assert.equal(sharedLogins, loginsBefore, 'the shared persona never logs in again')
    assert.equal(isolated.length, 2, 'nor does the isolated one')
  })
}

/** A static bearer persona whose login URL + liveness calibration classify the app's signed-out answers. */
function livenessPersona(token: string): ResolvedPersona {
  return {
    ...{ id: 'p-member', handle: 'member', roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'bearer', headerName: null, secret: token, canaryMarkers: [] },
    loginConfig: { adapter: 'json', email: 'member@app-a.test', loginUrl: `${origin}/login` },
    livenessCalibration: {
      ...{
        url: `${origin}/app`,
        bodySource: 'response',
        expectedStatus: 200,
        anonymousStatus: 401,
      },
      authenticatedBodyFp: fingerprintLoginShell(ALIVE_HTML) ?? '',
      loginShellFp: fingerprintLoginShell(SHELL_HTML) ?? undefined,
    },
  }
}

function remintReauth(onMint: () => void): ReadonlyMap<string, PersonaReauth> {
  const mint = async () => {
    onMint()
    const next = jwt(3600)
    valid.add(next)
    return { secret: next }
  }
  return new Map<string, PersonaReauth>([['member', { kind: 'remint', mint }]])
}

/** Form-login app: the right password sets `sid=<sid>` (a JWT or an opaque value). */
async function formLoginApp(t: TestContext, sid: string): Promise<string> {
  const app = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      const ok = new URLSearchParams(body).get('password') === 'loopback-pass-1'
      res.writeHead(ok ? 200 : 401, ok ? { 'set-cookie': `sid=${sid}; HttpOnly` } : {})
      res.end()
    })
  })
  app.listen(0, '127.0.0.1')
  await once(app, 'listening')
  t.after(() => app.closeAllConnections())
  t.after(() => app.close())
  const appOrigin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
  sids.set(appOrigin, sid)
  return appOrigin
}
const sids = new Map<string, string>()

/** The Playwright edge: one page rendering the identifier + password form, submitting to the real app. */
function formLoginBrowser(appOrigin: string): AuthBrowserDriver {
  const fields = { email: '', password: '' }
  let cookie: string | null = null
  let url = ''
  const onForm = () => cookie === null
  const submit = async () => {
    const res = await fetch(`${appOrigin}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    })
    if (res.headers.get('set-cookie')) {
      cookie = sids.get(appOrigin) ?? null
      url = `${appOrigin}/home`
    }
  }
  const field = (
    present: () => boolean,
    fill?: (v: string) => void,
    click?: () => Promise<void>,
  ) => {
    const locator = {
      count: async () => (present() ? 1 : 0),
      waitFor: settledWaitFor(async () => (present() ? 1 : 0)),
      first: () => locator,
      and: () => locator,
      filter: () => locator,
      isVisible: async () => present(),
      ...inFormField,
      fill: async (v: string) => fill?.(v),
      click: async () => click?.(),
      press: async () => click?.(),
    }
    return locator
  }
  const page: AuthBrowserPage = {
    goto: async target => void (url = target),
    waitForTimeout: async () => {},
    waitForLoadState: async () => {},
    url: () => url,
    locator: selector => {
      if (selector === LOGIN_AFFORDANCES.identifier)
        return field(onForm, v => (fields.email = v), submit)
      if (selector === LOGIN_AFFORDANCES.password)
        return field(onForm, v => (fields.password = v), submit)
      if (selector === LOGIN_AFFORDANCES.submitControls[0]) return field(onForm, undefined, submit)
      return field(() => false)
    },
    getByRole: fakeRoleButtons,
    frames: () => [],
    evaluate: async <T>() => [] as T,
    close: async () => {},
  }
  return asAuthBrowserDriver({
    newContext: async () => ({
      route: async () => {},
      addInitScript: async () => {},
      routeWebSocket: async () => {},
      newPage: async () => page,
      storageState: async () => ({ cookies: [], origins: [] }),
      cookies: async () =>
        cookie ? [{ name: 'sid', value: cookie, domain: '127.0.0.1', path: '/' }] : [],
      close: async () => {},
    }),
    close: async () => {},
  })
}
