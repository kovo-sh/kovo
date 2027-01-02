/**
 * Generation-tracked re-auth ledger: the real broker, persona auth manager, session pool and custody binding, with only
 * the app's and the identity provider's wire answers scripted. Every expiry names the generation its request carried, so
 * a rejected fresh credential is never reported healed, and every real renewal reaches the pool, the custody and the jars.
 * A refusal of an address that turns everybody away renews nothing: the page the account is checked on says who is signed in.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import {
  type PersonaSessionClone,
  type PersonaSessionRegistration,
  UNATTRIBUTED_GENERATION,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  createProjectPersona,
  type MintedPersonaSession,
  type ResolvedPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { ExecutionPersonaCustody } from '../src/server/orchestration/execution-persona-custody.ts'
import { Store } from '../src/server/store.ts'
import {
  LAB_ORIGIN,
  labPersona,
  type LabWireReply,
  type LabWireRequest,
  personaBrokerLab,
} from './helpers/persona-broker-lab.ts'
import { expiredAt, PERIODIC } from './helpers/refresh-trigger.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { err, ok } from '../src/server/core/fx/result.ts'
import { valueOf } from './helpers/result-arms.ts'

const ROTATION = 'broker.persona_auth.pool_rotation_synced'
const DEGRADED = 'broker.persona_auth.degraded'
const HEALED = 'broker.persona_auth.healed'
const DENIED: LabWireReply = { status: 401 }

const cookie = (sid: string): MintedPersonaSession => ({
  headerType: 'cookie',
  value: `sid=${sid}`,
  adapterUsed: 'json',
})

function gate() {
  let open: () => void = () => {}
  const opened = new Promise<void>(resolve => (open = resolve))
  return { opened, open }
}

/** One run whose shared persona `alice` rides a pool clone, wired exactly as `Execution` wires its own broker. */
function pooledLab(
  t: TestContext,
  opts: {
    readonly refresh: NonNullable<PersonaSessionRegistration['refresh']>
    readonly route: (req: LabWireRequest) => LabWireReply | Promise<LabWireReply>
    /** The page the account's sign-in is checked on. */
    readonly checkedOn?: string
  },
) {
  let now = 1_000_000
  const manager = new PersonaAuthManager({ sessionPoolOptions: { now: () => now } })
  const pool = manager.sessions
  let clone: PersonaSessionClone | null = null
  const alice: ResolvedPersona = {
    ...labPersona('alice', 'cookie', 'unused'),
    authKind: 'login',
    ...(opts.checkedOn === undefined ? {} : { verifyPath: opts.checkedOn }),
    session: {
      ...{ headerType: 'cookie', adapterUsed: 'json' },
      get expiresAt() {
        return pool.session('alice', lab.runId)?.expiresAt
      },
      get value() {
        return clone?.headersFor(LAB_ORIGIN)?.Cookie ?? ''
      },
      get generation() {
        return clone?.servedGeneration ?? 0
      },
    },
  }
  let isolated = 0
  const lab = personaBrokerLab(t, {
    personas: [alice],
    route: opts.route,
    reauth: (handle, runId, _origin, { trigger, signal }) =>
      manager.requestReauthOutcome(handle, trigger, runId, signal),
    mintIsolatedSession: async () =>
      mintedLogin({ headers: { Cookie: `sid=iso${(isolated += 1)}` } }),
  })
  const registration = { session: cookie('g1'), allowlist: [LAB_ORIGIN], refresh: opts.refresh }
  manager.registerSession('alice', registration, lab.runId)
  clone = manager.cloneSession('alice', 'w1', lab.runId)
  const custody = new ExecutionPersonaCustody(lab.broker, pool)
  custody.bind(lab.runId)
  t.after(() => {
    custody.release(lab.runId)
    manager.stopAll()
  })
  return { ...lab, pool, manager, custody, advancePool: (ms: number) => void (now += ms) }
}

test('16 concurrent expiries: one renewal and one heal; a dead second generation degrades with no phantom heal', async t => {
  const live = new Set(['sid=g1'])
  let renewals = 0
  const lab = pooledLab(t, {
    refresh: async () => {
      renewals += 1
      live.add('sid=g2')
      return ok(cookie('g2'))
    },
    route: async req => {
      if (live.has(req.cookie)) return { status: 200 }
      await new Promise(resolve => setTimeout(resolve, 20)) // the rejections of one burst overlap
      return DENIED
    },
  })
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 200)
  live.delete('sid=g1')
  const storm = await Promise.all(
    Array.from({ length: 16 }, (_, i) => lab.send('alice', 'GET', `/api/items/${i}`)),
  )
  assert.ok(
    storm.every(r => r.status === 200),
    'every caller retried on the renewed credential',
  )
  assert.equal(renewals, 1)
  assert.equal(lab.count(ROTATION), 1, 'one renewal heals the custody once')

  // The renewed credential dies at once: rejecting it is no reason to call it fresh.
  live.delete('sid=g2')
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 401)
  assert.equal(renewals, 1, 'paced: the identity provider is not hammered')
  assert.equal(lab.count(ROTATION), 1)
  assert.equal(lab.count(HEALED), 0, 'nothing healed the dead credential')
  assert.equal(lab.count(DEGRADED), 1, 'the confirmed death is reported at once')
})

/** Requests to the gateway page that a test sends at once; it answers them together. */
const BURST = 4

/** An app that checks sessions at `/api/me` and `/api/notes`; its image service and its gateway page turn everybody away. */
function appWithClosedAddresses(t: TestContext, expiresAt?: number) {
  const live = new Set(['sid=g1'])
  const all = gate()
  let waiting = 0
  let renewals = 0
  const lab = pooledLab(t, {
    checkedOn: '/api/me',
    refresh: async () => {
      live.add(`sid=g${(renewals += 1) + 1}`)
      return ok(cookie(`g${renewals + 1}`))
    },
    route: async ({ pathname, cookie: sent }) => {
      if (pathname === '/rest/v1/') {
        if ((waiting += 1) === BURST) all.open() // the rejections of one burst overlap
        await all.opened
        return DENIED
      }
      return pathname === '/_next/image' || !live.has(sent) ? DENIED : { status: 200 }
    },
  })
  if (expiresAt !== undefined) lab.pool.rotate('alice', { ...cookie('g1'), expiresAt }, lab.runId)
  return {
    ...{ lab, live, renewals: () => renewals },
    status: async (path: string) => (await lab.send('alice', 'GET', path)).status,
    /** How often the check page was asked as the account, and signed out. */
    asked: () => {
      const asks = lab.wire.filter(({ pathname }) => pathname === '/api/me')
      const signedOut = asks.filter(({ cookie: sent }) => sent === '').length
      return { asAccount: asks.length - signedOut, signedOut }
    },
  }
}
const IMAGE = '/_next/image?url=%2Fapi%2Fme&w=64&q=75'

test('an address that turns everybody away renews nothing, and every refusal of it is a question of its own', async t => {
  const { status, asked, renewals, lab, live } = appWithClosedAddresses(t)
  for (let i = 0; i < 20; i += 1) assert.equal(await status(IMAGE), 401)
  assert.deepEqual([renewals(), asked()], [0, { asAccount: 20, signedOut: 1 }])
  // Refusals of one moment share one question.
  const burst = await Promise.all(Array.from({ length: BURST }, () => status('/rest/v1/')))
  assert.deepEqual(burst, Array(BURST).fill(401))
  assert.deepEqual([renewals(), asked()], [0, { asAccount: 21, signedOut: 1 }])
  assert.equal(lab.count('broker.persona_auth.refusal_of_address'), 21)
  assert.equal(lab.count(DEGRADED), 0)

  // The session is switched off: the next request that needs it renews it.
  live.clear()
  assert.equal(await status('/api/notes'), 200)
  assert.equal(renewals(), 1)
  const before = asked().asAccount
  for (let i = 0; i < 3; i += 1) assert.equal(await status(IMAGE), 401)
  assert.deepEqual([renewals(), asked().asAccount - before], [1, 3])
})

test('an address that served the session is asked about again, and a refusal by the check page itself is an answer', async t => {
  const { status, asked, renewals, live } = appWithClosedAddresses(t)
  assert.equal(await status('/api/notes'), 200)
  live.clear()
  assert.equal(await status('/api/me'), 200, 'renewed')
  assert.equal(renewals(), 1)
  assert.deepEqual(
    asked(),
    { asAccount: 2, signedOut: 0 },
    'the request and its retry: no question',
  )
})

test('a token whose end has passed is renewed without a question', async t => {
  const { status, asked, renewals } = appWithClosedAddresses(t, Date.now() - 1_000)
  await status(IMAGE)
  assert.deepEqual([renewals(), asked()], [1, { asAccount: 0, signedOut: 0 }])
})

test('a check page that is open to everyone, or fails, proves nothing: the session is renewed as before', async t => {
  for (const page of [{ status: 200 }, { status: 503 }]) {
    let renewals = 0
    const lab = pooledLab(t, {
      checkedOn: '/api/me',
      refresh: async () => ok(cookie(`g${(renewals += 1) + 1}`)),
      route: ({ pathname }) => (pathname === '/api/me' ? page : DENIED),
    })
    await lab.send('alice', 'GET', '/api/notes')
    assert.equal(renewals, 1, `check page answers ${page.status}`)
  }
})

test('a throttled renewal gives no account up: it is made once the wait the app named is over', async t => {
  let tries = 0
  const live = new Set(['sid=g1'])
  const lab = pooledLab(t, {
    checkedOn: '/api/me',
    refresh: async () => {
      if ((tries += 1) === 1)
        return err({
          ...{ kind: 'rate_limited', message: 'Too many requests.', retryAfterSec: 7 },
          observation: null,
        })
      live.add('sid=g2')
      return ok(cookie('g2'))
    },
    route: ({ cookie: sent }) => (live.has(sent) ? { status: 200 } : DENIED),
  })
  const status = async () => (await lab.send('alice', 'GET', '/api/notes')).status
  assert.equal(await status(), 200)
  live.clear()
  assert.deepEqual([await status(), await status(), tries], [401, 401, 1])
  assert.equal(lab.count(DEGRADED), 0)
  lab.advancePool(7_000)
  assert.deepEqual([await status(), tries], [200, 2])
})

test('pool: 16 concurrent callers get one refreshed and 15 already-fresh; same bytes from the wire still renew', async () => {
  const pool = new PersonaSessionPool()
  let renewals = 0
  // A sliding server-side session: the renewal extends its lifetime and keeps the cookie.
  const refresh = async () => {
    renewals += 1
    await new Promise(resolve => setImmediate(resolve))
    return ok(cookie('sliding'))
  }
  pool.register('alice', { session: cookie('sliding'), allowlist: [LAB_ORIGIN], refresh }, 'run-a')
  const outcomes = await Promise.all(
    Array.from({ length: 16 }, () => pool.refresh('alice', expiredAt(1), 'run-a')),
  )
  assert.equal(renewals, 1)
  assert.equal(outcomes.filter(o => o === 'refreshed').length, 1)
  assert.equal(outcomes.filter(o => o === 'already-fresh').length, 15)
  assert.equal(pool.generation('alice', 'run-a'), 2)
  assert.equal(await pool.refresh('alice', expiredAt(2), 'run-a'), 'paced')
  assert.equal(await pool.refresh('alice', expiredAt(1), 'run-a'), 'already-fresh')
  assert.equal(await pool.refresh('alice', expiredAt(1)), 'unknown', 'no run is ever guessed')
  // A credential of unknown generation is never called stale: its rejection is paced like the current one's.
  assert.equal(
    await pool.refresh(
      ...([
        'alice',
        { kind: 'expiry', servedGeneration: UNATTRIBUTED_GENERATION },
        'run-a',
      ] as const),
    ),
    'paced',
  )
})

test('a slow success of the replaced credential never vouches for its successor', async t => {
  const slow = gate()
  const departed = gate()
  const lab = pooledLab(t, {
    refresh: async () => ok(cookie('g2')),
    route: async req => {
      if (req.pathname !== '/api/slow') return { status: 200 }
      departed.open()
      await slow.opened
      return { status: 200 }
    },
  })
  const pending = lab.send('alice', 'GET', '/api/slow')
  await departed.opened
  assert.equal(await lab.pool.refresh('alice', expiredAt(1), lab.runId), 'refreshed')
  slow.open()
  assert.equal((await pending).status, 200)
  lab.advancePool(6_000)
  // Unproven, so its rejection is charged as a failed renewal before another one is tried.
  assert.equal(await lab.pool.refresh('alice', expiredAt(2), lab.runId), 'paced')

  // Clean twin: a success the current credential earned itself resets the streak.
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 200)
  lab.advancePool(6_000)
  assert.equal(await lab.pool.refresh('alice', expiredAt(2), lab.runId), 'refreshed')
})

test('a periodic renewal heals the custody and drops the stale cookie of shared jars only', async t => {
  let sid = 1
  const lab = pooledLab(t, {
    refresh: async () => ok(cookie(`g${(sid += 1)}`)),
    route: req =>
      req.pathname === '/api/rotate'
        ? { status: 200, headers: { 'set-cookie': `sid=jar-${req.cookie.slice(4)}; Path=/` } }
        : { status: 200 },
  })
  const session = brokerSessionHandle('r1:1')
  await lab.send('alice', 'GET', '/api/rotate')
  await lab.send('alice', 'GET', '/api/rotate', { session })
  const held = (extra: { session?: string }) =>
    lab.broker
      .sessionCookiesForBrowser(
        { persona: 'alice', runId: lab.runId, assignmentId: 'a1', ...extra },
        LAB_ORIGIN,
      )
      .map(c => c.value)
  assert.deepEqual([held({}), held({ session })], [['jar-g1'], ['jar-iso1']])

  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'refreshed')
  assert.deepEqual([held({}), held({ session })], [[], ['jar-iso1']])
  assert.equal(lab.find(ROTATION)?.detail.cause, 'periodic_cadence')
  const mark = lab.mark()
  await lab.send('alice', 'GET', '/api/me')
  assert.equal(lab.wire[mark]?.cookie, 'sid=g2')

  // A released run no longer hears its pool.
  lab.custody.release(lab.runId)
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'refreshed')
  assert.equal(lab.count(ROTATION), 1)
})

test('only a renewal by the clock lets the run ask about the old login first', async t => {
  const lab = pooledLab(t, {
    refresh: async () => ok(cookie('next')),
    route: () => ({ status: 200 }),
  })
  const seen: (string | undefined)[] = []
  const unobserve = lab.pool.observeBeforePeriodicRefresh(lab.runId, async ({ handle }) => {
    seen.push(`${handle} ${lab.pool.generation(handle, lab.runId)}`)
    throw new Error('the app gave no answer')
  })
  t.after(unobserve)
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'refreshed')
  assert.deepEqual(seen, ['alice 1'], 'asked on the old login, and its failure stops nothing')
  lab.advancePool(6_000)
  for (const reason of ['preflight_expired', 'state_restore_invalidation'] as const)
    await lab.pool.refresh('alice', { kind: 'forced_remint', reason }, lab.runId)
  lab.advancePool(6_000)
  await lab.pool.refresh('alice', expiredAt(4), lab.runId)
  assert.equal(seen.length, 1)
  unobserve()
  lab.advancePool(6_000)
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'refreshed')
  assert.equal(seen.length, 1)
})

test('a login retired while the clock asks about it is not renewed, and the kill switch gets through', async t => {
  let mints = 0
  const lab = pooledLab(t, {
    refresh: async () => ok(cookie(`g${(mints += 1)}`)),
    route: () => ({ status: 200 }),
  })
  const killed = lab.pool.observeBeforePeriodicRefresh(lab.runId, async () => {
    throw new KillSwitchTrippedError({
      ...{ active: true, reason: 'stop', trippedBy: 'test', trippedAt: Date.now() },
      ...{ tenantId: null, generation: 1 },
    })
  })
  await assert.rejects(lab.pool.refresh('alice', PERIODIC, lab.runId), KillSwitchTrippedError)
  killed()
  t.after(
    lab.pool.observeBeforePeriodicRefresh(lab.runId, async ({ handle }) =>
      lab.pool.unregister(handle, lab.runId),
    ),
  )
  assert.equal(await lab.pool.refresh('alice', PERIODIC, lab.runId), 'unknown')
  assert.equal(mints, 0)
})

for (const lease of ['held', 'released'] as const)
  test(`the clock asks about the old login of a round whose exclusive lease is ${lease}`, async t => {
    let renewedAt = -1
    const lab = pooledLab(t, {
      refresh: async () => ((renewedAt = lab.mark()), ok(cookie('g2'))),
      checkedOn: '/api/me',
      route: ({ cookie: sent }) => (sent === '' ? DENIED : { status: 200, body: '{"id":"alice"}' }),
    })
    const scope = { runId: lab.runId, assignmentId: 'a1', origin: LAB_ORIGIN }
    // A burst hold parks every read that does not enter with its token.
    const leaseToken = valueOf(await lab.broker.acquireQuiesceHold(scope, null, 'exclusive_burst'))
    const egress = { plane: 'script_http', roundId: 'r1' } as const
    await lab.send('alice', 'GET', '/api/board', { leaseToken, egress })
    if (lease === 'released') lab.broker.yieldQuiesceLease(lab.runId, leaseToken)
    const mark = lab.mark()
    const renewal = lab.pool.refresh('alice', PERIODIC, lab.runId)
    const parked = new Promise<string>(resolve => setTimeout(resolve, 2_000, 'parked').unref())
    assert.equal(await Promise.race([renewal, parked]), 'refreshed')
    const asked = lab.wire.slice(mark, renewedAt).filter(w => w.cookie !== '')
    assert.deepEqual(
      asked.map(w => `${w.pathname} ${w.cookie}`),
      ['/api/me sid=g1'],
    )
  })

test('the re-auth deadline only stops the waiting: the slow login still commits, and no death is declared', async t => {
  const deadline = new AbortController()
  const login = gate()
  const started = gate()
  const live = new Set(['sid=g1'])
  const lab = pooledLab(t, {
    refresh: async () => {
      started.open()
      await login.opened
      live.add('sid=g2')
      return ok(cookie('g2'))
    },
    route: req => (live.has(req.cookie) ? { status: 200 } : DENIED),
  })
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 200)
  live.clear()
  const timeout = AbortSignal.timeout.bind(AbortSignal)
  t.mock.method(AbortSignal, 'timeout', (ms: number) =>
    ms === 15_000 ? deadline.signal : timeout(ms),
  )
  const pending = lab.send('alice', 'GET', '/api/me')
  await started.opened
  deadline.abort()
  assert.equal((await pending).status, 401, 'this exchange gave up waiting')
  assert.equal(lab.count(DEGRADED), 0, 'a renewal in progress is no confirmed death')
  t.mock.restoreAll()
  login.open()
  assert.equal(await lab.pool.refresh('alice', expiredAt(1), lab.runId), 'already-fresh')
  assert.equal(lab.pool.generation('alice', lab.runId), 2)
  assert.equal(lab.count(ROTATION), 1, 'the detached renewal still synced the custody')
  assert.equal((await lab.send('alice', 'GET', '/api/me')).status, 200)
})

/** A vault persona of a stored run, with the identity provider's answers scripted. */
function vaultRun(
  t: TestContext,
  login: { readonly loginConfig: Record<string, unknown>; readonly secret: string },
  fetchImpl: typeof fetch,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-ledger-'))
  const storage = new Store(dir)
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Auth ledger', seeds: [LAB_ORIGIN] },
  })
  const fields = {
    ...{ projectId, roleLabel: 'Member', originAllowlist: [LAB_ORIGIN] },
    ...{ authKind: 'login' as const, canaryMarkers: [] },
  }
  const { id: personaId } = createProjectPersona(storage, {
    ...{ ...fields, requestId: randomUUID(), handle: 'alice', secret: login.secret },
    loginConfig: login.loginConfig as never,
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'auth ledger' },
    ...{ capabilityTier: 2, approvedPersonaIds: [personaId], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  let now = 1_000_000
  const manager = new PersonaAuthManager({ fetchImpl, sessionPoolOptions: { now: () => now } })
  t.after(() => {
    manager.stopAll()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return {
    ...{ manager, runId },
    start: () => manager.startRunRefreshers(storage, runId, projectId, [personaId]),
    stored: () =>
      resolveRunPersonas(storage, projectId, [personaId]).get('alice')?.session?.value ?? null,
    reimport: (secret: string) =>
      updateProjectPersona(storage, {
        ...{ ...fields, requestId: randomUUID(), personaId, secret },
        loginConfig: login.loginConfig as never,
      }),
    advance: (ms: number) => void (now += ms),
  }
}

const jwt = (tag: string): string => {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const exp = Math.floor(Date.now() / 1_000) + 3_600
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ exp, tag })}.sig_00112233445566778899`
}

const JSON_LOGIN = {
  loginConfig: {
    ...{ adapter: 'json', email: 'alice@app-a.test', loginUrl: `${LAB_ORIGIN}/api/login` },
    ...{ tokenJsonPath: 'access_token', refreshUrl: `${LAB_ORIGIN}/oauth/token` },
    refreshIntervalSec: 3_600,
  },
  secret: 'AlicePassword!42',
}

/** An identity provider whose login always works and whose refresh grant answers `grant()`. */
function identityProvider(grant: () => Response | Promise<Response>) {
  const calls = { login: 0, grant: 0 }
  const fetchImpl: typeof fetch = async input => {
    const url = input instanceof Request ? input.url : String(input)
    if (url.endsWith('/oauth/token')) {
      calls.grant += 1
      return grant()
    }
    calls.login += 1
    const access_token = jwt(`login-${calls.login}`)
    return Response.json({ access_token, refresh_token: `refresh_login_${calls.login}_value` })
  }
  return { calls, fetchImpl }
}

test('a throttled refresh grant waits as asked and never posts the password', async t => {
  let throttled = true
  const renewed = jwt('renewed')
  const idp = identityProvider(() =>
    throttled
      ? new Response('{"error":"slow_down"}', {
          status: 429,
          headers: { 'content-type': 'application/json', 'retry-after': '30' },
        })
      : Response.json({ access_token: renewed, refresh_token: 'refresh_rotated_value' }),
  )
  const run = vaultRun(t, JSON_LOGIN, idp.fetchImpl)
  await run.start()
  const reauth = () => run.manager.requestReauthOutcome('alice', expiredAt(1), run.runId)
  const waits = { kind: 'skipped', reason: 'throttled' }
  assert.deepEqual(await reauth(), waits)
  assert.deepEqual(
    idp.calls,
    { login: 1, grant: 1 },
    'no password login reached the throttled server',
  )
  run.advance(29_999)
  assert.deepEqual(await reauth(), waits)
  assert.deepEqual(idp.calls, { login: 1, grant: 1 })
  throttled = false
  run.advance(1)
  assert.deepEqual(await reauth(), { kind: 'refreshed' })
  assert.deepEqual(idp.calls, { login: 1, grant: 2 })
  assert.equal(run.stored(), renewed)
})

test('a refused refresh grant still falls back to one login, with concurrent callers and no deadlock', async t => {
  const idp = identityProvider(() => Response.json({ error: 'invalid_grant' }, { status: 400 }))
  const run = vaultRun(t, JSON_LOGIN, idp.fetchImpl)
  await run.start()
  const outcomes = await Promise.all(
    Array.from({ length: 4 }, () =>
      run.manager.requestReauthOutcome('alice', expiredAt(1), run.runId),
    ),
  )
  assert.deepEqual(
    outcomes.map(o => o.kind),
    ['refreshed', 'already_fresh', 'already_fresh', 'already_fresh'],
  )
  assert.deepEqual(idp.calls, { login: 2, grant: 1 })
})

test('a caller that detaches after the grant was sent loses nothing: pool and disk hold the rotated token', async t => {
  const answered = gate()
  const sent = gate()
  const renewed = jwt('rotated')
  const idp = identityProvider(async () => {
    sent.open()
    await answered.opened
    return Response.json({ access_token: renewed, refresh_token: 'refresh_rotated_value' })
  })
  const run = vaultRun(t, JSON_LOGIN, idp.fetchImpl)
  await run.start()
  const caller = new AbortController()
  const pending = run.manager.requestReauthOutcome(
    ...(['alice', expiredAt(1), run.runId, caller.signal] as const),
  )
  await sent.opened
  caller.abort()
  assert.deepEqual(await pending, { kind: 'skipped', reason: 'aborted' })
  answered.open()
  const next = await run.manager.requestReauthOutcome('alice', expiredAt(1), run.runId)
  assert.deepEqual(next, { kind: 'already_fresh' })
  assert.deepEqual(idp.calls, { login: 1, grant: 1 })
  assert.equal(run.manager.sessions.session('alice', run.runId)?.value, renewed)
  assert.equal(run.stored(), renewed)
})

test('re-reading an unchanged imported cookie heals nothing; a re-import does', async t => {
  const run = vaultRun(
    t,
    { loginConfig: { adapter: 'imported' }, secret: 'sid=imported-one' },
    () => assert.fail('an imported credential never contacts the app'),
  )
  await run.start()
  const pool = run.manager.sessions
  const reauth = () =>
    run.manager.requestReauthOutcome(
      ...(['alice', expiredAt(pool.generation('alice', run.runId)), run.runId] as const),
    )
  assert.deepEqual(await reauth(), { kind: 'unchanged' })
  assert.deepEqual(await reauth(), { kind: 'unchanged' })
  assert.equal(pool.generation('alice', run.runId), 1)
  run.reimport('sid=imported-two')
  assert.deepEqual(await reauth(), { kind: 'refreshed' })
  assert.equal(pool.generation('alice', run.runId), 2)
  assert.equal(pool.session('alice', run.runId)?.value, 'sid=imported-two')
})
