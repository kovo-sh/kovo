/**
 * Persona auth lifecycle state machine (pure transitions + in-process real `RequestBroker` over a table-driven
 * transport, no network, <5s):
 *
 * - Transition: ONE `authenticated | degraded` ADT per persona with a pure transition. Every heal of a degraded
 *   persona (shared credential heals and isolated re-login heals alike) strictly advances the generation, so a
 *   degrade -> heal -> degrade sequence never republishes a stale `(persona, generation)` health pair; an isolated
 *   heal never moves the stale-generation credential clock; a fence is armed only on a degraded state.
 * - Death attribution: a confirmed death after another persona's accepted mutation naming the dead persona's own
 *   attested principal (`PUT /api/users/3/password` revoking principal 3's credentials) is attributed to that
 *   exchange on the board reason and flags declared privileges stale; a mutation of a peer principal is never blamed
 *   (clean twin).
 * - Carrier parity: death corroboration only trusts a witness whose `2xx` rode the SAME wire credential carrier as
 *   the failed exchange, so a revoked API bearer is never kept alive by an HTML route a jar cookie authenticates.
 */
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import {
  type PersonaAuthHealthEvent,
  personaAuthHealthFeed,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  INITIAL_PERSONA_AUTH_STATE,
  type PersonaAuthState,
  type PersonaAuthTransition,
  transitionPersonaAuth,
  wireCarrierSignature,
} from '../src/server/boundary/transport/persona-auth-lifecycle.ts'
import { degradedFenceDecision } from '../src/server/boundary/transport/persona-degraded-fence.ts'
import type { WireSessionCookies } from '../src/server/boundary/transport/persona-death-attribution.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.lifecycle.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const NO_COOKIES: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
const tokenOf = (handle: string) => `tok_${handle}_aaaaaaaaaaaa`

/** One app request as the table-driven transport sees it (`token` = bearer, `cookie` = raw `Cookie` header). */
type AppRequest = {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly cookie: string
}
type AppResponse = { status: number; headers?: Record<string, string>; body?: unknown }

/**
 * Real broker over a table-driven app (`route`): bearer personas `handles`, a skewable host clock (fence half-open
 * interval), an isolated-session minter whose login can be made to throw, and every host event + health feed entry.
 */
function harness(
  handles: readonly string[],
  route: (r: AppRequest, isolatedLive: ReadonlySet<string>) => AppResponse,
) {
  const runId = `run-lifecycle-${randomUUID()}`
  let skew = 0
  let isoSeq = 0
  const mint = { fails: false, live: new Set<string>() }
  const wire: AppRequest[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const health: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(runId, e => void health.push(e))
  const storage: SecondOrderStore = {
    insertSecondOrderCanary: () => assert.fail('no canary'),
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail: detail ?? {} }),
  }
  const persona = (handle: string): ResolvedPersona => ({
    ...{ id: `p_${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret: tokenOf(handle), canaryMarkers: [] },
  })
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 500,
    canRead: o => o === ORIGIN,
    audit: () => {},
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    personas: new Map(handles.map(h => [h, persona(h)])),
  }
  const broker = new SealedRunBroker({
    storage,
    resolve: async () => [PUBLIC_ADDR],
    runtime: liveRuntimeAtWall(() => Date.now() + skew),
    mintIsolatedSession: async () => {
      if (mint.fails)
        throw Object.assign(new Error('login form unavailable'), { code: 'LOGIN_DOWN' })
      const token = `iso_${(isoSeq += 1)}_bbbbbbbbbbbb`
      mint.live.add(token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
    transport: async (url, _address, _signal, options) => {
      const headers = options?.headers ?? {}
      const req: AppRequest = {
        method: options?.method ?? 'GET',
        path: url.pathname,
        token: /^Bearer (\S+)$/.exec(headers.Authorization ?? '')?.[1] ?? '',
        cookie: Object.entries(headers).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? '',
      }
      wire.push(req)
      const res = route(req, mint.live)
      const body =
        typeof res.body === 'string' ? res.body : JSON.stringify(res.body ?? { ok: true })
      return {
        status: res.status,
        headers: { 'content-type': 'application/json', ...res.headers },
        body,
      }
    },
  })
  const send = (
    handle: string,
    method: BrokerHttpRequest['method'],
    pathAndQuery: string,
    session?: string,
  ) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin: ORIGIN,
          persona: handle,
          runId,
          method,
          pathAndQuery,
        },
        ...(method === 'GET'
          ? {}
          : {
              body: '{"password":"N3w-pass-123"}',
              headers: { 'content-type': 'application/json' },
            }),
        ...(session ? { session: brokerSessionHandle(session) } : {}),
      },
      grant,
      AbortSignal.timeout(4_000),
    )
  const find = (kind: string) => events.find(e => e.kind === kind)
  return {
    wire,
    events,
    health,
    mint,
    send,
    find,
    advance: (ms: number) => void (skew += ms),
    dispose: () => (unsubscribe(), broker.disposeRun(runId)),
  }
}

/** Deterministic LCG so the transition fuzz is reproducible. */
function lcg(seed: number) {
  let s = seed >>> 0
  return () => (s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32
}

test('transition fuzz: every heal advances the generation; degrades never reuse a published generation', () => {
  const rand = lcg(20261211)
  for (let run = 0; run < 200; run += 1) {
    let state: PersonaAuthState = INITIAL_PERSONA_AUTH_STATE
    let at = 0
    const alerts: Array<{ kind: 'degraded' | 'healed'; generation: number }> = []
    for (let step = 0; step < 40; step += 1) {
      at += 1
      const pick = Math.floor(rand() * 6)
      const t: PersonaAuthTransition = [
        { kind: 'degrade', source: 'shared_session', reason: 'r', causingExchangeSeq: null, at },
        { kind: 'degrade', source: 'isolated_relogin', reason: 'r', causingExchangeSeq: 7, at },
        { kind: 'rearm_fence', at },
        { kind: 'lift_fence' },
        { kind: 'credential_healed', at, poolGeneration: rand() < 0.3 ? step : null },
        { kind: 'isolated_healed' },
      ][pick] as PersonaAuthTransition
      const prev = state
      state = transitionPersonaAuth(prev, t)
      assert.ok(state.generation >= prev.generation, 'generation never decreases')
      if (state.kind === 'degraded' && !state.alerted) {
        alerts.push({ kind: 'degraded', generation: state.generation })
        state = transitionPersonaAuth(state, { kind: 'alerted' })
      }
      if (prev.kind === 'degraded' && state.kind === 'authenticated') {
        assert.ok(state.generation > prev.generation, 'a heal strictly advances the generation')
        alerts.push({ kind: 'healed', generation: state.generation })
      }
      if (t.kind === 'isolated_healed') assert.equal(state.credentialAt, prev.credentialAt)
    }
    const degradedGens = alerts.filter(a => a.kind === 'degraded').map(a => a.generation)
    assert.equal(new Set(degradedGens).size, degradedGens.length, 'one degrade per generation')
    for (let i = 1; i < alerts.length; i += 1)
      assert.notEqual(alerts[i]!.kind, alerts[i - 1]!.kind, 'alerts alternate degraded/healed')
  }
})

test('an isolated heal only heals an isolated-relogin degrade; a shared death needs a credential heal', () => {
  const shared = transitionPersonaAuth(INITIAL_PERSONA_AUTH_STATE, {
    ...{ kind: 'degrade', source: 'shared_session', reason: 'no_reauth_bound' },
    ...{ causingExchangeSeq: null, at: 5 },
  })
  assert.equal(transitionPersonaAuth(shared, { kind: 'isolated_healed' }), shared)
  const healed = transitionPersonaAuth(shared, {
    ...{ kind: 'credential_healed', at: 9, poolGeneration: null },
  })
  assert.deepEqual(healed, { kind: 'authenticated', generation: 1, credentialAt: 9 })
  // A pool rotation further ahead wins (the custody never republishes a generation behind the pool).
  const pooled = transitionPersonaAuth(healed, {
    ...{ kind: 'credential_healed', at: 10, poolGeneration: 4 },
  })
  assert.equal(pooled.generation, 4)
})

test('fence: armed only on a degraded state, lifted by an isolated re-login, half-open on the interval', () => {
  const kindOf = (state: typeof INITIAL_PERSONA_AUTH_STATE, now: number) =>
    degradedFenceDecision(state, 'owner', now).kind
  assert.equal(kindOf(INITIAL_PERSONA_AUTH_STATE, 0), 'admitted')
  // A fence transition on an authenticated persona is a no-op (an armed authenticated fence is unrepresentable).
  const rearmed = transitionPersonaAuth(INITIAL_PERSONA_AUTH_STATE, { kind: 'rearm_fence', at: 1 })
  assert.equal(rearmed, INITIAL_PERSONA_AUTH_STATE)
  const degraded = transitionPersonaAuth(INITIAL_PERSONA_AUTH_STATE, {
    ...{ kind: 'degrade', source: 'isolated_relogin', reason: 'isolated_relogin_failed' },
    ...{ causingExchangeSeq: null, at: 100 },
  })
  const fenced = degradedFenceDecision(degraded, 'owner', 100)
  assert.match(fenced.kind === 'fenced' ? fenced.message : '', /^persona_degraded: persona "owner"/)
  assert.equal(kindOf(degraded, 100 + INTERVAL), 'half_open_probe', 'half-open probe slot')
  const lifted = transitionPersonaAuth(degraded, { kind: 'lift_fence' })
  assert.equal(lifted.kind, 'degraded')
  assert.equal(kindOf(lifted, 100), 'admitted')
})

test('lifecycle: degrade -> isolated heal -> degrade publishes distinct (kind, persona, generation) triples', async t => {
  // `/api/me` answers the shared bearer and every live isolated login; nothing else is routed.
  const h = harness(['owner'], (r, isolatedLive) =>
    r.token === tokenOf('owner') || isolatedLive.has(r.token)
      ? { status: 200 }
      : { status: 401, body: { error: 'unauthenticated' } },
  )
  t.after(h.dispose)
  assert.equal((await h.send('owner', 'GET', '/api/me')).status, 200, 'the account authenticated')
  assert.equal(
    (await h.send('owner', 'GET', '/api/me', 'r1:1')).status,
    200,
    'the isolated login works',
  )
  // The isolated login expires and every re-login throws: a previously authenticated account degrades.
  h.mint.live.clear()
  h.mint.fails = true
  assert.equal((await h.send('owner', 'GET', '/api/me', 'r1:1')).status, 401)
  assert.ok(h.find('broker.isolated_relogin_mint_failed'), 'the failed re-login is reported')
  // Already degraded: the fenced account is refused pre-wire (re-arm only, no second publish).
  const before = h.wire.length
  await assert.rejects(
    h.send('owner', 'GET', '/api/me', 'r1:1'),
    (e: unknown) => e instanceof BrokerDenied && e.reasonCode === 'persona_degraded',
  )
  assert.equal(h.wire.length, before, 'a fenced send never reaches the wire')
  // The half-open slot after the interval re-logs in successfully: the isolated heal advances the generation.
  h.advance(INTERVAL + 1)
  h.mint.fails = false
  assert.equal(
    (await h.send('owner', 'GET', '/api/me', 'r1:1')).status,
    200,
    'healed by an isolated re-login',
  )
  // The heal kept the shared credential clock: the shared session's request is never a stale-generation retry.
  assert.equal((await h.send('owner', 'GET', '/api/me')).status, 200)
  assert.equal(
    h.find('broker.persona_auth.stale_generation_retry'),
    undefined,
    'an isolated heal keeps the credential clock',
  )
  // The new isolated login expires and re-login throws again: a NEW generation degrades.
  h.mint.live.clear()
  h.mint.fails = true
  assert.equal((await h.send('owner', 'GET', '/api/me', 'r1:1')).status, 401)
  const triples = h.health.map(e => `${e.kind}:${e.persona}:${e.generation}`)
  assert.deepEqual(triples, ['degraded:owner:0', 'healed:owner:1', 'degraded:owner:1'])
  assert.equal(new Set(triples).size, triples.length)
  assert.equal(h.events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 2)
})

/**
 * Caller-relative `/api/user/current` answers each persona's principal (member = 3, admin = 1): the member's own
 * principal id is differentially attested. `PUT /api/users/:id/password` revokes that principal's credentials.
 */
function principalApp() {
  const principalOf = new Map([
    [tokenOf('member'), 3],
    [tokenOf('admin'), 1],
  ])
  const revoked = new Set<number>()
  const route = (r: AppRequest): AppResponse => {
    const id = principalOf.get(r.token)
    if (id === undefined || revoked.has(id))
      return { status: 401, body: { error: 'unauthenticated' } }
    if (r.path === '/api/user/current') return { status: 200, body: { id, active: true } }
    const target = /^\/api\/users\/(\d+)\/password$/.exec(r.path)?.[1]
    if (r.method === 'PUT' && target !== undefined) revoked.add(Number(target))
    return { status: 200 }
  }
  return { route, revoked }
}

async function attestMember(h: ReturnType<typeof harness>) {
  for (const handle of ['member', 'admin'])
    assert.equal((await h.send(handle, 'GET', '/api/user/current')).status, 200, handle)
}

test('a death after another persona mutates the dead persona own principal is attributed + privileges stale', async t => {
  const app = principalApp()
  const h = harness(['member', 'admin'], app.route)
  t.after(h.dispose)
  await attestMember(h)
  assert.equal(
    (await h.send('admin', 'PUT', '/api/users/3/password')).status,
    200,
    'BFLA on a peer stays admitted',
  )
  assert.ok(app.revoked.has(3), "the mutation revoked the member's own principal")
  assert.equal((await h.send('member', 'GET', '/api/feed')).status, 401)
  const stale = h.find('broker.persona_auth.declared_privileges_stale')
  assert.equal(stale?.detail.persona, 'member')
  assert.equal(stale?.detail.blamedPersona, 'admin')
  assert.equal(String(stale?.detail.template).split('\0')[1], '/api/users/*/password')
  const degraded = h.health.find(e => e.kind === 'degraded')
  assert.ok(degraded?.kind === 'degraded')
  assert.equal(degraded.persona, 'member')
  assert.match(
    degraded.reason,
    /caused_by=exchange#\d+ PUT \S*\/api\/users\/\*\/password\S* \(persona admin\)/,
  )
  assert.match(degraded.reason, /declared_privileges=stale$/)
  const causing = h.find('broker.persona_auth.degraded')?.detail.causingExchangeSeq
  assert.equal(typeof causing, 'number')
})

test('clean twin: a mutation of a PEER principal never attributes the death nor flags privileges stale', async t => {
  const app = principalApp()
  const h = harness(['member', 'admin'], app.route)
  t.after(h.dispose)
  await attestMember(h)
  assert.equal((await h.send('admin', 'PUT', '/api/users/9/password')).status, 200)
  // The member's credential dies for a reason unrelated to the peer mutation.
  app.revoked.add(3)
  assert.equal((await h.send('member', 'GET', '/api/feed')).status, 401)
  assert.equal(h.find('broker.persona_auth.declared_privileges_stale'), undefined)
  const degraded = h.health.find(e => e.kind === 'degraded')
  assert.ok(degraded?.kind === 'degraded')
  assert.doesNotMatch(degraded.reason, /caused_by|declared_privileges/)
  assert.equal(h.find('broker.persona_auth.degraded')?.detail.causingExchangeSeq, null)
})

/**
 * Bearer API + a cookie-authenticated HTML area: `GET /dashboard` without its cookie 302s back to itself setting
 * `sid` (`Path=/dashboard`), so only `/dashboard` hops ride the jar cookie, and it answers 200 on the cookie alone.
 * The bearer is revoked after the warm-up; `alive` = API routes still answering the bearer.
 */
function carrierApp(alive: ReadonlySet<string>) {
  let revoked = false
  const route = (r: AppRequest): AppResponse => {
    if (r.path === '/dashboard')
      return r.cookie.includes('sid=s1')
        ? { status: 200 }
        : {
            status: 302,
            headers: { location: '/dashboard', 'set-cookie': 'sid=s1; Path=/dashboard; HttpOnly' },
          }
    const ok = r.token === tokenOf('member') && (!revoked || alive.has(r.path))
    return ok ? { status: 200 } : { status: 401, body: { error: 'unauthenticated' } }
  }
  return { route, revoke: () => void (revoked = true) }
}

const personaProbes = (h: ReturnType<typeof harness>, mark: number, trigger: string) =>
  h.wire
    .slice(mark)
    .filter(w => w.token !== '' && w.path !== trigger)
    .map(w => w.path)

test('carrier parity: a revoked bearer is never corroborated alive by a jar-cookie HTML route', async t => {
  const app = carrierApp(new Set())
  const h = harness(['member'], app.route)
  t.after(h.dispose)
  assert.equal(wireCarrierSignature(null, NO_COOKIES), 'none')
  assert.equal((await h.send('member', 'GET', '/api/me')).status, 200)
  // The HTML route answers on the jar cookie: it must never be probed as the bearer's witness.
  assert.equal((await h.send('member', 'GET', '/dashboard')).status, 200)
  assert.ok(
    h.wire.some(w => w.path === '/dashboard' && w.cookie.includes('sid=s1')),
    'the jar cookie rode the wire',
  )
  app.revoke()
  const mark = h.wire.length
  assert.equal((await h.send('member', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(
    personaProbes(h, mark, '/api/feed'),
    ['/api/me'],
    'the cookie-carried HTML 2xx is not a bearer death witness',
  )
  assert.ok(h.find('broker.persona_auth.death_witness_missing'))
  assert.equal(h.find('broker.persona_auth.degraded')?.detail.persona, 'member')
})

test('carrier parity clean twin: a same-carrier witness answering alive keeps the bearer session', async t => {
  const app = carrierApp(new Set(['/api/projects']))
  const h = harness(['member'], app.route)
  t.after(h.dispose)
  for (const path of ['/api/me', '/dashboard', '/api/projects'])
    assert.equal((await h.send('member', 'GET', path)).status, 200, path)
  app.revoke()
  const mark = h.wire.length
  assert.equal((await h.send('member', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(personaProbes(h, mark, '/api/feed'), ['/api/me', '/api/projects'])
  assert.ok(h.find('broker.persona_auth.death_uncorroborated'))
  assert.equal(h.find('broker.persona_auth.degraded'), undefined)
})
