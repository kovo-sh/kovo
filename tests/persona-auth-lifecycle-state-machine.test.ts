/**
 * Persona auth lifecycle state machine (pure transitions + in-process real `RequestBroker` over a table-driven
 * transport, no network, <5s):
 *
 * - Transition: ONE state per login with a pure transition. Every heal of a degraded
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
import test, { after } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  type PersonaAuthHealthEvent,
  personaAuthHealthFeed,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  EndedBy,
  Login,
  loginIn,
  loginMachine,
  On,
  riddenLoginOf,
} from '../src/server/boundary/transport/login-machine.ts'
import { wireCarrierSignature } from '../src/server/boundary/transport/persona-auth-lifecycle.ts'
import { degradedFenceDecision } from '../src/server/boundary/transport/persona-degraded-fence.ts'
import type { WireSessionCookies } from '../src/server/boundary/transport/persona-death-attribution.ts'
import { brokerSessionHandle } from '../src/server/broker-session-isolation.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realRunStore } from './helpers/real-run-store.ts'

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
  const health: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(runId, e => void health.push(e))
  const { store: storage, events } = realRunStore(after, { runs: [runId], expectNoCanary: true })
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
    roundId: string | null = null,
  ) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId } as const,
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
  const find = (kind: string) => events(kind)[0]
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

const START: Login = Login.SigningIn()
/** The state after `event`; the very same one when the event says nothing in it. */
const next = (state: Login, event: On): Login => {
  const step = loginMachine.decide(state, event)
  if (step === 'ignore') return state
  return 'to' in step ? step.to : assert.fail('no event of a login is refused')
}
const generationOf = (state: Login) => loginIn(state).generation
const { shared_session, isolated_relogin } = EndedBy

test('transition fuzz: every heal advances the generation; degrades never reuse a published generation', () => {
  const rand = lcg(20261211)
  for (let run = 0; run < 200; run += 1) {
    let state: Login = START
    let at = 0
    const alerts: Array<{ kind: 'degraded' | 'healed'; generation: number }> = []
    for (let step = 0; step < 40; step += 1) {
      at += 1
      const events = [
        On.Died({ by: shared_session, at }),
        On.Died({ by: isolated_relogin, at }),
        On.FenceRaised({ at }),
        On.FenceLifted(),
        On.NewLogin({ began: at, at, generation: rand() < 0.3 ? step : 0 }),
        On.AccountServed(),
        On.PageServed({ at }),
        On.CookieCleared({ at }),
      ]
      const event = events[Math.floor(rand() * events.length)] ?? assert.fail()
      const prev: Login = state
      state = next(prev, event)
      assert.ok(generationOf(state) >= generationOf(prev), 'generation never decreases')
      if (prev.kind !== 'Ended' && state.kind === 'Ended')
        alerts.push({ kind: 'degraded', generation: generationOf(state) })
      if (prev.kind === 'Ended' && state.kind !== 'Ended') {
        assert.ok(
          generationOf(state) > generationOf(prev),
          'a heal strictly advances the generation',
        )
        alerts.push({ kind: 'healed', generation: generationOf(state) })
      }
      if (event.kind === 'AccountServed') assert.equal(loginIn(state).since, loginIn(prev).since)
      if (event.kind !== 'NewLogin') assert.equal(loginIn(state).began, loginIn(prev).began)
    }
    const degradedGens = alerts.filter(a => a.kind === 'degraded').map(a => a.generation)
    assert.equal(new Set(degradedGens).size, degradedGens.length, 'one degrade per generation')
    for (let i = 1; i < alerts.length; i += 1)
      assert.notEqual(alerts[i]!.kind, alerts[i - 1]!.kind, 'alerts alternate degraded/healed')
  }
})

test('an isolated heal only heals an isolated-relogin degrade; a shared death needs a credential heal', () => {
  const shared = next(START, On.Died({ by: shared_session, at: 5 }))
  assert.equal(next(shared, On.AccountServed()), shared)
  const healed = next(shared, On.NewLogin({ began: 3, at: 9, generation: 0 }))
  const login = { began: 3, since: 9, generation: 1, staleBefore: -Infinity, suspects: [] }
  assert.deepEqual(healed, Login.SignedIn({ login }))
  // A pool rotation further ahead wins (the custody never republishes a generation behind the pool).
  const pooled = next(healed, On.NewLogin({ began: 4, at: 10, generation: 4 }))
  assert.equal(generationOf(pooled), 4)
})

test('fence: armed only on a degraded state, lifted by an isolated re-login, half-open on the interval', () => {
  const kindOf = (state: Login, now: number) => degradedFenceDecision(state, 'owner', now).kind
  assert.equal(kindOf(START, 0), 'admitted')
  // A fence transition on an authenticated persona is a no-op (an armed authenticated fence is unrepresentable).
  const rearmed = next(START, On.FenceRaised({ at: 1 }))
  assert.equal(rearmed, START)
  const degraded = next(START, On.Died({ by: isolated_relogin, at: 100 }))
  const fenced = degradedFenceDecision(degraded, 'owner', 100)
  assert.match(fenced.kind === 'fenced' ? fenced.message : '', /^persona_degraded: persona "owner"/)
  assert.equal(kindOf(degraded, 100 + INTERVAL), 'half_open_probe', 'half-open probe slot')
  const lifted = next(degraded, On.FenceLifted())
  assert.equal(lifted.kind, 'Ended')
  assert.equal(kindOf(lifted, 100), 'admitted')
})

const SUSPECT = {
  ...{ personaKey: 'run\0owner\0shared', handle: 'owner', method: 'POST', template: '/api/save' },
  ...{ at: 7, pathname: '/api/save', exchangeSeq: 1 },
}
/** Every suspect there is, each filed at `7`. */
const suspected = (state: Login) =>
  [
    { ...SUSPECT, by: 'write' as const },
    { ...SUSPECT, by: 'principal' as const },
    { ...SUSPECT, by: 'cookie' as const, effect: 'cleared' as const, pathAndQuery: '/bye' },
  ].reduce((s, suspect) => next(s, On.Suspected({ suspect })), state)

test('a new login ends all that belonged to the one before, in every state', () => {
  const signedIn = suspected(START)
  const inDoubt = next(signedIn, On.CookieCleared({ at: 8 }))
  const ended = next(signedIn, On.Died({ by: shared_session, at: 8 }))
  const both = next(inDoubt, On.Died({ by: shared_session, at: 9 }))
  assert.deepEqual(
    [signedIn, inDoubt, ended, both].map(s => s.kind),
    ['SignedIn', 'InDoubt', 'Ended', 'Ended'],
  )
  for (const state of [signedIn, inDoubt, ended, both]) {
    const renewed = next(state, On.NewLogin({ began: 4, at: 20, generation: 0 }))
    const wasCleared = state === inDoubt || state === both
    const staleBefore = wasCleared ? 20 : -Infinity
    const login = { began: 4, since: 20, generation: 1, staleBefore, suspects: [] }
    assert.deepEqual(renewed, Login.SignedIn({ login }))
    // Only a login whose cookie the app had cleared makes late answers worthless.
    assert.equal(riddenLoginOf(renewed, 19), wasCleared ? 'superseded_jar' : 'live')
    assert.equal(riddenLoginOf(renewed, 20), 'live')
  }
})

test('the page of a dead login serves it again: the same login lives, and a cleared cookie stays in doubt', () => {
  const dead = next(suspected(START), On.Died({ by: shared_session, at: 8 }))
  const healed = next(dead, On.PageServed({ at: 20 }))
  assert.equal(healed.kind, 'SignedIn')
  assert.equal(loginIn(healed).began, 0, 'no new login')
  // It outlived its own writes; what cleared the cookie, or changed the account, may still end it.
  const left = loginIn(healed).suspects.map(s => s.by)
  assert.deepEqual(left, ['principal', 'cookie'])

  const cleared = next(next(dead, On.CookieCleared({ at: 9 })), On.PageServed({ at: 20 }))
  assert.equal(cleared.kind, 'InDoubt')
  assert.equal(riddenLoginOf(cleared, 30), 'dead_jar')
  assert.equal(next(cleared, On.Retried({ at: 31 })).kind, 'SignedIn')
  const signedIn = next(dead, On.NewLogin({ began: 4, at: 15, generation: 0 }))
  assert.equal(next(signedIn, On.PageServed({ at: 20 })), signedIn, 'it is said of another login')
  const unproven = next(START, On.CookieCleared({ at: 9 }))
  assert.equal(next(unproven, On.Retried({ at: 31 })), unproven)
})

test('an answer only the account gets clears the suspects from before its request, and no later one', () => {
  const all = ['cookie', 'write', 'principal'] as const
  const left = (sentAt: number, of: readonly (typeof all)[number][]) =>
    loginIn(next(suspected(START), On.Served({ sentAt, of }))).suspects.length
  assert.deepEqual([left(6, all), left(7, all), left(8, all), left(8, ['cookie'])], [3, 3, 0, 2])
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
  assert.equal(h.events('broker.persona_auth.degraded').length, 2)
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

test('a 403 on a login found dead is no evidence', async t => {
  let dead = false
  const h = harness(['member'], r =>
    !dead ? { status: 200 } : { status: r.path === '/api/admin' ? 403 : 401 },
  )
  t.after(h.dispose)
  await h.send('member', 'GET', '/api/me')
  dead = true
  await h.send('member', 'GET', '/api/me')
  assert.equal(h.events('broker.persona_auth.degraded').length, 1)
  h.advance(INTERVAL + 1)
  const refused = await h.send('member', 'GET', '/api/admin')
  assert.equal(refused.status, 403)
  assert.equal(refused.evidenceInvalid, 'stale_generation')
})

test('TP twin: what a dead login is still served, and the answer that heals it, stay evidence', async t => {
  let dead = false
  const h = harness(['member'], r => ({ status: dead && r.path !== '/api/news' ? 401 : 200 }))
  t.after(h.dispose)
  await h.send('member', 'GET', '/api/me')
  dead = true
  await h.send('member', 'GET', '/api/me')
  for (const path of ['/api/news', '/api/me']) {
    h.advance(INTERVAL + 1)
    dead = path === '/api/news'
    const served = await h.send('member', 'GET', path)
    assert.deepEqual([served.status, served.evidenceInvalid], [200, undefined], path)
  }
  assert.equal(h.events('broker.persona_auth.healed').length, 1)
})

test('with the fence lifted by an isolated login, every refusal of the dead shared one is no evidence', async t => {
  let dead = false
  const h = harness(['member'], (r, isolated) => {
    if (isolated.has(r.token)) return { status: r.path === '/api/admin' ? 403 : 200 }
    if (!dead && r.token !== '') return { status: 200 }
    return { status: r.path === '/api/admin' ? 403 : 401 }
  })
  t.after(h.dispose)
  await h.send('member', 'GET', '/api/me')
  await h.send('member', 'GET', '/api/me', 'round-1')
  dead = true
  await h.send('member', 'GET', '/api/me')
  h.mint.live.clear()
  h.advance(INTERVAL + 1)
  assert.equal((await h.send('member', 'GET', '/api/me', 'round-1')).status, 200)
  for (let hop = 0; hop < 2; hop += 1) {
    const refused = await h.send('member', 'GET', '/api/admin')
    assert.deepEqual([refused.status, refused.evidenceInvalid], [403, 'stale_generation'])
  }
  const own = await h.send('member', 'GET', '/api/admin', 'round-1')
  assert.deepEqual([own.status, own.evidenceInvalid], [403, undefined], 'its own login lives')
})

test('the refusal that finds a login dead still voids what the round was served before it', async t => {
  let dead = false
  const h = harness(['member'], r => ({
    status: r.path === '/api/news' || (!dead && r.token !== '') ? 200 : 401,
  }))
  t.after(h.dispose)
  await h.send('member', 'GET', '/api/me')
  dead = true
  const served = await h.send('member', 'GET', '/api/news', undefined, 'round-1')
  const refused = await h.send('member', 'GET', '/api/me', undefined, 'round-1')
  assert.equal(h.events('broker.persona_auth.degraded').length, 1)
  assert.deepEqual([refused.status, refused.evidenceInvalid], [401, 'stale_generation'])
  const at = served.personaSession?.answeredAt ?? assert.fail('the serve is not stamped')
  const gaps = refused.personaSession?.gaps ?? []
  assert.ok(
    gaps.some(({ after, until }) => after < at && at <= until),
    JSON.stringify(gaps),
  )
})
