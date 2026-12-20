/**
 * Persona auth lifecycle state machine (in-process, no network, <5s):
 *
 * - Transition: ONE `authenticated | degraded` ADT per persona with a pure transition. Every heal of a degraded
 *   persona (shared credential heals and isolated re-login heals alike) strictly advances the generation, so a
 *   degrade -> heal -> degrade sequence never republishes a stale `(persona, generation)` health pair; an isolated
 *   heal never moves the stale-generation credential clock; a fence is armed only on a degraded state.
 * - Death attribution: a confirmed death after another persona's accepted mutation naming the dead persona's own
 *   attested principal is attributed to that exchange on the board reason and flags declared privileges stale; a
 *   mutation of a peer principal is never blamed (clean twin).
 * - Carrier parity: death corroboration only trusts a witness whose `2xx` rode the SAME wire credential carrier as
 *   the failed exchange, so a revoked API bearer is never kept alive by an HTML route a jar cookie authenticates.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaAuthHealthEvent,
  personaAuthHealthFeed,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  INITIAL_PERSONA_AUTH_STATE,
  PersonaAuthLifecycle,
  type PersonaAuthState,
  type PersonaAuthTransition,
  transitionPersonaAuth,
  wireCarrierSignature,
} from '../src/server/boundary/transport/persona-auth-lifecycle.ts'
import { degradedFenceDecision } from '../src/server/boundary/transport/persona-degraded-fence.ts'
import type { WireSessionCookies } from '../src/server/boundary/transport/persona-death-attribution.ts'

const ORIGIN = 'http://127.0.0.1:1'
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
const NO_COOKIES: WireSessionCookies = { sent: new Map(), jarAdopts: false }
const JAR_COOKIES: WireSessionCookies = { sent: new Map([['sid', 's1']]), jarAdopts: true }
const JSON_EMPTY = { headers: {}, body: '', mediaType: 'application/json' }
const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'

function fakeHost(verdicts: Verdict[] = []) {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  const find = (kind: string) => events.find(e => e.kind === kind)
  return { host, events, probed, find, set: (ms: number) => void (clock = ms) }
}

const bearer = (handle: string): ResolvedPersona =>
  ({
    ...{ id: `p_${handle}`, handle, roleLabel: handle, originAllowlist: [ORIGIN] },
    ...{ authKind: 'bearer', headerName: null, secret: `Bearer tok_${handle}`, canaryMarkers: [] },
  }) as ResolvedPersona

function exchange(
  run: string,
  p: ResolvedPersona,
  pathAndQuery: string,
  status: number,
  startedAt: number,
  method = 'GET',
  wireCookies: WireSessionCookies = NO_COOKIES,
  template = pathAndQuery,
): CustodyExchange {
  return {
    ...{ runKey: run, personaKey: `${run}\0${p.handle}\0shared`, handle: p.handle, persona: p },
    ...{ origin: ORIGIN, pathAndQuery, template, method },
    ...{ mutating: method !== 'GET', status, startedAt, wireCookies, callerAuthHeaders: [] },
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

test('lifecycle: degrade -> isolated heal -> degrade publishes distinct (kind, persona, generation) triples', t => {
  const run = 'run-lifecycle-feed'
  const seen: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(run, e => void seen.push(e))
  const lifecycle = new PersonaAuthLifecycle()
  t.after(() => (unsubscribe(), lifecycle.disposeRun(run)))
  const { host, events } = fakeHost()
  const x = { runKey: run, personaKey: `${run}\0owner\0shared`, handle: 'owner' }
  const d = { source: 'isolated_relogin', reason: 'isolated_relogin_failed' } as const
  lifecycle.degrade(x, d, null, {}, host)
  lifecycle.degrade(x, d, null, {}, host) // already degraded: re-arm only, no second publish
  lifecycle.heal(x, 'isolated_relogin', { kind: 'isolated_healed' }, host)
  lifecycle.degrade(x, d, null, {}, host)
  const triples = seen.map(e => `${e.kind}:${e.persona}:${e.generation}`)
  assert.deepEqual(triples, ['degraded:owner:0', 'healed:owner:1', 'degraded:owner:1'])
  assert.equal(new Set(triples).size, triples.length)
  assert.equal(events.filter(e => e.kind === 'broker.persona_auth.degraded').length, 2)
  assert.equal(
    lifecycle.state(x.personaKey).credentialAt,
    null,
    'an isolated heal keeps the credential clock',
  )
})

/** Member + admin read the caller-relative `/api/me`: the member's own principal id (3) is attested. */
function attestMember(run: string, custody: PersonaAuthCustody, host: CustodyHost) {
  const member = bearer('member')
  const admin = bearer('admin')
  const me = (id: number) => ({
    headers: {},
    body: JSON.stringify({ id }),
    mediaType: 'application/json',
  })
  custody.observe(exchange(run, member, '/api/me', 200, 10), me(3), host)
  custody.observe(exchange(run, admin, '/api/me', 200, 11), me(1), host)
  return { member, admin }
}

test('a death after another persona mutates the dead persona own principal is attributed + privileges stale', async t => {
  const run = 'run-principal-attribution'
  const seen: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(run, e => void seen.push(e))
  const custody = new PersonaAuthCustody()
  t.after(() => (unsubscribe(), custody.disposeRun(run)))
  const { host, find, set } = fakeHost(['dead'])
  const { member, admin } = attestMember(run, custody, host)
  set(20)
  const put = exchange(
    run,
    admin,
    '/api/users/3/password',
    200,
    20,
    'PUT',
    NO_COOKIES,
    '/api/users/:id/password',
  )
  custody.observe(put, JSON_EMPTY, host)
  set(30)
  await custody.recover(exchange(run, member, '/api/feed', 401, 30), {}, STATIC, false, host)
  const stale = find('broker.persona_auth.declared_privileges_stale')
  assert.equal(stale?.detail.persona, 'member')
  assert.equal(stale?.detail.blamedPersona, 'admin')
  assert.equal(stale?.detail.template, '/api/users/:id/password')
  const degraded = seen.find(e => e.kind === 'degraded')
  assert.ok(degraded?.kind === 'degraded')
  assert.match(
    degraded.reason,
    /caused_by=exchange#\d+ PUT \/api\/users\/:id\/password \(persona admin\)/,
  )
  assert.match(degraded.reason, /declared_privileges=stale$/)
  const causing = find('broker.persona_auth.degraded')?.detail.causingExchangeSeq
  assert.equal(typeof causing, 'number')
})

test('clean twin: a mutation of a PEER principal never attributes the death nor flags privileges stale', async t => {
  const run = 'run-principal-attribution-twin'
  const seen: PersonaAuthHealthEvent[] = []
  const unsubscribe = personaAuthHealthFeed.subscribe(run, e => void seen.push(e))
  const custody = new PersonaAuthCustody()
  t.after(() => (unsubscribe(), custody.disposeRun(run)))
  const { host, find, set } = fakeHost(['dead'])
  const { member, admin } = attestMember(run, custody, host)
  set(20)
  const put = exchange(
    run,
    admin,
    '/api/users/9/password',
    200,
    20,
    'PUT',
    NO_COOKIES,
    '/api/users/:id/password',
  )
  custody.observe(put, JSON_EMPTY, host)
  set(30)
  await custody.recover(exchange(run, member, '/api/feed', 401, 30), {}, STATIC, false, host)
  assert.equal(find('broker.persona_auth.declared_privileges_stale'), undefined)
  const degraded = seen.find(e => e.kind === 'degraded')
  assert.ok(degraded?.kind === 'degraded')
  assert.doesNotMatch(degraded.reason, /caused_by|declared_privileges/)
  assert.equal(find('broker.persona_auth.degraded')?.detail.causingExchangeSeq, null)
})

test('carrier parity: a revoked bearer is never corroborated alive by a jar-cookie HTML route', async t => {
  const run = 'run-carrier-parity'
  const custody = new PersonaAuthCustody()
  t.after(() => custody.disposeRun(run))
  const p = bearer('member')
  assert.equal(wireCarrierSignature(null, NO_COOKIES), 'none')
  // The HTML route would answer `alive` on the jar cookie: it must never be probed as the bearer's witness.
  const { host, probed, find } = fakeHost(['dead', 'alive'])
  custody.observe(exchange(run, p, '/api/me', 200, 10), JSON_EMPTY, host)
  custody.observe(exchange(run, p, '/dashboard', 200, 20, 'GET', JAR_COOKIES), JSON_EMPTY, host)
  await custody.recover(exchange(run, p, '/api/feed', 401, 30), {}, STATIC, false, host)
  assert.deepEqual(probed, ['/api/me'], 'the cookie-carried HTML 2xx is not a bearer death witness')
  assert.ok(find('broker.persona_auth.death_witness_missing'))
  assert.equal(find('broker.persona_auth.degraded')?.detail.persona, 'member')
})

test('carrier parity clean twin: a same-carrier witness answering alive keeps the bearer session', async t => {
  const run = 'run-carrier-parity-twin'
  const custody = new PersonaAuthCustody()
  t.after(() => custody.disposeRun(run))
  const p = bearer('member')
  const { host, probed, find } = fakeHost(['dead', 'alive'])
  custody.observe(exchange(run, p, '/api/me', 200, 10), JSON_EMPTY, host)
  custody.observe(exchange(run, p, '/dashboard', 200, 15, 'GET', JAR_COOKIES), JSON_EMPTY, host)
  custody.observe(exchange(run, p, '/api/projects', 200, 20), JSON_EMPTY, host)
  await custody.recover(exchange(run, p, '/api/feed', 401, 30), {}, STATIC, false, host)
  assert.deepEqual(probed, ['/api/me', '/api/projects'])
  assert.ok(find('broker.persona_auth.death_uncorroborated'))
  assert.equal(find('broker.persona_auth.degraded'), undefined)
})
