/**
 * DJ-BL3 S1 (in-process, no network, < 1s): rotatable per-round persona leases replace the session-destructive path
 * vocabulary.
 *
 * TP-1 (`variant_arm`):
 *  - an `admin_mutation` state-changing hop naming an ACTIVE prove lease's wire-attested own principal id is refused
 *    before the wire (`broker_denied`, `LANE_ISOLATION`);
 *  - a rotatable round lease whose own session dies on an arbitrary non-English route (`/abmelden`) re-mints ONCE and
 *    the retry never re-mints again;
 *  - a shared persona's cookie kill that a broker-wide re-auth silently healed (`noteRefreshed`) quarantines the route
 *    for every shared persona (`broker.session_route_quarantined`).
 * CT-1 (`clean_twin_negative_control`): an admin `GET`, an admin write to an unrelated principal, a released round and
 * a non-admin lane are admitted; a refresh with no cookie kill quarantines nothing; the half-open degraded fence lets
 * exactly ONE probe out and re-arms; a disposed run ignores late lease updates.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { PersonaSessionKeeper } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import {
  NOT_RECOVERED,
  type PersonaRecoveryOutcome,
} from '../src/server/boundary/transport/broker-reauth-recovery.ts'
import {
  createPersonaLeaseRegistry,
  type PersonaLane,
  type PersonaRoundLease,
} from '../src/server/boundary/transport/persona-round-lease.ts'
import { runPersonaSessionSentinel } from '../src/server/boundary/transport/persona-session-sentinel.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'

const ORIGIN = 'http://127.0.0.1:1'
const RUN = 'run-djbl3-s1'
const PRINCIPAL_A_ID = 'pa-7f3a9c2e'
const PRINCIPAL_B_ID = 'pb-1d4e8b60'
const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'static' }
const NO_HEADERS = { headers: {}, body: '', mediaType: 'application/json' }
const CLEARED = { ...NO_HEADERS, headers: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } }
const OK_SIGNAL = { expired: false, reason: null } as const
const EXPIRED = { expired: true, reason: 'http_401' } as const

const noTruncation = { event: () => assert.fail('no truncation') }

const persona = (handle: string): ResolvedPersona =>
  ({
    ...{ id: `p_${handle}`, handle, authKind: 'cookie', secret: `sid=${handle}-1` },
    headerName: null,
  }) as unknown as ResolvedPersona

function fakeHost() {
  let clock = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const host: CustodyHost = {
    probe: async () => 'dead',
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  return {
    host,
    all: (kind: string) => events.filter(e => e.kind === kind),
    set: (ms: number) => void (clock = ms),
  }
}

function exchange(
  handle: string,
  path: string,
  status: number,
  startedAt: number,
): CustodyExchange {
  return {
    ...{ runKey: RUN, personaKey: `${RUN}\0${handle}\0shared`, handle, persona: persona(handle) },
    ...{ origin: ORIGIN, pathAndQuery: path, template: `${ORIGIN}\0${path}\0GET`, method: 'GET' },
    ...{ mutating: false, status, startedAt, callerAuthHeaders: [] },
    wireCookies: { sent: new Map(), jarAdopts: false },
  }
}

const hop = (lane: PersonaLane | null, method: string, path: string, handle = 'admin') => ({
  ...{ runKey: RUN, handle, lane, isolated: false, method, origin: ORIGIN },
  ...{ template: `${ORIGIN}\0${path}\0${method}`, pathname: path },
})

/** `principal_a` and `principal_b` read the caller-relative identity route: each own id is wire-attested. */
function attestedCustody(): PersonaAuthCustody {
  const custody = new PersonaAuthCustody()
  for (const [handle, id] of [
    ['principal_a', PRINCIPAL_A_ID],
    ['principal_b', PRINCIPAL_B_ID],
  ] as const)
    custody.selfPrincipals.observe(
      { runKey: RUN, handle, origin: ORIGIN, pathAndQuery: '/api/me', method: 'GET', status: 200 },
      { body: JSON.stringify({ id, username: handle }), mediaType: 'application/json' },
      noTruncation,
    )
  return custody
}

const proveLease = (custody: PersonaAuthCustody, handle = 'principal_a', roundKey = 'r1:1') =>
  custody.leases.acquire({
    ...{ runKey: RUN, lane: 'prove', handle, assignmentId: 'w1', roundKey, origin: ORIGIN },
    isolatedKey: `session:w1:${roundKey}`,
  })

/** Drive the always-on sentinel exactly as the broker does; `refresh` counts re-mints / re-auths. */
async function sentinel(
  custody: PersonaAuthCustody,
  keeper: PersonaSessionKeeper,
  x: CustodyExchange,
  h: ReturnType<typeof fakeHost>,
  o: {
    readonly lease: PersonaRoundLease | null
    readonly autoReauth?: boolean
    readonly response?: typeof NO_HEADERS
    readonly refreshes: { count: number }
    readonly outcome?: PersonaRecoveryOutcome
  },
) {
  return runPersonaSessionSentinel({
    ...{ keeper, custody, exchange: x, signal: x.status === 401 ? EXPIRED : OK_SIGNAL },
    ...{ lease: o.lease, callerRevocation: false, autoReauth: o.autoReauth ?? true },
    ...{ livenessProbe: false, response: o.response ?? NO_HEADERS },
    personaHeaders: { Cookie: `sid=${x.handle}-1` },
    host: h.host,
    refresh: async (): Promise<PersonaRecoveryOutcome> => (
      o.refreshes.count++,
      o.outcome ?? { kind: 'recovered', rebuilt: { Cookie: `sid=${x.handle}-2` } }
    ),
    clearJoinedJar: () => {},
    callerSignal: undefined,
  })
}

describe('variant_arm: Tier A lane isolation', () => {
  test('an admin_mutation write naming an active prove persona principal is denied LANE_ISOLATION', () => {
    const custody = attestedCustody()
    proveLease(custody)
    for (const method of ['PATCH', 'POST', 'DELETE', 'QUERY']) {
      const denial = custody.preWireDenial(
        hop('admin_mutation', method, `/api/users/${PRINCIPAL_A_ID}`),
        {},
        0,
      )
      assert.equal(denial?.reasonCode, 'broker_denied', method)
      assert.match(denial?.message ?? '', /^LANE_ISOLATION: /, method)
      assert.match(denial?.message ?? '', /persona "principal_a"/, method)
    }
    // Anonymous admin setup hops (no persona) are lane-isolated too.
    const anon = { ...hop('admin_mutation', 'PATCH', `/api/users/${PRINCIPAL_A_ID}`), handle: null }
    assert.match(custody.preWireDenial(anon, {}, 0)?.message ?? '', /^LANE_ISOLATION: /)
    custody.disposeRun(RUN)
  })
})

describe('clean_twin_negative_control: Tier A lane isolation', () => {
  test('admin GET, an unrelated principal, other lanes and a released round are admitted', () => {
    const custody = attestedCustody()
    proveLease(custody)
    const target = `/api/users/${PRINCIPAL_A_ID}`
    assert.equal(custody.preWireDenial(hop('admin_mutation', 'GET', target), {}, 0), null)
    // principal_b is attested but holds no active prove lease.
    const other = hop('admin_mutation', 'PATCH', `/api/users/${PRINCIPAL_B_ID}`)
    assert.equal(custody.preWireDenial(other, {}, 0), null)
    for (const lane of ['prove', 'explore', null] as const)
      assert.equal(
        custody.preWireDenial(hop(lane, 'PATCH', target, 'principal_b'), {}, 0),
        null,
        String(lane),
      )
    // Another origin's prove lease never fences this origin.
    const elsewhere = { ...hop('admin_mutation', 'PATCH', target), origin: 'http://127.0.0.1:2' }
    assert.equal(custody.preWireDenial(elsewhere, {}, 0), null)
    // Round end releases the lease: the same admin write is admitted again.
    assert.equal(custody.leases.release(RUN, 'r1:1'), 1)
    assert.equal(custody.preWireDenial(hop('admin_mutation', 'PATCH', target), {}, 0), null)
    custody.disposeRun(RUN)
  })
})

describe('variant_arm: rotatable lease re-mint + shared cookie-kill quarantine', () => {
  test('a rotatable lease dying on a non-English route re-mints once; the retry never loops', async () => {
    const custody = new PersonaAuthCustody()
    const lease = proveLease(custody)
    assert.equal(lease.rotatable, true)
    assert.deepEqual(custody.leases.tierOf(RUN), { kind: 'round_isolated' })
    const keeper = new PersonaSessionKeeper({ now: () => 0 })
    const h = fakeHost()
    const refreshes = { count: 0 }
    const dead = exchange('principal_a', '/abmelden', 401, 10)
    const minted = await sentinel(custody, keeper, dead, h, { lease, refreshes })
    assert.deepEqual(minted, { kind: 'recovered', rebuilt: { Cookie: 'sid=principal_a-2' } })
    assert.equal(refreshes.count, 1, 'one fresh login generation')
    // The broker retries once with auto re-auth spent: a second death never re-mints again.
    const retry = await sentinel(custody, keeper, dead, h, { lease, refreshes, autoReauth: false })
    assert.equal(retry, null)
    assert.equal(refreshes.count, 1, 'never loops')
    custody.disposeRun(RUN)
  })

  test('a shared cookie kill that a broker re-auth silently healed quarantines the route', async () => {
    const custody = new PersonaAuthCustody()
    const keeper = new PersonaSessionKeeper({ now: () => 0 })
    const h = fakeHost()
    const refreshes = { count: 0 }
    const run = (x: CustodyExchange, response = NO_HEADERS) =>
      sentinel(custody, keeper, x, h, { lease: null, refreshes, response })
    h.set(100)
    await run(exchange('principal_a', '/api/me', 200, 100))
    h.set(200)
    await run(exchange('principal_a', '/abmelden', 200, 190), CLEARED)
    h.set(300)
    const healed = await run(exchange('principal_a', '/api/feed', 401, 290))
    assert.equal(healed?.kind, 'recovered', 'the broker-wide re-auth healed the session')
    const routes = h.all('broker.session_route_quarantined')
    assert.equal(routes.length, 1)
    assert.equal(routes[0]?.detail.template, `${ORIGIN}\0/abmelden\0GET`)
    // Every shared persona is refused the killing route before the wire; an isolated session is not.
    const replay = {
      ...hop(null, 'GET', '/abmelden', 'principal_b'),
      template: `${ORIGIN}\0/abmelden\0GET`,
    }
    const denial = custody.preWireDenial(replay, {}, 400)
    assert.equal(denial?.reasonCode, 'broker_denied')
    assert.match(denial?.message ?? '', /^Quarantined: GET /)
    assert.equal(custody.preWireDenial({ ...replay, isolated: true }, {}, 400), null)
    custody.disposeRun(RUN)
  })
})

describe('clean_twin_negative_control: rotation, refresh, fence and disposal', () => {
  test('a fixed pair never re-mints; a refresh with no cookie kill quarantines nothing', async () => {
    const custody = new PersonaAuthCustody()
    const lease = proveLease(custody)
    custody.leases.pinFixedPair(RUN, 'single_session')
    const pinned = custody.leases.lease(lease.id)
    assert.equal(pinned?.rotatable, false)
    const keeper = new PersonaSessionKeeper({ now: () => 0 })
    const h = fakeHost()
    const refreshes = { count: 0 }
    const dead = exchange('principal_a', '/abmelden', 401, 10)
    assert.equal(await sentinel(custody, keeper, dead, h, { lease: pinned, refreshes }), null)
    assert.equal(refreshes.count, 0, 'a single-session pair never logs in under its sibling')
    // Shared persona: a plain 401 healed by re-auth, no cookie kill before it.
    h.set(100)
    await sentinel(custody, keeper, exchange('principal_b', '/api/me', 200, 100), h, {
      ...{ lease: null, refreshes },
    })
    h.set(300)
    const healed = await sentinel(
      custody,
      keeper,
      exchange('principal_b', '/api/feed', 401, 290),
      h,
      {
        ...{ lease: null, refreshes },
      },
    )
    assert.equal(healed?.kind, 'recovered')
    assert.equal(h.all('broker.session_route_quarantined').length, 0)
    const replay = hop(null, 'GET', '/api/feed', 'principal_b')
    assert.equal(custody.preWireDenial(replay, {}, 400), null)
    custody.disposeRun(RUN)
  })

  test('the half-open degraded fence admits exactly ONE probe per interval and re-arms', async () => {
    const custody = new PersonaAuthCustody()
    const h = fakeHost()
    h.set(100)
    custody.observe(exchange('principal_a', '/api/me', 200, 100), NO_HEADERS, h.host)
    h.set(300)
    const dead = exchange('principal_a', '/api/feed', 401, 290)
    await custody.recover(dead, { Cookie: 'sid=principal_a-1' }, STATIC, false, h.host)
    assert.equal(h.all('broker.persona_auth.degraded').length, 1)
    const send = (now: number) =>
      custody.preWireDenial(hop(null, 'GET', '/api/items', 'principal_a'), {}, now)?.reasonCode ??
      null
    assert.equal(send(300 + 1), 'persona_degraded', 'fenced inside the interval')
    const slot = 300 + INTERVAL
    assert.equal(send(slot), null, 'the ONE half-open probe')
    assert.equal(send(slot), 'persona_degraded', 'a concurrent send stays fenced')
    assert.equal(send(slot + 1), 'persona_degraded')
    assert.equal(send(slot + INTERVAL), null, 'the next interval admits the next single probe')
    assert.equal(send(slot + INTERVAL), 'persona_degraded')
    custody.disposeRun(RUN)
  })

  test('a disposed run ignores late lease acquires and fixed-pair pins', () => {
    const registry = createPersonaLeaseRegistry()
    const lease = registry.acquire({
      ...{ runKey: RUN, lane: 'prove', handle: 'principal_a', assignmentId: 'w1' },
      ...{ roundKey: 'r1:1', origin: ORIGIN, isolatedKey: 'session:w1:r1:1' },
    })
    assert.deepEqual([...registry.activeProofHandles(RUN, ORIGIN)], ['principal_a'])
    registry.disposeRun(RUN)
    assert.equal(registry.lease(lease.id), null)
    const late = registry.acquire({ ...lease })
    assert.equal(late.id, lease.id, 'the late hop still gets its typed lease')
    assert.equal(
      registry.activeProofHandles(RUN, ORIGIN).size,
      0,
      'but the registry never retains it',
    )
    registry.pinFixedPair(RUN, 'unisolatable')
    assert.deepEqual(registry.tierOf(RUN), { kind: 'lane_isolated' })
    assert.equal(registry.release(RUN, 'r1:1'), 0)
  })
})
