/**
 * C100 M3 (F0-B): the host-computed lock-free `IsolationWitness`. A proof round's origin isolation is a total host
 * function of its declared oracle (claim) and each hop's host plant provenance (`hostIsolationOf`), never a model
 * choice:
 *  - 8 concurrent workers on ONE origin whose hops witness `token_unique` / `twin_key_isolated` /
 *    `fresh_jar_generation` all reach the transport together (8 in flight at once) with zero barrier lock wait and
 *    `coding_prove.quiesce.lock_free_admitted === 8`; an `origin_subspan` negative control still serializes;
 *  - an `origin_subspan` round yields its exclusive hold across a broker throttle sleep and before its `afterEach`
 *    cleanups (a foreign exclusive acquisition is granted inside both waits), while a quiet-window round keeps its
 *    hold through both (its kernel window spans the round);
 *  - no ms / retry-count cap is introduced: every wait is the broker's own throttle hint or the test's own gate.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { CANONICAL_PROVE_ORACLES } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  armQuietWindowAtRoundOpen,
  FRESH_JAR_GENERATION_HOP,
  hopPlantOf,
  hostIsolationOf,
  isolationClaimOf,
  UNPLANTED_HOP,
  type HopPlantProvenance,
} from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { roundHopQuiesceOf } from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4317'
const LOCK_FREE = 'coding_prove.quiesce.lock_free_admitted'
const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
]

let runSeq = 0
const newBarrier = (): OriginQuiesceBarrier =>
  new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000 }).forRun(
    `iw-${(runSeq += 1)}`,
  )

const settledWithin = <T>(p: Promise<T>, ms: number) =>
  Promise.race([
    p.then(
      () => 'settled' as const,
      () => 'settled' as const,
    ),
    new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), ms)),
  ])

const PLANTED_TWIN: HopPlantProvenance = hopPlantOf(
  [{ handle: 'h1', kind: 'victimCanary', mintedInExchangeId: 'ex-1' }],
  new Set(['h1']),
  new Set(['h1']),
)

describe('isolation claim: a total host function of the declared oracle', () => {
  it('maps every route family to its claim (quiet window / token unique / plant scoped / origin bound)', () => {
    const kinds = (names: readonly string[]) => names.map(n => isolationClaimOf(n).kind)
    assert.deepEqual(isolationClaimOf('cross_tenant_read'), {
      kind: 'quiet_window',
      hold: 'exclusive_prove',
    })
    assert.deepEqual(isolationClaimOf('anti_abuse_parity'), {
      kind: 'quiet_window',
      hold: 'exclusive_burst',
    })
    const quiet = [
      'intra_tenant_rbac',
      'field_scope_rls',
      'self_role_grant',
      'tenancy_handle_squat',
    ]
    assert.deepEqual(
      kinds(quiet),
      quiet.map(() => 'quiet_window'),
    )
    const token = [
      'compute_expr',
      'egress_exfil',
      'blind_exec_sentinel',
      'file_boundary',
      'xss_stored',
      'header_contract',
      'oob_custody',
    ]
    assert.deepEqual(
      kinds(token),
      token.map(() => 'token_unique'),
    )
    const plant = [
      'auth_state_machine',
      'serial_twin_race',
      'signed_url_upload_policy',
      'missing_authentication',
      'auth_bypass',
    ]
    assert.deepEqual(
      kinds(plant),
      plant.map(() => 'plant_scoped'),
    )
    const bound = ['query_differential', 'timing_dose', 'no_such_oracle']
    assert.deepEqual(
      kinds(bound),
      bound.map(() => 'origin_bound'),
    )
    for (const name of CANONICAL_PROVE_ORACLES) assert.ok(isolationClaimOf(name).kind, name)
  })

  it('hostIsolationOf: plant provenance only frees plant-scoped / origin-bound hops it witnesses', () => {
    const of = (oracle: string, plant: HopPlantProvenance) =>
      hostIsolationOf(isolationClaimOf(oracle), plant).kind
    assert.equal(of('compute_expr', UNPLANTED_HOP), 'token_unique')
    assert.equal(of('serial_twin_race', PLANTED_TWIN), 'twin_key_isolated')
    assert.equal(of('serial_twin_race', UNPLANTED_HOP), 'origin_subspan')
    assert.equal(of('auth_state_machine', FRESH_JAR_GENERATION_HOP), 'fresh_jar_generation')
    assert.equal(of('query_differential', FRESH_JAR_GENERATION_HOP), 'fresh_jar_generation')
    // A boolean differential compares shared state: a twin key never frees its hops.
    assert.equal(of('query_differential', PLANTED_TWIN), 'origin_subspan')
    // A quiet window covers the round's setup traffic whatever the hop plants.
    assert.equal(of('cross_tenant_write', PLANTED_TWIN), 'quiet_window')
    assert.equal(of('cross_tenant_write', FRESH_JAR_GENERATION_HOP), 'quiet_window')
  })

  it('hopPlantOf: planted URL twin keys and fresh victim plant writes only', () => {
    const planted = { handle: 'p', kind: 'victimCanary' as const, mintedInExchangeId: 'ex-1' }
    const fresh = { handle: 'f', kind: 'victimCanary' as const, mintedInExchangeId: undefined }
    const mutation = { handle: 'm', kind: 'mutationCanary' as const, mintedInExchangeId: undefined }
    const canaries = [planted, fresh, mutation]
    const kind = (url: string[], used: string[]) =>
      hopPlantOf(canaries, new Set(url), new Set([...url, ...used])).kind
    assert.equal(kind(['p'], ['m']), 'planted_twin_key', 'URL addresses a planted twin key')
    assert.equal(kind(['f'], []), 'unplanted', 'URL addresses a canary no write planted yet')
    assert.equal(kind(['p', 'x'], []), 'unplanted', 'URL also addresses a non-canary handle')
    assert.equal(kind([], ['f']), 'planted_twin_key', 'a fresh victim plant write')
    assert.equal(kind([], ['f', 'm']), 'unplanted', 'a write carrying a mutation canary')
    assert.equal(kind([], ['p']), 'unplanted', 'a re-sent planted canary is no fresh plant')
    assert.equal(kind([], []), 'unplanted')
  })
})

/**
 * One worker's round seam (only the fields admission reads). `lockWait.ms` sums the time its round spent queued on
 * exclusive origin lock acquisitions (`acquired` lists them): exactly 0 when the round never asks for a lock.
 */
function workerRound(barrier: OriginQuiesceBarrier, worker: string, counters: Map<string, number>) {
  const port = barrierQuiescePort(barrier, worker)
  if (port.kind !== 'bound') throw new Error('bound port expected')
  const acquired: string[] = []
  const lockWait = { ms: 0 }
  const core = {
    originQuiesce: {
      ...port,
      acquire: (...a: Parameters<typeof port.acquire>) => {
        acquired.push(a[0])
        const startedAt = performance.now()
        return port.acquire(...a).finally(() => (lockWait.ms += performance.now() - startedAt))
      },
    },
    targetOrigin: ORIGIN,
    allowedOrigins: new Set([ORIGIN]),
    evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
    roundLeases: new Map(),
    roundQuietWindows: new Map(),
    roundIsolation: new Map(),
    fsSentinelHolds: new Map(),
    onCounter: (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  } as unknown as ProveHostCore
  const state = {
    explore: false,
    session: `round-${worker}`,
    clock: new ProveRoundClock(liveHostRuntime),
    signal: new AbortController().signal,
    caller: { kind: 'run_session' as const },
  }
  return { core, state, acquired, lockWait }
}

/** The transport's barrier entry of a `hop_lease` admission (as the broker does): a mutating hop on its own lease. */
async function enterMutatingHop(barrier: OriginQuiesceBarrier, worker: string) {
  const token = barrier.openLease({ origin: ORIGIN, workerId: `${worker}:hop` })
  const hop = await barrier.enterHop({
    ...{ origin: ORIGIN, leaseToken: token, workerId: `${worker}:hop`, signal: null },
    mode: 'EXPLORE_MUTATION',
  })
  return () => (hop.release(), barrier.releaseLease(token))
}

describe('F0-B: 8 lock-free workers on one origin run in parallel', () => {
  it('token_unique / twin_key_isolated / fresh_jar_generation: 8 in flight, zero lock wait, 8 admitted', async () => {
    const barrier = newBarrier()
    const counters = new Map<string, number>()
    const workers: readonly (readonly [string, HopPlantProvenance])[] = [
      ['compute_expr', UNPLANTED_HOP],
      ['egress_exfil', UNPLANTED_HOP],
      ['header_contract', UNPLANTED_HOP],
      ['oob_custody', UNPLANTED_HOP],
      ['serial_twin_race', PLANTED_TWIN],
      ['missing_authentication', PLANTED_TWIN],
      ['auth_state_machine', FRESH_JAR_GENERATION_HOP],
      ['query_differential', FRESH_JAR_GENERATION_HOP],
    ]
    let inFlight = 0
    let maxInFlight = 0
    let openGate!: () => void
    const allInFlight = new Promise<void>(resolve => (openGate = resolve))
    const rounds = workers.map((_, i) => workerRound(barrier, `w${i}`, counters))
    const waits = await Promise.all(
      workers.map(async ([oracle, plant], i) => {
        const { core, state } = rounds[i]!
        armQuietWindowAtRoundOpen(core, state, oracle)
        const admission = await roundHopQuiesceOf(
          core,
          state,
          ORIGIN,
          state.signal,
          plant,
          CANONICAL_DIAL,
        )
        assert.equal(admission.kind, 'hop_lease', oracle)
        const release = await enterMutatingHop(barrier, `w${i}`)
        maxInFlight = Math.max(maxInFlight, (inFlight += 1))
        if (inFlight === workers.length) openGate()
        // The test's own gate: every worker stays on the wire until all 8 are (a lock would deadlock it).
        const opened = await settledWithin(allInFlight, 1_000)
        release()
        inFlight -= 1
        assert.equal(opened, 'settled', `${oracle}: the 8 workers never overlapped`)
        return rounds[i]!.lockWait.ms
      }),
    )
    assert.equal(maxInFlight, 8, 'all 8 mutating hops were in flight together')
    assert.deepEqual(
      waits,
      workers.map(() => 0),
      'lockWaitMs === 0 for every worker',
    )
    assert.equal(counters.get(LOCK_FREE), 8)
    assert.equal(counters.get(`${LOCK_FREE}.token_unique`), 4)
    assert.equal(counters.get(`${LOCK_FREE}.twin_key_isolated`), 2)
    assert.equal(counters.get(`${LOCK_FREE}.fresh_jar_generation`), 2)
    assert.deepEqual(
      rounds.flatMap(r => r.acquired),
      [],
      'no exclusive origin acquisition at all',
    )
    barrier.dispose()
  })

  it('negative control: unplanted singleton hops take origin_subspan and serialize on the origin', async () => {
    const barrier = newBarrier()
    const counters = new Map<string, number>()
    const first = workerRound(barrier, 'a', counters)
    const second = workerRound(barrier, 'b', counters)
    armQuietWindowAtRoundOpen(first.core, first.state, 'serial_twin_race')
    armQuietWindowAtRoundOpen(second.core, second.state, 'query_differential')
    const a = await roundHopQuiesceOf(
      first.core,
      first.state,
      ORIGIN,
      first.state.signal,
      UNPLANTED_HOP,
      CANONICAL_DIAL,
    )
    assert.equal(a.kind, 'round_lease')
    if (a.kind !== 'round_lease') return
    assert.equal(barrier.snapshotLease(a.leaseToken).holdsExclusive, true)
    // A foreign PASSIVE_READ still passes the standard exclusive_prove hold.
    const read = barrier.openLease({ origin: ORIGIN, workerId: 'reader' })
    const readHop = await barrier.enterHop({
      ...{ origin: ORIGIN, leaseToken: read, workerId: 'reader', signal: null },
      mode: 'PASSIVE_READ',
    })
    readHop.release()
    barrier.releaseLease(read)
    const b = roundHopQuiesceOf(
      second.core,
      second.state,
      ORIGIN,
      second.state.signal,
      UNPLANTED_HOP,
      CANONICAL_DIAL,
    )
    assert.equal(await settledWithin(b, 50), 'pending', 'the second origin_subspan round waits')
    barrier.releaseLease(a.leaseToken)
    const granted = await b
    assert.equal(granted.kind, 'round_lease')
    assert.ok(
      second.lockWait.ms > 0,
      `the second round queued on the lock (${second.lockWait.ms}ms)`,
    )
    if (granted.kind === 'round_lease') barrier.releaseLease(granted.leaseToken)
    assert.equal(counters.get(LOCK_FREE), undefined, 'nothing was admitted lock-free')
    assert.equal(counters.get('coding_prove.quiesce.origin_subspan_requested'), 2)
    barrier.dispose()
  })
})

/** A prove host on `barrier` whose fake transport records every hop's lease token (and may throttle the first). */
function proveHost(barrier: OriginQuiesceBarrier, opts: { readonly throttleFirst: boolean }) {
  const counters = new Map<string, number>()
  const sends: Array<{
    readonly method: string
    readonly leaseToken: string | undefined
    readonly at: number
  }> = []
  let throttled = false
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `iw-host-${(runSeq += 1)}`,
    targetOrigin: ORIGIN,
    personas: attestedPersonas(PERSONAS),
    originQuiesce: barrierQuiescePort(barrier, 'prover'),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona: string, req: RuntimeHttpRequest) => {
      sends.push({ method: req.method, leaseToken: req.leaseToken, at: performance.now() })
      if (opts.throttleFirst && !throttled) {
        throttled = true
        throw new BrokerThrottled(ORIGIN, 150, 'test cooldown')
      }
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  return { host, counters, sends }
}

/** A foreign worker's exclusive acquisition, released at once on grant; resolves to its grant time. */
const foreignExclusive = (barrier: OriginQuiesceBarrier): Promise<number> =>
  barrier
    .acquireHoldLease({
      origin: ORIGIN,
      workerId: 'foreign',
      signal: null,
      hold: 'exclusive_prove',
    })
    .then(token => (barrier.releaseLease(token), performance.now()))

describe('origin_subspan releases its hold across non-burst waits', () => {
  const SCRIPT = `await kovo.user('alice').fetch('/api/items', { method: 'POST', json: {} })`

  it('a throttle sleep: the hold is yielded, a foreign exclusive is granted inside the sleep, then re-acquired', async () => {
    const barrier = newBarrier()
    const { host, counters, sends } = proveHost(barrier, { throttleFirst: true })
    let foreign: Promise<number> | undefined
    const round = host.runProofScript({
      oracle: 'query_differential',
      timeoutMs: 3_000,
      script: SCRIPT,
    })
    while (sends.length === 0) await new Promise(resolve => setImmediate(resolve))
    foreign = foreignExclusive(barrier)
    await round
    const grantedAt = await foreign
    const [throttledHop, retried] = sends
    assert.ok(throttledHop?.leaseToken && retried?.leaseToken, JSON.stringify(sends))
    assert.ok(grantedAt < retried.at, 'the foreign exclusive hold was granted during the sleep')
    assert.notEqual(retried.leaseToken, throttledHop.leaseToken, 'a fresh hold after the sleep')
    assert.equal(counters.get('coding_prove.quiesce.lease_yielded.throttle'), 1)
    barrier.dispose()
  })

  it('control: a quiet-window round keeps its hold through the throttle sleep', async () => {
    const barrier = newBarrier()
    const { host, counters, sends } = proveHost(barrier, { throttleFirst: true })
    const round = host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 3_000,
      script: SCRIPT,
    })
    while (sends.length === 0) await new Promise(resolve => setImmediate(resolve))
    const foreign = foreignExclusive(barrier)
    await round
    const grantedAt = await foreign
    const [throttledHop, retried] = sends
    assert.ok(retried && grantedAt > retried.at, 'the foreign hold waited for the round')
    assert.equal(retried.leaseToken, throttledHop?.leaseToken)
    assert.equal(counters.get('coding_prove.quiesce.lease_yielded.throttle'), undefined)
    barrier.dispose()
  })

  it('afterEach cleanups: an origin_subspan round releases before them, a quiet-window round holds', async () => {
    const script = `
      afterEach(async () => { await kovo.user('alice').fetch('/api/items/1', { method: 'DELETE' }) })
      await kovo.user('alice').fetch('/api/items', { method: 'POST', json: {} })
    `
    for (const [oracle, yielded] of [
      ['query_differential', true],
      ['tenancy_canary', false],
    ] as const) {
      const barrier = newBarrier()
      const { host, counters, sends } = proveHost(barrier, { throttleFirst: false })
      await host.runProofScript({ oracle, timeoutMs: 3_000, script })
      const cleanup = sends.find(s => s.method === 'DELETE')
      assert.ok(cleanup, `${oracle}: ${JSON.stringify(sends)}`)
      assert.equal(cleanup.leaseToken === undefined, yielded, `${oracle} cleanup lease`)
      assert.equal(
        counters.get('coding_prove.quiesce.lease_yielded.cleanup'),
        yielded ? 1 : undefined,
        oracle,
      )
      barrier.dispose()
    }
  })

  it('a token_unique round never acquires, even across a throttle sleep', async () => {
    const barrier = newBarrier()
    const { host, counters, sends } = proveHost(barrier, { throttleFirst: true })
    await host.runProofScript({ oracle: 'compute_expr', timeoutMs: 3_000, script: SCRIPT })
    assert.deepEqual(
      sends.map(s => s.leaseToken),
      [undefined, undefined],
    )
    // One lock-free admission: a hop that holds nothing has nothing to yield or re-resolve across the sleep.
    assert.equal(counters.get(LOCK_FREE), 1, JSON.stringify([...counters]))
    assert.equal(counters.get('coding_prove.broker_throttled_wait'), 1)
    barrier.dispose()
  })
})
