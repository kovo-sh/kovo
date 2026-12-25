/**
 * Canary-10 v12 P0 #3: an `anti_abuse_parity` burst round opens an all-traffic `exclusive_burst` quiet window on the
 * target origin at round open, so a foreign `PASSIVE_READ` queues behind the hold instead of interleaving with the burst
 * (the settlement's `foreign_exchange_in_burst_window` guard rejects ANY foreign exchange in the burst -> control span).
 * A standard `exclusive_prove` window (an RBAC round) still lets foreign reads straight through.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  OriginQuiesceBarrierRegistry,
  OriginQuiesceError,
  type OriginQuiesceBarrier,
  type OriginQuiesceHop,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  armQuietWindowAtRoundOpen,
  oracleReadsQuiesceWindow,
  quietWindowHoldOf,
  UNPLANTED_HOP,
} from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import {
  roundHopQuiesceOf,
  yieldRoundSubspanHold,
} from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { barrierQuiescePort } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const tick = () => new Promise<void>(resolve => setImmediate(resolve))

let runSeq = 0
const newBarrier = (holdMaxMs = 2_000): OriginQuiesceBarrier =>
  new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000, holdMaxMs }).forRun(
    `aa-${(runSeq += 1)}`,
  )

function track<T>(promise: Promise<T>) {
  const state: { settled: boolean; value?: T; error?: unknown } = { settled: false }
  promise.then(
    value => Object.assign(state, { settled: true, value }),
    (error: unknown) => Object.assign(state, { settled: true, error }),
  )
  return state
}

const passiveRead = (
  barrier: OriginQuiesceBarrier,
  leaseToken: string,
  signal: AbortSignal | null = null,
) =>
  barrier.enterHop({
    origin: ORIGIN,
    leaseToken,
    workerId: 'explorer',
    signal,
    mode: 'PASSIVE_READ',
  })

/** The round-open quiet-window seam of a prove host core bound to `barrier` (only the fields round open reads). */
function roundOpenCore(barrier: OriginQuiesceBarrier, session = 'round-1') {
  const roundLeases = new Map<
    string,
    Map<string, { pending: Promise<string>; settled: string | null }>
  >()
  const core = {
    originQuiesce: barrierQuiescePort(barrier, 'prover'),
    targetOrigin: ORIGIN,
    allowedOrigins: new Set([ORIGIN]),
    evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
    roundLeases,
    roundQuietWindows: new Map(),
    roundIsolation: new Map(),
    fsSentinelHolds: new Map(),
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  const state = {
    explore: false,
    session,
    clock: new ProveRoundClock(liveHostRuntime),
    signal: new AbortController().signal,
    caller: { kind: 'run_session' as const },
  }
  const heldToken = () => roundLeases.get(state.session)?.get(ORIGIN)?.settled ?? null
  return { core, state, heldToken }
}

/** Round open (arm the oracle's quiet window) + the round's first target-origin hop, which takes it (C96 SC-1). */
async function openQuietWindow(
  round: ReturnType<typeof roundOpenCore>,
  oracle: string,
): Promise<void> {
  armQuietWindowAtRoundOpen(round.core, round.state, oracle)
  await roundHopQuiesceOf(
    round.core,
    round.state,
    ORIGIN,
    round.state.signal,
    UNPLANTED_HOP,
    CANONICAL_DIAL,
  )
}

describe('anti_abuse_parity exclusive burst quiet window', () => {
  it('maps each oracle to its explicit hold kind (burst vs standard vs none)', () => {
    assert.equal(quietWindowHoldOf('anti_abuse_parity'), 'exclusive_burst')
    assert.equal(quietWindowHoldOf('self_role_grant'), 'exclusive_prove')
    assert.equal(quietWindowHoldOf('missing_authentication'), null)
    assert.equal(quietWindowHoldOf('no_such_oracle'), null)
    assert.equal(oracleReadsQuiesceWindow('anti_abuse_parity'), true)
    assert.equal(oracleReadsQuiesceWindow('missing_authentication'), false)
  })

  it('acquires the hold on the first target hop for anti_abuse_parity, never for plain missing_authentication', async () => {
    const barrier = newBarrier()
    const plain = roundOpenCore(barrier)
    armQuietWindowAtRoundOpen(plain.core, plain.state, 'missing_authentication')
    assert.equal(plain.core.roundQuietWindows.size, 0, 'CWE-306 rounds arm no quiet window')
    assert.equal(plain.heldToken(), null, 'CWE-306 rounds stay unleased at round open')

    const burst = roundOpenCore(barrier)
    armQuietWindowAtRoundOpen(burst.core, burst.state, 'anti_abuse_parity')
    assert.equal(burst.heldToken(), null, 'round open touches no barrier lease (lazy hop-1 hold)')
    await roundHopQuiesceOf(
      burst.core,
      burst.state,
      ORIGIN,
      burst.state.signal,
      UNPLANTED_HOP,
      CANONICAL_DIAL,
    )
    const token = burst.heldToken()
    assert.notEqual(token, null)
    assert.equal(barrier.snapshotLease(token!).holdsExclusive, true)
    barrier.releaseLease(token!)
    barrier.dispose()
  })

  it('parks a foreign PASSIVE_READ until the burst hold releases (zero interleaving)', async () => {
    const barrier = newBarrier()
    const round = roundOpenCore(barrier)
    const explorer = barrier.openLease({ origin: ORIGIN, workerId: 'explorer' })
    // No holder: a passive read is granted at once.
    ;(await passiveRead(barrier, explorer)).release()

    await openQuietWindow(round, 'anti_abuse_parity')
    const token = round.heldToken()!
    const order: string[] = []
    const parked = track(passiveRead(barrier, explorer).then(h => (order.push('passive_read'), h)))
    await tick()
    for (let guess = 0; guess < 16; guess += 1) {
      const hop: OriginQuiesceHop = await barrier.enterHop({
        ...{ origin: ORIGIN, leaseToken: token, workerId: 'prover', signal: null },
        ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
      })
      order.push(guess < 15 ? 'invalidGuess' : 'validControl')
      hop.release()
      await tick()
    }
    assert.equal(parked.settled, false, 'the foreign passive read stays parked through the burst')
    const snap = barrier.releaseLease(token)
    assert.equal(snap.foreignMutationsInWindow, 0)
    await tick()
    assert.equal(parked.settled && parked.error === undefined, true)
    assert.equal(order.indexOf('passive_read'), 16, 'no foreign exchange inside burst -> control')
    parked.value!.release()
    barrier.dispose()
  })

  it('a standard exclusive_prove quiet window still lets foreign reads through (mutations wait)', async () => {
    const barrier = newBarrier()
    const round = roundOpenCore(barrier)
    await openQuietWindow(round, 'self_role_grant')
    const token = round.heldToken()!
    assert.equal(barrier.snapshotLease(token).holdsExclusive, true)
    const explorer = barrier.openLease({ origin: ORIGIN, workerId: 'explorer' })
    const read = track(passiveRead(barrier, explorer))
    const write = track(
      barrier.enterHop({
        ...{ origin: ORIGIN, leaseToken: explorer, workerId: 'explorer', signal: null },
        mode: 'EXPLORE_MUTATION',
      }),
    )
    await tick()
    assert.equal(read.settled && read.error === undefined, true, 'reads pass a standard hold')
    assert.equal(write.settled, false, 'foreign mutations wait out the standard hold')
    read.value!.release()
    barrier.releaseLease(token)
    await tick()
    assert.equal(write.settled && write.error === undefined, true)
    write.value!.release()
    barrier.dispose()
  })

  it('a read parked behind a burst is granted once a standard hold takes the lane next', async () => {
    const barrier = newBarrier()
    const burst = roundOpenCore(barrier, 'round-burst')
    await openQuietWindow(burst, 'anti_abuse_parity')
    const burstToken = burst.heldToken()!
    const standard = roundOpenCore(barrier, 'round-rbac')
    const standardOpen = openQuietWindow(standard, 'self_role_grant')
    await tick()
    const explorer = barrier.openLease({ origin: ORIGIN, workerId: 'explorer' })
    const parked = track(passiveRead(barrier, explorer))
    await tick()
    assert.equal(parked.settled, false)
    barrier.releaseLease(burstToken)
    await standardOpen
    await tick()
    assert.equal(barrier.snapshotLease(standard.heldToken()!).holdsExclusive, true)
    assert.equal(parked.settled && parked.error === undefined, true)
    parked.value!.release()
    barrier.releaseLease(standard.heldToken()!)
    barrier.dispose()
  })

  it('stays deadlock-free: own re-entry passes, a parked read aborts cleanly, revocation drains', async () => {
    const barrier = newBarrier(40)
    const round = roundOpenCore(barrier)
    const explorer = barrier.openLease({ origin: ORIGIN, workerId: 'explorer' })
    await openQuietWindow(round, 'anti_abuse_parity')
    const token = round.heldToken()!
    // The holder's own passive reads re-enter its hold instead of waiting on themselves.
    ;(
      await barrier.enterHop({
        origin: ORIGIN,
        leaseToken: token,
        workerId: 'prover',
        signal: null,
        mode: 'PASSIVE_READ',
      })
    ).release()

    const controller = new AbortController()
    const aborted = track(passiveRead(barrier, explorer, controller.signal))
    const queued = track(passiveRead(barrier, explorer))
    await tick()
    controller.abort()
    await tick()
    assert.equal(aborted.error instanceof OriginQuiesceError && aborted.error.code, 'aborted')
    assert.equal(
      queued.settled,
      false,
      'an abort never unblocks reads still parked behind the hold',
    )

    await new Promise<void>(resolve => setTimeout(resolve, 60))
    assert.equal(barrier.snapshotLease(token).state, 'revoked')
    assert.equal(
      queued.settled && queued.error === undefined,
      true,
      'revocation drains parked reads',
    )
    queued.value!.release()
    barrier.releaseLease(token)
    barrier.dispose()
  })
})

describe('origin_subspan throttle yield', () => {
  it('retires nothing: a sibling in-flight mutation stays certain, blocks foreign drains, taints no window', async () => {
    const barrier = newBarrier()
    const round = roundOpenCore(barrier)
    round.core.roundIsolation.set(round.state.session, {
      phase: 'proving',
      claim: { kind: 'origin_bound' },
    })
    const { core, state } = round
    const admission = await roundHopQuiesceOf(
      core,
      state,
      ORIGIN,
      state.signal,
      UNPLANTED_HOP,
      CANONICAL_DIAL,
    )
    assert.equal(admission.kind, 'round_lease')
    const leaseToken = admission.kind === 'round_lease' ? admission.leaseToken : ''
    // A sibling hop of the same live round is still on the wire with a mutation under the round's hold.
    const sibling = await barrier.enterHop({
      ...{ origin: ORIGIN, leaseToken, workerId: 'prover', signal: null },
      ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
    })
    // Another worker's lease is open on the lane: its clean settlement must not fail closed.
    const elsewhere = barrier.openLease({ origin: ORIGIN, workerId: 'elsewhere' })
    assert.equal(
      yieldRoundSubspanHold(core, state.session, ORIGIN, leaseToken, CANONICAL_DIAL),
      true,
    )
    assert.equal(round.heldToken(), null)
    assert.equal(barrier.snapshotLease(elsewhere).uncertainEpoch, false)
    // The sibling mutation is still a live, certain one: a foreign exclusive drain waits for it to land.
    const foreign = track(
      barrier.acquireHoldLease({
        ...{ origin: ORIGIN, workerId: 'foreign', signal: null },
        hold: 'exclusive_prove',
      }),
    )
    await tick()
    assert.equal(foreign.settled, false)
    sibling.release()
    await tick()
    assert.equal(foreign.settled, true)
    assert.equal(foreign.error, undefined)
    const granted = barrier.releaseLease(foreign.value as string)
    assert.equal(granted.uncertainEpoch, false)
    assert.equal(barrier.releaseLease(elsewhere).uncertainEpoch, false)
  })
})
