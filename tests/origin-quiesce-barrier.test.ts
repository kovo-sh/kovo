import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { AsyncLocalStorage } from 'node:async_hooks'
import { describe, it } from 'node:test'
import {
  OriginQuiesceBarrierRegistry,
  OriginQuiesceError,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type {
  OriginQuiesceBarrier,
  OriginQuiesceBarrierOptions,
  OriginQuiesceHop,
  OriginQuiesceHopRequest,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import {
  ORIGIN_QUIESCE_HOLD_MAX_MS,
  ORIGIN_QUIESCE_WAIT_MAX_MS,
  WORKER_TELEMETRY_MAX_BUCKETS,
} from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const tick = () => new Promise<void>(resolve => setImmediate(resolve))
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

function track<T>(promise: Promise<T>) {
  const state: { settled: boolean; value?: T; error?: unknown } = { settled: false }
  promise.then(
    value => Object.assign(state, { settled: true, value }),
    (error: unknown) => Object.assign(state, { settled: true, error }),
  )
  return state
}

function hop(
  barrier: OriginQuiesceBarrier,
  leaseToken: string,
  workerId: string,
  mode: OriginQuiesceHopRequest['mode'],
  signal: AbortSignal | null = null,
): Promise<OriginQuiesceHop> {
  const base = { origin: ORIGIN, leaseToken, workerId, signal }
  return mode === 'EXCLUSIVE_PROVE'
    ? barrier.enterHop({ ...base, mode, mutating: true })
    : barrier.enterHop({ ...base, mode })
}

let runSeq = 0
const newBarrier = (options: OriginQuiesceBarrierOptions = {}): OriginQuiesceBarrier =>
  new OriginQuiesceBarrierRegistry(liveHostRuntime, options).forRun(`run-${(runSeq += 1)}`)
const errorCode = (error: unknown) =>
  error instanceof OriginQuiesceError ? error.code : String(error)

describe('origin quiesce barrier', () => {
  it('grants in strict FIFO order and never lets a mutation barge past a queued exclusive drain', async () => {
    const barrier = newBarrier({ waitMaxMs: 2_000, holdMaxMs: 2_000 })
    const [a, b, c, d] = ['wa', 'wb', 'wc', 'wd'].map(workerId =>
      barrier.openLease({ origin: ORIGIN, workerId }),
    )
    const holdA = await hop(barrier, a!, 'wa', 'EXCLUSIVE_PROVE')
    const order: string[] = []
    const pb = hop(barrier, b!, 'wb', 'EXPLORE_MUTATION').then(h => (order.push('b'), h))
    const pc = hop(barrier, c!, 'wc', 'EXCLUSIVE_PROVE').then(h => (order.push('c'), h))
    const pd = hop(barrier, d!, 'wd', 'EXPLORE_MUTATION').then(h => (order.push('d'), h))
    await tick()
    assert.deepEqual(order, [])
    holdA.release()
    barrier.releaseLease(a!)
    const hopB = await pb
    await tick()
    assert.deepEqual(order, ['b'], 'c waits for b to drain; d may not barge past c')
    hopB.release()
    await pc
    await tick()
    assert.deepEqual(order, ['b', 'c'])
    assert.equal(barrier.snapshotLease(c!).lockWaitMs > 0, true)
    barrier.releaseLease(c!)
    await pd
    assert.deepEqual(order, ['b', 'c', 'd'])
    barrier.dispose()
  })

  it('lets the exclusive holder re-enter by explicit leaseToken with no AsyncLocalStorage context', async () => {
    const barrier = newBarrier({ waitMaxMs: 2_000, holdMaxMs: 2_000 })
    const holder = barrier.openLease({ origin: ORIGIN, workerId: 'w1' })
    const other = barrier.openLease({ origin: ORIGIN, workerId: 'w2' })
    const store = new AsyncLocalStorage<string>()
    await store.run('prove-scope', () => hop(barrier, holder, 'w1', 'EXCLUSIVE_PROVE'))
    const foreign = track(hop(barrier, other, 'w2', 'EXPLORE_MUTATION'))
    // A route-callback-like context: ALS store is gone, only the token travels.
    const nested = await new Promise<OriginQuiesceHop[]>((resolve, reject) =>
      setImmediate(() => {
        assert.equal(store.getStore(), undefined)
        Promise.all([
          hop(barrier, holder, 'w1', 'EXCLUSIVE_PROVE'),
          hop(barrier, holder, 'w1', 'EXPLORE_MUTATION'),
          hop(barrier, holder, 'w1', 'PASSIVE_READ'),
        ]).then(resolve, reject)
      }),
    )
    assert.equal(nested.length, 3)
    await tick()
    assert.equal(
      foreign.settled,
      false,
      'foreign mutation stays blocked while the holder re-enters',
    )
    const snap = barrier.snapshotLease(holder)
    assert.deepEqual(snap.counters, {
      exclusive_grants: 1,
      shared_grants: 0,
      reentrant_hits: 3,
      uncertain_retirements: 0,
    })
    assert.equal(snap.holdsExclusive, true)
    barrier.releaseLease(holder)
    await tick()
    assert.equal(foreign.settled, true)
    barrier.dispose()
  })

  it('cancels a waiter on AbortSignal without corrupting the waiters behind it', async () => {
    const barrier = newBarrier({ waitMaxMs: 2_000, holdMaxMs: 2_000 })
    const [a, b, c] = ['wa', 'wb', 'wc'].map(workerId =>
      barrier.openLease({ origin: ORIGIN, workerId }),
    )
    await hop(barrier, a!, 'wa', 'EXCLUSIVE_PROVE')
    const controller = new AbortController()
    const pb = track(hop(barrier, b!, 'wb', 'EXCLUSIVE_PROVE', controller.signal))
    const pc = track(hop(barrier, c!, 'wc', 'EXPLORE_MUTATION'))
    controller.abort()
    await tick()
    assert.equal(errorCode(pb.error), 'aborted')
    assert.equal(pc.settled, false)
    barrier.releaseLease(a!)
    await tick()
    assert.equal(pc.settled && pc.error === undefined, true)
    assert.equal(
      barrier.snapshotLease(b!).uncertainEpoch,
      false,
      'abort behind a holder is not a stalled drain',
    )
    await assert.rejects(hop(barrier, b!, 'wb', 'EXPLORE_MUTATION', controller.signal), /aborted/)
    barrier.dispose()
  })

  it('keeps originMutationEpoch monotonic and reports exact own/foreign counts per lease window', async () => {
    const barrier = newBarrier()
    const a = barrier.openLease({ origin: `${ORIGIN}/ignored/path`, workerId: 'wa' })
    const b = barrier.openLease({ origin: ORIGIN, workerId: 'wb' })
    const epochs: number[] = []
    for (const [token, worker, mode] of [
      [a, 'wa', 'EXPLORE_MUTATION'],
      [b, 'wb', 'EXPLORE_MUTATION'],
      [a, 'wa', 'PASSIVE_READ'],
      [b, 'wb', 'EXPLORE_MUTATION'],
      [a, 'wa', 'EXPLORE_MUTATION'],
    ] as const) {
      const h = await hop(barrier, token, worker, mode)
      if (h.mutating) epochs.push(h.epoch)
      h.release()
    }
    assert.deepEqual(epochs, [1, 2, 3, 4])
    const readOnly = await barrier.enterHop({
      origin: ORIGIN,
      leaseToken: a,
      workerId: 'wa',
      signal: null,
      mode: 'EXCLUSIVE_PROVE',
      mutating: false,
    })
    assert.equal(readOnly.epoch, 4, 'non-mutating exclusive hop leaves the epoch alone')
    const late = barrier.openLease({ origin: ORIGIN, workerId: 'wc' })
    const snapA = barrier.releaseLease(a)
    assert.deepEqual(
      [
        snapA.epochStart,
        snapA.epochEnd,
        snapA.ownMutatingExchanges,
        snapA.foreignMutationsInWindow,
      ],
      [0, 4, 2, 2],
    )
    assert.equal(snapA.uncertainEpoch, false)
    assert.equal(snapA.state, 'released')
    assert.deepEqual(barrier.snapshotLease(late).epochStart, 4)
    assert.throws(
      () => barrier.snapshotLease(a),
      (error: unknown) => errorCode(error) === 'unknown_lease',
    )
    barrier.dispose()
  })

  it('retires an incomplete exclusive drain as an uncertain epoch that surfaces fail-closed', async () => {
    const barrier = newBarrier({ waitMaxMs: 40, holdMaxMs: 2_000 })
    const explorer = barrier.openLease({ origin: ORIGIN, workerId: 'we' })
    const prover = barrier.openLease({ origin: ORIGIN, workerId: 'wp' })
    const stuck = await hop(barrier, explorer, 'we', 'EXPLORE_MUTATION')
    await assert.rejects(
      hop(barrier, prover, 'wp', 'EXCLUSIVE_PROVE'),
      (error: unknown) => errorCode(error) === 'wait_timeout',
    )
    const proverSnap = barrier.snapshotLease(prover)
    assert.equal(proverSnap.uncertainEpoch, true)
    assert.equal(proverSnap.counters.uncertain_retirements, 1)
    assert.equal(proverSnap.lockWaitMs >= 30, true)
    assert.equal(barrier.snapshotLease(explorer).uncertainEpoch, true)
    // The retired hop no longer blocks drains, but any window overlapping it stays uncertain.
    const next = barrier.openLease({ origin: ORIGIN, workerId: 'wn' })
    ;(await hop(barrier, next, 'wn', 'EXCLUSIVE_PROVE')).release()
    assert.equal(barrier.releaseLease(next).uncertainEpoch, true)
    stuck.release()
    const clean = barrier.openLease({ origin: ORIGIN, workerId: 'wq' })
    ;(await hop(barrier, clean, 'wq', 'EXCLUSIVE_PROVE')).release()
    assert.equal(barrier.releaseLease(clean).uncertainEpoch, false)

    const aborted = barrier.openLease({ origin: ORIGIN, workerId: 'wa' })
    const again = await hop(barrier, explorer, 'we', 'EXPLORE_MUTATION')
    const controller = new AbortController()
    const pending = hop(barrier, aborted, 'wa', 'EXCLUSIVE_PROVE', controller.signal)
    await tick()
    controller.abort()
    await assert.rejects(pending, (error: unknown) => errorCode(error) === 'aborted')
    assert.equal(barrier.snapshotLease(aborted).counters.uncertain_retirements, 1)
    again.release()
    assert.equal(barrier.telemetry().workers.wa?.uncertain_retirements, 1)
    barrier.dispose()
  })

  it('enforces the hold ceiling, clamps overrides to the registered ceilings, and bounds telemetry buckets', async () => {
    const barrier = newBarrier({
      waitMaxMs: 2_000,
      holdMaxMs: 30,
      telemetryMaxBuckets: 2,
    })
    const [a, b, c] = ['wa', 'wb', 'wc'].map(workerId =>
      barrier.openLease({ origin: ORIGIN, workerId }),
    )
    await hop(barrier, a!, 'wa', 'EXCLUSIVE_PROVE')
    const queued = await hop(barrier, b!, 'wb', 'EXPLORE_MUTATION')
    const snapA = barrier.snapshotLease(a!)
    assert.deepEqual(
      [snapA.state, snapA.uncertainEpoch, snapA.holdsExclusive],
      ['revoked', true, false],
    )
    await assert.rejects(
      hop(barrier, a!, 'wa', 'PASSIVE_READ'),
      (error: unknown) => errorCode(error) === 'lease_revoked',
    )
    queued.release()
    ;(await hop(barrier, c!, 'wc', 'PASSIVE_READ')).release()
    const telemetry = barrier.telemetry()
    assert.deepEqual(Object.keys(telemetry.workers).sort(), ['wa', 'wb'])
    assert.equal(telemetry.overflow?.shared_grants, 1)
    assert.equal(telemetry.foldedEvents, 1)
    assert.equal(barrier.hasLiveLease(a!), false, 'revoked')
    assert.equal(barrier.hasLiveLease(barrier.openLease({ origin: ORIGIN, workerId: 'w' })), true)
    assert.equal(barrier.releaseLease(a!).state, 'revoked')
    assert.equal(barrier.hasLiveLease(a!), false, 'released')
    barrier.dispose()

    const huge = newBarrier({
      waitMaxMs: 1e12,
      holdMaxMs: 1e12,
      telemetryMaxBuckets: 1e9,
    })
    assert.equal(huge.telemetry().maxBuckets, WORKER_TELEMETRY_MAX_BUCKETS)
    assert.equal(
      ORIGIN_QUIESCE_WAIT_MAX_MS >= ORIGIN_QUIESCE_HOLD_MAX_MS,
      true,
      'a waiter outlasts one full legal hold',
    )
    huge.dispose()
  })

  it('fails closed on lease misuse and disposes run barriers through the registry', async () => {
    const registry = new OriginQuiesceBarrierRegistry(liveHostRuntime, {
      waitMaxMs: 2_000,
      holdMaxMs: 2_000,
    })
    const barrier = registry.forRun('run-1')
    assert.equal(registry.forRun('run-1'), barrier)
    assert.notEqual(registry.forRun('run-2'), barrier)
    const lease = barrier.openLease({ origin: ORIGIN, workerId: 'w1' })
    const reject = (request: Partial<OriginQuiesceHopRequest>, code: string) =>
      assert.rejects(
        barrier.enterHop({
          origin: ORIGIN,
          leaseToken: lease,
          workerId: 'w1',
          signal: null,
          mode: 'PASSIVE_READ',
          ...request,
        } as OriginQuiesceHopRequest),
        (error: unknown) => errorCode(error) === code,
      )
    await reject({ origin: 'http://127.0.0.1:4101' }, 'lease_origin_mismatch')
    await reject({ workerId: 'w2' }, 'lease_worker_mismatch')
    await reject({ leaseToken: 'oqb_missing' }, 'unknown_lease')
    await reject({ origin: 'not a url' }, 'invalid_origin')
    assert.throws(
      () => barrier.openLease({ origin: 'data:text/plain,x', workerId: 'w1' }),
      /invalid_origin/,
    )
    await hop(barrier, lease, 'w1', 'EXCLUSIVE_PROVE')
    const other = barrier.openLease({ origin: ORIGIN, workerId: 'w2' })
    const waiting = hop(barrier, other, 'w2', 'EXCLUSIVE_PROVE')
    registry.disposeRun('run-1')
    await assert.rejects(waiting, (error: unknown) => errorCode(error) === 'barrier_disposed')
    assert.throws(() => barrier.openLease({ origin: ORIGIN, workerId: 'w1' }), /barrier_disposed/)
    assert.notEqual(registry.forRun('run-1'), barrier)
    registry.disposeRun('run-1')
    registry.disposeRun('run-2')
  })
})
