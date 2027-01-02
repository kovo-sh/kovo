/**
 * C93 M1 barrier-bounded settlement clock (Rung-1, < 5s):
 *  - `OriginQuiesceBarrier.holdDeadlineMs` is a read-only view of the live exclusive hold's revocation deadline
 *    (`holding` while granted, `not_holding` once revoked or never granted, never mutating the lane);
 *  - the settlement budget is `min(operatorTimeoutMs, barrierHoldRemainingMs)`, and a lost / unreadable hold arms a
 *    zero budget (settlement never starts);
 *  - settlement runs under `AbortSignal.any([settleAbort.signal, cancel])`: an upstream cancellation ends a hung
 *    settlement in < 250ms with its in-flight signal aborted, a hold deadline ends it at the deadline;
 *  - the prove host arms the clock on every settled round (`coding_prove.settlement_clock.armed`), and a round whose
 *    exclusive hold was revoked before settlement rejects as a typed `settlement_phase_ended`
 *    (`settlement_clock_hold_lost`; `inconclusive`, never transport glue) (the clean twin with a live hold never does).
 *
 * Defensive QA verification only: benign loopback requests against host-owned fixtures.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  effectiveRoundSignal,
  runHostSettlementPhase,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  armSettlementClock,
  ProveSettlementPhaseEndedError,
  settlementPhaseBudget,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import {
  ProveHttpTransportError,
  settlementTransportRejection,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:9'

function counterSink() {
  const counters = new Map<string, number>()
  return {
    counters,
    onCounter: (name: string, delta?: number) =>
      void counters.set(name, (counters.get(name) ?? 0) + (delta ?? 1)),
  }
}

describe('origin quiesce barrier: read-only hold deadline', () => {
  it('a granted hold reports its revocation deadline; revoked and unheld leases report not_holding', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { holdMaxMs: 40 }).forRun(
      'deadline',
    )
    const before = performance.now()
    const token = await barrier.acquireExclusiveLease({
      origin: ORIGIN,
      workerId: 'w',
      signal: null,
    })
    const held = valueOf(barrier.holdDeadlineMs(token))
    assert.equal(held.kind, 'holding')
    if (held.kind !== 'holding') return
    assert.ok(held.deadlineMs >= before + 40 && held.deadlineMs <= performance.now() + 40)
    // Read-only: the read neither re-arms nor releases the hold.
    assert.deepEqual(valueOf(barrier.holdDeadlineMs(token)), held)
    assert.equal(valueOf(barrier.snapshotLease(token)).holdsExclusive, true)
    const unheld = barrier.openLease({ origin: ORIGIN, workerId: 'other' })
    assert.deepEqual(valueOf(barrier.holdDeadlineMs(unheld)), {
      kind: 'not_holding',
      state: 'open',
    })
    await new Promise(resolve => setTimeout(resolve, 60))
    assert.deepEqual(valueOf(barrier.holdDeadlineMs(token)), {
      kind: 'not_holding',
      state: 'revoked',
    })
    barrier.releaseLease(token)
    assert.equal(failureOf(barrier.holdDeadlineMs(token)).code, 'unknown_lease')
  })
})

describe('settlement budget: min(operatorTimeoutMs, barrierHoldRemainingMs)', () => {
  it('the earliest held deadline below the timeout bounds the phase; otherwise the operator timeout does', () => {
    const holding = (deadlineMs: number) => ({ kind: 'holding' as const, deadlineMs })
    assert.deepEqual(settlementPhaseBudget(5_000, [], 0), {
      kind: 'operator_timeout',
      budgetMs: 5_000,
    })
    assert.deepEqual(settlementPhaseBudget(5_000, [holding(9_000), holding(1_200)], 200), {
      kind: 'barrier_hold',
      budgetMs: 1_000,
    })
    assert.deepEqual(settlementPhaseBudget(500, [holding(9_000)], 0), {
      kind: 'operator_timeout',
      budgetMs: 500,
    })
    assert.deepEqual(settlementPhaseBudget(500, [holding(100)], 300), {
      kind: 'barrier_hold',
      budgetMs: 0,
    })
  })

  it('a revoked or unreadable hold is a lost hold (fail closed), whatever the other leases hold', () => {
    const revoked = settlementPhaseBudget(
      5_000,
      [
        { kind: 'holding', deadlineMs: 9_000 },
        { kind: 'not_holding', state: 'revoked' },
      ],
      0,
    )
    assert.equal(revoked.kind, 'hold_lost')
    const unreadable = settlementPhaseBudget(
      5_000,
      [{ kind: 'unreadable', code: 'barrier_disposed' }],
      0,
    )
    assert.equal(unreadable.kind, 'hold_lost')
  })
})

describe('settlement phase: linked cancellation and the barrier deadline', () => {
  it('an upstream cancel ends a hung settlement in < 250ms and aborts its in-flight signal', async () => {
    const sink = counterSink()
    const cancel = new AbortController()
    const scriptSignal = new AbortController().signal
    const clock = armSettlementClock({
      runtime: liveHostRuntime,
      timeoutMs: 30_000,
      holds: [{ kind: 'holding', deadlineMs: performance.now() + 60_000 }],
      cancel: cancel.signal,
      onCounter: sink.onCounter,
    })
    assert.equal(clock.budget.kind, 'operator_timeout')
    let inFlight: AbortSignal | null = null
    const phase = runHostSettlementPhase(clock, () => {
      inFlight = effectiveRoundSignal(scriptSignal)
      return new Promise<never>(() => undefined)
    })
    await new Promise(resolve => setImmediate(resolve))
    const started = performance.now()
    cancel.abort(new Error('run aborted'))
    const err = await phase.then(
      () => assert.fail('a cancelled settlement never settles'),
      (e: unknown) => e,
    )
    const elapsedMs = performance.now() - started
    checkPerfBudget({
      file: import.meta.filename,
      name: 'settlement-cancel',
      ms: elapsedMs,
      budgetMs: 250,
    })
    assert.ok(err instanceof ProveSettlementPhaseEndedError)
    assert.equal(err.end, 'cancelled')
    assert.notEqual(inFlight, scriptSignal, 'settlement runs under the linked phase signal')
    assert.equal((inFlight as AbortSignal | null)?.aborted, true)
    assert.equal(err.reasonCode, 'settlement_clock_cancelled')
    assert.equal(
      err instanceof ProveHttpTransportError,
      false,
      'a phase end is never a transport error',
    )
    const rejection = settlementTransportRejection(err, '/api/items', sink.onCounter)
    assert.equal(rejection.reasonCode, 'settlement_phase_ended')
    assert.equal(rejection.failedStage, 'settlement_phase_ended')
    assert.equal(classifyKernelRejectCode(rejection.reasonCode), 'inconclusive')
    assert.equal(rejection.confirmed, false)
    assert.ok(rejection.hint.includes('settlement_clock_cancelled'), rejection.hint)
    assert.equal(sink.counters.get('coding_prove.settlement_clock.armed'), 1)
    assert.equal(sink.counters.get('coding_prove.settlement_clock.cancelled'), 1)
  })

  it('a barrier hold shorter than the timeout ends the phase at the hold deadline', async () => {
    const sink = counterSink()
    const clock = armSettlementClock({
      runtime: liveHostRuntime,
      timeoutMs: 30_000,
      holds: [{ kind: 'holding', deadlineMs: performance.now() + 40 }],
      cancel: null,
      onCounter: sink.onCounter,
    })
    assert.equal(clock.budget.kind, 'barrier_hold')
    const started = performance.now()
    const err = await runHostSettlementPhase(clock, () => new Promise<never>(() => undefined)).then(
      () => assert.fail('a settlement past its hold never settles'),
      (e: unknown) => e,
    )
    const elapsedMs = performance.now() - started
    assert.ok(elapsedMs >= 30, `deadline after ${elapsedMs}ms`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'barrier-hold-deadline',
      ms: elapsedMs,
      budgetMs: 1_000,
    })
    assert.ok(err instanceof ProveSettlementPhaseEndedError)
    assert.equal(err.end, 'deadline')
    assert.equal(err.reasonCode, 'settlement_clock_deadline')
    settlementTransportRejection(err, undefined, sink.onCounter)
    assert.equal(sink.counters.get('coding_prove.settlement_phase_ended.deadline'), 1)
    assert.equal(sink.counters.get('coding_prove.settlement_clock.budget.barrier_hold'), 1)
  })

  it('a lost hold or an already-cancelled run never starts settlement', async () => {
    for (const [holds, cancel, end] of [
      [[{ kind: 'not_holding', state: 'revoked' }], null, 'hold_lost'],
      [[], AbortSignal.abort(), 'cancelled'],
    ] as const) {
      let started = false
      const clock = armSettlementClock({
        ...{ runtime: liveHostRuntime, timeoutMs: 30_000 },
        ...{ holds, cancel, onCounter: undefined },
      })
      const err = await runHostSettlementPhase(clock, async () => {
        started = true
        return 'settled'
      }).then(
        () => assert.fail('settlement must not run'),
        (e: unknown) => e,
      )
      assert.equal(started, false)
      assert.ok(err instanceof ProveSettlementPhaseEndedError)
      assert.equal(err.end, end)
    }
  })

  it('a settlement inside its budget settles; phase end still aborts its signal (no straggler outlives it)', async () => {
    const clock = armSettlementClock({
      runtime: liveHostRuntime,
      timeoutMs: 30_000,
      holds: [],
      cancel: new AbortController().signal,
      onCounter: undefined,
    })
    let inFlight: AbortSignal | null = null
    const settled = await runHostSettlementPhase(clock, async () => {
      inFlight = effectiveRoundSignal(new AbortController().signal)
      return 'settled'
    })
    assert.equal(settled, 'settled')
    assert.equal((inFlight as AbortSignal | null)?.aborted, true)
  })
})

describe('prove host: every settled round arms the barrier-bounded settlement clock', () => {
  /** A tenancy round (target-origin lease held from round open) whose single hop answers after `sendDelayMs`. */
  function hostRound(holdMaxMs: number, sendDelayMs: number) {
    const sink = counterSink()
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { holdMaxMs }).forRun(
      'settle-clock',
    )
    const prove = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'settle-clock',
      targetOrigin: ORIGIN,
      personas: attestedPersonas([]),
      originQuiesce: barrierQuiescePort(barrier, 'test:prove'),
      onCounter: sink.onCounter,
      send: async () => {
        await new Promise(resolve => setTimeout(resolve, sendDelayMs))
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const script = `await kovo.user('anonymous').fetch('/api/items')`
    const run = () => prove.runProofScript({ oracle: 'tenancy_canary', timeoutMs: 2_000, script })
    return { run, counters: sink.counters }
  }

  it('a hold revoked before settlement rejects the round before settlement starts (fail closed)', async () => {
    const h = hostRound(30, 80)
    const outcome = await h.run()
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'settlement_phase_ended', JSON.stringify(outcome))
    assert.ok(outcome.hint?.includes('settlement_clock_hold_lost'), JSON.stringify(outcome))
    assert.equal(h.counters.get('coding_prove.settlement_clock.armed'), 1)
    assert.equal(h.counters.get('coding_prove.settlement_clock.hold_lost'), 1)
  })

  it('clean twin: a live hold shorter than the round timeout bounds settlement, which still runs', async () => {
    const h = hostRound(1_500, 0)
    const outcome = await h.run()
    assert.notEqual(outcome.reasonCode, 'settlement_phase_ended', JSON.stringify(outcome))
    assert.equal(h.counters.get('coding_prove.settlement_clock.armed'), 1)
    assert.equal(h.counters.get('coding_prove.settlement_clock.budget.barrier_hold'), 1)
    assert.equal(h.counters.get('coding_prove.settlement_clock.hold_lost'), undefined)
  })
})
