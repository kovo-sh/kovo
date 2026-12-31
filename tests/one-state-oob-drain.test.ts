/**
 * The wait for late callbacks, by the order in which its relay calls work and fail. Each case scripts one relay read per
 * poll and checks the whole result of `drainPendingOob`.
 */
import assert from 'node:assert/strict'
import { after, before, describe, mock, test } from 'node:test'

import {
  buildOobDrainCoverageGap,
  drainPendingOob,
} from '../src/server/orchestration/assignments/report-finalizer.ts'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'

/** One relay read: how many callbacks it promotes and how many it leaves pending, or the error either call throws. */
interface Read {
  readonly promote: number | Error
  readonly pending: number | Error
}

const POLL_MS = 10
const items = (n: number | Error): unknown[] => {
  if (n instanceof Error) throw n
  return Array.from({ length: n })
}

/** Runs the drain over `reads`, with time left for exactly that many; `used` tells how many it made. */
function drain(...reads: readonly Read[]) {
  let now = 0
  let used = 0
  const result = drainPendingOob(
    {
      promoteLate: () => items((reads[used++] ?? assert.fail('polled after the script')).promote),
      pending: () => items(reads[used - 1]!.pending),
    },
    'run-one-state',
    new AbortController().signal,
    {
      graceMs: (reads.length - 1) * POLL_MS,
      pollMs: POLL_MS,
      clock: {
        now: () => now,
        sleep: async ms => {
          now += ms
        },
      },
    },
  )
  return { result, used: () => used }
}

describe('drainPendingOob: order of relay successes and failures', () => {
  // Each recorded relay error is also logged.
  before(() => void mock.method(console, 'error', () => undefined))
  after(() => mock.restoreAll())

  test('a promotion that failed once and then worked keeps its error but is not degraded', async () => {
    const { result } = drain(
      { promote: new Error('locked'), pending: 1 },
      { promote: 1, pending: 0 },
    )
    assert.deepEqual(await result, {
      kind: 'drained',
      oobDrainMs: 10,
      promotedLate: 1,
      remaining: 0,
      errors: [{ phase: 'promote_late', message: 'locked', at: 0 }],
    })
  })

  test('a promotion that fails in the last read is degraded although nothing is pending', async () => {
    const { result } = drain(
      { promote: 1, pending: 1 },
      { promote: new Error('locked'), pending: 0 },
    )
    const errors = [{ phase: 'promote_late' as const, message: 'locked', at: 10 }]
    assert.deepEqual(await result, {
      kind: 'drained',
      oobDrainMs: 10,
      promotedLate: 1,
      remaining: 0,
      errors,
      degraded: true,
      coverageGap: buildOobDrainCoverageGap(errors),
    })
  })

  test('a promotion that recovered is degraded when the grace ends with callbacks pending', async () => {
    const { result } = drain(
      { promote: new Error('locked'), pending: 2 },
      { promote: 1, pending: 1 },
    )
    const errors = [{ phase: 'promote_late' as const, message: 'locked', at: 0 }]
    assert.deepEqual(await result, {
      kind: 'timed_out',
      remainingSubscriptions: 1,
      oobDrainMs: 10,
      promotedLate: 1,
      remaining: 1,
      errors,
      degraded: true,
      coverageGap: buildOobDrainCoverageGap(errors),
    })
  })

  test('an unreadable relay ends the wait and keeps the last count', async () => {
    const { result, used } = drain(
      { promote: 0, pending: 2 },
      { promote: 1, pending: new Error('disk') },
      { promote: 0, pending: 0 },
    )
    const errors = [{ phase: 'pending_check' as const, message: 'disk', at: 10 }]
    assert.deepEqual(await result, {
      kind: 'timed_out',
      remainingSubscriptions: 2,
      oobDrainMs: 10,
      promotedLate: 1,
      remaining: 2,
      errors,
      degraded: true,
      coverageGap: buildOobDrainCoverageGap(errors),
    })
    assert.equal(used(), 2)
  })

  test('a relay that is unreadable from the first read ends the wait with a count of 0', async () => {
    const { result, used } = drain(
      { promote: 0, pending: new Error('disk') },
      { promote: 0, pending: 0 },
    )
    const errors = [{ phase: 'pending_check' as const, message: 'disk', at: 0 }]
    assert.deepEqual(await result, {
      kind: 'drained',
      oobDrainMs: 0,
      promotedLate: 0,
      remaining: 0,
      errors,
      degraded: true,
      coverageGap: buildOobDrainCoverageGap(errors),
    })
    assert.equal(used(), 1)
  })

  test('each phase reports its first error, also when both fail in the last read', async () => {
    const { result } = drain(
      { promote: new Error('first'), pending: 1 },
      { promote: new Error('second'), pending: new Error('disk') },
    )
    const errors = [
      { phase: 'promote_late' as const, message: 'first', at: 0 },
      { phase: 'pending_check' as const, message: 'disk', at: 10 },
    ]
    assert.deepEqual(await result, {
      kind: 'timed_out',
      remainingSubscriptions: 1,
      oobDrainMs: 10,
      promotedLate: 0,
      remaining: 1,
      errors,
      degraded: true,
      coverageGap: buildOobDrainCoverageGap(errors),
    })
  })

  test('a run deleted during the wait rethrows from either relay call, also after another error', async () => {
    const first = { promote: new Error('locked'), pending: 1 }
    const gone = new RunNotFoundError()
    await assert.rejects(drain(first, { promote: gone, pending: 0 }).result, e => e === gone)
    await assert.rejects(drain(first, { promote: 0, pending: gone }).result, e => e === gone)
  })
})
