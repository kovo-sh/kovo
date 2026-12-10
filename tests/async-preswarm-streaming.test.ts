/**
 * Async concurrent pre-swarm stream channel (hermetic, < 5s): the stream buffers confirmed outcomes until a subscriber
 * attaches, and the registered pre-swarm wall-clock fraction scales with the remaining run window.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PRE_SWARM_MAX_WALLCLOCK_FRACTION,
  resolvePreSwarmWallclockCeiling,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { PreSwarmStream } from '../src/server/orchestration/run-session-pre-swarm.ts'

describe('pre-swarm stream channel', () => {
  it('buffers confirmed outcomes until the engine subscribes', () => {
    const channel = new PreSwarmStream(0)
    const outcome = { oracleId: 'tenancy_canary' } as never
    channel.confirm({ outcome, findingId: 'f1' })
    const seen: (string | null)[] = []
    const stop = channel.subscribeConfirmed(c => void seen.push(c.findingId))
    channel.confirm({ outcome, findingId: 'f2' })
    stop()
    assert.deepEqual(seen, ['f1', 'f2'])
  })
})

describe('registered pre-swarm wall-clock fraction', () => {
  it('scales with the remaining run window and is unbounded only for an unbounded window', () => {
    assert.equal(PRE_SWARM_MAX_WALLCLOCK_FRACTION, 0.2)
    assert.deepEqual(resolvePreSwarmWallclockCeiling(900_000), {
      ceilingMs: 180_000,
      windowMs: 900_000,
    })
    assert.equal(resolvePreSwarmWallclockCeiling(-5).ceilingMs, 0)
    assert.equal(
      resolvePreSwarmWallclockCeiling(Number.POSITIVE_INFINITY).ceilingMs,
      Number.POSITIVE_INFINITY,
    )
  })
})
