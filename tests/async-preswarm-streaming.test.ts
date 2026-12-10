/**
 * Registered pre-swarm wall-clock fraction (hermetic, < 5s): the ceiling scales with the remaining run window.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PRE_SWARM_MAX_WALLCLOCK_FRACTION,
  resolvePreSwarmWallclockCeiling,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'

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
