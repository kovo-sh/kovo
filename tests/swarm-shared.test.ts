import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  resolveSwarmSessionBriefMaxBytes,
  SWARM_SESSION_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { renderNewestWithinBytes } from '../src/server/engine/coding-swarm/swarm-floor.ts'

describe('renderNewestWithinBytes + swarm session budget', () => {
  it('keeps the newest lines within the ceiling and marks omissions', () => {
    const lines = Array.from({ length: 1000 }, (_, i) => `entry-${i} ${'x'.repeat(40)}`)
    const r = renderNewestWithinBytes(lines, 2_000, 'older entries stay on the board')
    assert.ok(Buffer.byteLength(r.text) <= 2_000 + 100)
    assert.ok(r.omitted > 0)
    assert.match(r.text, /older entries omitted/)
    assert.match(r.text, /entry-999 /)
    assert.doesNotMatch(r.text, /entry-0 /)
    assert.deepEqual(renderNewestWithinBytes(['a', 'b'], 100), { text: 'a\nb', omitted: 0 })
  })

  it('brief share stays strictly below the checkpoint ratio (resets can never re-trigger)', () => {
    assert.ok(
      SWARM_SESSION_BUDGET_BOUNDS.briefShareRatio < SWARM_SESSION_BUDGET_BOUNDS.checkpointRatio,
    )
    assert.equal(resolveSwarmSessionBriefMaxBytes(128_000), 128_000)
    assert.throws(() => resolveSwarmSessionBriefMaxBytes(0), RangeError)
  })
})
