/**
 * Bounded-parallel Autorize lanes: deterministic INPUT-order output under jittered completion, never exceeding the lane
 * count (polite width on any external origin). Hermetic, < 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  AUTORIZE_POOL_CONCURRENCY,
  mapAutorizePool,
  resolveAutorizePoolConcurrency,
} from '../src/server/engine/autorize-replay.ts'

describe('bounded-parallel Autorize lanes', () => {
  it('returns results in input order under jittered completion and never exceeds the lane count', async () => {
    let inFlight = 0
    let peak = 0
    const items = Array.from({ length: 24 }, (_, i) => `capture-${String(i).padStart(2, '0')}`)
    const out = await mapAutorizePool(items, 8, async (captureId, i) => {
      inFlight += 1
      peak = Math.max(peak, inFlight)
      await new Promise(resolve => setTimeout(resolve, (i * 7) % 5))
      inFlight -= 1
      return `${captureId}:settled`
    })
    assert.deepEqual(
      out,
      items.map(c => `${c}:settled`),
    )
    assert.ok(peak > 1 && peak <= 8, `peak in-flight ${peak}`)
  })

  it('stops claiming new items once the stop predicate trips (unclaimed slots stay undefined)', async () => {
    let started = 0
    const out = await mapAutorizePool(
      [1, 2, 3, 4, 5, 6],
      2,
      async n => {
        started += 1
        return n
      },
      () => started >= 2,
    )
    assert.equal(out.filter(v => v !== undefined).length, 2)
  })

  it('narrows to the polite width on any external origin and widens on loopback', () => {
    assert.equal(
      resolveAutorizePoolConcurrency(['http://127.0.0.1:3000']),
      AUTORIZE_POOL_CONCURRENCY.local,
    )
    assert.equal(
      resolveAutorizePoolConcurrency(['https://example.com']),
      AUTORIZE_POOL_CONCURRENCY.external,
    )
    assert.equal(
      resolveAutorizePoolConcurrency(['http://127.0.0.1:3000', 'https://example.com']),
      AUTORIZE_POOL_CONCURRENCY.external,
    )
    assert.deepEqual(AUTORIZE_POOL_CONCURRENCY, { external: 2, local: 8 })
  })
})
