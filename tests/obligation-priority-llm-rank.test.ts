import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  orderObligationsByDiversity,
  selectDiverseNextObligation,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'

const row = (
  key: string,
  pathTemplate: string,
  attempts: number,
  tier: 0 | 1 | 2 = 0,
  method = 'GET',
): PrioritizedObligation => ({ key, method, pathTemplate, tier, attempts })

describe('Model route-family rank is the primary claim key (after anti-pileup)', () => {
  // Family A: the model's #1 family, already explored twice. Family B: unranked boilerplate, never attempted.
  const a = row('a', '/api/v1/a', 2)
  const b = row('b', '/api/v1/b', 0)
  const ranks = new Map([['/api/v1/a', 0]])

  it('an attempted rank-0 family beats a 0-attempt unranked (or lower-ranked) family', () => {
    assert.equal(selectDiverseNextObligation([a, b], [a, b], [], ranks)?.key, 'a')
    const lowerRanked = new Map([...ranks, ['/api/v1/b', 14]])
    assert.equal(selectDiverseNextObligation([b, a], [a, b], [], lowerRanked)?.key, 'a')
    // Rank also beats the keyword tier: a tier-2 rank-0 row is served before a tier-0 unranked row.
    const a2 = { ...a, tier: 2 as const }
    assert.equal(selectDiverseNextObligation([a2, b], [a2, b], [], ranks)?.key, 'a')
    assert.deepEqual(
      orderObligationsByDiversity([b, a2], [a2, b], ranks).map(o => o.key),
      ['a', 'b'],
    )
  })

  it('anti-pileup still wins: a family another worker holds yields to an unleased family', () => {
    assert.equal(selectDiverseNextObligation([a, b], [a, b], [a], ranks)?.key, 'b')
  })

  it('--no-llm (empty ranks) keeps the deterministic structural order', () => {
    assert.equal(
      selectDiverseNextObligation([a, b], [a, b], [])?.key,
      'b',
      'fewest family attempts',
    )
    const t1 = row('t1', '/api/v1/c', 0, 1)
    assert.equal(selectDiverseNextObligation([t1, a], [a, t1], [])?.key, 'a', 'tier first')
    const risky = row('r', '/api/v1/d/[id]', 0, 0, 'DELETE')
    assert.deepEqual(
      orderObligationsByDiversity([t1, a, b, risky]).map(o => o.key),
      ['r', 'b', 'a', 't1'],
    )
    assert.deepEqual(
      orderObligationsByDiversity([risky, b, a, t1]).map(o => o.key),
      ['r', 'b', 'a', 't1'],
      'input-order independent',
    )
  })
})
