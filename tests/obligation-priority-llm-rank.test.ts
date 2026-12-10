import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  orderObligationsByDiversity,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'

const row = (
  key: string,
  pathTemplate: string,
  attempts: number,
  tier: 0 | 1 | 2 = 0,
  method = 'GET',
): PrioritizedObligation => ({ key, method, pathTemplate, tier, attempts })

const first = (rows: readonly PrioritizedObligation[], ranks?: ReadonlyMap<string, number>) =>
  orderObligationsByDiversity(rows, rows, ranks)[0]?.key

describe('Model route-family rank is the primary work-order key', () => {
  // Family A: the model's #1 family, already explored twice. Family B: unranked boilerplate, never attempted.
  const a = row('a', '/api/v1/a', 2)
  const b = row('b', '/api/v1/b', 0)
  const ranks = new Map([['/api/v1/a', 0]])

  it('an attempted rank-0 family beats a 0-attempt unranked (or lower-ranked) family', () => {
    assert.equal(first([a, b], ranks), 'a')
    const lowerRanked = new Map([...ranks, ['/api/v1/b', 14]])
    assert.equal(first([b, a], lowerRanked), 'a')
    // Rank also beats the keyword tier: a tier-2 rank-0 row is listed before a tier-0 unranked row.
    const a2 = { ...a, tier: 2 as const }
    assert.deepEqual(
      orderObligationsByDiversity([b, a2], [a2, b], ranks).map(o => o.key),
      ['a', 'b'],
    )
  })

  it('--no-llm (empty ranks) keeps the deterministic structural order', () => {
    assert.equal(first([a, b]), 'b', 'fewest family attempts')
    const t1 = row('t1', '/api/v1/c', 0, 1)
    assert.equal(first([t1, a]), 'a', 'tier first')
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
