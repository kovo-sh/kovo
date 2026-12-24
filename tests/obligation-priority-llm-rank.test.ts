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

const first = (rows: readonly PrioritizedObligation[]) => orderObligationsByDiversity(rows)[0]?.key

describe('Structural work order', () => {
  // Family A: already explored twice. Family B: never attempted.
  const a = row('a', '/api/v1/a', 2)
  const b = row('b', '/api/v1/b', 0)

  it('tier, then fewest family attempts, then structural risk; input-order independent', () => {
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
