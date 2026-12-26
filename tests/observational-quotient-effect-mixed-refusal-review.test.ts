/**
 * @kernel R3-05 review of 39c9170e33: a clean integer-coerced lookup answers byte-identical base and true arms, so only the
 * false-arm status rule rejects a request filter that refuses the false operands. A stable 403, mixed 403 / 404 and a
 * partial refusal (the `http_abba` shape) all reject `false_arm_error`, on the screen and on the randomized schedule.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { settleQueryDifferentialRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { FIRST_ORDER_PAIR_FLOOR } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import {
  randomizedFixtureRound,
  sixArmRound,
  type QdiffPin,
} from './helpers/query-diff-canaries.ts'

const CASE = 'r305-oq-mixed-refusal-coerced-lookup-39c9170e33cf-fp'
const { qdiffPins } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { qdiffPins: QdiffPin[] }

describe('mixed and partial filter refusals over a coerced lookup (@kernel)', () => {
  assert.equal(qdiffPins.length, 3)
  for (const p of qdiffPins)
    it(p.id, () => {
      const screen = sixArmRound(p.input)
      for (const round of [screen, randomizedFixtureRound(screen)]) {
        const v = settleQueryDifferentialRound(round)
        assert.deepEqual([v.confirmed, v.reasonCode], [false, 'false_arm_error'])
      }
    })

  it('TP twin: r305-oq-mixed-refusal-coerced-lookup-39c9170e33cf-fp / r305-qdiff-status-input-filter-refusal-d958da1fb298-fp', () => {
    // SYNTHETIC: the same item lookup interpolates the id and nothing refuses: each false predicate answers 200, no row.
    const { input } = qdiffPins[0]!
    const answered = (pair: typeof input.pair1) => ({
      ...pair,
      falseStep: { ...pair.falseStep, status: 200 },
    })
    const vulnerable = { ...input, pair1: answered(input.pair1), pair2: answered(input.pair2) }
    const v = settleQueryDifferentialRound(randomizedFixtureRound(sixArmRound(vulnerable)))
    assert.deepEqual([v.confirmed, v.entropyBits], [true, FIRST_ORDER_PAIR_FLOOR], v.reason)
  })
})
