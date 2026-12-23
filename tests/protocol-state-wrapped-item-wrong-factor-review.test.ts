/**
 * Independent R3-05 review pin for P0 kernel-r305-qa-207-leak7-p0-dab4bdb5ac06-p0-ada830ccc2 (protocol-state family,
 * veto polarity), on the wrong-factor control arm rather than the grace opener: a whole-`200` wrong-factor envelope
 * whose wrapped batch item is failure-flagged yet carries a result member (scalar or `null`), or whose failure sits
 * beside a data-bearing `details` member, is no explicit denial, so `step_up_bypass` rejects `wrong_factor_accepted`.
 * The wrapped all-error-batch clean twin still confirms.
 *
 * Pins: `tests/parity/corpus/r305-qa207-leak7-wrapped-item-wrong-factor-ada830ccc2-fp.json` `c21Pins`, replayed through
 * the oracle and the dispatch root.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { failureServesPartialData } from '../src/server/kernel/support/protocol-state-arms-view.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-qa207-leak7-wrapped-item-wrong-factor-ada830ccc2-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { confirmed: boolean }
  readonly c21Pins: Pin[]
}

describe('a whole-200 wrong-factor envelope whose wrapped failure item carries a result is no denial (@kernel)', () => {
  test('the corpus case is a rejecting FP pin with a confirming clean twin', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.c21Pins.some(p => p.side === 'fp'))
    assert.ok(corpus.c21Pins.some(p => p.side === 'tp'))
  })

  for (const p of corpus.c21Pins) {
    const want = p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'
    test(`corpus ${p.id}: ${want} (oracle and dispatch root)`, () => {
      const wrong = p.input.wrongFactorControl!
      assert.equal(
        failureServesPartialData(wrong.responseJson),
        p.side === 'fp',
        JSON.stringify(wrong.responseJson),
      )
      for (const v of [
        evaluateStepUpFactorBypass(structuredClone(p.input)),
        evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: structuredClone(p.input) }),
      ]) {
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
      }
    })
  }
})
