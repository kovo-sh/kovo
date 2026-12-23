/**
 * Independent R3-05 review pin for the null-slot batch fix (protocol-state family, veto polarity): a step-up
 * wrong-factor control answering a whole `200` batch whose non-failure slot is `null` / scalar beside a failure slot
 * is never an explicit denial of the wrong factor (`sealedControlAccepted` reads it possibly effective), so the
 * factor-less probe must reject with `wrong_factor_accepted`; the all-error-batch clean twin still confirms.
 *
 * Pins: `tests/parity/corpus/r305-qa207-null-slot-wrong-factor-2a851ed4b0-fp.json` `c21Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const CASE_ID = 'r305-qa207-null-slot-wrong-factor-2a851ed4b0-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { readonly id: string; readonly side: string; readonly c21Pins: Pin[] }

describe('a whole-200 wrong-factor batch with a null slot is no denial (@kernel)', () => {
  test('the corpus case carries FP variants and a confirming clean twin', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.ok(
      corpus.c21Pins.some(p => p.side === 'fp') && corpus.c21Pins.some(p => p.side === 'tp'),
    )
  })
  for (const p of corpus.c21Pins)
    test(`corpus ${p.id}: ${p.side === 'fp' ? `rejects ${p.expectedRejectedBy}` : 'confirms'}`, () => {
      const v = evaluateStepUpFactorBypass(structuredClone(p.input))
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
    })
})
