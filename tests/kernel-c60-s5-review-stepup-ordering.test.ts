/**
 * C60-S5 independent R3-05 review (@kernel): `step_up_bypass` control ordering under host wall-clock spans.
 *
 * `seq` is completion-ordered, so a denied control whose span overlaps the before-readback may still commit the effect
 * the factor-less probe is credited with. Runs the `stepUpPins` of the rejecting corpus case
 * `r305-c60-s5-review-stepup-control-straddles-before-fp` (this file is their only runner).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

const CASE_ID = 'r305-c60-s5-review-stepup-control-straddles-before-fp'
const CASE_PATH = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
  `${CASE_ID}.json`,
)
interface StepUpPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const pinCase = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly stepUpPins: readonly StepUpPin[]
}

describe('C60-S5 review: step_up_bypass control straddles the before-readback (@kernel)', () => {
  it('the corpus case is a rejecting FP case with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.stepUpPins.some(p => p.side === 'fp'))
    assert.ok(pinCase.stepUpPins.some(p => p.side === 'tp'))
  })
  for (const p of pinCase.stepUpPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateStepUpFactorBypass(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.rejectedBy} (${v.reason})`)
      if (p.side === 'fp') assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    })
  }
})
