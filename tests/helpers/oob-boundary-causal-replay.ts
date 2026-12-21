/** P2-2B-Pre-5t legacy `oobBoundaryPins` causal replay: the translation lives in `scripts/lib` (base-pinned graders). */
import assert from 'node:assert/strict'
import {
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  type OobBoundaryPin,
} from '../../scripts/lib/legacy-oob-boundary-causal.ts'

export * from '../../scripts/lib/legacy-oob-boundary-causal.ts'

/**
 * Replays one pin on the causal microkernel and asserts its polarity: every FP pin rejects (0 FP); a TP pin confirms,
 * or rejects with exactly the causal-contract delta its legacy shape predates (`oobBoundaryPinCausalDelta`). Returns
 * the settlement label.
 */
export function assertOobBoundaryPinCausal(pin: OobBoundaryPin): string {
  const code = oobBoundaryPinCode(pin.input)
  if (!pin.expected.confirmed) {
    assert.notEqual(code, 'confirmed', `${pin.id}: FP pin falsely confirmed on the causal kernel`)
    return code
  }
  const delta = oobBoundaryPinCausalDelta(pin.input)
  if (code !== 'confirmed')
    assert.equal(code, delta, `${pin.id}: TP pin rejected outside its causal-contract delta`)
  // Determinism: a second settlement of the same pin reads the identical label.
  assert.equal(oobBoundaryPinCode(structuredClone(pin.input)), code, `${pin.id}: deterministic`)
  return code
}
