/** P2-2B-Pre-5t legacy `oobBoundaryPins` causal replay: the translation lives in `scripts/lib` (base-pinned graders). */
import assert from 'node:assert/strict'
import {
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  settleOobBoundaryPin,
  type OobBoundaryPin,
  type OobBoundaryPinInput,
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

/**
 * A round recorded before the readback tier read its writer, replayed as an attested member's: only an arm with no
 * recorded writer is stamped, so a recorded admin, owner or unattested (`null`) writer always stands.
 */
export function memberWritten<T extends OobBoundaryPinInput>(input: T): T {
  const stamp = <A extends OobBoundaryPinInput['probe']>(arm: A): A =>
    arm.carrierWriterPrivilege === undefined ? { ...arm, carrierWriterPrivilege: 'member' } : arm
  const ctrl = input.inertControl
  return {
    ...input,
    probe: stamp(input.probe),
    ...(ctrl ? { inertControl: stamp(ctrl) } : {}),
  }
}

/**
 * P2-2B-5: the causal settlement of one assembled round input, as `{ confirmed, reasonCode }` (the retired K4 verdict's
 * two fields): `reasonCode` is `confirmed`, or the kernel's typed reason (an obligation's `need` code, else the gate /
 * leaf reason, e.g. `oob_no_connection_hit`, `control_twin_unordered`, `oob_external_blind_webhook_only`).
 */
export function causalOobVerdict(input: OobBoundaryPinInput): {
  readonly confirmed: boolean
  readonly reasonCode: string
} {
  const v = settleOobBoundaryPin(input)
  if (v.ok) return { confirmed: true, reasonCode: 'confirmed' }
  const u = v.unsat as { readonly reason?: string; readonly code?: string }
  return { confirmed: false, reasonCode: u.code ?? u.reason ?? v.rejectCode }
}
