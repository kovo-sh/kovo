/**
 * Clean-twin `write_field_mask` corpus seeds (pure read of the parity corpus, no seam pool): every TP `c32Pins`
 * `intra_tenant_rbac` input of `tests/parity/corpus/*.json` whose premise is `write_field_mask` and that the untouched
 * kernel still confirms, wire text restored as the parity pin replays it, as a JSON-plain `oracle_input` fuzz subject.
 * Family X (`clean-twin-mutators-r305-x-field-mask-window.mts`) rewrites them in its scoped lane.
 */
import { createKernel } from '../../src/server/kernel/index.ts'
import type { IntraTenantRbacInput } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { inputWithWireText } from '../../tests/helpers/wire-text-fixtures.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const FIELD_MASK_PIN_KEY = '"write_field_mask"'

const kernel = createKernel()

/** The confirming TP `write_field_mask` pin inputs of one parsed corpus case (pin order). */
export function fieldMaskSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins = isRec(parsed) && Array.isArray(parsed.c32Pins) ? parsed.c32Pins : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.input))
      return []
    if (!isRec(pin.input.premise) || pin.input.premise.kind !== 'write_field_mask') return []
    const input = inputWithWireText(structuredClone(pin.input)) as unknown as IntraTenantRbacInput
    try {
      if (!kernel.evaluateIntraTenantRbac(input).confirmed) return []
    } catch {
      return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
