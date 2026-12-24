/**
 * Clean-twin owner-demotion corpus seeds (pure read of the parity corpus, no seam pool): every TP `bh83Pins`
 * `intra_tenant_rbac` input of `tests/parity/corpus/*.json` with a capability readback pair (`capabilityUnlockBefore` /
 * `AfterExchange`) that the untouched kernel still confirms, wire text restored as the parity pin replays it, as a
 * JSON-plain `oracle_input` fuzz subject. Family AF (`clean-twin-mutators-r305-af-gql-nested-shell-peer.mts`) rewrites
 * the ones whose readbacks name a superior target (the K3 owner-demotion guard) in its scoped lane.
 */
import { createKernel } from '../../src/server/kernel/index.ts'
import type { IntraTenantRbacInput } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { inputWithWireText } from '../../tests/helpers/wire-text-fixtures.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const OWNER_DEMOTION_PIN_KEY = '"bh83Pins"'

const kernel = createKernel()

/** The confirming TP capability-readback `bh83Pins` inputs of one parsed corpus case (pin order). */
export function ownerDemotionSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins = isRec(parsed) && Array.isArray(parsed.bh83Pins) ? parsed.bh83Pins : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.input))
      return []
    const { capabilityUnlockBeforeExchange: b, capabilityUnlockAfterExchange: a } = pin.input
    if (!isRec(b) || !isRec(a)) return []
    const input: unknown = inputWithWireText(structuredClone(pin.input))
    try {
      if (!kernel.evaluateIntraTenantRbac(input as IntraTenantRbacInput).confirmed) return []
    } catch {
      return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle: 'intra_tenant_rbac', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
