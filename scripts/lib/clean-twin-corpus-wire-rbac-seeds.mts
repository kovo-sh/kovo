/**
 * Clean-twin wire RBAC corpus seeds (pure read of the parity corpus, no seam pool): every TP `wireRbacPins` round of
 * `tests/parity/corpus/*.json` that `evaluateWireRbac` still confirms. Family BI
 * (`clean-twin-mutators-r305-bi-wire-rbac-binding.mts`) rewrites them in its scoped lane.
 */
import { evaluateWireRbac } from '../../src/server/kernel/authz/wire-rbac-core.ts'
import {
  WIRE_RBAC_MEMBER_ID,
  type WireRbacPin,
  wireRbacInputOf,
  wireRbacOutcomeOf,
} from '../../tests/helpers/parity-wire-rbac-round.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import {
  WIRE_RBAC_CORE_ORACLE,
  type WireRbacRound,
} from './clean-twin-mutators-r305-bi-wire-rbac-binding.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const WIRE_RBAC_PIN_KEY = '"wireRbacPins"'

export function judgeWireRbacRound(round: WireRbacRound): FuzzVerdict {
  const outcome = wireRbacOutcomeOf(evaluateWireRbac(wireRbacInputOf(round).input))
  const confirmed = outcome === 'confirmed'
  return { confirmed, rejectedBy: confirmed ? null : outcome }
}

/** The confirming TP rounds of one parsed corpus case. */
export function wireRbacSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.wireRbacPins)) return []
  return (parsed.wireRbacPins as readonly WireRbacPin[]).flatMap(({ id, side, claim, hops }) => {
    const input: WireRbacRound = { claim, memberId: WIRE_RBAC_MEMBER_ID, hops }
    if (side !== 'tp' || !judgeWireRbacRound(input).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: WIRE_RBAC_CORE_ORACLE, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${id}`, subject }]
  })
}
