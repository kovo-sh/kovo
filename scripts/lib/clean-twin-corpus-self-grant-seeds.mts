/**
 * Clean-twin self role grant corpus seeds (pure read of the parity corpus, no seam pool): every TP `c59Pins` round of
 * `tests/parity/corpus/*.json` whose fresh twin reverses the value and that `evaluateSelfRoleGrant` still confirms.
 * Family K2 (`clean-twin-mutators-r305-k2-self-grant.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../../src/server/kernel/oracles/self-role-grant.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import { SELF_ROLE_GRANT_ORACLE } from './clean-twin-mutators-r305-k2-self-grant.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (`c59Pins` alone also names the rounds of other oracles). */
export const SELF_GRANT_REVERSAL_KEY = '"value_reversal"'

export function judgeSelfGrantRound(input: SelfRoleGrantInput): FuzzVerdict {
  const v = evaluateSelfRoleGrant(input)
  return { confirmed: v.confirmed, rejectedBy: v.rejectedBy }
}

const reversesValue = (input: unknown): boolean =>
  isRec(input) &&
  isRec(input.premise) &&
  isRec(input.premise.skeletonCommit) &&
  input.premise.skeletonCommit.kind === 'value_reversal'

/** The confirming TP value-reversal rounds of one parsed corpus case. */
export function selfGrantSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.c59Pins)) return []
  return parsed.c59Pins.filter(isRec).flatMap(({ id, side, input }) => {
    if (side !== 'tp' || !reversesValue(input)) return []
    // The kernel checks every field of a recorded round itself (a malformed one rejects).
    if (!judgeSelfGrantRound(input as SelfRoleGrantInput).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: SELF_ROLE_GRANT_ORACLE, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${String(id)}`, subject }]
  })
}
