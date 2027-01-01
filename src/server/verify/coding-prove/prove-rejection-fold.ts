/**
 * Whether a rejected round stores its own rejection beside the AuthZ claims it left open (`layer: verify`, pure). One probe
 * is one effect, so a sibling AuthZ attempt that merely fell short adds nothing to the capsule the review already admits.
 */
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { isAttemptDefect, readRejectCode } from '../leads/reject-lattice.ts'
import type { RejectedRoundGap } from '../replay/kis-host-gap-capsule.ts'
import type { LiveIntake } from './projector/authz-core-lane.ts'
import { isAuthzClaim } from './prove-oracle-routing.ts'

/** What the Tier 2 review makes of the round under one claim. */
export interface ClaimIntake {
  readonly oracle: string
  readonly intake: LiveIntake
}

/**
 * Whether the round's rejection needs a capsule of its own beside its open claims. It does unless it is a registered attempt
 * defect of an AuthZ claim and the review admits the same probe under a sibling AuthZ claim: a code that shows the target
 * safe or a value tainted speaks against the claim, and so may one no registry names.
 */
export function rejectionCustodyOf(
  { oracle, reasonCode }: Pick<RejectedRoundGap, 'oracle' | 'reasonCode'>,
  open: readonly { readonly oracle: string; readonly intake: Pick<LiveIntake, 'kind'> }[],
): RejectedRoundGap['rejection'] {
  const code = readRejectCode(reasonCode)
  const isFolded =
    reasonCode !== EFFECT_POLICY_OPEN &&
    code.kind === 'registered' &&
    isAttemptDefect(code.cls, code.code) &&
    isAuthzClaim(oracle) &&
    open.some(o => o.intake.kind === 'live_effect' && isAuthzClaim(o.oracle))
  return isFolded ? 'folds_into_open_claim' : 'own_capsule'
}
