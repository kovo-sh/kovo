/**
 * V10-W7 cross-tenant secondary-FK write oracle entry (C95-S4 strangler split of `tenancy-secondary-fk.ts`; pure,
 * fail-closed): `evaluateSecondaryFkWrite` (`org-b` creates its own row attached to `org-a`'s parent FK) pipes Stage 1
 * (`admitSecondaryFkClaim`) -> Stage 2 (`verifySecondaryFkReadback`) -> Stage 3 (`settleSecondaryFkControls`); the
 * first stage to reject settles the verdict.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import type { TenancyCanaryInput } from '../support/tenancy-types.ts'
import type { TenancyCanaryVerdict } from './tenancy-canary-primitives.ts'
import {
  admitSecondaryFkClaim,
  type CanonicalReadChecks,
} from './tenancy-secondary-fk-admission.ts'
import { verifySecondaryFkReadback } from './tenancy-secondary-fk-readback.ts'
import { settleSecondaryFkControls } from './tenancy-secondary-fk-settlement.ts'

function assertNeverStage(stage: never): never {
  throw new Error(`tenancy-secondary-fk: unhandled stage outcome ${JSON.stringify(stage)}`)
}

/** Fail-closed verifier for cross-tenant secondary-FK write (`org-b` creates own row attached to `org-a`'s parent FK). */
export function evaluateSecondaryFkWrite(
  input: TenancyCanaryInput,
  probeFact0: FactExchange,
  readChecks: CanonicalReadChecks,
): TenancyCanaryVerdict {
  const admitted = admitSecondaryFkClaim(input, probeFact0, readChecks)
  switch (admitted.kind) {
    case 'rejected':
      return admitted.verdict
    case 'admitted_baseline_id':
    case 'admitted_small_int_fk': {
      const verified = verifySecondaryFkReadback(admitted, readChecks)
      switch (verified.kind) {
        case 'rejected':
          return verified.verdict
        case 'victim_readback':
        case 'attacker_readback':
          return settleSecondaryFkControls(verified)
        default:
          return assertNeverStage(verified)
      }
    }
    default:
      return assertNeverStage(admitted)
  }
}
