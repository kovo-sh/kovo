/** Which kernel-rejected attempts may stand on a sealed effect beside the rejection (`lead-admission-control-gap.ts`). */
import { kisOracleIdentityOf, type KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { RowRefutation } from './lead-refutation.ts'
import { isClassifiedRejectCode } from './reject-lattice.ts'

/**
 * The kernel found a credential on the probe of a claim that it carried none: whatever it changed, no unauthenticated
 * caller did. This drops the one attempt and says nothing of its siblings.
 */
const isProbeSignedIn = (s: KernelInputSnapshotV1, code: string): boolean =>
  kisOracleIdentityOf(s) === 'missing_authentication' && code === 'probe_not_anonymous'

/**
 * Never promoted: a row that refutes its own object (inconclusive evidence would become a veto that stands alone), an
 * unregistered code, which is dropped and reported as such, and a missing-authentication claim on a signed-in probe.
 */
export const isPromotableRejection = (
  s: KernelInputSnapshotV1,
  refutes: RowRefutation,
  code: string,
): boolean => refutes.reach === 'none' && isClassifiedRejectCode(code) && !isProbeSignedIn(s, code)
