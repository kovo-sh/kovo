/** Which kernel-rejected attempts may stand on a sealed effect beside the rejection (`lead-admission-control-gap.ts`). */
import { custodyOf } from '../policy-corroboration/credential-free.ts'
import { ridesIssuedSession } from '../policy-corroboration/issued-session.ts'
import { isAnonymousKisFact } from '../policy-corroboration/wire-request.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { claimsMissingAuthentication } from './lead-claim.ts'
import type { RowRefutation } from './lead-refutation.ts'
import { isClassifiedRejectCode } from './reject-lattice.ts'

/**
 * The kernel found a credential on the probe of a claim that it carried none, and the wire does not show that it was only
 * a visitor's cookie: whatever a signed-in probe changed, no unauthenticated caller did. This drops the one attempt and
 * says nothing of its siblings.
 */
const isProbeSignedIn = (s: KernelInputSnapshotV1, probe: KisFact, code: string): boolean =>
  claimsMissingAuthentication(s) &&
  code === 'probe_not_anonymous' &&
  (custodyOf(probe)?.vaultSecretAbsent !== true ||
    !isAnonymousKisFact(s, probe) ||
    ridesIssuedSession(s, probe))

/**
 * Never promoted: a row that refutes its own object (inconclusive evidence would become a veto that stands alone), an
 * unregistered code, which is dropped and reported as such, and a missing-authentication claim on a signed-in probe.
 */
export const isPromotableRejection = (
  s: KernelInputSnapshotV1,
  probe: KisFact,
  refutes: RowRefutation,
  code: string,
): boolean =>
  refutes.reach === 'none' && isClassifiedRejectCode(code) && !isProbeSignedIn(s, probe, code)
