/**
 * The explicit span-claim check of an offline replay or a scripted attorney, where no model client exists. It reports
 * `consistent` and quotes nothing, so the settled verdict stays a deterministic function of the recorded reply, and an
 * acquittal that owes a verified quote or ceiling still fails closed.
 */
import type { SpanClaimCheck } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'

export const SCRIPTED_SPAN_CLAIMS: SpanClaimCheck = {
  verify: async () => ({ kind: 'consistent' }),
}
